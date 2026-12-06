"""JAR, Java class and generic archive analysis.

A JAR is a ZIP with a manifest and class files; a lone ``.class`` is a constant
pool followed by fields and methods. Neither is APK, but both are common
delivery containers and both are worth reading rather than rejecting.

Generic archives are inventoried, not extracted. Members are opened just far
enough to see their magic, so a nested executable or a traversal name is found
without unpacking a bomb.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import lzma
import struct
import tarfile
import zipfile
from pathlib import PurePosixPath

from .common import Budget, add_finding, clip_text, entropy, open_zip

MAX_MEMBERS = 20_000
MAX_SMALL_READ = 2 * 1024 * 1024
MAX_TEXT = 8 * 1024 * 1024

_EXEC_MAGIC = (
    (b"MZ", "PE"),
    (b"PK\x03\x04", "ZIP"),
    (b"\x7fELF", "ELF"),
    (b"\xfe\xed\xfa\xce", "Mach-O"),
    (b"\xcf\xfa\xed\xfe", "Mach-O"),
    (b"\xca\xfe\xba\xbe", "Java class"),
    (b"dex\n", "DEX"),
    (b"%PDF-", "PDF"),
    (b"\xd0\xcf\x11\xe0", "OLE"),
)

_JAVA_RULES = (
    ("java/lang/Runtime", "exec", "Executes a system command", "HIGH", ["T1059"], 0.8),
    ("java/lang/ProcessBuilder", "start", "Starts a child process", "HIGH", ["T1059"], 0.75),
    ("java/lang/ClassLoader", "defineClass", "Defines a class at runtime", "HIGH", ["T1027"], 0.8),
    ("java/net/URL", "openConnection", "Opens a network connection", "INFO", [], 0.5),
    ("java/net/Socket", "<init>", "Opens a raw socket", "INFO", [], 0.5),
    ("javax/crypto/Cipher", "getInstance", "Uses cryptography", "LOW", [], 0.5),
    ("java/lang/System", "loadLibrary", "Loads native code", "MEDIUM", ["T1575"], 0.6),
    ("java/awt/Robot", "createScreenCapture", "Captures the screen", "HIGH", ["T1113"], 0.8),
    ("javax/script/ScriptEngineManager", "getEngineByName", "Runs a scripting engine", "MEDIUM", ["T1059.007"], 0.7),
    ("java/io/File", "delete", "Deletes files", "LOW", [], 0.4),
)


def _exec_kind(data: bytes) -> str:
    for magic, label in _EXEC_MAGIC:
        if data.startswith(magic):
            return label
    return ""


def analyze_class(data: bytes, findings: list[dict]) -> dict:
    """Read a Java class file's constant pool and structure."""
    if len(data) < 10 or data[:4] != b"\xca\xfe\xba\xbe":
        raise ValueError("not a Java class file")
    minor, major = struct.unpack_from(">HH", data, 4)
    offset = 8
    try:
        (pool_count,) = struct.unpack_from(">H", data, offset)
    except struct.error as exc:
        raise ValueError("truncated constant pool count") from exc
    offset += 2
    if pool_count == 0 or pool_count > 65_000:
        raise ValueError("implausible constant pool size")

    utf8: dict[int, str] = {}
    class_name_indexes: list[int] = []
    class_name_by_index: dict[int, int] = {}
    string_indexes: list[int] = []
    index = 1
    while index < pool_count:
        if offset >= len(data):
            raise ValueError("truncated constant pool")
        tag = data[offset]
        offset += 1
        if tag == 1:  # Utf8
            if offset + 2 > len(data):
                raise ValueError("truncated Utf8 constant")
            length = struct.unpack_from(">H", data, offset)[0]
            offset += 2
            raw = data[offset : offset + length]
            offset += length
            utf8[index] = raw.decode("utf-8", "replace")
        elif tag in (3, 4):  # Integer, Float
            offset += 4
        elif tag in (5, 6):  # Long, Double (take two slots)
            offset += 8
            index += 1
        elif tag == 7:  # Class
            if offset + 2 > len(data):
                raise ValueError("truncated Class constant")
            name_index = struct.unpack_from(">H", data, offset)[0]
            class_name_indexes.append(name_index)
            class_name_by_index[index] = name_index
            offset += 2
        elif tag == 8:  # String
            if offset + 2 > len(data):
                raise ValueError("truncated String constant")
            string_indexes.append(struct.unpack_from(">H", data, offset)[0])
            offset += 2
        elif tag in (9, 10, 11, 12, 17, 18):  # refs, NameAndType, dynamic
            offset += 4
        elif tag in (15, 16, 19, 20):  # MethodHandle, MethodType, Module, Package
            offset += 3 if tag == 15 else 2
        else:
            raise ValueError(f"unsupported constant pool tag {tag}")
        index += 1
        if offset > len(data):
            raise ValueError("constant pool runs past end of file")

    def utf(index_value: int) -> str:
        return utf8.get(index_value, "")

    class_names = [utf(index_value) for index_value in class_name_indexes]
    this_class = ""
    super_class = ""
    access_flags = 0
    if offset + 6 <= len(data):
        (access_flags, this_idx, super_idx) = struct.unpack_from(">HHH", data, offset)
        offset += 6
        this_class = utf(class_name_by_index.get(this_idx, this_idx))
        super_class = utf(class_name_by_index.get(super_idx, super_idx))
        (interfaces_count,) = struct.unpack_from(">H", data, offset) if offset + 2 <= len(data) else (0,)
        offset += 2 + interfaces_count * 2

    field_count = method_count = 0
    method_names: list[str] = []
    if offset + 2 <= len(data):
        (field_count,) = struct.unpack_from(">H", data, offset)
        offset += 2
        for _ in range(min(field_count, 5000)):
            if offset + 8 > len(data):
                break
            _access, name_idx, _desc, attributes = struct.unpack_from(">HHHH", data, offset)
            offset += 8
            for _ in range(attributes):
                if offset + 6 > len(data):
                    break
                _aname, alen = struct.unpack_from(">HI", data, offset)
                offset += 6 + alen
            if len(method_names) < 500:
                method_names.append(utf(name_idx))
    if offset + 2 <= len(data):
        (method_count,) = struct.unpack_from(">H", data, offset)
        offset += 2
        for _ in range(min(method_count, 20_000)):
            if offset + 8 > len(data):
                break
            _access, name_idx, _desc, attributes = struct.unpack_from(">HHHH", data, offset)
            offset += 8
            name = utf(name_idx)
            if name and name not in method_names:
                method_names.append(name)
            for _ in range(attributes):
                if offset + 6 > len(data):
                    break
                _aname, alen = struct.unpack_from(">HI", data, offset)
                offset += 6 + alen

    corpus = "\n".join(utf8.values())
    for owner, method, title, severity, attack, confidence in _JAVA_RULES:
        if owner not in corpus:
            continue
        # A class reference alone is weak; report only when the method name is
        # also present, unless the class itself is the behaviour (Runtime).
        if method not in corpus and owner not in ("java/lang/Runtime",):
            continue
        add_finding(
            findings,
            fid=f"java.{owner.replace('/', '.')}.{method}",
            title=title,
            severity=severity,
            description=f"Java class references {owner}.{method}.",
            evidence=[f"{owner}.{method}"],
            confidence=confidence,
            category="capability",
            attack=attack,
        )

    return {
        "kind": "class",
        "class_name": this_class,
        "super_class": super_class,
        "major": major,
        "minor": minor,
        "access_flags": access_flags,
        "constant_pool": pool_count,
        "class_refs": class_names[:200],
        "fields": field_count,
        "methods": method_count,
        "method_names": method_names[:200],
        "strings": [value for value in (utf(i) for i in string_indexes) if value][:300],
        "entropy": entropy(data),
        "_text": corpus[:MAX_TEXT],
    }


def _zip_inventory(zf: zipfile.ZipFile, findings: list[dict], label: str) -> tuple[list[dict], dict]:
    infos = zf.infolist()[:MAX_MEMBERS]
    members: list[dict] = []
    traversal: list[str] = []
    encrypted = 0
    total = 0
    embedded: list[dict] = []
    for info in infos:
        name = info.filename.replace("\\", "/")
        if name.startswith("/") or any(part == ".." for part in PurePosixPath(name).parts):
            traversal.append(name)
        if info.flag_bits & 0x1:
            encrypted += 1
        total += max(0, info.file_size)
        members.append({"name": name, "size": info.file_size, "compressed": info.compress_size})
        if info.file_size < 64 and info.file_size == 0:
            continue
        try:
            with zf.open(info) as handle:
                head = handle.read(8)
        except (RuntimeError, zipfile.BadZipFile, OSError, EOFError):
            continue
        kind = _exec_kind(head)
        if kind and not (label == "jar" and name.lower().endswith(".class")):
            embedded.append({"path": name, "kind": kind, "size": info.file_size})
        if len(embedded) >= 40:
            break

    if traversal:
        add_finding(
            findings,
            fid="archive.path_traversal",
            title="Archive contains path-traversal names",
            severity="HIGH",
            description="A member name escapes the extraction root.",
            evidence=traversal[:6],
            confidence=0.95,
            category="structure",
            attack=["T1608"],
        )
    if encrypted:
        add_finding(
            findings,
            fid="archive.encrypted_members",
            title="Archive members are password-encrypted",
            severity="MEDIUM",
            description="Encrypted members cannot be inspected without the password and are a common hiding place.",
            evidence=[f"{encrypted} encrypted member(s)"],
            confidence=0.8,
            category="structure",
            attack=["T1406"],
        )
    executable_embedded = [
        row for row in embedded if row["kind"] in ("PE", "ELF", "Mach-O", "DEX", "ZIP")
    ]
    if executable_embedded:
        add_finding(
            findings,
            fid="archive.embedded_executable",
            title="Archive contains an executable payload",
            severity="HIGH",
            description="A member carries an executable or another archive, not ordinary content.",
            evidence=[f"{row['path']} ({row['kind']}, {row['size']} bytes)" for row in executable_embedded[:6]],
            confidence=0.85,
            category="capability",
            attack=["T1027.009"],
        )
    return members, {
        "member_count": len(zf.infolist()),
        "uncompressed_bytes": total,
        "encrypted": encrypted,
        "embedded": embedded[:40],
    }


def analyze_jar(data: bytes, findings: list[dict], budget: Budget | None = None) -> dict:
    budget = budget or Budget()
    try:
        zf = open_zip(data)
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        add_finding(
            findings,
            fid="jar.invalid",
            title="JAR container is corrupt",
            severity="MEDIUM",
            description="The ZIP/central directory could not be read.",
            evidence=[clip_text(exc, 200)],
            confidence=0.8,
            category="structure",
            attack=[],
        )
        return {"kind": "jar", "error": clip_text(exc, 200), "classes": []}
    with zf:
        members, stats = _zip_inventory(zf, findings, "jar")
        infos = {info.filename.replace("\\", "/"): info for info in zf.infolist()}
        classes = [name for name in infos if name.lower().endswith(".class")]
        class_reports: list[dict] = []
        text_parts: list[str] = []
        for name in classes[:20]:
            if budget.expired():
                break
            info = infos[name]
            if info.file_size > 8 * 1024 * 1024:
                continue
            try:
                with zf.open(info) as handle:
                    blob = handle.read(8 * 1024 * 1024)
                report = analyze_class(blob, findings)
                report["path"] = name
                report.pop("_text", None)
                class_reports.append(report)
                text_parts.append("\n".join(report.get("strings") or []))
            except (ValueError, zipfile.BadZipFile, OSError, EOFError) as exc:
                add_finding(
                    findings,
                    fid="jar.class_unparseable",
                    title="Java class could not be parsed",
                    severity="LOW",
                    description="A malformed class file may be a stub or deliberately broken.",
                    evidence=[f"{name}: {clip_text(exc, 160)}"],
                    confidence=0.7,
                    category="structure",
                    attack=[],
                )

        manifest = {}
        manifest_info = infos.get("META-INF/MANIFEST.MF")
        if manifest_info:
            try:
                with zf.open(manifest_info) as handle:
                    raw = handle.read(256 * 1024).decode("utf-8", "replace")
                for line in raw.splitlines():
                    if ": " in line:
                        key, value = line.split(": ", 1)
                        manifest[key] = value
            except (RuntimeError, zipfile.BadZipFile, OSError, EOFError):
                manifest = {}
        agent = any(key in manifest for key in ("Premain-Class", "Agent-Class", "Launcher-Agent-Class"))
        if agent:
            add_finding(
                findings,
                fid="jar.java_agent",
                title="JAR declares a Java instrumentation agent",
                severity="HIGH",
                description="Premain-Class/Agent-Class lets the JAR modify other JVMs at launch.",
                evidence=[f"{key}: {manifest[key]}" for key in manifest if key in ("Premain-Class", "Agent-Class", "Launcher-Agent-Class")],
                confidence=0.9,
                category="capability",
                attack=["T1055"],
            )
        embedded_dex = [m for m in members if m["name"].lower().endswith(".dex")]
        if embedded_dex:
            add_finding(
                findings,
                fid="jar.embedded_dex",
                title="JAR carries Android DEX code",
                severity="HIGH",
                description="A DEX inside a JAR is not used by a desktop JVM; it is an Android payload being smuggled.",
                evidence=[f"{m['name']} ({m['size']} bytes)" for m in embedded_dex[:4]],
                confidence=0.9,
                category="capability",
                attack=["T1027.009"],
            )
        return {
            "kind": "jar",
            "statistics": stats,
            "members": members[:250],
            "manifest": {key: clip_text(value, 300) for key, value in list(manifest.items())[:30]},
            "main_class": manifest.get("Main-Class", ""),
            "agent": agent,
            "classes": class_reports[:20],
            "class_count": len(classes),
            "embedded_dex": embedded_dex[:10],
            "_text": "\n".join(text_parts)[:MAX_TEXT],
        }


def _gzip_inner(data: bytes, findings: list[dict]) -> dict:
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as handle:
            inner = handle.read(32 * 1024 * 1024)
    except (OSError, EOFError, ValueError) as exc:
        return {"kind": "archive", "subtype": "gzip", "error": clip_text(exc, 200)}
    kind = _exec_kind(inner)
    add_finding(
        findings,
        fid="archive.gzip_inner",
        title="Gzip archive decompresses to inspectable content",
        severity="INFO",
        description="The inner stream was inspected without being written to disk.",
        evidence=[f"inner kind: {kind or 'unknown'}, {len(inner)} bytes"],
        confidence=0.8,
        category="structure",
        attack=[],
    )
    return {
        "kind": "archive",
        "subtype": "gzip",
        "inner_kind": kind,
        "inner_size": len(inner),
        "inner_sha256": hashlib.sha256(inner).hexdigest(),
        "inner_entropy": entropy(inner),
        "_text": inner.decode("utf-8", "ignore")[:MAX_TEXT] if kind in ("", "script") else "",
    }


def _xz_inner(data: bytes) -> dict:
    try:
        inner = lzma.decompress(data, max_length=32 * 1024 * 1024)
    except (lzma.LZMAError, ValueError) as exc:
        return {"kind": "archive", "subtype": "xz", "error": clip_text(exc, 200)}
    return {
        "kind": "archive",
        "subtype": "xz",
        "inner_kind": _exec_kind(inner),
        "inner_size": len(inner),
        "inner_sha256": hashlib.sha256(inner).hexdigest(),
        "inner_entropy": entropy(inner),
    }


def analyze_archive(data: bytes, findings: list[dict], budget: Budget | None = None) -> dict:
    budget = budget or Budget()
    head = data[:8]
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        try:
            zf = open_zip(data)
        except (zipfile.BadZipFile, OSError, ValueError) as exc:
            return {"kind": "archive", "subtype": "zip", "error": clip_text(exc, 200)}
        with zf:
            members, stats = _zip_inventory(zf, findings, "archive")
        return {"kind": "archive", "subtype": "zip", "statistics": stats, "members": members[:300]}
    if head.startswith(b"\x1f\x8b"):
        return _gzip_inner(data, findings)
    if head.startswith(b"\xfd7zXZ\x00"):
        return _xz_inner(data)
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        add_finding(
            findings,
            fid="archive.7z_opaque",
            title="7-Zip archive was not enumerated",
            severity="INFO",
            description="The platform has no 7-Zip reader; the container was hashed but not opened.",
            evidence=["7z container"],
            confidence=0.9,
            category="structure",
            attack=[],
        )
        return {"kind": "archive", "subtype": "7z", "opaque": True}
    if head.startswith(b"Rar!\x1a\x07"):
        add_finding(
            findings,
            fid="archive.rar_opaque",
            title="RAR archive was not enumerated",
            severity="INFO",
            description="The platform has no RAR reader; the container was hashed but not opened.",
            evidence=["RAR container"],
            confidence=0.9,
            category="structure",
            attack=[],
        )
        return {"kind": "archive", "subtype": "rar", "opaque": True}
    if head[257:262] == b"ustar" or head.startswith(b"ustar"):
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
                members = []
                for info in tar.getmembers()[:MAX_MEMBERS]:
                    if not info.isfile():
                        continue
                    members.append({"name": info.name, "size": info.size})
                    if len(members) >= 500:
                        break
        except (tarfile.TarError, OSError, ValueError) as exc:
            return {"kind": "archive", "subtype": "tar", "error": clip_text(exc, 200)}
        return {"kind": "archive", "subtype": "tar", "members": members, "member_count": len(members)}
    return {"kind": "archive", "subtype": "unknown", "opaque": True}


def analyze_text(data: bytes) -> dict:
    text = data.decode("utf-8", "replace")
    lines = text.splitlines()
    return {
        "kind": "text",
        "lines": len(lines),
        "characters": len(text),
        "encoding": "utf-8" if data.decode("utf-8", "ignore").encode("utf-8") == data else "binary/mixed",
        "entropy": entropy(data),
        "preview": "\n".join(lines[:60])[:4000],
    }
