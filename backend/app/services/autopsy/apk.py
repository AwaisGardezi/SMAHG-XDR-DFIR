"""APK / AAB deep static analysis.

The container is only the envelope. This module opens it, inventories every
member, parses the binary manifest, walks every DEX, verifies both signature
schemes, looks for bundled executable payloads, and reports named packers.

Safety rules that are not negotiable:

* nothing is extracted to disk;
* no member is decompressed beyond a fixed budget, so a ZIP bomb cannot fill
  memory;
* entry names are checked for traversal before they are ever used to form a
  path (they never are - the report only prints them);
* a malformed container yields findings, not an exception.
"""
from __future__ import annotations

import hashlib
import io
import zipfile
from pathlib import PurePosixPath

from . import android, axml, certs, dex
from .common import Budget, add_finding, clip_text, entropy, open_zip

MAX_MEMBERS = 20_000
MAX_DEX_BYTES = 24 * 1024 * 1024
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_ASSET_BYTES = 16 * 1024 * 1024
MAX_ASSET_READS = 250
MAX_TEXT_BYTES = 12 * 1024 * 1024
MAX_SIGNATURE_BYTES = 8 * 1024 * 1024

_MEDIA_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".ico", ".mp3", ".ogg",
    ".mp4", ".webm", ".wav", ".ttf", ".otf", ".woff", ".woff2", ".zip",
}
_EXEC_MAGIC = (
    (b"dex\n", "DEX"),
    (b"PK\x03\x04", "ZIP/APK/JAR"),
    (b"\x7fELF", "ELF"),
    (b"MZ", "PE"),
    (b"\xfe\xed\xfa\xce", "Mach-O"),
    (b"\xcf\xfa\xed\xfe", "Mach-O"),
    (b"\xca\xfe\xba\xbe", "Java class / universal binary"),
    (b"%PDF-", "PDF"),
    (b"\xd0\xcf\x11\xe0", "OLE document"),
)


def _member_name(info: zipfile.ZipInfo) -> str:
    return info.filename.replace("\\", "/")


def _read_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> tuple[bytes, bool]:
    """Read at most *limit* bytes of a member; return (data, truncated)."""
    truncated = info.file_size > limit
    try:
        with zf.open(info) as handle:
            data = handle.read(limit)
    except (RuntimeError, zipfile.BadZipFile, OSError, EOFError, ValueError):
        return b"", True
    return data, truncated


def _is_traversal(name: str) -> bool:
    path = PurePosixPath(name)
    if name.startswith("/") or "\\" in name:
        return True
    return any(part == ".." for part in path.parts)


def _inventory(zf: zipfile.ZipFile, findings: list[dict]) -> tuple[list[dict], dict]:
    members: list[dict] = []
    total_uncompressed = 0
    encrypted = 0
    traversal: list[str] = []
    duplicates: list[str] = []
    seen: set[str] = set()
    for info in zf.infolist()[:MAX_MEMBERS]:
        name = _member_name(info)
        if name in seen:
            duplicates.append(name)
        seen.add(name)
        if info.flag_bits & 0x1:
            encrypted += 1
        if _is_traversal(name):
            traversal.append(name)
        total_uncompressed += max(0, info.file_size)
        members.append(
            {
                "name": name,
                "size": info.file_size,
                "compressed": info.compress_size,
                "ratio": round(info.compress_size / info.file_size, 3) if info.file_size else None,
                "date": f"{info.date_time[0]:04d}-{info.date_time[1]:02d}-{info.date_time[2]:02d}",
            }
        )

    compressed = sum(max(0, info.compress_size) for info in zf.infolist()[:MAX_MEMBERS])
    largest = sorted(members, key=lambda m: -m["size"])[:15]
    stats = {
        "member_count": len(zf.infolist()),
        "listed_members": len(members),
        "truncated_listing": len(zf.infolist()) > MAX_MEMBERS,
        "uncompressed_bytes": total_uncompressed,
        "compressed_bytes": compressed,
        "compression_ratio": round(compressed / total_uncompressed, 3) if total_uncompressed else None,
        "encrypted_members": encrypted,
        "largest": largest,
    }
    if traversal:
        add_finding(
            findings,
            fid="apk.path_traversal",
            title="Archive contains path-traversal names",
            severity="HIGH",
            description="Member names escape the extraction root. A naive unpacker would write outside its destination.",
            evidence=traversal[:6],
            confidence=0.95,
            category="structure",
            attack=["T1608"],
        )
    if duplicates:
        add_finding(
            findings,
            fid="apk.duplicate_members",
            title="Archive contains duplicate member names",
            severity="MEDIUM",
            description="Duplicate ZIP entries make the effective file depend on the reader, a technique used to hide a second payload from verification tools.",
            evidence=duplicates[:6],
            confidence=0.85,
            category="structure",
            attack=["T1406"],
        )
    if encrypted:
        add_finding(
            findings,
            fid="apk.encrypted_members",
            title="Archive members are password-encrypted",
            severity="HIGH",
            description="Android does not install encrypted ZIP entries; they are a hiding place, not application content.",
            evidence=[f"{encrypted} encrypted member(s)"],
            confidence=0.9,
            category="structure",
            attack=["T1406"],
        )
    if total_uncompressed > 1_500_000_000 or (
        total_uncompressed > 100_000_000 and compressed and total_uncompressed / max(1, compressed) > 200
    ):
        add_finding(
            findings,
            fid="apk.expansion_bomb",
            title="Container expands to an extreme size",
            severity="HIGH",
            description="The declared uncompressed size indicates a decompression bomb; analysis is bounded.",
            evidence=[f"{total_uncompressed / 1e9:.1f} GB declared from {compressed / 1e6:.1f} MB compressed"],
            confidence=0.85,
            category="structure",
            attack=["T1499"],
        )
    return members, stats


def _parse_manifest(data: bytes, findings: list[dict]) -> tuple[dict, dict]:
    try:
        manifest = axml.parse(data)
    except axml.AXMLParseError as exc:
        add_finding(
            findings,
            fid="apk.manifest_unparseable",
            title="Android manifest could not be decoded",
            severity="HIGH",
            description="A binary manifest that does not parse may be corrupted, encrypted or deliberately malformed to defeat tooling.",
            evidence=[str(exc)],
            confidence=0.85,
            category="structure",
            attack=["T1406"],
        )
        return {}, {"error": str(exc)}
    if manifest.get("parse_warnings"):
        add_finding(
            findings,
            fid="apk.manifest_warnings",
            title="Android manifest has structural warnings",
            severity="LOW",
            description="The manifest decoded, but some chunks or attributes were damaged.",
            evidence=manifest["parse_warnings"][:4],
            confidence=0.8,
            category="structure",
            attack=[],
        )
    return manifest, {"error": "", "warnings": manifest.get("parse_warnings") or []}


def _analyze_dex(
    zf: zipfile.ZipFile,
    dex_infos: list[zipfile.ZipInfo],
    findings: list[dict],
) -> tuple[list[dict], list[dict]]:
    reports: list[dict] = []
    parsed_raw: list[dict] = []
    for info in dex_infos[:12]:
        data, truncated = _read_member(zf, info, MAX_DEX_BYTES)
        name = _member_name(info)
        if truncated:
            add_finding(
                findings,
                fid="apk.dex_truncated",
                title="DEX is too large to read in full",
                severity="LOW",
                description="Only the first part of this DEX was parsed; findings from it may be incomplete.",
                evidence=[f"{name} is {info.file_size} bytes"],
                confidence=0.9,
                category="structure",
                attack=[],
            )
        try:
            parsed = dex.parse(data)
        except Exception as exc:  # noqa: BLE001 - malformed DEX is a finding
            add_finding(
                findings,
                fid="apk.dex_unparseable",
                title="DEX could not be parsed",
                severity="MEDIUM",
                description="A malformed DEX may be a loader stub, an encrypted payload or a deliberate anti-analysis measure.",
                evidence=[f"{name}: {clip_text(exc, 160)}"],
                confidence=0.8,
                category="structure",
                attack=["T1406"],
            )
            continue
        parsed["name"] = name
        if not parsed["checksum_ok"] or not parsed["signature_ok"]:
            add_finding(
                findings,
                fid="dex.tampered",
                title="DEX integrity header does not match its contents",
                severity="HIGH",
                description="The checksum or SHA-1 stored in the DEX header disagrees with the bytes. The file was edited after compilation - the fingerprint of repackaging or code injection.",
                evidence=[
                    f"{name}: checksum {parsed['actual_checksum']} != {parsed['expected_checksum']}"
                    if not parsed["checksum_ok"]
                    else f"{name}: SHA-1 signature mismatch"
                ],
                confidence=0.92,
                category="provenance",
                attack=["T1577"],
            )
        parsed_raw.append(parsed)
        reports.append(
            {
                "name": name,
                "version": parsed["version"],
                "size": parsed["actual_size"],
                "entropy": parsed["entropy"],
                "checksum_ok": parsed["checksum_ok"],
                "signature_ok": parsed["signature_ok"],
                "string_count": parsed["string_count"],
                "method_count": parsed["method_count"],
                "class_count": parsed["class_count"],
                "classes": parsed["classes"][:400],
                "interesting_methods": parsed["interesting_methods"][:250],
                "warnings": parsed["warnings"][:12],
            }
        )
    return parsed_raw, reports


def _analyze_native(members: list[dict], findings: list[dict]) -> dict:
    libs = [m for m in members if m["name"].startswith("lib/") and m["name"].endswith(".so")]
    by_abi: dict[str, list[dict]] = {}
    for lib in libs:
        parts = lib["name"].split("/")
        abi = parts[1] if len(parts) > 2 else "unknown"
        by_abi.setdefault(abi, []).append(
            {"name": parts[-1], "size": lib["size"], "path": lib["name"]}
        )
    if libs:
        add_finding(
            findings,
            fid="apk.native_libraries",
            title="Ships native code",
            severity="LOW",
            description="Native libraries move logic out of the readable DEX; they are normal in games and media apps, but need separate review.",
            evidence=[f"{len(libs)} .so files across {', '.join(sorted(by_abi))}"],
            confidence=0.55,
            category="structure",
            attack=["T1575"],
        )
    return {
        "count": len(libs),
        "total_bytes": sum(lib["size"] for lib in libs),
        "abis": {abi: rows[:60] for abi, rows in sorted(by_abi.items())},
    }


def _analyze_assets(
    zf: zipfile.ZipFile,
    members: list[dict],
    findings: list[dict],
    budget: Budget,
) -> dict:
    assets = [m for m in members if m["name"].startswith("assets/")]
    embedded: list[dict] = []
    high_entropy: list[dict] = []
    text_chunks: list[str] = []
    bytes_read = 0
    reads = 0
    text_bytes = 0
    info_by_name = {info.filename.replace("\\", "/"): info for info in zf.infolist()}

    for asset in assets:
        if reads >= MAX_ASSET_READS or budget.expired() or bytes_read >= 64 * 1024 * 1024:
            break
        info = info_by_name.get(asset["name"])
        if info is None or info.file_size == 0:
            continue
        reads += 1
        data, truncated = _read_member(zf, info, MAX_ASSET_BYTES)
        if not data:
            continue
        bytes_read += len(data)
        digest = hashlib.sha256(data).hexdigest()

        kind = ""
        for magic, label in _EXEC_MAGIC:
            if data.startswith(magic):
                kind = label
                break
        if kind:
            embedded.append(
                {
                    "path": asset["name"],
                    "kind": kind,
                    "size": info.file_size,
                    "sha256": digest,
                    "truncated": truncated,
                }
            )
            continue

        suffix = PurePosixPath(asset["name"]).suffix.lower()
        if info.file_size >= 64 * 1024 and suffix not in _MEDIA_SUFFIXES:
            value = entropy(data[: 2 * 1024 * 1024])
            if value >= 7.2:
                high_entropy.append(
                    {"path": asset["name"], "size": info.file_size, "entropy": value, "sha256": digest}
                )
        if suffix in {".json", ".xml", ".txt", ".properties", ".js", ".html", ".htm"} and not truncated:
            if text_bytes < MAX_TEXT_BYTES:
                decoded = data.decode("utf-8", "ignore")
                text_chunks.append(decoded[: 512 * 1024])
                text_bytes += len(decoded[: 512 * 1024])

    if embedded:
        kinds = sorted({row["kind"] for row in embedded})
        add_finding(
            findings,
            fid="apk.embedded_executable",
            title="Bundled executable payload inside assets",
            severity="CRITICAL" if any(k in ("DEX", "ZIP/APK/JAR", "ELF", "PE") for k in kinds) else "HIGH",
            description="The APK carries another executable file that is not part of the normal code path. Droppers ship their next stage this way.",
            evidence=[f"{row['path']} ({row['kind']}, {row['size']} bytes)" for row in embedded[:6]],
            confidence=0.9,
            category="capability",
            attack=["T1407", "T1544"],
        )

    if high_entropy:
        add_finding(
            findings,
            fid="apk.encrypted_asset",
            title="High-entropy assets may be encrypted payloads",
            severity="MEDIUM",
            description="Large non-media assets with near-random bytes are consistent with encrypted or compressed payloads; this is a lead, not proof.",
            evidence=[f"{row['path']} entropy={row['entropy']}" for row in high_entropy[:5]],
            confidence=0.5,
            category="structure",
            attack=["T1406"],
        )

    extensions: dict[str, int] = {}
    for asset in assets:
        suffix = PurePosixPath(asset["name"]).suffix.lower() or "(none)"
        extensions[suffix] = extensions.get(suffix, 0) + 1

    return {
        "count": len(assets),
        "total_bytes": sum(a["size"] for a in assets),
        "extensions": dict(sorted(extensions.items(), key=lambda kv: -kv[1])[:20]),
        "embedded": embedded[:40],
        "high_entropy": high_entropy[:20],
        "_text": "\n".join(text_chunks),
    }


def _analyze_signatures(zf: zipfile.ZipFile, data: bytes, findings: list[dict]) -> dict:
    infos = {info.filename.replace("\\", "/"): info for info in zf.infolist()}
    v1_files = [
        name
        for name in infos
        if name.upper().startswith("META-INF/") and name.lower().endswith(certs.V1_SUFFIXES)
    ]
    v1_certificates: list[dict] = []
    v1_errors: list[str] = []
    v1_names: list[str] = []
    for name in v1_files[:8]:
        blob, truncated = _read_member(zf, infos[name], MAX_SIGNATURE_BYTES)
        if truncated or not blob:
            v1_errors.append(f"{name}: unreadable signature block")
            continue
        rows = certs.parse_pkcs7(blob)
        if not rows:
            v1_errors.append(f"{name}: PKCS#7 did not parse")
            continue
        v1_names.append(name)
        for cert in rows:
            try:
                detailed = certs.describe(cert)
            except Exception as exc:  # noqa: BLE001
                v1_errors.append(f"{name}: {clip_text(exc, 120)}")
                continue
            detailed["scheme"] = "v1"
            v1_certificates.append(detailed)

    block = certs.parse_signing_block(data)
    block_certificates: list[dict] = []
    for scheme, cert in block["certificates"]:
        try:
            detailed = certs.describe(cert)
        except Exception as exc:  # noqa: BLE001
            block["warnings"].append(clip_text(exc, 120))
            continue
        detailed["scheme"] = scheme
        block_certificates.append(detailed)

    all_certificates = v1_certificates + block_certificates
    v1_hashes = {c["sha256"] for c in v1_certificates}
    block_hashes = {c["sha256"] for c in block_certificates}
    mismatch = False
    if v1_hashes and block_hashes and not (v1_hashes & block_hashes):
        mismatch = True
        add_finding(
            findings,
            fid="cert.v1_v2_mismatch",
            title="v1 and v2/v3 signatures were made by different keys",
            severity="CRITICAL",
            description="The JAR signature and the APK Signing Block name different certificates. This is direct evidence the package was re-signed after modification.",
            evidence=[
                f"v1: {', '.join(sorted(v1_hashes))[:2]}",
                f"v2/v3: {', '.join(sorted(block_hashes))[:2]}",
            ],
            confidence=0.95,
            category="provenance",
            attack=["T1632", "T1577"],
        )

    if block["present"] and not v1_certificates:
        pass  # Modern v2+/v3-only signing is normal.
    elif v1_certificates and not block["present"]:
        add_finding(
            findings,
            fid="cert.v1_only",
            title="APK uses legacy v1 signing only",
            severity="MEDIUM",
            description="v1 signatures do not cover the ZIP structure and are not verified on modern Android. An APK with no v2/v3 block offers weaker tamper evidence.",
            evidence=v1_names[:3],
            confidence=0.85,
            category="provenance",
            attack=[],
        )

    summary = certs.analyze_certificates(all_certificates, findings, apk=True)
    for warning in block["warnings"]:
        if warning:
            v1_errors.append(f"signing block: {warning}")
    return {
        "v1": {
            "files": v1_names,
            "certificates": v1_certificates,
            "errors": v1_errors[:6],
        },
        "signing_block": {
            "present": block["present"],
            "schemes": block["schemes"],
            "block_size": block["block_size"],
            "certificates": block_certificates,
            "warnings": block["warnings"][:8],
        },
        "mismatch": mismatch,
        "summary": summary,
    }


def analyze(data: bytes, findings: list[dict], budget: Budget | None = None) -> dict:
    """Run the full APK/AAB static autopsy and return the report section."""
    budget = budget or Budget()
    try:
        zf = open_zip(data)
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        add_finding(
            findings,
            fid="apk.container_invalid",
            title="APK container is corrupt",
            severity="HIGH",
            description="The bytes begin like a ZIP/APK but the central directory does not parse; the file may be truncated or deliberately malformed.",
            evidence=[clip_text(exc, 200)],
            confidence=0.9,
            category="structure",
            attack=[],
        )
        return {"container_error": clip_text(exc, 200), "members": [], "statistics": {}}

    with zf:
        members, stats = _inventory(zf, findings)
        infos = {info.filename.replace("\\", "/"): info for info in zf.infolist()}

        manifest = {}
        manifest_report: dict = {}
        manifest_name = next(
            (
                name
                for name in (
                    "AndroidManifest.xml",
                    "base/manifest/AndroidManifest.xml",
                )
                if name in infos
            ),
            "",
        )
        if manifest_name:
            blob, truncated = _read_member(zf, infos[manifest_name], MAX_MANIFEST_BYTES)
            if truncated:
                add_finding(
                    findings,
                    fid="apk.manifest_truncated",
                    title="Android manifest exceeds the parser budget",
                    severity="LOW",
                    description="The manifest was parsed only in part; permission and component findings may be incomplete.",
                    evidence=[f"{manifest_name} is {infos[manifest_name].file_size} bytes"],
                    confidence=0.9,
                    category="structure",
                    attack=[],
                )
            manifest, manifest_report = _parse_manifest(blob, findings)
        else:
            add_finding(
                findings,
                fid="apk.manifest_missing",
                title="APK has no AndroidManifest.xml",
                severity="HIGH",
                description="Without a manifest the package cannot be installed normally; a container missing its manifest is either split content or deliberately stripped.",
                evidence=["no AndroidManifest.xml member"],
                confidence=0.9,
                category="structure",
                attack=[],
            )

        manifest_summary = (
            android.analyze_manifest(manifest, findings) if manifest else {}
        )

        dex_infos = [
            info
            for name, info in infos.items()
            if name.endswith(".dex")
            and (
                (name.startswith("classes") and "/" not in name)
                or name.startswith("base/dex/")
                or "/dex/" in name
            )
        ]
        dex_raw, dex_reports = _analyze_dex(zf, dex_infos, findings)
        if not dex_infos:
            add_finding(
                findings,
                fid="apk.no_dex",
                title="APK carries no DEX bytecode",
                severity="MEDIUM",
                description="A base APK normally contains classes.dex. Resource-only splits exist, but an APK with no code and no split context is unusual.",
                evidence=["no classes*.dex member"],
                confidence=0.6,
                category="structure",
                attack=[],
            )
        capabilities = android.analyze_dex_capabilities(dex_raw, findings)

        class_names = {
            row.get("name") or ""
            for report in dex_raw
            for row in report.get("classes") or []
        }
        packers = android.detect_packers([m["name"] for m in members], class_names)
        if packers:
            add_finding(
                findings,
                fid="apk.packer",
                title="Commercial packer or protector detected",
                severity="HIGH",
                description="The package was processed by a known code-hiding product. Packing is not proof of malware, but the real code is not the code in the DEX.",
                evidence=[
                    f"{row['product']}: {', '.join(row['evidence'])}" for row in packers[:4]
                ],
                confidence=0.88,
                category="packing",
                attack=["T1406.002"],
            )

        native = _analyze_native(members, findings)
        assets = _analyze_assets(zf, members, findings, budget)
        signatures = _analyze_signatures(zf, data, findings)

        resources = [m for m in members if m["name"] == "resources.arsc"]
        if resources:
            arsc = resources[0]
            arsc_info = infos.get("resources.arsc")
            arsc_entropy = None
            if arsc_info and arsc_info.file_size <= 2_000_000:
                blob, _ = _read_member(zf, arsc_info, 2_000_000)
                arsc_entropy = entropy(blob)
                if arsc_entropy > 7.6:
                    add_finding(
                        findings,
                        fid="apk.arsc_encrypted",
                        title="Resource table looks encrypted or compressed",
                        severity="LOW",
                        description="A resource table with near-maximum entropy is not normal and may indicate a protector.",
                        evidence=[f"resources.arsc entropy={arsc_entropy}"],
                        confidence=0.55,
                        category="packing",
                        attack=["T1406"],
                    )
        else:
            arsc_entropy = None
            add_finding(
                findings,
                fid="apk.no_resources",
                title="APK has no resources.arsc",
                severity="LOW",
                description="The resource table is missing; the package may be a split or a stripped repackage.",
                evidence=["no resources.arsc member"],
                confidence=0.7,
                category="structure",
                attack=[],
            )

        dex_warnings = [
            warning
            for report in dex_raw
            for warning in report.get("warnings") or []
        ]
        # DEX string pools are the richest text corpus in an APK. Assets add
        # configuration and embedded scripts. The engine scans this once for
        # URLs, secrets and IOC-shaped values, then drops it.
        dex_strings: list[str] = []
        for report in dex_raw:
            for value in report.get("_strings") or []:
                if value and len(value) <= 512:
                    dex_strings.append(value)
                if len(dex_strings) >= 120_000:
                    break
            if len(dex_strings) >= 120_000:
                break
        text_corpus = "\n".join(dex_strings)
        if assets.get("_text"):
            text_corpus += "\n" + assets["_text"]
        text_corpus = text_corpus[: MAX_TEXT_BYTES]
        if len(dex_infos) > 1:
            add_finding(
                findings,
                fid="apk.multidex",
                title="Application uses multiple DEX files",
                severity="INFO",
                description="Multidex is normal above the 64K method limit; it is recorded for completeness, not suspicion.",
                evidence=[info.filename for info in dex_infos[:8]],
                confidence=1.0,
                category="structure",
                attack=[],
            )

        return {
            "container_error": "",
            "statistics": {
                **stats,
                "dex_files": len(dex_infos),
                "native_libraries": native["count"],
                "assets": assets["count"],
                "resources_arsc": bool(resources),
            },
            "members": members[:300],
            "manifest": manifest_summary,
            "manifest_raw": {
                "package": manifest.get("package") or "",
                "namespaces": manifest.get("namespaces") or [],
                "attributes": manifest.get("attributes") or {},
                "parse": manifest_report,
            },
            "dex": dex_reports,
            "capabilities": capabilities,
            "packers": packers,
            "native": native,
            "assets": {k: v for k, v in assets.items() if not k.startswith("_")},
            "signatures": signatures,
            "resources_arsc": {
                "present": bool(resources),
                "size": resources[0]["size"] if resources else 0,
                "entropy": arsc_entropy,
            },
            "warnings": dex_warnings[:12],
            "_text": text_corpus,
        }
