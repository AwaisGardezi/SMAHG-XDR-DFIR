"""Magic-first file identification and the public format capability matrix.

Extensions are a claim; the bytes are the evidence. Every decision here starts
with a magic signature, then (for containers) the member names, and only falls
back to the filename when the bytes are genuinely ambiguous (plain text).

The module is intentionally independent of the analysers so it can be unit
tested against a handful of bytes and can never recurse: ``detect`` opens a
ZIP central directory, it does not unpack anything.
"""
from __future__ import annotations

import io
import zipfile
from pathlib import PurePath

from .common import open_zip

#: machine-readable format id -> presentation metadata.
FORMAT_CATALOG: dict[str, dict] = {
    "apk": {
        "label": "Android application package",
        "family": "android",
        "mime": "application/vnd.android.package-archive",
        "container": "zip",
        "analysers": ["manifest", "dex", "certificates", "components", "permissions", "native", "secrets", "indicators"],
    },
    "aab": {
        "label": "Android App Bundle",
        "family": "android",
        "mime": "application/zip",
        "container": "zip",
        "analysers": ["manifest", "dex", "certificates", "components", "permissions", "native", "secrets", "indicators"],
    },
    "dex": {
        "label": "Dalvik executable",
        "family": "android",
        "mime": "application/x-dex",
        "container": "raw",
        "analysers": ["dex", "secrets", "indicators"],
    },
    "jar": {
        "label": "Java archive",
        "family": "java",
        "mime": "application/java-archive",
        "container": "zip",
        "analysers": ["class", "manifest", "secrets", "indicators"],
    },
    "class": {
        "label": "Java class file",
        "family": "java",
        "mime": "application/java-vm",
        "container": "raw",
        "analysers": ["class", "secrets", "indicators"],
    },
    "pe": {
        "label": "Windows PE executable",
        "family": "windows",
        "mime": "application/vnd.microsoft.portable-executable",
        "container": "raw",
        "analysers": ["pe", "imports", "sections", "signature", "secrets", "indicators"],
    },
    "dotnet": {
        "label": ".NET assembly",
        "family": "windows",
        "mime": "application/vnd.microsoft.portable-executable",
        "container": "raw",
        "analysers": ["pe", "dotnet", "imports", "sections", "signature", "secrets", "indicators"],
    },
    "elf": {
        "label": "ELF executable / shared object",
        "family": "unix",
        "mime": "application/x-elf",
        "container": "raw",
        "analysers": ["elf", "imports", "sections", "hardening", "secrets", "indicators"],
    },
    "macho": {
        "label": "Mach-O executable",
        "family": "apple",
        "mime": "application/x-mach-binary",
        "container": "raw",
        "analysers": ["macho", "dylibs", "sections", "hardening", "secrets", "indicators"],
    },
    "pdf": {
        "label": "PDF document",
        "family": "document",
        "mime": "application/pdf",
        "container": "raw",
        "analysers": ["pdf", "javascript", "embedded-files", "indicators"],
    },
    "ooxml": {
        "label": "Microsoft Office Open XML document",
        "family": "document",
        "mime": "application/vnd.openxmlformats-officedocument",
        "container": "zip",
        "analysers": ["ooxml", "macros", "external-relationships", "indicators"],
    },
    "ole": {
        "label": "Legacy Microsoft Office document",
        "family": "document",
        "mime": "application/x-ole-storage",
        "container": "compound",
        "analysers": ["ole", "macros", "indicators"],
    },
    "rtf": {
        "label": "Rich Text Format document",
        "family": "document",
        "mime": "application/rtf",
        "container": "text",
        "analysers": ["rtf", "embedded-objects", "indicators"],
    },
    "script": {
        "label": "Script",
        "family": "script",
        "mime": "text/plain",
        "container": "text",
        "analysers": ["script", "obfuscation", "encoded-blobs", "indicators"],
    },
    "archive": {
        "label": "Archive",
        "family": "archive",
        "mime": "application/zip",
        "container": "archive",
        "analysers": ["inventory", "indicators"],
    },
    "text": {
        "label": "Text / configuration",
        "family": "text",
        "mime": "text/plain",
        "container": "text",
        "analysers": ["text", "secrets", "indicators"],
    },
    "unknown": {
        "label": "Unrecognised binary",
        "family": "unknown",
        "mime": "application/octet-stream",
        "container": "raw",
        "analysers": ["entropy", "strings", "indicators"],
    },
}

_SCRIPT_SUFFIXES = {
    ".ps1": "PowerShell",
    ".psm1": "PowerShell",
    ".psd1": "PowerShell",
    ".js": "JavaScript",
    ".jse": "JScript",
    ".vbs": "VBScript",
    ".vbe": "VBScript",
    ".wsf": "Windows Script",
    ".hta": "HTML Application",
    ".bat": "Batch",
    ".cmd": "Batch",
    ".sh": "Shell",
    ".bash": "Shell",
    ".zsh": "Shell",
    ".py": "Python",
    ".pyw": "Python",
    ".pl": "Perl",
    ".rb": "Ruby",
    ".php": "PHP",
    ".lua": "Lua",
    ".ahk": "AutoHotkey",
    ".html": "HTML",
    ".htm": "HTML",
    ".svg": "SVG",
}

_ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def _meta(fmt: str) -> dict:
    base = dict(FORMAT_CATALOG.get(fmt) or FORMAT_CATALOG["unknown"])
    base["format"] = fmt
    return base


def _guess_script(filename: str) -> str | None:
    suffix = PurePath(filename or "").suffix.lower()
    return _SCRIPT_SUFFIXES.get(suffix)


def _looks_text(data: bytes) -> bool:
    if not data:
        return False
    sample = data[:8192]
    if b"\x00" in sample:
        # UTF-16 text is full of NULs; accept it only with a BOM.
        return sample.startswith((b"\xff\xfe", b"\xfe\xff"))
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127)
    return printable / len(sample) >= 0.90


def _zip_members(data: bytes, limit: int = 5000) -> list[str]:
    try:
        with open_zip(data) as zf:
            names: list[str] = []
            for info in zf.infolist()[:limit]:
                names.append(info.filename.replace("\\", "/"))
            return names
    except (zipfile.BadZipFile, OSError, ValueError, EOFError):
        return []


def _classify_zip(names: list[str]) -> tuple[str, float, str]:
    lowered = [n.lower() for n in names]
    joined = "\n".join(lowered)

    manifest = any(
        n in ("androidmanifest.xml", "base/manifest/androidmanifest.xml") for n in lowered
    )
    dex = any(
        n.startswith("classes") and n.endswith(".dex") for n in lowered
    ) or any(n.startswith("base/dex/") and n.endswith(".dex") for n in lowered)
    aab_marker = "bundleconfig.pb" in lowered or any(
        n.startswith("base/manifest/") for n in lowered
    )

    if (manifest or dex) and (dex or "resources.arsc" in lowered):
        if aab_marker and not any(n == "classes.dex" for n in lowered):
            return "aab", 0.99, "zip members: manifest + dex bundle"
        return "apk", 0.99, "zip members: AndroidManifest.xml + classes.dex"
    if manifest and aab_marker:
        return "aab", 0.95, "zip members: base/manifest + BundleConfig.pb"
    if "[content_types].xml" in lowered:
        kind = "ooxml"
        if any(n.startswith("word/") for n in lowered):
            return kind, 0.99, "zip members: OOXML word processing document"
        if any(n.startswith("xl/") for n in lowered):
            return kind, 0.99, "zip members: OOXML spreadsheet"
        if any(n.startswith("ppt/") for n in lowered):
            return kind, 0.99, "zip members: OOXML presentation"
        return kind, 0.95, "zip members: OOXML package"
    if "meta-inf/manifest.mf" in lowered and any(n.endswith(".class") for n in lowered):
        return "jar", 0.98, "zip members: META-INF/MANIFEST.MF + class files"
    # An APK that lost its manifest is still worth reporting as an APK
    # container: the DEX and resources are the evidence.
    if dex and "resources.arsc" in lowered:
        return "apk", 0.9, "zip members: classes.dex + resources.arsc (manifest missing)"
    if any(n.endswith(".dex") for n in lowered):
        return "apk", 0.72, "zip contains DEX code but no Android manifest"
    if any(n.endswith(".class") for n in lowered):
        return "jar", 0.7, "zip contains Java class files"
    if "mimetype" in lowered and "application/epub+zip" in joined:
        return "archive", 0.9, "EPUB package"
    return "archive", 0.8, "ZIP container"


def detect(data: bytes, filename: str = "") -> dict:
    """Identify *data* and return a format descriptor.

    Returns ``{format,label,family,mime,container,confidence,detected_by,
    extension,analysers}``. The function never raises for malformed input.
    """
    head = data[:16]
    suffix = PurePath(filename or "").suffix.lower()
    result: dict

    if head.startswith(b"MZ"):
        # A DOS stub is not a PE. Check e_lfanew and the PE signature.
        if len(data) >= 0x40:
            import struct

            (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
            if 0 < e_lfanew <= len(data) - 4 and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                dotnet = b"BSJB" in data[:2 * 1024 * 1024] or (
                    len(data) > 0x200 and data.find(b"BSJB") >= 0
                )
                result = _meta("dotnet" if dotnet else "pe")
                result["confidence"] = 0.99
                result["detected_by"] = "PE signature" + (" + CLR metadata" if dotnet else "")
            else:
                result = _meta("unknown")
                result["confidence"] = 0.6
                result["detected_by"] = "DOS MZ header without a PE signature"
        else:
            result = _meta("unknown")
            result["confidence"] = 0.5
            result["detected_by"] = "truncated DOS MZ header"
    elif head.startswith(b"\x7fELF"):
        result = _meta("elf")
        result["confidence"] = 0.99
        result["detected_by"] = "ELF magic"
    elif head[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        result = _meta("macho")
        result["confidence"] = 0.99
        result["detected_by"] = "Mach-O magic"
    elif head[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        # Java class files share 0xCAFEBABE with Mach-O universal binaries.
        # A universal binary stores a count followed by slices whose cputype is
        # one of the Mach constants; a class file stores a version >= 45.
        if len(data) >= 8:
            import struct

            (second,) = struct.unpack_from(">I", data, 4)
            if 40 <= second <= 70 and suffix in (".class", ".jar"):
                result = _meta("class")
                result["confidence"] = 0.95
                result["detected_by"] = "Java class magic + class-file version"
            else:
                result = _meta("macho")
                result["confidence"] = 0.95
                result["detected_by"] = "Mach-O universal binary magic"
        else:
            result = _meta("unknown")
            result["confidence"] = 0.4
            result["detected_by"] = "ambiguous 0xCAFEBABE prefix"
    elif head.startswith(b"dex\n") and len(head) >= 8:
        result = _meta("dex")
        result["confidence"] = 0.99
        result["detected_by"] = f"DEX magic ({head[4:7].decode('ascii', 'ignore')})"
    elif head.startswith(b"%PDF-"):
        result = _meta("pdf")
        result["confidence"] = 0.99
        result["detected_by"] = "PDF header"
    elif head.startswith(_OLE_MAGIC):
        result = _meta("ole")
        result["confidence"] = 0.99
        result["detected_by"] = "OLE compound-file magic"
    elif head.startswith(b"{\\rtf"):
        result = _meta("rtf")
        result["confidence"] = 0.99
        result["detected_by"] = "RTF header"
    elif head.startswith(_ZIP_MAGIC):
        names = _zip_members(data)
        fmt, confidence, why = _classify_zip(names)
        result = _meta(fmt)
        result["confidence"] = confidence
        result["detected_by"] = why
        result["member_count"] = len(names)
    elif head.startswith(b"\x1f\x8b"):
        result = _meta("archive")
        result["confidence"] = 0.95
        result["detected_by"] = "gzip magic"
    elif head.startswith(b"7z\xbc\xaf\x27\x1c"):
        result = _meta("archive")
        result["confidence"] = 0.95
        result["detected_by"] = "7-Zip magic"
    elif head.startswith(b"Rar!\x1a\x07"):
        result = _meta("archive")
        result["confidence"] = 0.95
        result["detected_by"] = "RAR magic"
    elif head.startswith(b"\xfd7zXZ\x00"):
        result = _meta("archive")
        result["confidence"] = 0.95
        result["detected_by"] = "XZ magic"
    elif head.startswith(b"ustar") or (len(data) > 262 and data[257:262] == b"ustar"):
        result = _meta("archive")
        result["confidence"] = 0.9
        result["detected_by"] = "POSIX tar header"
    else:
        script_language = _guess_script(filename)
        shebang = data[:256].lstrip().startswith(b"#!")
        if script_language or shebang:
            result = _meta("script")
            result["confidence"] = 0.95 if script_language else 0.8
            result["detected_by"] = (
                f"script extension {suffix}" if script_language else "shebang interpreter line"
            )
            result["script_language"] = script_language or "Shell"
        elif _looks_text(data):
            result = _meta("text")
            result["confidence"] = 0.7
            result["detected_by"] = "printable text (no binary signature)"
        else:
            result = _meta("unknown")
            result["confidence"] = 0.3
            result["detected_by"] = "no recognised magic signature"

    result["extension"] = suffix
    result["filename_kind"] = _guess_script(filename) or ""
    return result


def formats() -> list[dict]:
    """The public capability matrix shown in the laboratory UI."""
    return [
        {
            "format": key,
            "label": value["label"],
            "family": value["family"],
            "mime": value["mime"],
            "container": value["container"],
            "analysers": list(value["analysers"]),
        }
        for key, value in FORMAT_CATALOG.items()
        if key != "unknown"
    ]
