"""Document analysis: PDF, OLE/OOXML Office files and RTF.

Documents are the oldest malware delivery format and the one most often skipped
by "executable-only" pipelines. This module extracts the parts that carry
behaviour:

* PDF - JavaScript, launch actions, embedded files, automatic actions, XFA;
* OLE - the stream directory, VBA project streams and macro keywords;
* OOXML - macro parts, external relationships (remote template injection),
  embedded objects, DDE and external workbook links;
* RTF - embedded objects and auto-update triggers.

All container reads are bounded. Nothing is rendered and nothing is executed.
"""
from __future__ import annotations

import base64
import hashlib
import io
import re
import zipfile
import zlib
from pathlib import PurePosixPath

from . import cfb
from .common import Budget, add_finding, clip_text, find_urls

# --------------------------------------------------------------------------- #
# PDF
# --------------------------------------------------------------------------- #
_PDF_FEATURES = {
    "javascript": re.compile(rb"/JavaScript\b|/JS\b", re.IGNORECASE),
    "launch": re.compile(rb"/Launch\b", re.IGNORECASE),
    "embedded_file": re.compile(rb"/EmbeddedFile\b", re.IGNORECASE),
    "open_action": re.compile(rb"/OpenAction\b", re.IGNORECASE),
    "auto_action": re.compile(rb"/AA\b", re.IGNORECASE),
    "xfa": re.compile(rb"/XFA\b", re.IGNORECASE),
    "acroform": re.compile(rb"/AcroForm\b", re.IGNORECASE),
    "rich_media": re.compile(rb"/RichMedia\b", re.IGNORECASE),
    "objstm": re.compile(rb"/ObjStm\b", re.IGNORECASE),
    "encrypt": re.compile(rb"/Encrypt\b", re.IGNORECASE),
}

_EXEC_MAGIC = (
    (b"MZ", "PE"),
    (b"PK\x03\x04", "ZIP"),
    (b"\x7fELF", "ELF"),
    (b"\xfe\xed\xfa\xce", "Mach-O"),
    (b"%PDF-", "PDF"),
    (b"\xd0\xcf\x11\xe0", "OLE"),
)


def _pdf_decode_stream(dictionary: bytes, raw: bytes) -> bytes:
    filters = dictionary.lower()
    try:
        if b"flatedecode" in filters or b"/fl" in filters:
            return zlib.decompress(raw)
        if b"asciihexdecode" in filters:
            cleaned = re.sub(rb"[^0-9a-fA-F]", b"", raw.split(b">")[0])
            if len(cleaned) % 2:
                cleaned += b"0"
            return bytes.fromhex(cleaned.decode("ascii"))
        if b"ascii85decode" in filters:
            payload = raw.strip()
            if payload.endswith(b"~>"):
                payload = payload[:-2]
            return base64.a85decode(payload, adobe=False, ignorechars=b" \t\r\n")
    except (zlib.error, ValueError, base64.binascii.Error):
        return b""
    return raw


def _pdf_streams(data: bytes, budget: Budget) -> tuple[list[bytes], int]:
    decoded: list[bytes] = []
    total = 0
    cursor = 0
    inspected = 0
    while len(decoded) < 250 and total < 12 * 1024 * 1024 and not budget.expired():
        index = data.find(b"stream", cursor)
        if index < 0:
            break
        cursor = index + 6
        start = index + 6
        if data[start : start + 2] == b"\r\n":
            start += 2
        elif data[start : start + 1] in (b"\n", b"\r"):
            start += 1
        end = data.find(b"endstream", start)
        if end < 0:
            break
        raw = data[start:end].rstrip(b"\r\n")
        cursor = end + 9
        if not raw or len(raw) > 24 * 1024 * 1024:
            continue
        dictionary = data[max(0, index - 2048) : index]
        value = _pdf_decode_stream(dictionary, raw)
        if not value:
            continue
        inspected += 1
        decoded.append(value[: 2 * 1024 * 1024])
        total += min(len(value), 2 * 1024 * 1024)
    return decoded, inspected


def _samples(blob: bytes, pattern: re.Pattern, limit: int = 3, before: int = 100, after: int = 240) -> list[str]:
    samples: list[str] = []
    for match in pattern.finditer(blob):
        start = max(0, match.start() - before)
        end = min(len(blob), match.end() + after)
        text = blob[start:end].decode("latin-1", "replace")
        text = re.sub(r"\s+", " ", text).strip()
        if text and text not in samples:
            samples.append(clip_text(text, 280))
        if len(samples) >= limit:
            break
    return samples


def analyze_pdf(data: bytes, findings: list[dict], budget: Budget | None = None) -> dict:
    budget = budget or Budget()
    version_match = re.match(rb"%PDF-(\d\.\d)", data[:16])
    version = version_match.group(1).decode("ascii", "replace") if version_match else ""
    features = {name: len(regex.findall(data)) for name, regex in _PDF_FEATURES.items()}
    streams, inspected = _pdf_streams(data, budget)
    decoded_blob = b"\n".join(streams)
    combined = data + b"\n" + decoded_blob

    js_pattern = re.compile(rb"/JavaScript\b|/JS\b|\bfunction\s+\w+\s*\(|\beval\s*\(|app\.alert|util\.printf|exportDataObject", re.IGNORECASE)
    launch_pattern = re.compile(rb"/Launch\b|/Win\b|/Unix\b|/Mac\b", re.IGNORECASE)
    embedded_pattern = re.compile(rb"/EmbeddedFile\b|/Filespec\b", re.IGNORECASE)
    autoplay = features["open_action"] + features["auto_action"]

    scripts = _samples(combined, js_pattern, limit=3)
    launches = _samples(combined, launch_pattern, limit=2)
    embedded = _samples(combined, embedded_pattern, limit=2)

    embedded_executables: list[dict] = []
    for index, stream in enumerate(streams):
        for magic, kind in _EXEC_MAGIC:
            if stream.startswith(magic):
                embedded_executables.append(
                    {
                        "stream": index,
                        "kind": kind,
                        "size": len(stream),
                        "sha256": hashlib.sha256(stream).hexdigest(),
                    }
                )
                break

    urls = find_urls(combined.decode("latin-1", "replace"), limit=50)

    if features["encrypt"]:
        add_finding(
            findings,
            fid="pdf.encrypted",
            title="PDF is encrypted",
            severity="LOW",
            description="Encryption can be legitimate, but it also blocks content inspection. Treat the clean result as partial.",
            evidence=[f"/Encrypt present ({features['encrypt']} reference(s))"],
            confidence=0.9,
            category="structure",
            attack=[],
        )
    if launches:
        add_finding(
            findings,
            fid="pdf.launch_action",
            title="PDF launches an external program",
            severity="CRITICAL",
            description="A /Launch action can start an executable or command when the document is opened.",
            evidence=launches,
            confidence=0.9,
            category="document",
            attack=["T1204.002", "T1059"],
        )
    if embedded_executables:
        add_finding(
            findings,
            fid="pdf.embedded_executable",
            title="PDF embeds an executable file",
            severity="CRITICAL",
            description="A stream in the document carries an executable/archive payload rather than page content.",
            evidence=[f"stream {row['stream']}: {row['kind']} ({row['size']} bytes)" for row in embedded_executables[:4]],
            confidence=0.9,
            category="document",
            attack=["T1027.009", "T1204.002"],
        )
    elif embedded:
        add_finding(
            findings,
            fid="pdf.embedded_file",
            title="PDF carries embedded files",
            severity="HIGH",
            description="Embedded files are a common way to smuggle a second stage past mail filters.",
            evidence=embedded,
            confidence=0.8,
            category="document",
            attack=["T1027.009"],
        )
    if scripts:
        severity = "HIGH" if autoplay else "MEDIUM"
        add_finding(
            findings,
            fid="pdf.javascript",
            title="PDF contains JavaScript",
            severity=severity,
            description="PDF JavaScript is unnecessary for ordinary documents and is the engine behind most PDF exploits and droppers.",
            evidence=scripts,
            confidence=0.85,
            category="document",
            attack=["T1204.002", "T1059.007"],
        )
    if autoplay:
        add_finding(
            findings,
            fid="pdf.automatic_action",
            title="PDF triggers an action automatically",
            severity="HIGH" if scripts else "MEDIUM",
            description="An /OpenAction or /AA entry runs when the document opens, without a click.",
            evidence=[f"OpenAction={features['open_action']} AA={features['auto_action']}"],
            confidence=0.85,
            category="document",
            attack=["T1204.002"],
        )
    if features["xfa"]:
        add_finding(
            findings,
            fid="pdf.xfa",
            title="PDF uses XFA forms",
            severity="MEDIUM",
            description="XFA is a deprecated, scriptable form technology with a long exploit history.",
            evidence=["/XFA present"],
            confidence=0.8,
            category="document",
            attack=["T1204.002"],
        )

    warnings: list[str] = []
    if b"%%EOF" not in data[-4096:]:
        warnings.append("no %%EOF in the final 4 KB (truncated or appended data)")
    if b"startxref" not in data[-8192:]:
        warnings.append("no startxref near the end (structure may be damaged)")
    if warnings:
        add_finding(
            findings,
            fid="pdf.structure_warning",
            title="PDF structure is incomplete",
            severity="LOW",
            description="A damaged or appended PDF can hide objects from na?ve parsers.",
            evidence=warnings,
            confidence=0.8,
            category="structure",
            attack=[],
        )

    return {
        "kind": "pdf",
        "version": version,
        "size": len(data),
        "objects": len(re.findall(rb"\d+\s+\d+\s+obj\b", data)),
        "streams": len(streams),
        "decoded_streams": inspected,
        "features": features,
        "javascript": {"count": features["javascript"], "samples": scripts},
        "launch": {"count": features["launch"], "samples": launches},
        "embedded": {
            "count": features["embedded_file"],
            "samples": embedded,
            "executables": embedded_executables[:20],
        },
        "automatic_actions": autoplay,
        "urls": urls[:40],
        "warnings": warnings,
    }


# --------------------------------------------------------------------------- #
# OLE / VBA
# --------------------------------------------------------------------------- #
_MACRO_KEYWORDS = (
    "AutoOpen",
    "Auto_Open",
    "AutoExec",
    "Document_Open",
    "Workbook_Open",
    "Document_Close",
    "Workbook_BeforeClose",
    "CreateObject",
    "GetObject",
    "WScript.Shell",
    "Shell.Application",
    "Shell(",
    "powershell",
    "cmd.exe",
    "MSXML2.XMLHTTP",
    "WinHttp.WinHttpRequest",
    "ADODB.Stream",
    "Scripting.FileSystemObject",
    "Environ(",
    "Base64",
    "StrReverse",
    "CallByName",
    "Declare Function",
    "VirtualAlloc",
    "URLDownloadToFile",
    "http://",
    "https://",
)

_MACRO_RE = re.compile("|".join(re.escape(word) for word in _MACRO_KEYWORDS), re.IGNORECASE)


def _macro_text(blob: bytes) -> str:
    """Decode a VBA-ish blob through both encodings Office actually uses."""
    return blob.decode("utf-16le", "ignore") + "\n" + blob.decode("latin-1", "ignore")


def _macro_evidence(text: str, limit: int = 8) -> list[str]:
    out: list[str] = []
    for line in re.split(r"[\r\n]+", text):
        if len(line.strip()) < 4:
            continue
        if not _MACRO_RE.search(line):
            continue
        cleaned = re.sub(r"\s+", " ", line).strip()
        if cleaned not in out:
            out.append(clip_text(cleaned, 280))
        if len(out) >= limit:
            break
    return out


def _vba_project_names(blob: bytes) -> list[str]:
    try:
        compound = cfb.CompoundFile(blob)
        return [entry["name"] for entry in compound.entries]
    except cfb.CompoundFileError:
        return []


def analyze_ole(data: bytes, findings: list[dict]) -> dict:
    try:
        compound = cfb.CompoundFile(data)
    except cfb.CompoundFileError as exc:
        add_finding(
            findings,
            fid="ole.malformed",
            title="OLE container could not be read",
            severity="MEDIUM",
            description="A compound file that fails to parse may be truncated or deliberately malformed.",
            evidence=[clip_text(exc, 200)],
            confidence=0.8,
            category="structure",
            attack=["T1204.002"],
        )
        return {"kind": "ole", "error": clip_text(exc, 200), "streams": [], "macro": {"present": False}}

    streams = compound.streams()
    names = [entry["name"] for entry in compound.entries]
    lowered = [name.lower() for name in names]
    macro_markers = [
        name
        for name, low in zip(names, lowered)
        if low in ("vba", "_vba_project", "project", "projectwm", "dir", "vbaproject.bin")
        or "vba" in low
    ]
    module_streams = [
        entry
        for entry in streams
        if entry["name"].lower() in ("thisdocument", "module1", "module2", "newmacros")
    ]
    macro_present = bool(macro_markers or module_streams)

    texts: list[str] = []
    read_budget = 0
    for entry in streams:
        low = entry["name"].lower()
        if not (
            "vba" in low
            or low in ("thisdocument", "module1", "module2", "newmacros", "dir", "project", "projectwm", "_vba_project")
        ):
            continue
        if read_budget >= 8 * 1024 * 1024:
            break
        blob = compound.read(entry["name"], 4 * 1024 * 1024)
        read_budget += len(blob)
        if blob:
            texts.append(_macro_text(blob))
    text = "\n".join(texts)
    evidence = _macro_evidence(text)
    autoexec = bool(re.search(r"Auto(?:Open|_Open|Exec)|Document_Open|Workbook_Open", text, re.IGNORECASE))
    suspicious = [
        line for line in evidence if re.search(r"CreateObject|WScript|powershell|MSXML|WinHttp|ADODB|URLDownload|Shell\(", line, re.IGNORECASE)
    ]

    embedded_markers = [
        entry
        for entry in streams
        if any(token in entry["name"].lower() for token in ("package", "objectpool", "objinfo", "_contents"))
    ]

    if macro_present:
        add_finding(
            findings,
            fid="ole.macro_project",
            title="Document contains a VBA macro project",
            severity="HIGH",
            description="Macros are executable code attached to an ordinary-looking document and are a primary phishing payload.",
            evidence=[f"stream: {name}" for name in macro_markers[:4]] or [entry["name"] for entry in module_streams[:4]],
            confidence=0.9,
            category="document",
            attack=["T1204.002", "T1059.005"],
        )
    if autoexec:
        add_finding(
            findings,
            fid="ole.macro_autoexec",
            title="Macro runs automatically when the document opens",
            severity="CRITICAL",
            description="An AutoOpen/Workbook_Open handler needs no user interaction beyond opening the file.",
            evidence=[line for line in evidence if re.search(r"Auto|Document_Open|Workbook_Open", line, re.IGNORECASE)][:4],
            confidence=0.9,
            category="document",
            attack=["T1204.002", "T1059.005"],
        )
    if suspicious:
        add_finding(
            findings,
            fid="ole.macro_suspicious_api",
            title="Macro uses process or network APIs",
            severity="HIGH",
            description="CreateObject/WScript.Shell/XMLHTTP/ADODB are the standard macro download-and-execute chain.",
            evidence=suspicious[:6],
            confidence=0.85,
            category="document",
            attack=["T1059.005", "T1105"],
        )
    if embedded_markers:
        add_finding(
            findings,
            fid="ole.embedded_object",
            title="Document carries an embedded object",
            severity="HIGH",
            description="An OLE package can carry an executable or another document that the reader may open.",
            evidence=[f"{entry['name']} ({entry['size']} bytes)" for entry in embedded_markers[:4]],
            confidence=0.8,
            category="document",
            attack=["T1027.009"],
        )

    return {
        "kind": "ole",
        "streams": [{"name": s["name"], "size": s["size"]} for s in streams[:120]],
        "stream_count": len(streams),
        "macro": {
            "present": macro_present,
            "markers": macro_markers[:10],
            "autoexec": autoexec,
            "suspicious": suspicious[:8],
            "evidence": evidence[:10],
            "project_streams": _vba_project_names(data)[:30] if macro_present else [],
        },
        "embedded": [{"name": entry["name"], "size": entry["size"]} for entry in embedded_markers[:10]],
        "warnings": compound.warnings[:10],
    }


# --------------------------------------------------------------------------- #
# OOXML
# --------------------------------------------------------------------------- #
_RELATIONSHIP_RE = re.compile(rb"<Relationship\b[^>]*>", re.IGNORECASE)
_ATTR_RE = re.compile(rb'(\w+)="([^"]*)"')


def _rels_targets(blob: bytes) -> list[dict]:
    out = []
    for match in _RELATIONSHIP_RE.finditer(blob):
        attrs = {
            key.decode("ascii", "ignore").lower(): value.decode("utf-8", "ignore")
            for key, value in _ATTR_RE.findall(match.group(0))
        }
        out.append(attrs)
    return out


def analyze_ooxml(data: bytes, findings: list[dict], budget: Budget | None = None) -> dict:
    budget = budget or Budget()
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        add_finding(
            findings,
            fid="ooxml.invalid",
            title="Office Open XML package is corrupt",
            severity="MEDIUM",
            description="The ZIP container behind the document does not parse.",
            evidence=[clip_text(exc, 200)],
            confidence=0.85,
            category="structure",
            attack=[],
        )
        return {"kind": "ooxml", "error": clip_text(exc, 200), "macro": {"present": False}}

    with zf:
        names = [info.filename.replace("\\", "/") for info in zf.infolist()]
        lowered = [name.lower() for name in names]
        infos = {info.filename.replace("\\", "/"): info for info in zf.infolist()}
        subtype = "word" if any(n.startswith("word/") for n in lowered) else (
            "excel" if any(n.startswith("xl/") for n in lowered) else (
                "powerpoint" if any(n.startswith("ppt/") for n in lowered) else "office"
            )
        )

        def read(name: str, limit: int) -> bytes:
            info = infos.get(name)
            if info is None:
                return b""
            try:
                with zf.open(info) as handle:
                    return handle.read(limit)
            except (RuntimeError, zipfile.BadZipFile, OSError, EOFError):
                return b""

        macro_parts = [name for name in names if name.lower().endswith("vbaproject.bin")]
        macro_blob = b""
        macro_keywords: list[str] = []
        macro_project_streams: list[str] = []
        for name in macro_parts[:4]:
            blob = read(name, 16 * 1024 * 1024)
            if not blob:
                continue
            macro_blob += blob[: 4 * 1024 * 1024]
            text = _macro_text(blob)
            macro_keywords.extend(_macro_evidence(text, limit=6))
            macro_project_streams.extend(_vba_project_names(blob))
        macro_keywords = list(dict.fromkeys(macro_keywords))[:10]

        relationship_parts = [name for name in names if name.lower().endswith(".rels")]
        external_targets: list[dict] = []
        remote_template = False
        for name in relationship_parts[:80]:
            if budget.expired():
                break
            blob = read(name, 1024 * 1024)
            if not blob:
                continue
            for attrs in _rels_targets(blob):
                if (attrs.get("targetmode") or "").lower() != "external":
                    continue
                target = attrs.get("target") or ""
                kind = attrs.get("type") or ""
                external_targets.append({"part": name, "target": clip_text(target, 300), "type": clip_text(kind, 200)})
                if "attachedtemplate" in kind.lower():
                    remote_template = True

        embeddings: list[dict] = []
        for name in [n for n in names if "/embeddings/" in n.lower()][:20]:
            blob = read(name, 2 * 1024 * 1024)
            kind = ""
            for magic, label in _EXEC_MAGIC:
                if blob.startswith(magic):
                    kind = label
                    break
            embeddings.append(
                {
                    "part": name,
                    "size": infos[name].file_size if name in infos else len(blob),
                    "kind": kind,
                    "sha256": hashlib.sha256(blob).hexdigest() if blob else "",
                }
            )

        main_parts = [
            name
            for name in names
            if name.lower() in (
                "word/document.xml",
                "word/settings.xml",
                "xl/workbook.xml",
                "ppt/presentation.xml",
            )
        ]
        main_text = b"\n".join(read(name, 4 * 1024 * 1024) for name in main_parts)
        dde = bool(re.search(rb"\bDDE(?:AUTO)?\b", main_text, re.IGNORECASE))
        ole_objects = len(re.findall(rb"<[^>]*oleObject[^>]*>", main_text, re.IGNORECASE))
        alt_chunks = len(re.findall(rb"altChunk", main_text, re.IGNORECASE))
        field_links = re.findall(rb"INCLUDE(?:PICTURE|TEXT)\s+\"[^\"]+\"", main_text, re.IGNORECASE)
        external_links = [name for name in names if name.lower().startswith("xl/externallinks/")]

        if macro_parts:
            add_finding(
                findings,
                fid="ooxml.macro_project",
                title="Office document contains a VBA macro project",
                severity="HIGH",
                description="The macro-enabled part (vbaProject.bin) is executable code carried inside the document.",
                evidence=[f"{name} ({infos[name].file_size} bytes)" for name in macro_parts[:4]],
                confidence=0.95,
                category="document",
                attack=["T1204.002", "T1059.005"],
            )
        autoexec = [line for line in macro_keywords if re.search(r"Auto(?:Open|_Open|Exec)|Document_Open|Workbook_Open", line, re.IGNORECASE)]
        if autoexec:
            add_finding(
                findings,
                fid="ooxml.macro_autoexec",
                title="Macro runs automatically on open",
                severity="CRITICAL",
                description="The macro project contains an auto-open handler.",
                evidence=autoexec[:4],
                confidence=0.9,
                category="document",
                attack=["T1204.002", "T1059.005"],
            )
        suspicious_macro = [
            line
            for line in macro_keywords
            if re.search(r"CreateObject|WScript|powershell|MSXML|WinHttp|ADODB|URLDownload|Shell\(", line, re.IGNORECASE)
        ]
        if suspicious_macro:
            add_finding(
                findings,
                fid="ooxml.macro_suspicious_api",
                title="Macro uses process or network APIs",
                severity="HIGH",
                description="The macro project references download/execute primitives.",
                evidence=suspicious_macro[:6],
                confidence=0.85,
                category="document",
                attack=["T1059.005", "T1105"],
            )
        if remote_template:
            add_finding(
                findings,
                fid="ooxml.remote_template",
                title="Document loads a remote template",
                severity="CRITICAL",
                description="A linked attachedTemplate makes Word fetch and execute content from an external URL when the document opens.",
                evidence=[row["target"] for row in external_targets if "attachedtemplate" in row["type"].lower()][:3],
                confidence=0.95,
                category="document",
                attack=["T1221"],
            )
        if dde:
            add_finding(
                findings,
                fid="ooxml.dde",
                title="Document uses Dynamic Data Exchange",
                severity="CRITICAL",
                description="DDE fields can execute a command without macros when the user accepts a prompt.",
                evidence=["DDE/DDEAUTO field present"],
                confidence=0.9,
                category="document",
                attack=["T1559.002"],
            )
        executable_embeddings = [row for row in embeddings if row["kind"]]
        if executable_embeddings:
            add_finding(
                findings,
                fid="ooxml.embedded_executable",
                title="Office document embeds an executable",
                severity="CRITICAL",
                description="An embedded object carries a PE/archive payload inside the document package.",
                evidence=[f"{row['part']} ({row['kind']}, {row['size']} bytes)" for row in executable_embeddings[:4]],
                confidence=0.9,
                category="document",
                attack=["T1027.009", "T1204.002"],
            )
        elif embeddings:
            add_finding(
                findings,
                fid="ooxml.embedded_object",
                title="Office document embeds another object",
                severity="MEDIUM",
                description="Embedded objects may be harmless attachments or a second-stage document.",
                evidence=[f"{row['part']} ({row['size']} bytes)" for row in embeddings[:4]],
                confidence=0.7,
                category="document",
                attack=["T1027.009"],
            )
        if external_links:
            add_finding(
                findings,
                fid="ooxml.external_links",
                title="Spreadsheet contains external workbook links",
                severity="MEDIUM",
                description="External links can pull data or content from a remote workbook.",
                evidence=external_links[:4],
                confidence=0.8,
                category="document",
                attack=["T1221"],
            )
        if field_links:
            add_finding(
                findings,
                fid="ooxml.external_fields",
                title="Document fields include external content",
                severity="MEDIUM",
                description="INCLUDEPICTURE/INCLUDETEXT fields fetch remote content when fields update.",
                evidence=[blob.decode("utf-8", "ignore") for blob in field_links[:3]],
                confidence=0.8,
                category="document",
                attack=["T1221"],
            )
        if ole_objects:
            add_finding(
                findings,
                fid="ooxml.ole_objects",
                title="Document references embedded OLE objects",
                severity="MEDIUM",
                description="OLE objects can launch a handler application when activated.",
                evidence=[f"{ole_objects} oleObject reference(s)"],
                confidence=0.8,
                category="document",
                attack=["T1027.009"],
            )

        return {
            "kind": "ooxml",
            "subtype": subtype,
            "part_count": len(names),
            "macro": {
                "present": bool(macro_parts),
                "parts": macro_parts[:6],
                "size": sum(infos[name].file_size for name in macro_parts if name in infos),
                "keywords": macro_keywords,
                "project_streams": list(dict.fromkeys(macro_project_streams))[:30],
            },
            "external_targets": external_targets[:40],
            "remote_template": remote_template,
            "dde": dde,
            "embeddings": embeddings[:20],
            "external_links": external_links[:10],
            "ole_objects": ole_objects,
            "alt_chunks": alt_chunks,
            "warnings": [],
        }


# --------------------------------------------------------------------------- #
# RTF
# --------------------------------------------------------------------------- #
_RTF_OBJ_RE = re.compile(rb"\\objdata\b", re.IGNORECASE)
_HEX_RE = re.compile(rb"[0-9a-fA-F]{16,}")


def analyze_rtf(data: bytes, findings: list[dict]) -> dict:
    text = data.decode("latin-1", "ignore")
    objdata = len(_RTF_OBJ_RE.findall(data))
    objupdate = bool(re.search(rb"\\objupdate\b", data, re.IGNORECASE))
    objects = len(re.findall(rb"\\object\b", data, re.IGNORECASE))
    classes = re.findall(rb"\\objclass\s+([^\s\\{}]+)", data, re.IGNORECASE)
    classes = [value.decode("latin-1", "ignore") for value in classes]
    urls = find_urls(text, limit=30)

    payloads: list[dict] = []
    for match in _RTF_OBJ_RE.finditer(data):
        window = data[match.end() : match.end() + 4 * 1024 * 1024]
        for hex_match in _HEX_RE.finditer(window):
            raw_hex = hex_match.group(0)
            if len(raw_hex) % 2:
                raw_hex = raw_hex[:-1]
            try:
                blob = bytes.fromhex(raw_hex.decode("ascii"))
            except ValueError:
                continue
            for magic, kind in _EXEC_MAGIC:
                if blob.startswith(magic):
                    payloads.append(
                        {
                            "kind": kind,
                            "size": len(blob),
                            "sha256": hashlib.sha256(blob).hexdigest(),
                            "class": classes[0] if classes else "",
                        }
                    )
                    break
            if payloads:
                break

    if payloads:
        add_finding(
            findings,
            fid="rtf.embedded_executable",
            title="RTF embeds an executable object",
            severity="CRITICAL",
            description="The object data decodes to an executable or archive, the standard RTF dropper pattern.",
            evidence=[f"{row['kind']} ({row['size']} bytes) class={row['class'] or 'unknown'}" for row in payloads[:3]],
            confidence=0.92,
            category="document",
            attack=["T1027.009", "T1204.002"],
        )
    if objupdate:
        add_finding(
            findings,
            fid="rtf.objupdate",
            title="RTF auto-updates an embedded object",
            severity="HIGH",
            description="\\objupdate makes the reader activate the embedded object when the document opens.",
            evidence=["\\objupdate present"],
            confidence=0.9,
            category="document",
            attack=["T1204.002"],
        )
    if objects and not payloads:
        add_finding(
            findings,
            fid="rtf.object",
            title="RTF contains an embedded object",
            severity="MEDIUM",
            description="Embedded OLE content in RTF is a common delivery mechanism for a second stage.",
            evidence=[f"{objects} object(s); classes={', '.join(classes[:4]) or 'unknown'}"],
            confidence=0.75,
            category="document",
            attack=["T1027.009"],
        )

    return {
        "kind": "rtf",
        "objects": objects,
        "objdata": objdata,
        "objupdate": objupdate,
        "classes": classes[:10],
        "payloads": payloads[:10],
        "urls": urls[:30],
        "size": len(data),
    }


def analyze(fmt: str, data: bytes, findings: list[dict], budget: Budget | None = None) -> dict:
    if fmt == "pdf":
        return analyze_pdf(data, findings, budget)
    if fmt == "ole":
        return analyze_ole(data, findings)
    if fmt == "ooxml":
        return analyze_ooxml(data, findings, budget)
    if fmt == "rtf":
        return analyze_rtf(data, findings)
    raise ValueError(f"unsupported document format {fmt}")
