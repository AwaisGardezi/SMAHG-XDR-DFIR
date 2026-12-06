"""Universal static autopsy: one entry point for any submitted bytes.

The engine is deliberately a *pipeline*, not a monolith:

1. hash the bytes and identify the real format from magic, not the extension;
2. run the deep analyser for that format (APK/DEX, PE/.NET, ELF/Mach-O,
   documents, scripts, archives) and any generic analyser that still applies;
3. extract strings, indicators and credential-shaped values from the raw sample
   *and* from decompressed content the format analyser recovered;
4. score curated YARA rules and, for PE, the existing Sentinel model;
5. hand all of it to :mod:`consensus`, which reports agreement and conflict.

The return value is JSON-safe and bounded. Raw sample bytes are never included
and never written by this module - the API layer decides whether to persist the
report. Private keys used between analysers (``_text``, ``_strings``) are removed
before the report leaves here.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Callable

from .. import pe_analysis, strings, yara_engine, yara_library
from . import android, apk, archive, binary, consensus, documents, scripts
from .common import (
    Budget,
    add_finding,
    clip_text,
    entropy,
    eocd_overlay_bytes,
    find_secrets,
    local_iocs,
    now_iso,
    printable_ratio,
    resolve_attack,
    risk_from_findings,
    sha256_hex,
    sorted_findings,
)
from .dex import parse as parse_dex
from .formats import detect

ENGINE_VERSION = "smahg.autopsy/v1"

#: String extraction is a full pass over the sample; 32 MB is well past the
#: point where additional bytes change the indicator picture and keeps a 100 MB
#: installer from spending its whole budget in one regex.
MAX_STRING_BYTES = 32 * 1024 * 1024
#: Decompressed text (DEX pools, assets, macro bodies) is the richest source in
#: a container. It is capped separately because it does not exist on disk.
MAX_CORPUS_BYTES = 12 * 1024 * 1024
#: Secret scanning is linear in the corpus and returns at most 40 rows.
MAX_SECRET_BYTES = 8 * 1024 * 1024

SECTION_LABELS = {
    "apk": "Android package",
    "dex": "Dalvik bytecode",
    "java": "Java bytecode",
    "pe": "Portable executable",
    "binary": "ELF / Mach-O",
    "document": "Document",
    "script": "Script",
    "archive": "Archive",
    "text": "Text",
    "generic": "Generic binary",
}

_STRING_FIELDS = ("all", "urls", "ips", "domains", "emails", "registry", "paths", "powershell", "base64_candidates")


def _sha1(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def _md5(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def _run(
    label: str,
    function: Callable[[], dict],
    problems: list[str],
    default: dict | None = None,
) -> dict:
    """Run an analyser so one malformed structure cannot abort the autopsy.

    A caught exception is recorded verbatim. It becomes an INFO finding, not a
    risk point: a parser bug is a defect in the tool, not evidence that the
    sample is hostile, and scoring it would manufacture risk from our own
    failure. The report's ``problems`` list makes the gap visible either way.
    """
    try:
        return function()
    except Exception as exc:  # noqa: BLE001 - analyser boundary
        problems.append(f"{label}: {type(exc).__name__}: {exc}")
        return default if default is not None else {"error": clip_text(exc, 300)}


def _merge_strings(reports: list[dict]) -> dict:
    merged: dict = {"counts": {}, "all": []}
    for field in _STRING_FIELDS:
        merged[field] = []
    seen: dict[str, set[str]] = {field: set() for field in _STRING_FIELDS}
    counts: dict[str, int] = {}
    for report in reports:
        for key, value in (report.get("counts") or {}).items():
            counts[key] = counts.get(key, 0) + int(value or 0)
        for field in _STRING_FIELDS:
            for value in report.get(field) or []:
                if not value or value in seen[field]:
                    continue
                seen[field].add(value)
                merged[field].append(value)
                if len(merged[field]) >= 4000:
                    break
    merged["counts"] = counts
    return merged


def _corpus_text(section_key: str, section: dict) -> str:
    parts: list[str] = []
    private = section.get("_text")
    if private:
        parts.append(str(private))
    if section_key == "dex":
        parts.extend(section.get("_strings") or [])
    return "\n".join(parts)[:MAX_CORPUS_BYTES]


def _yara_scan(
    data: bytes,
    corpus: bytes,
    problems: list[str],
) -> tuple[list[dict] | None, str]:
    """Run the curated corpus on the sample and on decompressed content.

    Returns ``(matches, state)``. ``matches is None`` means the engine was not
    available; the signature voter treats that as an abstention, never as a
    clean result. Community rules are deliberately excluded here: the autopsy
    route is interactive, and a 1,200-file corpus would trade a predictable
    latency for a marginal recall gain the analyst can get from the full
    analysis pipeline.
    """
    if not yara_engine.engine_available():
        return None, "yara-x is not installed; signature evidence was not evaluated."
    try:
        files = yara_library.rules_from_disk(include_community=False)
        payloads = [{"name": row.name, "content": row.content} for row in files]
        if not payloads:
            return None, "no YARA rules are installed; signature evidence was not evaluated."
        compiled, errors = yara_engine.compile_all(payloads)
        if errors:
            problems.append(f"yara: {len(errors)} rule file(s) failed to compile")
        seen: set[tuple[str, str]] = set()
        matches: list[dict] = []
        for scope, blob in (("sample", data), ("decompressed", corpus)):
            if not blob:
                continue
            for match in yara_engine.scan_bytes(blob, compiled):
                key = (str(match.get("source_rule") or ""), str(match.get("rule_name") or ""))
                if key in seen:
                    continue
                seen.add(key)
                match["scope"] = scope
                matches.append(match)
        return matches, f"{len(payloads)} curated rule file(s) evaluated"
    except Exception as exc:  # noqa: BLE001 - optional stage
        problems.append(f"yara: {type(exc).__name__}: {exc}")
        return None, f"YARA scan failed: {clip_text(exc, 200)}"


def _yara_findings(matches: list[dict], findings: list[dict]) -> None:
    severity_map = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}
    #: Rules that describe a pattern rather than a family. They are still
    #: reported, but a generic behaviour match must not carry the same weight as
    #: a named-family signature: "imports IsDebuggerPresent" appears in notepad.
    generic_families = {
        "evasion",
        "suspicious",
        "rat",
        "rat_indicators",
        "packer",
        "adware",
        "pup",
        "webshell",
        "ransomware_notes",
        "behavior",
    }
    order = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    for match in matches[:12]:
        meta = match.get("meta") or {}
        declared = severity_map.get(str(meta.get("severity") or "").lower(), "HIGH")
        family = clip_text(meta.get("family") or meta.get("description") or "", 160)
        generic = str(meta.get("family") or "").lower() in generic_families
        severity = "MEDIUM" if generic and order[declared] > 2 else declared
        attack = sorted(
            {
                str(value).upper()
                for key, value in meta.items()
                if "attack" in str(key).lower() or str(key).lower() in ("technique", "techniques")
            }
            | set(re.findall(r"T\d{4}(?:\.\d{3})?", json.dumps(meta)))
        )
        evidence = [
            f"rule {match.get('rule_name') or match.get('source_rule')} matched in the {match.get('scope')} scope"
        ]
        if family:
            evidence.append(f"metadata: {family}")
        if generic:
            evidence.append("generic behavioural rule; verify the matched strings before escalating")
        for row in (match.get("matched_strings") or [])[:2]:
            if row.get("data"):
                evidence.append(f"{row.get('identifier')}: {clip_text(row['data'], 120)}")
        add_finding(
            findings,
            fid=f"yara.{match.get('source_rule') or match.get('rule_name')}",
            title=f"YARA rule matched: {match.get('rule_name') or match.get('source_rule')}",
            severity=severity,
            description="A curated signature matched this sample. Signatures are strong leads; the matched rule and offsets are shown for verification.",
            evidence=evidence,
            confidence=0.85 if not generic else 0.7,
            category="signature",
            attack=attack,
        )


def _pe_findings(report: dict, findings: list[dict]) -> None:
    if report.get("error"):
        add_finding(
            findings,
            fid="pe.parse_error",
            title="PE structure could not be fully parsed",
            severity="MEDIUM",
            description="The PE parser returned an error. Findings below cover only the structures that were readable.",
            evidence=[clip_text(report["error"], 240)],
            confidence=0.85,
            category="structure",
            attack=[],
        )
        return
    packer = report.get("packer") or {}
    if packer.get("possible"):
        add_finding(
            findings,
            fid="pe.packer",
            title="Packing or encryption indicators present",
            severity="HIGH" if packer.get("upx") else "MEDIUM",
            description="High-entropy sections, a packed section name or a large overlay mean the visible code may be a stub.",
            evidence=(packer.get("reasons") or [])[:5],
            confidence=0.85,
            category="packing",
            attack=["T1027.002"],
        )
    suspicious = report.get("suspicious_imports") or []
    if suspicious:
        severity = "HIGH" if len(suspicious) >= 8 else ("MEDIUM" if len(suspicious) >= 3 else "LOW")
        add_finding(
            findings,
            fid="pe.suspicious_imports",
            title="PE imports process, injection or network primitives",
            severity=severity,
            description="Imports are capabilities, not actions; several together are the standard injection or download chain.",
            evidence=suspicious[:10],
            confidence=0.75,
            category="capability",
            attack=["T1105"] if any("URL" in name or "Internet" in name or "Http" in name for name in suspicious) else [],
        )
    overlay = report.get("overlay") or {}
    size = int(report.get("size") or 0)
    if overlay.get("present") and size and overlay.get("size", 0) / size >= 0.1:
        add_finding(
            findings,
            fid="pe.overlay",
            title="PE carries a large overlay",
            severity="MEDIUM",
            description="Data appended after the last section is invisible to the loader. Installers use it, and so do droppers.",
            evidence=[f"{overlay.get('size')} bytes appended ({overlay.get('size', 0) / size:.0%} of the file)"],
            confidence=0.75,
            category="structure",
            attack=["T1027"],
        )
    for section in report.get("sections") or []:
        flags = set(section.get("flags") or [])
        if "IMAGE_SCN_MEM_EXECUTE" in flags and "IMAGE_SCN_MEM_WRITE" in flags:
            add_finding(
                findings,
                fid=f"pe.wx_section.{section.get('name') or 'unnamed'}",
                title="PE section is both writable and executable",
                severity="HIGH",
                description="A W+X section is a classic place to unpack or inject code; modern compilers do not emit one.",
                evidence=[f"{section.get('name')} entropy={section.get('entropy')}"],
                confidence=0.85,
                category="structure",
                attack=["T1027.002"],
            )
    security = report.get("security") or {}
    if security.get("certificates_present"):
        add_finding(
            findings,
            fid="pe.signed",
            title="PE carries an Authenticode signature",
            severity="INFO",
            description="A certificate is provenance evidence, not a safety verdict; the signer still has to be trusted.",
            evidence=[f"certificate table {security.get('size')} bytes"],
            confidence=0.9,
            category="provenance",
            attack=[],
        )


def _dex_findings(report: dict, findings: list[dict]) -> None:
    if not report.get("checksum_ok", True):
        add_finding(
            findings,
            fid="dex.checksum_mismatch",
            title="DEX checksum does not match its contents",
            severity="HIGH",
            description="The DEX was modified after it was built: the Adler-32 checksum and/or SHA-1 signature no longer cover the file.",
            evidence=[
                f"expected Adler-32 {report.get('expected_checksum')}, computed {report.get('actual_checksum')}",
                f"header size {report.get('file_size')} bytes, actual {report.get('actual_size')} bytes",
            ],
            confidence=0.95,
            category="provenance",
            attack=["T1406", "T1027"],
        )
    if not report.get("signature_ok", True):
        add_finding(
            findings,
            fid="dex.signature_mismatch",
            title="DEX SHA-1 signature does not match its contents",
            severity="HIGH",
            description="The header still claims the original build signature. This is direct evidence of post-build modification.",
            evidence=["SHA-1 in the DEX header does not cover the current bytes"],
            confidence=0.95,
            category="provenance",
            attack=["T1406", "T1027"],
        )


def _analysis_section(
    fmt: str,
    data: bytes,
    filename: str,
    findings: list[dict],
    budget: Budget,
    problems: list[str],
) -> tuple[str, dict]:
    """Dispatch to the deepest analyser for *fmt* and return (key, section)."""
    if fmt in ("apk", "aab"):
        return "apk", _run("apk", lambda: apk.analyze(data, findings, budget), problems, {})
    if fmt == "dex":
        report = _run(
            "dex",
            lambda: parse_dex(data),
            problems,
            {},
        )
        if report:
            _dex_findings(report, findings)
            _run(
                "dex.capabilities",
                lambda: android.analyze_dex_capabilities([report], findings) or {},
                problems,
                {},
            )
        return "dex", report
    if fmt == "jar":
        return "java", _run("jar", lambda: archive.analyze_jar(data, findings, budget), problems, {})
    if fmt == "class":
        return "java", _run("class", lambda: archive.analyze_class(data, findings), problems, {})
    if fmt in ("pe", "dotnet"):
        report = _run("pe", lambda: pe_analysis.analyze(data), problems, {})
        if report:
            _pe_findings(report, findings)
        return "pe", report
    if fmt == "elf":
        return "binary", _run("elf", lambda: binary.analyze_elf(data, findings), problems, {})
    if fmt == "macho":
        return "binary", _run("macho", lambda: binary.analyze_macho(data, findings), problems, {})
    if fmt in ("pdf", "ole", "ooxml", "rtf"):
        return "document", _run(
            "document", lambda: documents.analyze(fmt, data, findings, budget), problems, {}
        )
    if fmt == "script":
        language = ""
        detected = detect(data, filename)
        language = detected.get("script_language") or detected.get("filename_kind") or ""
        return "script", _run(
            "script", lambda: scripts.analyze(data, findings, language), problems, {}
        )
    if fmt == "archive":
        return "archive", _run(
            "archive", lambda: archive.analyze_archive(data, findings, budget), problems, {}
        )
    if fmt == "text":
        return "text", _run("text", lambda: archive.analyze_text(data), problems, {})
    return "generic", {
        "kind": "unknown",
        "entropy": entropy(data),
        "printable_ratio": printable_ratio(data),
        "size": len(data),
    }


def _secrets(corpus: str, findings: list[dict]) -> list[dict]:
    secrets = find_secrets(corpus[:MAX_SECRET_BYTES])
    if not secrets:
        return []
    severe = [row for row in secrets if row["type"] in ("private_key", "aws_secret_key", "stripe_live_key", "aws_access_key")]
    add_finding(
        findings,
        fid="indicator.embedded_secret",
        title="Credential-shaped material is embedded in the sample",
        severity="HIGH" if severe else "MEDIUM",
        description="Keys and tokens in a sample can be stolen credentials, a developer's test fixture, or infrastructure the operator needs. Treat as a lead and verify ownership before use.",
        evidence=[f"{row['label']}: {row['value'][:40]}..." for row in secrets[:5]],
        confidence=0.8 if severe else 0.65,
        category="indicator",
        attack=["T1552.001"],
    )
    return secrets


def analyze(
    data: bytes,
    filename: str = "",
    *,
    budget_seconds: float = 20.0,
    include_yara: bool = True,
    include_ml: bool = True,
) -> dict:
    """Analyse any bytes and return a complete, JSON-safe autopsy report."""
    if not data:
        raise ValueError("empty sample")
    started = Budget(budget_seconds)
    digest = sha256_hex(data)
    fmt_info = detect(data, filename)
    fmt = fmt_info["format"]
    findings: list[dict] = []
    problems: list[str] = []

    section_key, section = _analysis_section(
        fmt, data, filename, findings, started, problems
    )
    decompressed_text = _corpus_text(section_key, section)

    # An overlay past the end of a ZIP central directory is where a dropper
    # hides its second stage, and on an APK it means the signature no longer
    # covers the file. Python's zipfile would not even open a container with a
    # large enough overlay, so the fact that this sample *was* parsed is itself
    # evidence the reader scans past the standard 64 KB window.
    if fmt in ("apk", "aab", "jar", "zip", "ooxml", "docx", "xlsx", "pptx"):
        overlay = eocd_overlay_bytes(data)
        if overlay > 0:
            add_finding(
                findings,
                fid="structure.container_overlay",
                title="Container carries a trailing overlay after its central directory",
                severity="MEDIUM" if overlay >= 4096 else "LOW",
                description=(
                    "Bytes follow the end-of-central-directory record. On a signed "
                    "APK this breaks the signature's coverage of the file; on any "
                    "ZIP it is where a bundled second stage is normally hidden. "
                    "Extract and inspect the overlay before trusting the archive "
                    "inventory."
                ),
                evidence=[f"{overlay} overlay byte(s) after the central directory"],
                confidence=0.7,
                category="structure",
            )

    # The section may itself contain nested report keys we do not want at the
    # top level; private keys are stripped after the corpus is taken.
    for private in ("_text", "_strings", "_method_refs"):
        section.pop(private, None)

    raw_strings = _run(
        "strings",
        lambda: strings.classify(data[:MAX_STRING_BYTES]),
        problems,
        {"counts": {}, "all": []},
    )
    reports = [raw_strings]
    if decompressed_text:
        reports.append(
            _run(
                "strings.corpus",
                lambda: strings.classify(decompressed_text.encode("utf-8", "ignore")),
                problems,
                {"counts": {}, "all": []},
            )
        )
    merged_strings = _merge_strings(reports)
    corpus = "\n".join(
        [decompressed_text]
        + [str(value) for value in merged_strings["all"]]
        + [str(value) for value in merged_strings["urls"]]
    )[:MAX_SECRET_BYTES]

    ioc_block = _run(
        "iocs",
        lambda: local_iocs(merged_strings),
        problems,
        {"iocs": [], "filtered": [], "counts": {}},
    )
    secrets = _secrets(corpus, findings)

    yara_matches: list[dict] | None = None
    yara_state = "signature stage disabled"
    if include_yara and not started.expired():
        yara_matches, yara_state = _yara_scan(
            data,
            decompressed_text.encode("utf-8", "ignore")[: 4 * 1024 * 1024],
            problems,
        )
        if yara_matches:
            _yara_findings(yara_matches, findings)

    ml_result: dict | None = None
    if include_ml and fmt in ("pe", "dotnet") and not started.expired():
        from ..ml import sentinel

        ml_result = _run(
            "ml.sentinel",
            lambda: sentinel.analyze_bytes(data, filename=filename, sha256=digest),
            problems,
            None,
        )

    techniques, unresolved = resolve_attack(
        technique for finding in findings for technique in finding.get("attack") or []
    )
    consensus_block = consensus.adjudicate(
        {
            "findings": findings,
            "format": fmt,
            "format_confidence": fmt_info.get("confidence") or 0.0,
            "report": {section_key: section},
            "data": data,
            "iocs": ioc_block,
            "secrets": secrets,
            "strings": merged_strings,
            "yara": yara_matches,
            "yara_state": yara_state,
            "string_corpus": corpus,
            "ml": ml_result,
            "budget_hit": started.hit,
        }
    )
    if problems:
        consensus_block["caveats"].append(
            f"{len(problems)} analyser problem(s) were recorded; see the problems list before relying on a clean result."
        )

    risk = risk_from_findings(findings)
    ordered = sorted_findings(findings)
    warnings: list[str] = []
    for report in (section,):
        warnings.extend(str(value) for value in (report.get("warnings") or []) if value)
    if section_key == "pe" and section.get("parse_error"):
        warnings.append(f"PE parser: {section['parse_error']}")

    report = {
        "schema": ENGINE_VERSION,
        "engine": "smahg.autopsy.engine/v1",
        "report_id": digest,
        "generated_at": now_iso(),
        "duration_ms": started.elapsed_ms(),
        "sample": {
            "filename": clip_text(filename or "sample.bin", 240),
            "size": len(data),
            "sha256": digest,
            "sha1": _sha1(data),
            "md5": _md5(data),
            "entropy": entropy(data),
            "printable_ratio": printable_ratio(data),
        },
        "format": fmt_info,
        "verdict": consensus_block["verdict"],
        "score": consensus_block["score"],
        "risk": risk,
        "consensus": consensus_block,
        "findings": ordered,
        "attack": {
            "techniques": techniques,
            "unresolved": unresolved,
            "domains": sorted({row["domain"] for row in techniques}),
        },
        "capabilities": [
            {
                "id": finding["id"],
                "title": finding["title"],
                "severity": finding["severity"],
                "category": finding["category"],
                "capability": finding.get("capability") or "",
                "attack": finding.get("attack") or [],
                "confidence": finding.get("confidence"),
            }
            for finding in ordered
            if finding.get("category") in ("capability", "permission", "code", "document")
            and finding.get("severity") != "INFO"
        ][:80],
        "iocs": ioc_block,
        "secrets": secrets,
        "strings": {
            "counts": merged_strings.get("counts") or {},
            "urls": merged_strings.get("urls", [])[:120],
            "domains": merged_strings.get("domains", [])[:120],
            "ips": merged_strings.get("ips", [])[:120],
            "emails": merged_strings.get("emails", [])[:80],
            "sample": merged_strings.get("all", [])[:80],
        },
        "yara": {
            "state": yara_state,
            "engine": "yara-x" if yara_matches is not None else "",
            "matches": (yara_matches or [])[:30],
        },
        "ml": (
            {
                "available": bool(ml_result.get("available")),
                "reason": ml_result.get("reason") or "",
                "verdict": ml_result.get("verdict") or {},
                "model": ml_result.get("model") or {},
                "top_features": (ml_result.get("top_features") or [])[:8],
            }
            if ml_result
            else None
        ),
        "problems": problems[:30],
        "warnings": warnings[:30],
        "budget": {
            "seconds": started.seconds,
            "elapsed_ms": started.elapsed_ms(),
            "expired": started.hit,
        },
        "sections": [
            {
                "key": section_key,
                "label": SECTION_LABELS.get(section_key, section_key),
                "bytes": len(json.dumps(section, default=str)),
            }
        ],
        section_key: section,
    }
    return report
