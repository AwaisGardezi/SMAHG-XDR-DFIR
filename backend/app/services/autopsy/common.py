"""Shared primitives for the universal autopsy engine.

Findings are the unit of evidence. Every analyser emits them through
:func:`add_finding`, which deduplicates, merges evidence and keeps the strongest
confidence. :func:`resolve_attack` turns technique IDs into release-verified
names and tactics, so no analyser hand-types an ATT&CK label.
"""
from __future__ import annotations

import hashlib
import io
import math
import re
import struct
import time
import zipfile
from datetime import datetime, timezone
from typing import Iterable

from .. import attack_index

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

#: Points a finding contributes to the transparent risk score. A critical
#: capability alone lands in the High band; a critical plus two high findings
#: reach Critical. The score is additive and capped at 100 - the same
#: "show every contribution" discipline the main analysis risk model uses.
SEVERITY_POINTS = {
    "CRITICAL": 42.0,
    "HIGH": 24.0,
    "MEDIUM": 10.0,
    "LOW": 3.0,
    "INFO": 0.0,
}

#: Risk category -> the report group that receives its points. A finding's
#: category is decided by the analyser; this table is the only place the two
#: vocabularies meet, so adding a category cannot silently drop it from the
#: arithmetic (unknown categories fall through to "other").
RISK_GROUPS: dict[str, str] = {
    "capability": "capability",
    "permission": "permissions",
    "structure": "structure",
    "packing": "structure",
    "provenance": "provenance",
    "certificate": "provenance",
    "indicator": "indicators",
    "secret": "indicators",
    "document": "documents",
    "code": "code",
    "signature": "provenance",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte, without importing the whole platform."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    result = 0.0
    for count in counts:
        if count:
            p = count / total
            result -= p * math.log2(p)
    return round(result, 3)


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    sample = data[:262144]
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127)
    return round(printable / len(sample), 3)


def clip_text(value: object, limit: int = 300) -> str:
    text = str(value or "").replace("\x00", "")
    text = re.sub(r"[\r\n\t]+", " ", text).strip()
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text


class Budget:
    """A wall-clock budget shared by every nested analyser.

    A malformed archive can declare thousands of members; a DEX can carry a
    million method IDs. The bound is not a performance tweak, it is what keeps a
    single submission from holding a worker indefinitely. Callers that hit the
    bound still receive the evidence collected so far, plus an explicit note -
    never a silently truncated report that looks complete.
    """

    def __init__(self, seconds: float = 20.0) -> None:
        self.seconds = max(0.5, float(seconds))
        self.started = time.monotonic()
        self.hit = False

    def remaining(self) -> float:
        return max(0.0, self.seconds - (time.monotonic() - self.started))

    def expired(self) -> bool:
        if self.remaining() <= 0:
            self.hit = True
            return True
        return False

    def elapsed_ms(self) -> int:
        return int((time.monotonic() - self.started) * 1000)


def add_finding(
    findings: list[dict],
    *,
    fid: str,
    title: str,
    severity: str,
    description: str,
    evidence: Iterable[object] = (),
    confidence: float = 0.8,
    category: str = "capability",
    attack: Iterable[str] = (),
    capability: str = "",
    metadata: dict | None = None,
) -> dict:
    """Append a finding, merging a duplicate id instead of shipping it twice.

    Two analyzers can legitimately observe the same capability (the manifest
    says the app can send SMS, and the DEX calls ``SmsManager.sendTextMessage``).
    That is corroboration, not two findings: the merged row keeps both evidence
    strings and the higher confidence. Shipping the same fact twice would
    inflate the risk score - the exact defect the main detection engine fixed
    for overlapping Sigma rules.
    """
    severity = severity.upper()
    if severity not in SEVERITY_ORDER:
        severity = "INFO"
    clean_evidence = [clip_text(item, 400) for item in evidence if str(item).strip()][:8]
    for existing in findings:
        if existing["id"] == fid:
            existing["confidence"] = round(max(existing["confidence"], clamp(confidence)), 3)
            for item in clean_evidence:
                if item not in existing["evidence"] and len(existing["evidence"]) < 8:
                    existing["evidence"].append(item)
            if SEVERITY_ORDER[severity] < SEVERITY_ORDER[existing["severity"]]:
                existing["severity"] = severity
            return existing

    row = {
        "id": fid,
        "title": title,
        "severity": severity,
        "description": description,
        "evidence": clean_evidence,
        "confidence": round(clamp(confidence), 3),
        "category": category,
        "capability": capability,
        "attack": [str(t).strip().upper() for t in attack if str(t).strip()],
        "metadata": metadata or {},
    }
    findings.append(row)
    return row


def sorted_findings(findings: list[dict]) -> list[dict]:
    return sorted(
        findings,
        key=lambda f: (
            SEVERITY_ORDER.get(f.get("severity", "INFO"), 4),
            -float(f.get("confidence") or 0),
            f.get("id") or "",
        ),
    )


def resolve_attack(ids: Iterable[str]) -> tuple[list[dict], list[str | None]]:
    """Resolve technique IDs to release-verified rows.

    Returns ``(resolved, unresolved)``. A technique that neither domain knows is
    reported rather than emitted with a guessed name - the same rule the
    Navigator export follows.
    """
    resolved: list[dict] = []
    unresolved: list[str] = []
    seen: set[str] = set()
    for raw in ids:
        tid = str(raw or "").strip().upper()
        if not tid or tid in seen:
            continue
        seen.add(tid)
        entry = attack_index.resolve_technique(tid)
        if entry is None:
            unresolved.append(tid)
            continue
        tactic_short = entry.get("tactic")
        if entry["domain"] == attack_index.MOBILE_DOMAIN:
            tactic_display = (attack_index.mobile_tactics().get(tactic_short or "") or {}).get(
                "name"
            ) or (tactic_short or "").replace("-", " ").title()
        else:
            tactic_display = attack_index.tactic_display(tactic_short or "") if tactic_short else "Other"
        resolved.append(
            {
                "id": entry["id"],
                "name": entry["name"],
                "tactic": tactic_display,
                "tactic_short": tactic_short,
                "domain": entry["domain"],
            }
        )
    resolved.sort(key=lambda row: (row["domain"], row["id"]))
    return resolved, unresolved


def risk_from_findings(findings: list[dict]) -> dict:
    """Transparent, additive risk with a per-category explanation."""
    contributions: dict[str, dict] = {}
    total = 0.0
    for finding in sorted_findings(findings):
        if finding["severity"] == "INFO":
            continue
        weight = SEVERITY_POINTS[finding["severity"]] * float(finding["confidence"] or 0)
        # A finding category that is not mapped still contributes; it simply
        # lands under "other" instead of disappearing from the arithmetic.
        group = RISK_GROUPS.get(finding["category"], "other")
        bucket = contributions.setdefault(
            group, {"points": 0.0, "findings": [], "max_severity": "INFO"}
        )
        bucket["points"] += weight
        bucket["findings"].append(finding["id"])
        if SEVERITY_ORDER[finding["severity"]] < SEVERITY_ORDER[bucket["max_severity"]]:
            bucket["max_severity"] = finding["severity"]
        total += weight

    score = int(round(min(100.0, total)))
    groups = {}
    for name, bucket in sorted(contributions.items(), key=lambda kv: -kv[1]["points"]):
        groups[name] = {
            "points": round(min(100.0, bucket["points"]), 1),
            "max_severity": bucket["max_severity"],
            "findings": bucket["findings"][:25],
        }

    if score >= 85:
        level = "Critical"
    elif score >= 70:
        level = "High"
    elif score >= 50:
        level = "Medium"
    elif score >= 30:
        level = "Low"
    else:
        level = "Informational"

    return {
        "score": score,
        "level": level,
        "raw_total": round(total, 1),
        "max_total": 100,
        "contributions": groups,
        "model": "additive severity x confidence, capped at 100",
    }


_SECRET_PATTERNS: tuple[tuple[str, str, str], ...] = (
    ("google_api_key", r"AIza[0-9A-Za-z_\-]{35}", "Google API key"),
    ("aws_access_key", r"AKIA[0-9A-Z]{16}", "AWS access key id"),
    ("aws_secret_key", r"(?i)aws_?secret_?access_?key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})", "AWS secret access key"),
    ("stripe_live_key", r"sk_live_[0-9A-Za-z]{16,}", "Stripe live secret key"),
    ("slack_token", r"xox[baprs]-[0-9A-Za-z-]{10,}", "Slack token"),
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "Embedded private key"),
    ("jwt", r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}", "JSON Web Token"),
    ("basic_auth_url", r"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@[^\s/]+", "Credentials embedded in a URL"),
    ("firebase_url", r"https://[a-z0-9\-]+\.firebaseio\.com", "Firebase Realtime Database endpoint"),
)
_SECRET_RE = tuple(
    (key, re.compile(pattern), label) for key, pattern, label in _SECRET_PATTERNS
)


def find_secrets(text: str, limit: int = 40) -> list[dict]:
    """Extract credential-shaped values from a string corpus.

    A match is a lead, not proof of compromise: a test fixture or a public SDK
    key produces the same shape. The report says that explicitly.
    """
    out: list[dict] = []
    seen: set[str] = set()
    for key, regex, label in _SECRET_RE:
        for match in regex.finditer(text or ""):
            value = match.group(1) if match.groups() else match.group(0)
            if not value or value in seen:
                continue
            seen.add(value)
            out.append(
                {
                    "type": key,
                    "label": label,
                    "value": clip_text(value, 160),
                    "offset": match.start(),
                }
            )
            if len(out) >= limit:
                return out
    return out


_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,}", re.IGNORECASE)


def find_urls(text: str, limit: int = 200) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for match in _URL_RE.finditer(text or ""):
        value = match.group(0).rstrip(".,;:)]}'\"")
        if value in seen:
            continue
        seen.add(value)
        out.append(value)
        if len(out) >= limit:
            break
    return out


def local_iocs(strings_report: dict) -> dict:
    """Shape the platform's string classifier output for this report.

    Only values that survive the same plausibility and vendor-noise predicates
    the main IOC pipeline uses are promoted. Everything extracted is retained
    under ``filtered`` so the report can say how much was dropped.

    Autopsy adds two format-aware noise rules on top: a Dalvik/Java descriptor
    such as ``Landroid/telephony/SmsManager`` is a long base64-shaped string but
    never an encoded payload, and RFC 2606 reserved TLDs (``.example``,
    ``.invalid``, ``.test``, ``.localhost``) can never resolve, so a package
    name like ``com.example`` is not deployable infrastructure.
    """
    from .. import ioc_extraction, ioc_scoring

    reserved_tlds = {"example", "invalid", "test", "localhost", "local", "internal"}

    def extra_noise(row: dict) -> str:
        value = str(row.get("value") or "")
        kind = row.get("type")
        if kind == "encoded_blob":
            return "encoded blob is not deployable infrastructure; inspect strings.base64_candidates"
        if kind == "ip" and value.count(".") == 3 and value.rsplit(".", 1)[-1] == "0":
            return "network address, not a host address"
        if kind == "domain" and "." in value:
            if value.rsplit(".", 1)[-1].lower() in reserved_tlds:
                return "reserved top-level domain cannot resolve"
        if kind in ("domain", "ip", "url") and float(row.get("score") or 0) < 0.4:
            return "indicator score below the deployability threshold (0.40)"
        return ""

    extracted = ioc_extraction.extract(strings_report, None)
    scored = ioc_scoring.score_iocs(extracted)
    for row in scored:
        reason = extra_noise(row)
        if reason and not row.get("filtered"):
            row["filtered"] = True
            row.setdefault("reasons", []).append(reason)
    deployable = [row for row in scored if not row.get("filtered")]
    dropped = [row for row in scored if row.get("filtered")]
    return {
        "iocs": deployable,
        "filtered": dropped,
        "counts": {
            "urls": len(strings_report.get("urls") or []),
            "domains": len(strings_report.get("domains") or []),
            "ips": len(strings_report.get("ips") or []),
            "emails": len(strings_report.get("emails") or []),
            "deployable": len(deployable),
            "filtered": len(dropped),
        },
    }


# --------------------------------------------------------------------------- #
# ZIP-family containers: EOCD-tolerant opening
# --------------------------------------------------------------------------- #
_EOCD_SIGNATURE = b"PK\x05\x06"
#: Python's ``zipfile`` scans only the last 64 KB for the End Of Central
#: Directory record. Appending a 64 KB+ overlay therefore hides a perfectly
#: valid archive from every tool built on the standard library — a real,
#: trivially cheap evasion ("EOCD flooding") that packers and repackagers use.
#: The scan window here is deliberately larger, and a successful wider scan
#: truncates the overlay so the rest of the pipeline sees the archive the
#: author actually shipped.
EOCD_SCAN_WINDOW = 4 * 1024 * 1024


def open_zip(data: bytes, *, window: int = EOCD_SCAN_WINDOW) -> zipfile.ZipFile:
    """Open a ZIP/APK/JAR container, tolerating a large trailing overlay.

    Raises ``zipfile.BadZipFile`` exactly as ``zipfile.ZipFile`` would when no
    usable central directory exists — the fallback never invents structure.
    """
    try:
        return zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError):
        pass

    tail_start = max(0, len(data) - max(window, 1024))
    index = data.rfind(_EOCD_SIGNATURE, tail_start)
    if index < 0 or index + 22 > len(data):
        raise zipfile.BadZipFile("no end-of-central-directory record found")
    comment_length = struct.unpack_from("<H", data, index + 20)[0]
    end = index + 22 + comment_length
    if end > len(data):
        raise zipfile.BadZipFile("EOCD comment length overruns the file")
    try:
        return zipfile.ZipFile(io.BytesIO(data[:end]))
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise zipfile.BadZipFile(f"central directory unreadable: {exc}") from exc


def eocd_overlay_bytes(data: bytes) -> int:
    """Bytes appended after the end of the central directory (0 when clean).

    Reported as a structural finding: an overlay on a signed APK means the
    signature no longer covers the file, and on a ZIP it is where a dropper
    hides its second stage.
    """
    index = data.rfind(_EOCD_SIGNATURE, max(0, len(data) - EOCD_SCAN_WINDOW))
    if index < 0 or index + 22 > len(data):
        return 0
    comment_length = struct.unpack_from("<H", data, index + 20)[0]
    end = index + 22 + comment_length
    return max(0, len(data) - end)
