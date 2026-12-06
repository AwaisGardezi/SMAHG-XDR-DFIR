"""String extraction & classification.

Extracts printable ASCII and UTF-16LE strings, then classifies interesting
ones (URLs, IPs, domains, e-mails, registry keys, Windows paths, PowerShell
fragments, base64 candidates). Classification results feed IOC extraction,
ATT&CK mapping and the Malware DNA feature vector.
"""
from __future__ import annotations

import re

from .ioc_scoring import is_plausible_domain

_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")

_URL_RE = re.compile(
    r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+", re.IGNORECASE
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.IGNORECASE
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_REGISTRY_RE = re.compile(
    r"(?:HKLM|HKCU|HKCR|HKU|HKEY_[A-Z_]+)\\[^\s;\"']+", re.IGNORECASE
)
_WINPATH_RE = re.compile(r"[A-Za-z]:\\[^\s;\"']+")
_BASE64_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_POWERSHELL_TOKENS = (
    "powershell",
    "iex(",
    "DownloadString",
    "DownloadFile",
    " -enc ",
    "-EncodedCommand",
    "Invoke-Expression",
    "New-Object Net.WebClient",
    "FromBase64String",
)

MAX_PER_CLASS = 2000


def _dedup(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
        if len(out) >= MAX_PER_CLASS:
            break
    return out


def extract_ascii(data: bytes) -> list[str]:
    return [m.decode("ascii", "ignore") for m in _ASCII_RE.findall(data)]


def extract_utf16(data: bytes) -> list[str]:
    return [m.decode("utf-16le", "ignore") for m in _UTF16_RE.findall(data)]


def classify(data: bytes) -> dict:
    """Return categorized strings plus aggregate indicators."""
    ascii_strings = extract_ascii(data)
    utf16 = extract_utf16(data)
    all_ascii = "\n".join(ascii_strings)

    urls = _dedup(_URL_RE.findall(all_ascii))
    ips = _dedup(_IP_RE.findall(all_ascii))
    domains = _dedup(_DOMAIN_RE.findall(all_ascii))
    emails = _dedup(_EMAIL_RE.findall(all_ascii))
    registry = _dedup(_REGISTRY_RE.findall(all_ascii))
    paths = _dedup(_WINPATH_RE.findall(all_ascii))
    base64_candidates = _dedup(_BASE64_RE.findall(all_ascii))

    powershell = [
        s
        for s in ascii_strings
        if any(tok.lower() in s.lower() for tok in _POWERSHELL_TOKENS)
    ]

    # Drop domains that are just hosts of extracted URLs to avoid double counting,
    # and drop anything that is not a domain at all — the domain regex happily
    # matches `payload.exe`, `stage1.sh`, `socket.socket` and `calc.pdb` out of a
    # string dump. The plausibility test lives in `ioc_scoring` because the STIX
    # export has to ask the same question about rows already in the corpus, and
    # two copies of it would drift.
    url_hosts = set()
    for u in urls:
        m = re.match(r"https?://([^/]+)", u, re.IGNORECASE)
        if m:
            url_hosts.add(m.group(1).lower())

    domains = [
        d
        for d in domains
        if d.lower() not in url_hosts and is_plausible_domain(d)
    ]

    return {
        "counts": {
            "ascii": len(ascii_strings),
            "utf16": len(utf16),
            "urls": len(urls),
            "ips": len(ips),
            "domains": len(domains),
            "emails": len(emails),
            "registry": len(registry),
            "paths": len(paths),
            "powershell": len(powershell),
            "base64": len(base64_candidates),
        },
        # Raw string corpus for downstream detectors (risk engine, behavior inference)
        "all": ascii_strings[:1500],
        "urls": urls[:500],
        "ips": ips[:300],
        "domains": [d for d in domains[:300] if d.lower() not in url_hosts],
        "emails": emails[:200],
        "registry": registry[:200],
        "paths": paths[:200],
        "powershell": powershell[:100],
        "base64_candidates": base64_candidates[:100],
    }