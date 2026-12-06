"""IOC extraction from strings/static results.

Produces normalized IOC dicts: {type, value, source, confidence}.
"""
from __future__ import annotations

import ipaddress
import re

# Values that are almost always noise.
_BAD_IPS = {"0.0.0.0", "255.255.255.255", "127.0.0.1", "::1"}
_BAD_DOMAINS = {"example.com", "localhost", "example.org", "test.com"}


def _is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.version == 4 and not (ip.is_private or ip.is_loopback or ip.is_link_local)


def extract(strings: dict, static: dict | None) -> list[dict]:
    iocs: dict[tuple[str, str], dict] = {}

    def add(type_: str, value: str, source: str, confidence: float) -> None:
        v = value.strip().rstrip(".,;:)]}'\"")
        if len(v) < 4:
            return
        key = (type_, v)
        if key in iocs:
            return
        iocs[key] = {"type": type_, "value": v, "source": source, "confidence": confidence}

    for url in strings.get("urls", []):
        add("url", url, "strings", 0.7)
    for ip in strings.get("ips", []):
        if ip not in _BAD_IPS and _is_public_ip(ip):
            add("ip", ip, "strings", 0.6)
    for domain in strings.get("domains", []):
        if domain.lower() not in _BAD_DOMAINS and "." in domain:
            add("domain", domain.lower(), "strings", 0.5)
    for email in strings.get("emails", []):
        add("email", email, "strings", 0.6)
    for reg in strings.get("registry", []):
        add("registry_path", reg, "strings", 0.7)
    for path in strings.get("paths", []):
        add("file_path", path, "strings", 0.5)
    for ps in strings.get("powershell", []):
        add("command", ps[:500], "strings", 0.8)
    for b64 in strings.get("base64_candidates", []):
        add("encoded_blob", b64[:300], "strings", 0.4)

    if static:
        if static.get("format") == "pe":
            for imp in static.get("imports", []):
                for fn in imp.get("functions", [])[:50]:
                    if fn.startswith("URLDownloadToFile") or fn.startswith(
                        "WinExec"
                    ):
                        add("api_usage", f"{imp['dll']}!{fn}", "static", 0.8)
        for url in re.findall(
            r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+",
            "\n".join(static.get("suspicious_imports", [])),
        ):
            add("url", url, "static", 0.5)

    return list(iocs.values())