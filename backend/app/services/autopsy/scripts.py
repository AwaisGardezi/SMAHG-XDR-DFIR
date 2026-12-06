"""Script analysis: PowerShell, shell, JavaScript, VBScript, batch, Python.

Scripts are read as text and evaluated against behavioural patterns, never run.
Every hit quotes the line that produced it, because "this script is suspicious"
without a line number is not evidence.

The module also scores obfuscation and decodes embedded base64 blobs far enough
to see whether they hide a second executable. It stops at inspection: decoded
payloads are hashed and previewed, not saved or executed.
"""
from __future__ import annotations

import base64
import hashlib
import re
import shutil

from .common import add_finding, clip_text, entropy, find_urls, printable_ratio

RULES: tuple[dict, ...] = (
    {
        "id": "script.download",
        "title": "Downloads a remote payload",
        "severity": "HIGH",
        "confidence": 0.85,
        "description": "The script retrieves content from the network, the first half of a download-and-run chain.",
        "attack": ["T1105"],
        "patterns": [
            r"Invoke-WebRequest",
            r"\bIWR\b",
            r"DownloadString",
            r"DownloadFile",
            r"Net\.WebClient",
            r"Start-BitsTransfer",
            r"bitsadmin\s+/transfer",
            r"certutil(?:\.exe)?\s+-urlcache",
            r"\bwget\b",
            r"\bcurl\b[^\n]{0,80}https?://",
            r"https?://[^\s'\"]+\.(?:exe|dll|ps1|js|jse|vbs|vbe|bat|cmd|scr|msi|apk|elf|sh)\b",
        ],
    },
    {
        "id": "script.encoded",
        "title": "Uses encoded or obfuscated commands",
        "severity": "HIGH",
        "confidence": 0.82,
        "description": "Base64/encoded-command handling is standard practice for hiding script intent.",
        "attack": ["T1140", "T1027"],
        "patterns": [
            r"-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{20,}",
            r"FromBase64String",
            r"base64\s+(?:-d|--decode)",
            r"\batob\s*\(",
            r"\[Convert\]::FromBase64String",
            r"X509Certificate2[^\n]{0,80}FromBase64",
        ],
    },
    {
        "id": "script.execution",
        "title": "Executes dynamic code or commands",
        "severity": "HIGH",
        "confidence": 0.8,
        "description": "The script evaluates strings as code or starts child processes.",
        "attack": ["T1059"],
        "patterns": [
            r"Invoke-Expression",
            r"\bIEX\b",
            r"\beval\s*\(",
            r"\bexec\s*\(",
            r"Start-Process",
            r"Invoke-Command",
            r"os\.system",
            r"subprocess\.(?:Popen|run|call)",
            r"child_process",
            r"Runtime\.getRuntime\(\)\.exec",
            r"WScript\.Shell",
        ],
    },
    {
        "id": "script.persistence",
        "title": "Establishes persistence",
        "severity": "HIGH",
        "confidence": 0.85,
        "description": "Registers a scheduled task, service, startup entry or cron job.",
        "attack": ["T1053.005", "T1543.003", "T1547.001"],
        "patterns": [
            r"schtasks(?:\.exe)?\s+/create",
            r"New-Service",
            r"\bsc(?:\.exe)?\s+create",
            r"crontab\s+-",
            r"systemctl\s+enable",
            r"LaunchAgents",
            r"CurrentVersion\\+Run",
            r"reg(?:\.exe)?\s+add[^\n]{0,120}\\(?:Run|RunOnce)\b",
            r"Register-ScheduledTask",
        ],
    },
    {
        "id": "script.defense_evasion",
        "title": "Disables defences or clears traces",
        "severity": "HIGH",
        "confidence": 0.88,
        "description": "Tampers with anti-malware, logging, firewall or recovery settings.",
        "attack": ["T1562.001", "T1070.001", "T1490"],
        "patterns": [
            r"Set-MpPreference",
            r"Add-MpPreference",
            r"DisableRealtimeMonitoring",
            r"AMSI",
            r"amsiInitFailed",
            r"wevtutil(?:\.exe)?\s+cl",
            r"Clear-EventLog",
            r"netsh\s+advfirewall\s+set",
            r"vssadmin(?:\.exe)?\s+delete\s+shadows",
            r"wbadmin(?:\.exe)?\s+delete",
            r"bcdedit[^\n]{0,80}(?:recoveryenabled|bootstatuspolicy)",
        ],
    },
    {
        "id": "script.credentials",
        "title": "Targets credential stores",
        "severity": "CRITICAL",
        "confidence": 0.85,
        "description": "References LSASS, SAM, Mimikatz or browser/keychain credential material.",
        "attack": ["T1003", "T1555"],
        "patterns": [
            r"mimikatz",
            r"sekurlsa",
            r"\blsass\b",
            r"\\SAM\b",
            r"Get-Process[^\n]{0,80}lsass",
            r"Login Data",
            r"keychain",
            r"CredentialManager",
        ],
    },
    {
        "id": "script.lolbin",
        "title": "Abuses a signed system binary",
        "severity": "MEDIUM",
        "confidence": 0.7,
        "description": "Uses a trusted Windows utility to proxy execution or download.",
        "attack": ["T1218"],
        "patterns": [
            r"\bmshta(?:\.exe)?\b",
            r"\brundll32(?:\.exe)?\b",
            r"\bregsvr32(?:\.exe)?\b",
            r"\bcertutil(?:\.exe)?\b",
            r"\bbitsadmin(?:\.exe)?\b",
            r"\bwmic(?:\.exe)?\s+process\b",
            r"\binstallutil(?:\.exe)?\b",
            r"\bmsbuild(?:\.exe)?\b",
            r"\bcmstp(?:\.exe)?\b",
        ],
    },
    {
        "id": "script.hidden",
        "title": "Hides its window or bypasses policy",
        "severity": "MEDIUM",
        "confidence": 0.75,
        "description": "Runs without a visible window or with execution policy disabled.",
        "attack": ["T1564.003"],
        "patterns": [
            r"(?:-w(?:indowstyle)?\s+hidden)",
            r"-nop(?:rofile)?",
            r"[Ee]xecution[Pp]olicy\s+(?:Bypass|Unrestricted)",
            r"(?:-e(?:ncodedcommand)?\s+[A-Za-z0-9+/=]{20,})",
            r"Hidden\s*=\s*\$?true",
        ],
    },
    {
        "id": "script.recon",
        "title": "Collects host information",
        "severity": "LOW",
        "confidence": 0.55,
        "description": "Runs discovery commands. Common in installers, but also in the first stage of an intrusion.",
        "attack": ["T1082", "T1033"],
        "patterns": [
            r"\bwhoami\b",
            r"\bipconfig\b",
            r"\bnet\s+user\b",
            r"\bsysteminfo\b",
            r"\btasklist\b",
            r"Get-ComputerInfo",
            r"\buname\s+-a\b",
            r"Get-LocalUser",
        ],
    },
    {
        "id": "script.reverse_shell",
        "title": "Implements a reverse shell",
        "severity": "CRITICAL",
        "confidence": 0.9,
        "description": "Connects a socket to a local shell, giving the remote end command execution.",
        "attack": ["T1059.004", "T1071"],
        "patterns": [
            r"nc(?:\.exe)?\s+-e\s+/bin/(?:ba)?sh",
            r"bash\s+-i\s+>&\s*/dev/tcp/",
            r"/dev/tcp/\d{1,3}(?:\.\d{1,3}){3}/\d+",
            r"socat[^\n]{0,80}exec:",
            r"dup2\([^)]{0,40},\s*[012]\)",
            r"pty\.spawn",
        ],
    },
    {
        "id": "script.remote_access",
        "title": "Deploys remote-access tooling",
        "severity": "MEDIUM",
        "confidence": 0.7,
        "description": "Installs or starts a remote-control agent.",
        "attack": ["T1219"],
        "patterns": [
            r"teamviewer",
            r"anydesk",
            r"\bngrok\b",
            r"\bfrpc\b",
            r"\bchisel\b",
            r"\bplink\b",
        ],
    },
    {
        "id": "script.resource_hijack",
        "title": "References cryptocurrency mining",
        "severity": "HIGH",
        "confidence": 0.85,
        "description": "Mentions a miner or mining pool protocol.",
        "attack": ["T1496"],
        "patterns": [r"xmrig", r"stratum\+(?:tcp|ssl)", r"minerd", r"coinhive", r"cryptonight"],
    },
    {
        "id": "script.worm",
        "title": "Can copy itself to removable or remote shares",
        "severity": "HIGH",
        "confidence": 0.75,
        "description": "References removable drives or network shares for self-propagation.",
        "attack": ["T1091", "T1021.002"],
        "patterns": [
            r"DriveType\s+-eq\s+2",
            r"autorun\.inf",
            r"Copy-Item[^\n]{0,120}(?:USB|Removable|\\\\)",
            r"net\s+use\s+\\\\",
            r"psexec",
        ],
    },
)

_COMPILED = tuple((rule, tuple(re.compile(pattern, re.IGNORECASE) for pattern in rule["patterns"])) for rule in RULES)
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_DECODED_MAGIC = (
    (b"MZ", "PE"),
    (b"PK\x03\x04", "ZIP"),
    (b"\x7fELF", "ELF"),
    (b"#!", "script"),
)


def _language_hint(language: str) -> str:
    return f" ({language})" if language else ""


def _lines(text: str) -> list[str]:
    return text.splitlines()


def _first_hits(lines: list[str], patterns: tuple[re.Pattern, ...], limit: int = 4) -> list[str]:
    out: list[str] = []
    for pattern in patterns:
        for line in lines:
            if not pattern.search(line):
                continue
            cleaned = re.sub(r"\s+", " ", line).strip()
            if cleaned and cleaned not in out:
                out.append(clip_text(cleaned, 300))
            break
        if len(out) >= limit:
            break
    return out


def _decode_base64(text: str) -> list[dict]:
    out: list[dict] = []
    seen: set[str] = set()
    for match in _BASE64_RE.finditer(text):
        token = match.group(0)
        if token in seen or len(token) > 512 * 1024:
            continue
        seen.add(token)
        try:
            blob = base64.b64decode(token + "=" * (-len(token) % 4), validate=False)
        except (ValueError, base64.binascii.Error):
            continue
        if len(blob) < 8:
            continue
        # PowerShell -EncodedCommand is UTF-16LE script text, not a binary.
        text_preview = ""
        for codec in ("utf-8", "utf-16le"):
            try:
                candidate = blob.decode(codec, "ignore")
            except Exception:  # noqa: BLE001
                continue
            if printable_ratio(candidate.encode("utf-8", "ignore")) > 0.9 and candidate.strip():
                text_preview = candidate
                break
        kind = ""
        for magic, label in _DECODED_MAGIC:
            if blob.startswith(magic):
                kind = label
                break
        out.append(
            {
                "encoding": "base64",
                "length": len(blob),
                "sha256": hashlib.sha256(blob).hexdigest(),
                "kind": kind,
                "preview": clip_text(text_preview, 600) if text_preview else "",
                "printable": printable_ratio(blob),
            }
        )
        if len(out) >= 8:
            break
    return out


def _decode_hex_escapes(text: str) -> list[dict]:
    out: list[dict] = []
    for match in _HEX_ESCAPE_RE.finditer(text):
        try:
            blob = bytes.fromhex(match.group(0).replace("\\x", ""))
        except ValueError:
            continue
        kind = next((label for magic, label in _DECODED_MAGIC if blob.startswith(magic)), "")
        out.append(
            {
                "encoding": "hex-escape",
                "length": len(blob),
                "sha256": hashlib.sha256(blob).hexdigest(),
                "kind": kind,
                "preview": clip_text(blob.decode("utf-8", "ignore"), 400),
                "printable": printable_ratio(blob),
            }
        )
        if len(out) >= 4:
            break
    return out


def _obfuscation(text: str, decoded: list[dict]) -> dict:
    lines = _lines(text)
    longest = max((len(line) for line in lines), default=0)
    stripped = re.sub(r"\s+", "", text)
    non_alnum = (
        sum(1 for char in stripped if not char.isalnum()) / len(stripped) if stripped else 0.0
    )
    score = 0
    signals: list[str] = []
    if longest > 2000:
        score += 15
        signals.append(f"longest line is {longest} characters")
    if longest > 10_000:
        score += 10
        signals.append("line exceeds 10 KB")
    if non_alnum > 0.45:
        score += 15
        signals.append(f"non-alphanumeric density {non_alnum:.0%}")
    backticks = text.count("`")
    if backticks >= 5:
        score += min(20, backticks)
        signals.append(f"{backticks} PowerShell escape backticks")
    if text.count("[char]") >= 3 or text.count("FromCharCode") >= 3:
        score += 18
        signals.append("character-code string construction")
    if text.count("-join") >= 3:
        score += 8
        signals.append("string concatenation via -join")
    if len(decoded) >= 2:
        score += 12
        signals.append(f"{len(decoded)} encoded blobs")
    if re.search(r"\$[A-Za-z_]\w{0,2}\s*=\s*['\"][A-Za-z0-9+/=]{20,}", text):
        score += 10
        signals.append("short variable assigned a long encoded literal")
    if text.count("$env:") >= 6:
        score += 5
        signals.append("heavy environment-variable indirection")
    return {"score": min(100, score), "signals": signals}


def analyze(data: bytes, findings: list[dict], language: str = "") -> dict:
    text = data.decode("utf-8", "replace")
    if text.count("\x00") > max(4, len(text) // 100):
        text = data.decode("utf-16le", "replace")
    lines = _lines(text)
    hits: list[dict] = []
    seen_hits: set[str] = set()

    def apply_rules(document: str, source: str) -> None:
        for rule, patterns in _COMPILED:
            evidence = _first_hits(_lines(document), patterns)
            if not evidence:
                continue
            if rule["id"] not in seen_hits:
                seen_hits.add(rule["id"])
                hits.append(
                    {
                        "id": rule["id"],
                        "title": rule["title"],
                        "severity": rule["severity"],
                        "description": rule["description"],
                        "evidence": evidence,
                        "attack": list(rule["attack"]),
                        "confidence": rule["confidence"],
                        "source": source,
                    }
                )
            add_finding(
                findings,
                fid=rule["id"],
                title=rule["title"],
                severity=rule["severity"],
                description=rule["description"],
                evidence=evidence,
                confidence=rule["confidence"],
                category="code",
                attack=rule["attack"],
            )

    apply_rules(text, "script")

    decoded = _decode_base64(text) + _decode_hex_escapes(text)
    decoded_text = "\n".join(row["preview"] for row in decoded if row.get("preview"))
    if decoded_text:
        # An encoded command is opaque to a text rule until it is decoded.
        # Re-running the same rules over the recovered text is what turns
        # "base64 blob" into "download cradle that resolves this URL".
        apply_rules(decoded_text, "decoded")

    hit_ids = {hit["id"] for hit in hits}
    if "script.download" in hit_ids and "script.execution" in hit_ids:
        add_finding(
            findings,
            fid="script.download_execute",
            title="Script is a download-and-execute cradle",
            severity="CRITICAL",
            description="The script retrieves remote content and executes dynamic code or a child process. This is the standard first-stage loader chain.",
            evidence=[
                f"{hit['id']}: {(hit.get('evidence') or [''])[0]}" for hit in hits if hit["id"] in ("script.download", "script.execution")
            ][:4],
            confidence=0.9,
            category="code",
            attack=["T1105", "T1059", "T1204.002"],
        )
    if "script.persistence" in hit_ids and "script.execution" in hit_ids:
        add_finding(
            findings,
            fid="script.persist_execute",
            title="Script installs persistence and runs code",
            severity="HIGH",
            description="The combination of a persistence mechanism and command execution is an installation routine.",
            evidence=[
                f"{hit['id']}: {(hit.get('evidence') or [''])[0]}" for hit in hits if hit["id"] in ("script.persistence", "script.execution")
            ][:4],
            confidence=0.8,
            category="code",
            attack=["T1053.005", "T1543.003", "T1059"],
        )

    executable = [row for row in decoded if row["kind"] in ("PE", "ELF", "ZIP")]
    if executable:
        add_finding(
            findings,
            fid="script.encoded_executable",
            title="Script decodes an executable payload",
            severity="CRITICAL",
            description="A base64/hex blob in the script decodes to a PE, ELF or archive, a common fileless delivery technique.",
            evidence=[f"{row['encoding']} {row['kind']} ({row['length']} bytes) sha256={row['sha256'][:16]}" for row in executable[:4]],
            confidence=0.9,
            category="code",
            attack=["T1027", "T1140", "T1105"],
        )

    obfuscation = _obfuscation(text, decoded)
    if obfuscation["score"] >= 55:
        add_finding(
            findings,
            fid="script.heavy_obfuscation",
            title="Script is heavily obfuscated",
            severity="HIGH",
            description="Layered encoding and string construction are used to hide the script's behaviour from review.",
            evidence=obfuscation["signals"][:5],
            confidence=0.8,
            category="code",
            attack=["T1027", "T1140"],
        )

    urls = find_urls(text + "\n" + decoded_text, limit=80)
    ips = list(
        dict.fromkeys(
            match.group(0)
            for match in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text + "\n" + decoded_text)
        )
    )[:40]

    return {
        "kind": "script",
        "language": language or "Unknown",
        "size": len(data),
        "lines": len(lines),
        "entropy": entropy(data),
        "hits": hits,
        "obfuscation": obfuscation,
        "decoded": [
            {k: v for k, v in row.items() if k != "preview"} | {"preview": row["preview"]}
            for row in decoded[:10]
        ],
        "urls": urls,
        "ips": ips,
        "warnings": [] if text else ["script decoded to an empty document"],
    }
