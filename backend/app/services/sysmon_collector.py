"""Sysmon guest telemetry — the highest-signal Windows event source.

Installs Sysmon (if absent) and ingests its Operational log (EVTX) after a
sandbox run. Sysmon event IDs map almost 1:1 to ATT&CK:
  1  ProcessCreate          → process_created
  3  NetworkConnect         → network_connect
  8  CreateRemoteThread     → process_injection
  11 FileCreate             → file_written
  12/13 RegistryEvent        → registry_write
  22 DNSQuery               → network_dns

This module converts Sysmon's structured XML events into the platform's
normalised dict shape so they feed the same detection and scoring pipeline.
"""
from __future__ import annotations

import logging
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from ..config import settings

logger = logging.getLogger("smahg.sysmon")

# Host-side paths to the Sysmon installer and config.
_SYSMON_DIR = Path(__file__).resolve().parents[3] / "tools"
_SYSMON_EXE = _SYSMON_DIR / "Sysmon64.exe"
_SYSMON_CONFIG = _SYSMON_DIR / "sysmonconfig.xml"

# Guest-side paths.
_GUEST_SYSMON_DIR = r"C:\smahg\sysmon"
_GUEST_SYSMON_EXE = rf"{_GUEST_SYSMON_DIR}\Sysmon64.exe"
_GUEST_SYSMON_CONFIG = rf"{_GUEST_SYSMON_DIR}\sysmonconfig.xml"
_GUEST_EVTX = r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-Sysmon%4Operational.evtx"


def is_available() -> bool:
    """True when the Sysmon installer and config are present on the host."""
    return _SYSMON_EXE.exists() and _SYSMON_CONFIG.exists()


def install_command() -> str:
    """Return a PowerShell command that installs Sysmon on the guest.

    Idempotent: checks service existence first.  The caller must push
    ``Sysmon64.exe`` and ``sysmonconfig.xml`` to the guest via ``_push_file``
    before calling this — the base64-inline approach no longer works because
    the installer is >3 MB and the encoded script exceeds cmd.exe's 8 191-char
    limit.
    """
    if not is_available():
        return ""
    return (
        f"$svc=Get-Service Sysmon64 -ErrorAction SilentlyContinue;"
        f"if($svc){{'sysmon already installed';exit 0}};"
        f"& '{_GUEST_SYSMON_EXE}' -accepteula -i '{_GUEST_SYSMON_CONFIG}';"
        f"if($LASTEXITCODE -ne 0){{throw \"sysmon install exit $LASTEXITCODE\"}}"
    )


def collect_command() -> str:
    """Return a PowerShell command that copies the EVTX to a known guest path."""
    return (
        f"$src='{_GUEST_EVTX}';"
        f"$dst='C:\\smahg\\sysmon.evtx';"
        f"if(Test-Path $src){{Copy-Item $src $dst -Force}}else{{'no sysmon evtx'}}"
    )


def parse_evtx(evtx_path: str | Path) -> list[dict]:
    """Parse a Sysmon Operational EVTX and return normalised events.

    Falls back to an empty list when python-evtx is unavailable or the file is
    unreadable.
    """
    evtx_path = Path(evtx_path)
    if not evtx_path.exists():
        return []
    try:
        import Evtx.Evtx as evtx
    except Exception:
        logger.warning("python-evtx not available — skipping Sysmon parsing")
        return []

    events: list[dict] = []
    try:
        with evtx.Evtx(str(evtx_path)) as log:
            for record in log.records():
                try:
                    xml_str = record.xml()
                    ev = _parse_sysmon_event(xml_str)
                    if ev:
                        events.append(ev)
                except Exception:
                    continue
    except Exception as exc:
        logger.warning("failed to parse Sysmon EVTX %s: %s", evtx_path, exc)
    return events


def _parse_sysmon_event(xml_str: str) -> dict | None:
    """Convert one Sysmon XML event into the platform's normalised dict."""
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return None

    # Sysmon events use the EventData/Data schema.
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    event_data = root.find(".//e:EventData", ns)
    if event_data is None:
        return None

    data: dict[str, str] = {}
    for d in event_data.findall("e:Data", ns):
        name = d.get("Name", "")
        if name:
            data[name] = (d.text or "").strip()

    event_id = data.get("EventType") or data.get("RuleName", "")
    # EventType is more reliable than RuleName for classification.
    et = event_id.lower()

    # Map Sysmon event types to platform event types.
    event_type = "other"
    process = data.get("Image", "")
    target = ""
    detail: dict = {}
    severity = "INFO"

    if "processcreate" in et:
        event_type = "process_created"
        process = data.get("Image", "")
        target = data.get("CommandLine", "")
        detail = {
            "parent_image": data.get("ParentImage", ""),
            "parent_command_line": data.get("ParentCommandLine", ""),
            "user": data.get("User", ""),
            "md5": data.get("MD5", ""),
            "sha256": data.get("SHA256", ""),
            "integrity_level": data.get("IntegrityLevel", ""),
        }
    elif "networkconnect" in et:
        event_type = "network_connect"
        process = data.get("Image", "")
        target = f"{data.get('DestinationIp', '')}:{data.get('DestinationPort', '')}"
        detail = {
            "protocol": data.get("Protocol", ""),
            "source_ip": data.get("SourceIp", ""),
            "source_port": data.get("SourcePort", ""),
            "destination_hostname": data.get("DestinationHostname", ""),
        }
    elif "createremotethread" in et:
        event_type = "process_injection"
        process = data.get("SourceImage", "")
        target = data.get("TargetImage", "")
        detail = {
            "start_function": data.get("StartFunction", ""),
            "start_module": data.get("StartModule", ""),
        }
        severity = "HIGH"
    elif "filecreate" in et:
        event_type = "file_written"
        process = data.get("Image", "")
        target = data.get("TargetFilename", "")
        detail = {"creation_utc": data.get("CreationUtcTime", "")}
    elif "registry" in et:
        event_type = "registry_write"
        process = data.get("Image", "")
        target = data.get("TargetObject", "")
        detail = {"details": data.get("Details", "")}
    elif "dnsquery" in et:
        event_type = "network_dns"
        process = data.get("Image", "")
        target = data.get("QueryName", "")
        detail = {
            "query_results": data.get("QueryResults", ""),
            "query_status": data.get("QueryStatus", ""),
        }
    elif "image" in et and "load" in et:
        event_type = "dll_loaded"
        process = data.get("Image", "")
        target = data.get("ImageLoaded", "")
        detail = {
            "hashes": data.get("Hashes", ""),
            "signed": data.get("Signed", ""),
            "signature": data.get("Signature", ""),
        }
    else:
        # Catch-all: keep the raw data so nothing is lost.
        detail = dict(data)

    return {
        "event_type": event_type,
        "source": "sysmon",
        "process": process,
        "pid": _int_or_none(data.get("ProcessId")),
        "parent_pid": _int_or_none(data.get("ParentProcessId")),
        "command_line": data.get("CommandLine", ""),
        "target": target,
        "severity": severity,
        "confidence": 0.95,
        "detail": detail,
        "timestamp": data.get("UtcTime", ""),
        "sysmon_event_type": event_id,
    }


def _int_or_none(value: str | None) -> int | None:
    if not value:
        return None
    try:
        return int(value)
    except ValueError:
        return None


import base64  # noqa: E402 – imported late because the module-level code above does not need it
