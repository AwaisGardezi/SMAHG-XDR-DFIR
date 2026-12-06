"""Memory forensics with Volatility 3 — the deepest analysis layer.

Analyses a raw memory dump (from ``debugvm dumpvmcore`` or an in-guest tool)
and extracts processes, network connections, injected code, command lines, and
loaded DLLs. ``malfind`` in particular finds **injected code and unbacked
executable pages** — process hollowing, reflective DLL injection, and shellcode
that behavioural telemetry can only hint at.
"""
from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path

logger = logging.getLogger("smahg.memory")

# Volatility 3 is a pip package; the ``vol`` CLI may not be on PATH.
_VOL_CMDS = ["vol", "vol.py", "python -m volatility3"]


def _find_vol() -> list[str] | None:
    """Return a command list that runs Volatility 3, or None."""
    import shutil

    for cmd in _VOL_CMDS:
        if " " in cmd:
            parts = cmd.split()
            if shutil.which(parts[0]):
                return parts
        else:
            found = shutil.which(cmd)
            if found:
                return [found]
    return None


def _vol_json(plugin: str, dump_path: str | Path, vol_cmd: list[str]) -> list[dict]:
    """Run a Volatility plugin with JSON output and parse the result."""
    try:
        proc = subprocess.run(
            [*vol_cmd, "-f", str(dump_path), "-r", "json", plugin],
            capture_output=True,
            text=True,
            timeout=300,
        )
    except subprocess.TimeoutExpired:
        logger.warning("volatility %s timed out", plugin)
        return []
    except Exception as exc:
        logger.warning("volatility %s failed: %s", plugin, exc)
        return []

    if proc.returncode != 0:
        logger.debug("volatility %s stderr: %s", plugin, proc.stderr[:400])
        return []

    out = []
    for line in proc.stdout.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return out


def analyze(dump_path: str | Path) -> dict:
    """Run the Volatility 3 plugin suite over a memory dump.

    Returns a dict with ``available``, ``processes``, ``network``,
    ``malfind``, ``cmdline``, ``dlls``, ``services``, and a
    ``suspicious`` summary flag.
    """
    dump_path = Path(dump_path)
    if not dump_path.exists():
        return {"available": False, "reason": "dump not found"}

    vol_cmd = _find_vol()
    if vol_cmd is None:
        return {"available": False, "reason": "volatility3 not found"}

    # Run plugins in order of signal value.
    processes = _vol_json("windows.pslist.PsList", dump_path, vol_cmd)
    network = _vol_json("windows.netscan.NetScan", dump_path, vol_cmd)
    malfind = _vol_json("windows.malfind.Malfind", dump_path, vol_cmd)
    cmdline = _vol_json("windows.cmdline.CmdLine", dump_path, vol_cmd)
    dlls = _vol_json("windows.dlllist.DllList", dump_path, vol_cmd)
    services = _vol_json("windows.svcscan.SvcScan", dump_path, vol_cmd)

    # Build a suspicious summary.
    suspicious = False
    reasons: list[str] = []

    if malfind:
        suspicious = True
        reasons.append(f"malfind: {len(malfind)} injected/unbacked page(s)")

    # Network connections to non-standard ports from suspicious processes.
    for conn in network:
        pid = conn.get("PID")
        if pid and any(p.get("PID") == pid for p in processes if p.get("Name", "").lower() not in {
            "svchost.exe", "lsass.exe", "services.exe", "smss.exe", "csrss.exe",
            "wininit.exe", "winlogon.exe", "explorer.exe"
        }):
            if conn.get("ForeignPort", 0) not in (80, 443, 53):
                suspicious = True
                reasons.append(
                    f"network: {conn.get('Owner', '?')} -> "
                    f"{conn.get('ForeignAddr', '?')}:{conn.get('ForeignPort', '?')}"
                )
                break

    # Services with odd names or paths.
    for svc in services:
        path = (svc.get("Binary", "") or "").lower()
        if path and not path.startswith((r"c:\\windows\\", r"c:\\program files")):
            suspicious = True
            reasons.append(f"service: {svc.get('ServiceName', '?')} from {path}")
            break

    return {
        "available": True,
        "processes": processes,
        "network": network,
        "malfind": malfind,
        "cmdline": cmdline,
        "dlls": dlls,
        "services": services,
        "suspicious": suspicious,
        "suspicious_reasons": reasons,
        "counts": {
            "processes": len(processes),
            "network": len(network),
            "malfind": len(malfind),
            "cmdline": len(cmdline),
            "dlls": len(dlls),
            "services": len(services),
        },
    }
