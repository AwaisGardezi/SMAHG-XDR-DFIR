"""FLOSS string deobfuscation — recover hidden strings from packed malware.

FLOSS (https://github.com/mandiant/flare-floss) finds strings that malware
deliberately hides: stackstrings, tightstrings, and decoded strings. These are
often C2 URLs, mutex names, registry paths and API keys that static string
extraction misses entirely.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

from ..config import settings
from .tool_run import ToolTimeout, run_tool

logger = logging.getLogger("smahg.floss")

_FLOSS_EXE = Path(settings.storage_dir).parent / "tools" / "floss.exe"
def _timeout_seconds() -> float:
    """Operator-tunable budget; see ``settings.floss_timeout_seconds``."""
    try:
        return max(1.0, float(settings.floss_timeout_seconds))
    except (AttributeError, TypeError, ValueError):
        return 90.0


def _find_floss() -> Path | None:
    module_dir = Path(__file__).resolve().parent
    workspace = module_dir.parents[2]
    candidates = [
        _FLOSS_EXE,
        workspace / "tools" / "floss.exe",
        Path("tools") / "floss.exe",
    ]
    for p in candidates:
        if p.exists():
            return p
    import shutil

    found = shutil.which("floss")
    return Path(found) if found else None


def analyze(path: str | Path) -> dict:
    """Run FLOSS on ``path`` and return deobfuscated strings grouped by type.

    Returns a dict with ``available``, ``strings`` (flat list), and
    ``by_type`` (decoded/stack/tight/static). Unsupported formats return a
    reason instead of crashing.
    """
    floss = _find_floss()
    if floss is None:
        return {"available": False, "reason": "floss binary not found"}

    # `run_tool` (not `subprocess.run`) because FLOSS is a packaged launcher that
    # spawns children: with pipes, a killed wrapper kept the write end open and
    # the "120 s timeout" blocked for as long as the grandchild lived. See
    # services/tool_run.py.
    budget = _timeout_seconds()
    try:
        proc = run_tool([str(floss), "-j", "-q", str(path)], timeout=budget)
    except ToolTimeout:
        return {
            "available": True,
            "reason": f"floss exceeded {budget:.0f}s and was killed",
        }
    except Exception as exc:
        logger.warning("floss execution failed: %s", exc)
        return {"available": True, "reason": f"execution error: {exc}"}

    # FLOSS may print warnings before the JSON; find the first '{'.
    stdout = proc.stdout
    json_start = stdout.find("{")
    if json_start == -1:
        logger.debug("floss produced no JSON: rc=%d stdout=%r", proc.returncode, stdout[:300])
        return {"available": True, "reason": "no JSON in output"}

    try:
        raw = json.loads(stdout[json_start:])
    except json.JSONDecodeError as exc:
        logger.warning("floss produced invalid JSON: %s", exc)
        return {"available": True, "reason": "invalid JSON output"}

    strings: list[dict] = []
    by_type: dict[str, list[str]] = {
        "decoded": [],
        "stack": [],
        "tight": [],
        "static": [],
    }

    for entry in raw.get("decoded_strings", []):
        s = entry.get("string", "")
        if s:
            strings.append({"type": "decoded", "value": s, "address": entry.get("address")})
            by_type["decoded"].append(s)

    for entry in raw.get("stack_strings", []):
        s = entry.get("string", "")
        if s:
            strings.append({"type": "stack", "value": s, "function": entry.get("function")})
            by_type["stack"].append(s)

    for entry in raw.get("tight_strings", []):
        s = entry.get("string", "")
        if s:
            strings.append({"type": "tight", "value": s, "function": entry.get("function")})
            by_type["tight"].append(s)

    for entry in raw.get("static_strings", []):
        s = entry.get("string", "")
        if s:
            strings.append({"type": "static", "value": s, "offset": entry.get("offset")})
            by_type["static"].append(s)

    # Deduplicate while preserving order.
    seen: set[str] = set()
    uniq: list[dict] = []
    for s in strings:
        key = (s["type"], s["value"])
        if key not in seen:
            seen.add(key)
            uniq.append(s)

    return {
        "available": True,
        "strings": uniq,
        "by_type": by_type,
        "counts": {k: len(v) for k, v in by_type.items()},
        "total": len(uniq),
    }
