"""CAPA capability detection — static analysis that names what a sample can do.

CAPA (https://github.com/mandiant/capa) evaluates a rule corpus over a binary
and produces a list of capabilities like "encrypt data using AES" or "persist
via Run key", each mapped to ATT&CK and MBC. This module wraps the standalone
executable and normalises its JSON output into the platform's event model.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

from ..config import settings
from .tool_run import ToolTimeout, run_tool

logger = logging.getLogger("smahg.capa")

# Path to the standalone capa binary. The setup script downloads it to
# tools/capa.exe at the repo root; for production it can be overridden via env.
_CAPA_EXE = Path(settings.storage_dir).parent / "tools" / "capa.exe"

def _timeout_seconds() -> float:
    """Operator-tunable budget; see ``settings.capa_timeout_seconds``."""
    try:
        return max(1.0, float(settings.capa_timeout_seconds))
    except (AttributeError, TypeError, ValueError):
        return 90.0


def _find_capa() -> Path | None:
    # The workspace root is where the backend/ and tools/ directories live.
    # We discover it from this module's location rather than from settings,
    # because test environments override settings.storage_dir to a temp path.
    module_dir = Path(__file__).resolve().parent
    workspace = module_dir.parents[2]  # backend/app/services -> backend/app -> backend -> workspace
    candidates = [
        _CAPA_EXE,
        workspace / "tools" / "capa.exe",
        Path("tools") / "capa.exe",
    ]
    for p in candidates:
        if p.exists():
            return p
    # Fallback: try PATH
    import shutil

    found = shutil.which("capa")
    return Path(found) if found else None


def analyze(path: str | Path) -> dict:
    """Run CAPA on ``path`` and return normalised results.

    Returns a dict with ``capabilities`` (list), ``attck`` (list),
    ``mbc`` (list), and ``attack`` (dict by tactic). If CAPA is unavailable
    or the file is unsupported, returns an empty-result dict with a reason.
    """
    capa = _find_capa()
    if capa is None:
        return {"available": False, "reason": "capa binary not found"}

    # `run_tool` rather than `subprocess.run`: CAPA is a packaged launcher and
    # its children inherit stdout, so a pipe-based timeout can block forever
    # after the wrapper is killed. See services/tool_run.py.
    budget = _timeout_seconds()
    try:
        proc = run_tool([str(capa), "-j", str(path)], timeout=budget)
    except ToolTimeout:
        return {
            "available": True,
            "reason": f"capa exceeded {budget:.0f}s and was killed",
        }
    except Exception as exc:
        logger.warning("capa execution failed: %s", exc)
        return {"available": True, "reason": f"execution error: {exc}"}

    if proc.returncode != 0:
        # CAPA exits non-zero for unsupported formats; don't treat as a crash.
        err = proc.stderr.strip() or proc.stdout.strip()
        logger.debug("capa exited %d: %s", proc.returncode, err[:300])
        return {"available": True, "reason": err[:300]}

    try:
        raw = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        logger.warning("capa produced invalid JSON: %s", exc)
        return {"available": True, "reason": "invalid JSON output"}

    capabilities: list[dict] = []
    attck_refs: list[dict] = []
    mbc_refs: list[dict] = []
    attack_by_tactic: dict[str, list[dict]] = {}

    for rule_id, rule in (raw.get("rules") or {}).items():
        meta = rule.get("meta", {})
        name = meta.get("name", rule_id)
        ns = meta.get("namespace", "")
        cap = {
            "rule_id": rule_id,
            "name": name,
            "namespace": ns,
            "description": meta.get("description", ""),
            "severity": _infer_severity(ns),
            "confidence": 0.85,
        }
        capabilities.append(cap)

        for ref in meta.get("att&ck", []):
            parsed = _parse_attck(ref)
            if parsed:
                attck_refs.append({**parsed, "rule": name})
                attack_by_tactic.setdefault(parsed["tactic"], []).append(
                    {**parsed, "rule": name}
                )

        for ref in meta.get("mbc", []):
            parsed = _parse_mbc(ref)
            if parsed:
                mbc_refs.append({**parsed, "rule": name})

    return {
        "available": True,
        "format": raw.get("meta", {}).get("sample", {}).get("format", "unknown"),
        "arch": raw.get("meta", {}).get("sample", {}).get("arch", "unknown"),
        "os": raw.get("meta", {}).get("sample", {}).get("os", "unknown"),
        "capabilities": capabilities,
        "attck": attck_refs,
        "mbc": mbc_refs,
        "attack": attack_by_tactic,
        "capability_count": len(capabilities),
    }


def _infer_severity(namespace: str) -> str:
    """Map CAPA namespace to a platform severity."""
    ns = namespace.lower()
    if "persistence" in ns or "credential" in ns or "injection" in ns:
        return "HIGH"
    if "collection" in ns or "discovery" in ns or "defense evasion" in ns:
        return "MEDIUM"
    if "communication" in ns or "host-interaction" in ns:
        return "LOW"
    return "INFO"


def _parse_attck(text: str | dict) -> dict | None:
    """Parse a CAPA ATT&CK reference.

    CAPA changed the shape of ``meta["att&ck"]`` between rule sets. Older rule
    files carry a rendered string — ``Persistence::Registry Run Keys
    [T1547.001]`` — while the current format emits a structured object
    (``{"id": "T1547.001", "tactic": ..., "technique": ...}``). The parser only
    handled the string form, so on any modern rule set ``re.search`` was handed a
    dict and raised ``TypeError: expected string or bytes-like object, got
    'dict'``. That aborted the whole wrapper, and the report showed
    ``capa_reason: "capa wrapper failed"`` — a silent loss of every capability
    finding on every sample. Both shapes are accepted here.
    """
    import re

    if isinstance(text, dict):
        tid = str(text.get("id") or "")
        tactic = str(text.get("tactic") or "")
        technique = str(text.get("technique") or "")
        sub = str(text.get("subtechnique") or "")
        if sub:
            technique = f"{technique}::{sub}" if technique else sub
        if not tid:
            for part in text.get("parts") or []:
                candidate = str(part)
                if re.fullmatch(r"[TMS]\d{4}(?:\.\d{3})?", candidate):
                    tid = candidate
                    break
        if tid or tactic:
            return {"technique_id": tid, "tactic": tactic, "technique": technique}
        return None

    if not isinstance(text, str):
        return None

    m = re.search(r"\[([TMS]\d{4}(?:\.\d{3})?)\]", text)
    tid = m.group(1) if m else ""
    # The rendered form carries the id inside the technique text; strip it so
    # the stored name matches what the object form produces.
    cleaned = re.sub(r"\s*\[[^\]]*\]\s*$", "", text)
    parts = cleaned.split("::")
    tactic = parts[0].strip() if parts else ""
    technique = parts[1].strip() if len(parts) > 1 else ""
    if tid or tactic:
        return {"technique_id": tid, "tactic": tactic, "technique": technique}
    return None


def _parse_mbc(text: str | dict) -> dict | None:
    """Parse a CAPA MBC reference, in either the string or object shape."""
    import re

    if isinstance(text, dict):
        oid = str(text.get("id") or "")
        objective = str(text.get("objective") or "")
        behavior = str(text.get("behavior") or "")
        if not oid:
            for part in text.get("parts") or []:
                candidate = str(part)
                if re.fullmatch(r"[A-Z]\d{4,}", candidate):
                    oid = candidate
                    break
        if oid or objective:
            return {"objective": objective, "behavior": behavior, "id": oid}
        return None

    if not isinstance(text, str):
        return None

    m = re.search(r"\[(\w\d{4,})\]", text)
    oid = m.group(1) if m else ""
    cleaned = re.sub(r"\s*\[[^\]]*\]\s*$", "", text)
    parts = cleaned.split("::")
    obj = parts[0].strip() if parts else ""
    beh = parts[1].strip() if len(parts) > 1 else ""
    if oid or obj:
        return {"objective": obj, "behavior": beh, "id": oid}
    return None
