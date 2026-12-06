"""Behavioural baseline subtraction — turning a wall of OS noise into signal.

Every Windows detonation emits a large, predictable background: TrustedInstaller
servicing WinSxS, svchost touching its own registry keys, `wmiprvse` reading
runtime libraries. Any.run and VirusTotal show that wall to the analyst; this
module removes it.

A *baseline* is the multiset of event signatures a clean snapshot produces with
no sample running. Once stored, ``subtract()`` removes matching events from a
real run with **frequency tolerance** — it only ever removes as many occurrences
as the baseline held (plus a small margin), so a piece of malware that repeats a
normally-benign action still surfaces once it exceeds the background count.

Two ways a baseline is obtained:

  * **Learned** — ``build_baseline()`` over the events of a control detonation
    (no sample) or any run an analyst explicitly promotes.
  * **Seeded** — ``seed_noise()`` provides a conservative built-in profile of
    known Windows servicing processes, so subtraction has a sensible default
    before any control run exists.

Baselines are stored per execution *scope* (backend + base VM + image), keyed by
``scope_key()``, under ``<sandbox_workdir>/baselines/`` so a changed snapshot
naturally invalidates the old profile.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from ...config import settings

logger = logging.getLogger("smahg.sandbox.baseline")

SIGNATURE_VERSION = 1
_SEP = "\x1f"
_NAME = "baseline"

# Fields that carry run-specific values (pids, timestamps, GUIDs) and would
# otherwise make every occurrence a unique signature.
_GUID = re.compile(r"\{[0-9a-fA-F-]{8,}\}")
_HEX = re.compile(r"\b(?:0x)?[0-9a-fA-F]{8,}\b")
_DIGITS = re.compile(r"\d{4,}")
_WS = re.compile(r"\s+")

# Event types that are pure background volume for the processes below. Process
# creation is deliberately *not* included: lineage is always retained, even for
# noisy parents, so an analyst can still see what spawned what.
_NOISY_TYPES = frozenset(
    {
        "file_opened",
        "file_written",
        "file_deleted",
        "file_renamed",
        "dir_created",
        "registry_write",
    }
)

# Conservative, high-confidence Windows servicing/maintenance processes. These
# run constantly on a freshly-imaged snapshot regardless of any sample.
_NOISE_PROCESSES = frozenset(
    {
        "trustedinstaller.exe",
        "tiworker.exe",
        "dismhost.exe",
        "ngentask.exe",
        "usoclient.exe",
        "wuauclt.exe",
        "wermgr.exe",
        "mousocoreworker.exe",
        "backgroundtaskhost.exe",
        "smartscreen.exe",
        "taskhostw.exe",
        "spoolsv.exe",
    }
)

_lock = threading.Lock()


def _basename(path: str) -> str:
    value = (path or "").strip().strip('"')
    if not value:
        return ""
    return value.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _norm_target(target: str) -> str:
    """Lower-case a target and collapse run-specific tokens to placeholders."""
    value = (target or "").strip().strip('"')
    if not value:
        return ""
    value = _GUID.sub("<guid>", value)
    value = _HEX.sub("<hex>", value)
    value = _DIGITS.sub("<n>", value)
    value = _WS.sub(" ", value)
    return value.lower()


def signature(event: dict) -> str:
    """Stable identity of an event: type + process image + normalized target."""
    et = (event.get("event_type") or "other").strip().lower()
    proc = _basename(event.get("process") or "")
    target = _norm_target(event.get("target") or "")
    return _SEP.join((et, proc, target))


def is_background(event: dict, noise_processes: frozenset[str]) -> bool:
    """True when a known servicing process emits a high-volume event type."""
    if not noise_processes:
        return False
    proc = _basename(event.get("process") or "")
    et = (event.get("event_type") or "").strip().lower()
    return proc in noise_processes and et in _NOISY_TYPES


def seed_noise() -> dict:
    """A conservative built-in baseline used before any control run exists."""
    return {
        "version": SIGNATURE_VERSION,
        "scope": "",
        "source": "seed",
        "built_at": _now(),
        "counts": {},
        "processes": sorted(_NOISE_PROCESSES),
    }


def build_baseline(events: list[dict], *, scope: str = "", source: str = "learned") -> dict:
    """Count signatures across a control run so they can be subtracted later."""
    counts: Counter[str] = Counter()
    for ev in events:
        counts[signature(ev)] += 1
    return {
        "version": SIGNATURE_VERSION,
        "scope": scope,
        "source": source,
        "built_at": _now(),
        "event_count": len(events),
        "counts": dict(counts),
        "processes": [],
    }


def _tolerance(baseline: dict) -> float:
    raw = baseline.get("tolerance")
    if raw is None:
        return float(settings.sandbox_baseline_tolerance)
    try:
        return max(0.0, float(raw))
    except (TypeError, ValueError):
        return float(settings.sandbox_baseline_tolerance)


def subtract(events: list[dict], baseline: dict | None) -> tuple[list[dict], int]:
    """Remove baseline-matching events. Returns ``(kept_events, suppressed)``.

    Exact signatures are subtracted up to their baseline frequency multiplied by
    ``1 + tolerance``. Process-based background suppression removes high-volume
    file/registry noise from known servicing processes entirely.
    """
    if not events or not baseline:
        return list(events), 0
    counts = baseline.get("counts") or {}
    noise_processes = frozenset(
        (p or "").lower() for p in (baseline.get("processes") or [])
    )
    tolerance = _tolerance(baseline)
    seen: Counter[str] = Counter()
    kept: list[dict] = []
    suppressed = 0
    for ev in events:
        if is_background(ev, noise_processes):
            suppressed += 1
            continue
        sig = signature(ev)
        allowed = counts.get(sig, 0)
        if allowed:
            seen[sig] += 1
            if seen[sig] <= allowed * (1.0 + tolerance):
                suppressed += 1
                continue
        kept.append(ev)
    return kept, suppressed


def scope_key(backend: str, vm_name: str = "", base_image: str = "") -> str:
    """Identity of the execution environment a baseline belongs to."""
    raw = "|".join((backend or "", vm_name or "", str(base_image or ""))).lower()
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def path_for(key: str) -> Path:
    return settings.sandbox_workdir / "baselines" / f"{key}.json"


def load(key: str) -> dict | None:
    """Load a stored baseline, or ``None`` when absent/unreadable/stale."""
    if not key:
        return None
    path = path_for(key)
    try:
        if not path.exists():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        logger.warning("could not read baseline %s", path, exc_info=True)
        return None
    if not isinstance(data, dict) or data.get("version") != SIGNATURE_VERSION:
        return None
    return data


def save(key: str, baseline: dict) -> Path:
    """Persist a baseline atomically so a crashed write cannot corrupt it."""
    baseline = dict(baseline)
    baseline["version"] = SIGNATURE_VERSION
    baseline["scope"] = key
    baseline.setdefault("built_at", _now())
    path = path_for(key)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    with _lock:
        tmp.write_text(json.dumps(baseline, indent=2, default=str), encoding="utf-8")
        tmp.replace(path)
    return path


def for_run(run, backend: str) -> tuple[dict, str]:
    """Return ``(baseline, scope_key)`` for a run, falling back to the seed."""
    key = scope_key(backend, getattr(run, "vm_name", "") or "", settings.sandbox_vm_base_image)
    return (load(key) or seed_noise()), key


def describe(baseline: dict | None) -> dict:
    """Small, UI-friendly summary of a baseline (or its absence)."""
    if not baseline:
        return {"active": False, "source": "none"}
    counts = baseline.get("counts") or {}
    return {
        "active": True,
        "source": baseline.get("source", "unknown"),
        "scope": baseline.get("scope", ""),
        "signatures": len(counts),
        "known_events": int(sum(counts.values())),
        "processes": len(baseline.get("processes") or []),
        "built_at": baseline.get("built_at", ""),
    }


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
