"""Disk persistence for autopsy reports.

Reports live beside the platform's other data, one JSON document per SHA-256,
plus a bounded recency index for the laboratory landing page. The raw sample is
deliberately *not* stored here: the submission already lives in sample storage
and duplicating bytes on every scan would double the evidence footprint for no
analytical benefit.

Every write is atomic (temp file + ``os.replace``) so a process interrupted mid
report cannot leave a half-written JSON that the next request parses as fact.
The index is rebuilt under a lock and never trusted as the source of truth: if
it is missing or stale, :func:`load` still reads the report file directly.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from pathlib import Path

from ...config import settings

MAX_RECENT = 100
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_LOCK = threading.Lock()


def _root() -> Path:
    return settings.data_dir / "autopsy"


def _reports_dir() -> Path:
    path = _root() / "reports"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _index_path() -> Path:
    return _root() / "recent.json"


def _atomic_write(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(
        "wb", dir=path.parent, prefix=f".{path.name}.", suffix=".tmp", delete=False
    )
    try:
        with handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(handle.name, path)
    except Exception:
        try:
            os.unlink(handle.name)
        except OSError:
            pass
        raise


def _valid_sha(value: str) -> str:
    digest = (value or "").strip().lower()
    if not _SHA_RE.match(digest):
        raise ValueError("report id must be a 64-character SHA-256")
    return digest


def _summary(report: dict) -> dict:
    sample = report.get("sample") or {}
    consensus = report.get("consensus") or {}
    return {
        "report_id": report.get("report_id") or sample.get("sha256") or "",
        "generated_at": report.get("generated_at") or "",
        "filename": sample.get("filename") or "sample.bin",
        "size": sample.get("size") or 0,
        "sha256": sample.get("sha256") or "",
        "format": (report.get("format") or {}).get("format") or "unknown",
        "format_label": (report.get("format") or {}).get("label") or "Unknown",
        "verdict": report.get("verdict") or "INCONCLUSIVE",
        "score": report.get("score") or 0,
        "confidence": consensus.get("confidence") or 0.0,
        "risk_level": (report.get("risk") or {}).get("level") or "Informational",
        "findings": len(report.get("findings") or []),
        "duration_ms": report.get("duration_ms") or 0,
    }


def save(report: dict) -> dict:
    """Persist *report* and return its recency summary."""
    digest = _valid_sha(str(report.get("report_id") or (report.get("sample") or {}).get("sha256") or ""))
    payload = json.dumps(report, ensure_ascii=False, indent=1, default=str).encode("utf-8")
    path = _reports_dir() / f"{digest}.json"
    _atomic_write(path, payload)
    summary = _summary(report)
    with _LOCK:
        rows = _read_index()
        rows = [row for row in rows if row.get("report_id") != digest]
        rows.insert(0, summary)
        _atomic_write(
            _index_path(),
            json.dumps(rows[:MAX_RECENT], ensure_ascii=False, indent=1).encode("utf-8"),
        )
    return summary


def _read_index() -> list[dict]:
    try:
        with _index_path().open(encoding="utf-8") as handle:
            rows = json.load(handle)
    except (OSError, ValueError):
        return []
    return [row for row in rows if isinstance(row, dict)]


def load(report_id: str) -> dict | None:
    """Read one report, or ``None`` when it does not exist."""
    digest = _valid_sha(report_id)
    try:
        with (_reports_dir() / f"{digest}.json").open(encoding="utf-8") as handle:
            report = json.load(handle)
    except (OSError, ValueError):
        return None
    return report if isinstance(report, dict) else None


def recent(limit: int = 20) -> list[dict]:
    """Most recent reports, newest first. Missing files are skipped."""
    limit = max(1, min(int(limit or 20), MAX_RECENT))
    with _LOCK:
        rows = _read_index()
    out: list[dict] = []
    reports_dir = _reports_dir()
    for row in rows:
        digest = str(row.get("report_id") or "")
        if not _SHA_RE.match(digest):
            continue
        if not (reports_dir / f"{digest}.json").exists():
            continue
        out.append(row)
        if len(out) >= limit:
            break
    return out
