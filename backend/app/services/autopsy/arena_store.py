"""Disk persistence for AEGIS stress reports.

One JSON document per deterministic run id (SHA-256 of sample digest + seed +
engine version), plus a bounded recency index for the arena landing view. Same
atomic-write discipline as the autopsy store: a crash mid-write cannot leave a
half-parsed report that the next request treats as fact, and the index is never
the source of truth.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from pathlib import Path

from ...config import settings

MAX_RECENT = 60
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_LOCK = threading.Lock()


def _root() -> Path:
    return settings.data_dir / "arena"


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


def valid_id(value: str) -> str:
    digest = (value or "").strip().lower()
    if not _SHA_RE.match(digest):
        raise ValueError("run id must be a 64-character SHA-256")
    return digest


def _summary(report: dict) -> dict:
    sample = report.get("sample") or {}
    return {
        "run_id": report.get("run_id") or "",
        "generated_at": report.get("generated_at") or "",
        "filename": sample.get("filename") or "sample.bin",
        "sha256": sample.get("sha256") or "",
        "format": (report.get("format") or {}).get("format") or "unknown",
        "baseline_verdict": (report.get("baseline") or {}).get("verdict") or "INCONCLUSIVE",
        "baseline_score": (report.get("baseline") or {}).get("score") or 0,
        "robustness": report.get("robustness") or 0,
        "grade": report.get("grade") or "",
        "mutants": (report.get("coverage") or {}).get("executed") or 0,
        "evaded": (report.get("summary") or {}).get("evaded") or 0,
        "duration_ms": report.get("duration_ms") or 0,
    }


def save(report: dict) -> dict:
    run_id = valid_id(str(report.get("run_id") or ""))
    payload = json.dumps(report, ensure_ascii=False, indent=1, default=str).encode("utf-8")
    path = _reports_dir() / f"{run_id}.json"
    _atomic_write(path, payload)
    summary = _summary(report)
    with _LOCK:
        rows = _read_index()
        rows = [row for row in rows if row.get("run_id") != run_id]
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


def load(run_id: str) -> dict | None:
    digest = valid_id(run_id)
    try:
        with (_reports_dir() / f"{digest}.json").open(encoding="utf-8") as handle:
            report = json.load(handle)
    except (OSError, ValueError):
        return None
    return report if isinstance(report, dict) else None


def recent(limit: int = 20) -> list[dict]:
    limit = max(1, min(int(limit or 20), MAX_RECENT))
    with _LOCK:
        rows = _read_index()
    out: list[dict] = []
    reports_dir = _reports_dir()
    for row in rows:
        run_id = str(row.get("run_id") or "")
        if not _SHA_RE.match(run_id):
            continue
        if not (reports_dir / f"{run_id}.json").exists():
            continue
        out.append(row)
        if len(out) >= limit:
            break
    return out
