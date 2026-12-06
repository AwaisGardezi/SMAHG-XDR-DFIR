"""Artifact retention for sandbox runs — keeps the host disk healthy.

Every detonation can leave multi-gigabyte forensic artifacts on the host
(guest ``memory.dmp`` captures are the size of guest RAM, pcaps grow with
network chatter). They are analyzed once, right after the run finishes
(``analyzer.py`` → ``memory_analysis`` / ``pcap_analysis``) — the parsed
results live in the database, and nothing in the API ever serves the raw
files. Without a retention policy these accumulate until the host disk fills
and detonations start failing mid-run.

Policy (per artifact kind):

  * keep the artifacts of the most recent ``N`` runs (default 2) so analysts
    can re-analyze / manually inspect the freshest evidence;
  * prune everything older than that;
  * never touch a run that is still RUNNING/QUEUED.

Runs on backend startup and after each detonation completes; failures are
logged and never raised (retention must not break a detonation or startup).
"""
from __future__ import annotations

import logging
from pathlib import Path

from ...config import settings
from ...database import SessionLocal
from ...models import SandboxRun

logger = logging.getLogger("smahg.sandbox.retention")

# Large forensic artifacts eligible for pruning. Screenshots, videos and the
# agent's evidence.json stay — they are small and they ARE the report.
PRUNABLE = ("memory.dmp", "capture.pcap")


def _run_dir(run_id: str) -> Path:
    return settings.sandbox_workdir / "runs" / run_id


def prune_run_artifacts(run_id: str) -> int:
    """Delete prunable artifacts from one run directory. Returns bytes freed."""
    freed = 0
    rdir = _run_dir(run_id)
    if not rdir.is_dir():
        return 0
    for name in PRUNABLE:
        p = rdir / name
        try:
            if p.is_file():
                size = p.stat().st_size
                p.unlink()
                freed += size
        except OSError:
            logger.warning("retention: could not prune %s", p, exc_info=True)
    return freed


def enforce_retention() -> int:
    """Apply the retention policy across all runs. Returns bytes freed."""
    keep = max(0, settings.sandbox_artifact_retention_runs)
    db = SessionLocal()
    try:
        # Newest finished runs keep their artifacts; running/queued runs are
        # always untouched.
        finished = (
            db.query(SandboxRun)
            .filter(SandboxRun.status.in_(("COMPLETED", "FAILED")))
            .order_by(SandboxRun.created_at.desc())
            .all()
        )
    finally:
        db.close()

    freed_total = 0
    for index, run in enumerate(finished):
        if index < keep:
            continue
        freed_total += prune_run_artifacts(run.run_id)
    if freed_total:
        logger.info(
            "retention: pruned artifacts older than the newest %d run(s), "
            "freed %.2f GiB",
            keep,
            freed_total / (1024 ** 3),
        )
    return freed_total


def prune_after_run(run_id: str) -> None:
    """Post-detonation hook: prune this run if it is outside the keep window."""
    try:
        enforce_retention()
    except Exception:  # noqa: BLE001 - never let retention break a run
        logger.warning("retention: post-run prune failed for %s", run_id, exc_info=True)
