"""Audit log retention and pruning.

Periodically removes audit logs older than the configured retention period
to prevent unbounded table growth.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from ..config import settings

logger = logging.getLogger("smahg.audit_pruning")


def prune_audit_logs(db: Session, retention_days: int | None = None) -> int:
    """Delete audit logs older than retention_days. Returns count deleted."""
    from ..models import AuditLog

    days = retention_days or settings.audit_log_retention_days
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    deleted = db.query(AuditLog).filter(AuditLog.created_at < cutoff).delete()
    if deleted:
        db.commit()
        logger.info("Audit pruning: removed %d logs older than %d days", deleted, days)
    return deleted


def run_pruning_job() -> None:
    """Standalone pruning job, suitable for Celery task or scheduler."""
    from ..database import SessionLocal

    db = SessionLocal()
    try:
        prune_audit_logs(db)
    finally:
        db.close()
