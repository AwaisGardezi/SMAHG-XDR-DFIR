"""Usage metering and quota enforcement.

Tracks resource consumption per-organization and enforces plan quotas.
- Samples uploaded per month
- Sandbox runs per month
- Storage used (MB)
- API calls per day
- MalwareBazaar lookups
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone, timedelta
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models_saas import Organization, UsageRecord, PLAN_QUOTAS

logger = logging.getLogger("smahg.usage")


class UsageService:
    """Meter and enforce usage quotas."""

    def record_usage(self, db: Session, org: Organization, metric: str, quantity: int = 1) -> None:
        """Record a usage event."""
        record = UsageRecord(
            organization_id=org.id,
            metric=metric,
            quantity=quantity,
        )
        db.add(record)
        db.commit()

    def get_monthly_usage(self, db: Session, org: Organization, metric: str) -> int:
        """Get total usage for a metric in the current month."""
        now = datetime.now(timezone.utc)
        start_of_month = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        result = db.query(func.coalesce(func.sum(UsageRecord.quantity), 0)).filter(
            UsageRecord.organization_id == org.id,
            UsageRecord.metric == metric,
            UsageRecord.recorded_at >= start_of_month,
        ).scalar()
        return result or 0

    def get_daily_usage(self, db: Session, org: Organization, metric: str) -> int:
        """Get total usage for a metric today."""
        now = datetime.now(timezone.utc)
        start_of_day = now.replace(hour=0, minute=0, second=0, microsecond=0)
        result = db.query(func.coalesce(func.sum(UsageRecord.quantity), 0)).filter(
            UsageRecord.organization_id == org.id,
            UsageRecord.metric == metric,
            UsageRecord.recorded_at >= start_of_day,
        ).scalar()
        return result or 0

    def check_quota(self, db: Session, org: Organization, metric: str, quantity: int = 1) -> dict:
        """Check if an organization has quota available for a metric.

        Returns {"allowed": bool, "current": int, "limit": int, "remaining": int}.
        A limit of -1 means unlimited.
        """
        quotas = org.quotas if org.quotas else PLAN_QUOTAS.get(org.plan_tier, PLAN_QUOTAS["free"])
        limit = quotas.get(metric, 0)

        # Determine period based on metric
        if "day" in metric:
            current = self.get_daily_usage(db, org, metric)
        else:
            current = self.get_monthly_usage(db, org, metric)

        if limit == -1:
            return {"allowed": True, "current": current, "limit": -1, "remaining": -1}

        remaining = max(0, limit - current)
        allowed = (current + quantity) <= limit
        return {"allowed": allowed, "current": current, "limit": limit, "remaining": remaining}

    def get_usage_summary(self, db: Session, org: Organization) -> dict:
        """Get a full usage summary for an organization."""
        quotas = org.quotas if org.quotas else PLAN_QUOTAS.get(org.plan_tier, PLAN_QUOTAS["free"])
        metrics = ["samples", "sandbox_runs", "storage_mb", "api_calls"]
        summary = {}
        for metric in metrics:
            limit = quotas.get(metric, 0)
            if "day" in metric:
                current = self.get_daily_usage(db, org, metric)
            else:
                current = self.get_monthly_usage(db, org, metric)
            summary[metric] = {
                "current": current,
                "limit": limit,
                "remaining": -1 if limit == -1 else max(0, limit - current),
                "unlimited": limit == -1,
            }
        return summary

    def enforce_quota(self, db: Session, org: Organization, metric: str, quantity: int = 1) -> None:
        """Enforce a quota, raising an exception if exceeded."""
        result = self.check_quota(db, org, metric, quantity)
        if not result["allowed"]:
            raise QuotaExceededError(
                f"Quota exceeded for {metric}: {result['current']}/{result['limit']}"
            )


class QuotaExceededError(Exception):
    """Raised when an organization exceeds its plan quota."""
    pass


usage_service = UsageService()
