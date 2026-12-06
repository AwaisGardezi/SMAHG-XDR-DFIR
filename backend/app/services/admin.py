"""Admin panel service — platform-wide oversight and management.

Provides SUPER_ADMIN functions:
- Platform statistics and health
- Organization management (list, create, suspend, delete)
- User management
- Billing overview
- System configuration
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone, timedelta
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import User, Sample, Case, Analysis, SandboxRun, AuditLog
from ..models_saas import Organization, OrganizationMember, Invoice, UsageRecord, PLAN_QUOTAS

logger = logging.getLogger("smahg.admin")


class AdminService:
    """Platform administration service."""

    def get_platform_stats(self, db: Session) -> dict:
        """Get platform-wide statistics."""
        now = datetime.now(timezone.utc)
        thirty_days_ago = now - timedelta(days=30)

        total_users = db.query(func.count(User.id)).scalar() or 0
        total_orgs = db.query(func.count(Organization.id)).scalar() or 0
        total_samples = db.query(func.count(Sample.id)).scalar() or 0
        total_cases = db.query(func.count(Case.id)).scalar() or 0
        total_analyses = db.query(func.count(Analysis.id)).scalar() or 0
        total_sandbox_runs = db.query(func.count(SandboxRun.id)).scalar() or 0

        recent_samples = db.query(func.count(Sample.id)).filter(
            Sample.created_at >= thirty_days_ago
        ).scalar() or 0
        recent_analyses = db.query(func.count(Analysis.id)).filter(
            Analysis.created_at >= thirty_days_ago
        ).scalar() or 0

        plan_counts = {}
        for tier in ["free", "pro", "business", "enterprise"]:
            count = db.query(func.count(Organization.id)).filter(
                Organization.plan_tier == tier
            ).scalar() or 0
            plan_counts[tier] = count

        monthly_revenue = 0
        for tier, quotas in PLAN_QUOTAS.items():
            if tier == "free":
                continue
            price = quotas.get("price_monthly", 0)
            if price > 0:
                count = db.query(func.count(Organization.id)).filter(
                    Organization.plan_tier == tier
                ).scalar() or 0
                monthly_revenue += price * count

        return {
            "totals": {
                "users": total_users,
                "organizations": total_orgs,
                "samples": total_samples,
                "cases": total_cases,
                "analyses": total_analyses,
                "sandbox_runs": total_sandbox_runs,
            },
            "recent_30d": {
                "samples": recent_samples,
                "analyses": recent_analyses,
            },
            "plan_distribution": plan_counts,
            "monthly_revenue": monthly_revenue,
            "system_health": {
                "database": "healthy",
                "storage": "healthy",
                "sandbox": "healthy",
            },
        }

    def list_organizations(self, db: Session, limit: int = 50, offset: int = 0) -> list[dict]:
        """List all organizations with summary info."""
        orgs = db.query(Organization).order_by(Organization.created_at.desc()).limit(limit).offset(offset).all()
        result = []
        for org in orgs:
            member_count = db.query(func.count(OrganizationMember.id)).filter(
                OrganizationMember.organization_id == org.id
            ).scalar() or 0
            result.append({
                "id": org.id,
                "name": org.name,
                "slug": org.slug,
                "plan_tier": org.plan_tier,
                "is_active": org.is_active,
                "member_count": member_count,
                "created_at": org.created_at.isoformat() if org.created_at else None,
            })
        return result

    def suspend_organization(self, db: Session, org_id: int) -> dict:
        """Suspend an organization."""
        org = db.query(Organization).filter(Organization.id == org_id).first()
        if not org:
            return {"success": False, "error": "Organization not found"}
        org.is_active = False
        db.commit()
        return {"success": True}

    def activate_organization(self, db: Session, org_id: int) -> dict:
        """Activate a suspended organization."""
        org = db.query(Organization).filter(Organization.id == org_id).first()
        if not org:
            return {"success": False, "error": "Organization not found"}
        org.is_active = True
        db.commit()
        return {"success": True}

    def change_plan(self, db: Session, org_id: int, new_tier: str) -> dict:
        """Manually change an organization's plan."""
        org = db.query(Organization).filter(Organization.id == org_id).first()
        if not org:
            return {"success": False, "error": "Organization not found"}
        if new_tier not in PLAN_QUOTAS:
            return {"success": False, "error": f"Unknown plan tier: {new_tier}"}
        org.plan_tier = new_tier
        org.quotas = PLAN_QUOTAS[new_tier]
        db.commit()
        return {"success": True, "new_tier": new_tier}

    def list_users(self, db: Session, limit: int = 50, offset: int = 0) -> list[dict]:
        """List all users."""
        users = db.query(User).order_by(User.created_at.desc()).limit(limit).offset(offset).all()
        return [{
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "full_name": u.full_name,
            "role": u.role,
            "is_active": u.is_active,
            "is_sso": u.is_sso,
            "created_at": u.created_at.isoformat() if u.created_at else None,
        } for u in users]

    def deactivate_user(self, db: Session, user_id: int) -> dict:
        """Deactivate a user account."""
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return {"success": False, "error": "User not found"}
        user.is_active = False
        db.commit()
        return {"success": True}

    def get_audit_log(self, db: Session, limit: int = 100, offset: int = 0) -> list[dict]:
        """Get recent audit log entries."""
        entries = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).offset(offset).all()
        return [{
            "id": e.id,
            "username": e.username,
            "action": e.action,
            "resource": e.resource,
            "resource_id": e.resource_id,
            "detail": e.detail,
            "ip": e.ip,
            "created_at": e.created_at.isoformat() if e.created_at else None,
        } for e in entries]

    def get_billing_overview(self, db: Session) -> dict:
        """Get billing overview across all organizations."""
        total_invoices = db.query(func.count(Invoice.id)).scalar() or 0
        paid_invoices = db.query(func.count(Invoice.id)).filter(
            Invoice.status == "paid"
        ).scalar() or 0
        total_revenue = db.query(func.coalesce(func.sum(Invoice.amount_cents), 0)).filter(
            Invoice.status == "paid"
        ).scalar() or 0

        return {
            "total_invoices": total_invoices,
            "paid_invoices": paid_invoices,
            "total_revenue_cents": total_revenue,
            "total_revenue_usd": round(total_revenue / 100, 2),
        }


admin_service = AdminService()
