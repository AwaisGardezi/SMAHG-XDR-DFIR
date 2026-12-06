"""SaaS platform routers — organizations, billing, plans, and admin panel."""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import User
from ..models_saas import (
    APIKey,
    Invoice,
    Organization,
    OrganizationMember,
    PaymentMethod,
    PlanTier,
    PLAN_QUOTAS,
    UsageRecord,
)
from ..schemas import MessageOut
from ..security import get_current_user, require_roles
from ..services.admin import admin_service
from ..services.payments import payment_service
from ..services.threatfox import threatfox
from ..services.usage import usage_service, QuotaExceededError

router = APIRouter(prefix="/saas", tags=["saas"])


@router.get("/plans")
def list_plans():
    """List available subscription plans and their quotas."""
    return {"plans": PLAN_QUOTAS}


@router.post("/organizations")
def create_organization(
    name: str,
    slug: str = "",
    billing_email: str = "",
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Create a new organization."""
    if not slug:
        slug = name.lower().replace(" ", "-")[:64]

    existing = db.query(Organization).filter(Organization.slug == slug).first()
    if existing:
        raise HTTPException(status_code=409, detail="Organization slug already taken")

    org = Organization(
        name=name,
        slug=slug,
        billing_email=billing_email or current_user.email,
        plan_tier=PlanTier.FREE.value,
        quotas=PLAN_QUOTAS[PlanTier.FREE.value],
    )
    db.add(org)
    db.commit()
    db.refresh(org)

    member = OrganizationMember(
        organization_id=org.id,
        user_id=current_user.id,
        role="owner",
    )
    db.add(member)
    db.commit()

    return {
        "id": org.id,
        "name": org.name,
        "slug": org.slug,
        "plan_tier": org.plan_tier,
        "quotas": org.quotas,
    }


@router.get("/organizations")
def list_my_organizations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List organizations the current user belongs to."""
    memberships = db.query(OrganizationMember).filter(
        OrganizationMember.user_id == current_user.id
    ).all()
    org_ids = [m.organization_id for m in memberships]
    orgs = db.query(Organization).filter(Organization.id.in_(org_ids)).all()
    return {
        "organizations": [{
            "id": o.id,
            "name": o.name,
            "slug": o.slug,
            "plan_tier": o.plan_tier,
            "is_active": o.is_active,
            "role": next((m.role for m in memberships if m.organization_id == o.id), "member"),
        } for o in orgs]
    }


@router.get("/organizations/{org_id}")
def get_organization(
    org_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Get organization details."""
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    membership = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == org_id,
        OrganizationMember.user_id == current_user.id,
    ).first()
    if not membership and current_user.role != "SUPER_ADMIN":
        raise HTTPException(status_code=403, detail="Not a member of this organization")

    members = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == org_id
    ).all()

    return {
        "id": org.id,
        "name": org.name,
        "slug": org.slug,
        "plan_tier": org.plan_tier,
        "is_active": org.is_active,
        "billing_email": org.billing_email,
        "quotas": org.quotas,
        "usage": usage_service.get_usage_summary(db, org),
        "members": [{
            "user_id": m.user_id,
            "role": m.role,
            "joined_at": m.joined_at.isoformat() if m.joined_at else None,
        } for m in members],
        "created_at": org.created_at.isoformat() if org.created_at else None,
    }


@router.post("/organizations/{org_id}/api-keys")
def create_api_key(
    org_id: int,
    name: str,
    scopes: list[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Create a new API key for an organization."""
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    membership = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == org_id,
        OrganizationMember.user_id == current_user.id,
    ).first()
    if not membership or membership.role not in ("owner", "admin"):
        raise HTTPException(status_code=403, detail="Only owners and admins can create API keys")

    raw_key = f"smahg_{secrets.token_urlsafe(32)}"
    key_prefix = raw_key[:8]
    key_hash = hashlib.sha256(raw_key.encode()).hexdigest()

    api_key = APIKey(
        organization_id=org_id,
        name=name,
        key_hash=key_hash,
        key_prefix=key_prefix,
        scopes=scopes or ["read"],
    )
    db.add(api_key)
    db.commit()

    return {
        "id": api_key.id,
        "name": api_key.name,
        "key": raw_key,
        "prefix": key_prefix,
        "scopes": api_key.scopes,
    }


@router.get("/organizations/{org_id}/api-keys")
def list_api_keys(
    org_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List API keys for an organization."""
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    keys = db.query(APIKey).filter(APIKey.organization_id == org_id).all()
    return {
        "api_keys": [{
            "id": k.id,
            "name": k.name,
            "prefix": k.key_prefix,
            "scopes": k.scopes,
            "is_active": k.is_active,
            "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
            "created_at": k.created_at.isoformat() if k.created_at else None,
        } for k in keys]
    }


@router.post("/organizations/{org_id}/subscription")
def create_subscription(
    org_id: int,
    tier: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Create or change a subscription."""
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    membership = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == org_id,
        OrganizationMember.user_id == current_user.id,
    ).first()
    if not membership or membership.role != "owner":
        raise HTTPException(status_code=403, detail="Only owners can manage subscriptions")

    try:
        tier_enum = PlanTier(tier)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid plan tier: {tier}")

    result = payment_service.create_subscription(db, org, tier_enum)
    return result


@router.delete("/organizations/{org_id}/subscription")
def cancel_subscription(
    org_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Cancel a subscription (downgrades to free)."""
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    membership = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == org_id,
        OrganizationMember.user_id == current_user.id,
    ).first()
    if not membership or membership.role != "owner":
        raise HTTPException(status_code=403, detail="Only owners can manage subscriptions")

    result = payment_service.cancel_subscription(db, org)
    return result


@router.get("/organizations/{org_id}/billing")
def get_billing_info(
    org_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Get billing information for an organization."""
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    invoices = db.query(Invoice).filter(
        Invoice.organization_id == org_id
    ).order_by(Invoice.created_at.desc()).limit(20).all()

    payment_methods = payment_service.list_payment_methods(db, org)

    return {
        "plan_tier": org.plan_tier,
        "plan_expires_at": org.plan_expires_at.isoformat() if org.plan_expires_at else None,
        "invoices": [{
            "id": inv.id,
            "amount_cents": inv.amount_cents,
            "currency": inv.currency,
            "status": inv.status,
            "created_at": inv.created_at.isoformat() if inv.created_at else None,
            "paid_at": inv.paid_at.isoformat() if inv.paid_at else None,
        } for inv in invoices],
        "payment_methods": payment_methods,
    }


@router.get("/organizations/{org_id}/usage")
def get_usage(
    org_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Get usage summary for an organization."""
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    return usage_service.get_usage_summary(db, org)


# --- Admin Panel (SUPER_ADMIN only) -----------------------------------------
@router.get("/admin/stats")
def admin_stats(
    current_user: User = Depends(require_roles("SUPER_ADMIN")),
    db: Session = Depends(get_db),
):
    """Platform-wide statistics."""
    return admin_service.get_platform_stats(db)


@router.get("/admin/organizations")
def admin_list_organizations(
    limit: int = Query(50, le=200),
    offset: int = Query(0, ge=0),
    current_user: User = Depends(require_roles("SUPER_ADMIN")),
    db: Session = Depends(get_db),
):
    """List all organizations."""
    return {"organizations": admin_service.list_organizations(db, limit, offset)}


@router.post("/admin/organizations/{org_id}/suspend")
def admin_suspend_org(
    org_id: int,
    current_user: User = Depends(require_roles("SUPER_ADMIN")),
    db: Session = Depends(get_db),
):
    """Suspend an organization."""
    return admin_service.suspend_organization(db, org_id)


# --- ThreatFox IOC Feed ----------------------------------------------------
@router.get("/threatfox/iocs")
def threatfox_iocs(
    days: int = Query(1, ge=1, le=30),
    limit: int = Query(100, le=1000),
    current_user: User = Depends(get_current_user),
):
    """Fetch recent IOCs from ThreatFox."""
    return {"iocs": threatfox.get_iocs(days=days, limit=limit)}


@router.get("/threatfox/search")
def threatfox_search(
    ioc: str,
    current_user: User = Depends(get_current_user),
):
    """Search ThreatFox for a specific IOC value."""
    return {"results": threatfox.search_ioc(ioc)}


@router.get("/threatfox/malware")
def threatfox_malware(
    family: str,
    limit: int = Query(50, le=200),
    current_user: User = Depends(get_current_user),
):
    """Search ThreatFox IOCs by malware family."""
    return {"iocs": threatfox.search_malware(family, limit)}


@router.get("/threatfox/malware-list")
def threatfox_malware_list(
    current_user: User = Depends(get_current_user),
):
    """Get list of known malware families in ThreatFox."""
    return threatfox.get_malware_list()


@router.post("/threatfox/ingest")
def threatfox_ingest(
    days: int = Query(1, ge=1, le=30),
    current_user: User = Depends(require_roles("SUPER_ADMIN")),
    db: Session = Depends(get_db),
):
    """Ingest ThreatFox IOCs into the platform (SUPER_ADMIN only)."""
    return threatfox.ingest_iocs(db, days=days)


@router.post("/admin/organizations/{org_id}/activate")
def admin_activate_org(
    org_id: int,
    current_user: User = Depends(require_roles("SUPER_ADMIN")),
    db: Session = Depends(get_db),
):
    """Activate an organization."""
    return admin_service.activate_organization(db, org_id)


@router.post("/admin/organizations/{org_id}/plan")
def admin_change_plan(
    org_id: int,
    tier: str,
    current_user: User = Depends(require_roles("SUPER_ADMIN")),
    db: Session = Depends(get_db),
):
    """Change an organization's plan."""
    return admin_service.change_plan(db, org_id, tier)


@router.get("/admin/users")
def admin_list_users(
    limit: int = Query(50, le=200),
    offset: int = Query(0, ge=0),
    current_user: User = Depends(require_roles("SUPER_ADMIN")),
    db: Session = Depends(get_db),
):
    """List all users."""
    return {"users": admin_service.list_users(db, limit, offset)}


@router.post("/admin/users/{user_id}/deactivate")
def admin_deactivate_user(
    user_id: int,
    current_user: User = Depends(require_roles("SUPER_ADMIN")),
    db: Session = Depends(get_db),
):
    """Deactivate a user."""
    return admin_service.deactivate_user(db, user_id)


@router.get("/admin/audit-log")
def admin_audit_log(
    limit: int = Query(100, le=500),
    offset: int = Query(0, ge=0),
    current_user: User = Depends(require_roles("SUPER_ADMIN")),
    db: Session = Depends(get_db),
):
    """Get audit log."""
    return {"entries": admin_service.get_audit_log(db, limit, offset)}


@router.get("/admin/billing")
def admin_billing(
    current_user: User = Depends(require_roles("SUPER_ADMIN")),
    db: Session = Depends(get_db),
):
    """Get billing overview."""
    return admin_service.get_billing_overview(db)


# --- Stripe Checkout Session -------------------------------------------------
@router.post("/organizations/{org_id}/checkout-session")
def create_checkout_session(
    org_id: int,
    tier: str,
    success_url: str = "",
    cancel_url: str = "",
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Create a Stripe Checkout Session for subscription purchase."""
    from ..config import settings as cfg

    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    membership = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == org_id,
        OrganizationMember.user_id == current_user.id,
    ).first()
    if not membership or membership.role not in ("owner", "admin"):
        raise HTTPException(status_code=403, detail="Only owners/admins can manage billing")

    try:
        tier_enum = PlanTier(tier)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid plan tier: {tier}")

    quotas = PLAN_QUOTAS.get(tier, {})
    price = quotas.get("price_monthly", 0)
    if price <= 0:
        raise HTTPException(status_code=400, detail="This plan does not have a checkout price")

    if not cfg.stripe_secret_key:
        result = payment_service.create_subscription(db, org, tier_enum)
        return {"checkout_url": "", "offline": True, "result": result}

    try:
        import stripe
        stripe.api_key = cfg.stripe_secret_key
        if not org.stripe_customer_id:
            payment_service.create_customer(db, org)

        session = stripe.checkout.Session.create(
            customer=org.stripe_customer_id,
            payment_method_types=["card"],
            line_items=[{
                "price_data": {
                    "currency": "usd",
                    "product_data": {"name": f"SMAHG XDR-DFIR {tier_enum.value.title()}"},
                    "unit_amount": price * 100,
                    "recurring": {"interval": "month"},
                },
                "quantity": 1,
            }],
            mode="subscription",
            success_url=success_url or f"{cfg.frontend_url}/#billing=success",
            cancel_url=cancel_url or f"{cfg.frontend_url}/#billing=cancelled",
            metadata={"org_id": org.id, "tier": tier.value},
        )
        return {"checkout_url": session.url, "session_id": session.id}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Stripe error: {exc}")


# --- Organization Invitations ------------------------------------------------
@router.post("/organizations/{org_id}/invite")
def invite_member(
    org_id: int,
    email: str,
    role: str = "member",
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Invite a user to an organization by email."""
    from ..main import send_email
    from ..config import settings as cfg
    import secrets as _secrets

    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    membership = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == org_id,
        OrganizationMember.user_id == current_user.id,
    ).first()
    if not membership or membership.role not in ("owner", "admin"):
        raise HTTPException(status_code=403, detail="Only owners/admins can invite members")

    quotas = org.quotas or PLAN_QUOTAS.get(org.plan_tier, PLAN_QUOTAS["free"])
    max_members = quotas.get("max_members", 1)
    if max_members > 0:
        current_count = db.query(OrganizationMember).filter(
            OrganizationMember.organization_id == org_id
        ).count()
        if current_count >= max_members:
            raise HTTPException(
                status_code=400,
                detail=f"Plan limit reached ({max_members} members). Upgrade your plan.",
            )

    token = _secrets.token_urlsafe(48)
    from ..models import AuditLog
    inv = AuditLog(
        user_id=current_user.id,
        username=current_user.username,
        action="org.invite",
        resource="organization",
        resource_id=str(org_id),
        detail={"email": email, "role": role, "token": token},
    )
    db.add(inv)
    db.commit()

    invite_url = f"{cfg.frontend_url}/#invite={token}"
    send_email(
        f"Invitation to {org.name} - SMAHG XDR-DFIR",
        f"You have been invited to join {org.name}.\n\nClick to accept: {invite_url}\n\nRole: {role}",
        email,
    )
    return {"invited": True, "email": email, "role": role}


# --- Usage Enforcement in Pipelines ------------------------------------------
@router.get("/organizations/{org_id}/quota-check")
def check_quota(
    org_id: int,
    metric: str = "samples",
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Check if an organization has remaining quota for a metric."""
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    from ..services.usage import usage_service
    try:
        usage_service.check_quota(db, org, metric)
        return {"allowed": True, "metric": metric}
    except QuotaExceededError as e:
        return {"allowed": False, "metric": metric, "detail": str(e)}


# ══════════════════════════════════════════════════════════════════════════════
# Session organization — the contract the console actually calls
#
# The console addresses the *active* organization (`/saas/org/current`) rather
# than a numeric id, because an analyst switches workspace far more often than
# they edit a specific tenant. Those routes did not exist, so Billing and the
# organization switcher both rendered a 404 — two screens in the navigation were
# dead. They are implemented here on the same models as the id-addressed API, so
# there is one source of truth: `/organizations/{id}` and `/org/current` answer
# from the same rows.
# ══════════════════════════════════════════════════════════════════════════════

from pydantic import BaseModel, Field


class OrgSwitchIn(BaseModel):
    organization_id: int = Field(..., description="Organization to make active")


class OrgCreateIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    slug: str = Field("", max_length=64)


class OrgInviteIn(BaseModel):
    email: str = Field(..., max_length=255)
    role: str = Field("MEMBER", max_length=32)


class OnboardingIn(BaseModel):
    role: str = Field("analyst", max_length=32)


class CheckoutIn(BaseModel):
    tier: str = Field("pro", max_length=32)


def _active_org(
    db: Session,
    user: User,
    org_id: int | None = None,
) -> Organization | None:
    """Resolve the organization a request is acting on.

    Order: an explicit `X-Org-Id` header (the console's switcher), then the
    user's earliest membership, then — for a SUPER_ADMIN with no membership —
    the oldest organization, so the admin console is never empty. Returns
    ``None`` rather than raising so the caller can render an onboarding state.
    """
    if org_id is not None:
        org = db.query(Organization).filter(Organization.id == org_id).first()
        if org is None:
            raise HTTPException(status_code=404, detail="Organization not found")
        member = db.query(OrganizationMember).filter(
            OrganizationMember.organization_id == org.id,
            OrganizationMember.user_id == user.id,
        ).first()
        if member is None and user.role != "SUPER_ADMIN":
            raise HTTPException(status_code=403, detail="Not a member of this organization")
        return org

    membership = (
        db.query(OrganizationMember)
        .filter(OrganizationMember.user_id == user.id)
        .order_by(OrganizationMember.id.asc())
        .first()
    )
    if membership is not None:
        org = db.query(Organization).filter(Organization.id == membership.organization_id).first()
        if org is not None:
            return org
    if user.role == "SUPER_ADMIN":
        return db.query(Organization).order_by(Organization.id.asc()).first()
    return None


def _org_payload(db: Session, org: Organization, role: str = "member") -> dict:
    """The shape the console renders: plan, quotas and today's consumption."""
    quotas = org.quotas or PLAN_QUOTAS.get(org.plan_tier, PLAN_QUOTAS["free"])
    samples_today = usage_service.get_daily_usage(db, org, "samples")
    sandbox_today = usage_service.get_daily_usage(db, org, "sandbox_runs")
    members = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == org.id
    ).count()
    return {
        "id": org.id,
        "name": org.name,
        "slug": org.slug,
        "plan": org.plan_tier,
        "plan_tier": org.plan_tier,
        "is_active": org.is_active,
        "billing_email": org.billing_email,
        "role": role,
        "members": members,
        "quota_samples_per_day": quotas.get("samples_per_month", 0),
        "quota_sandbox_runs_per_day": quotas.get("sandbox_runs_per_month", 0),
        "quota_storage_mb": quotas.get("storage_mb", 0),
        "usage_samples_today": samples_today,
        "usage_sandbox_today": sandbox_today,
        "quotas": quotas,
    }


@router.get("/org/current")
def get_current_org(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return the active organization, or `configured: false` when none exists.

    A brand-new deployment has no organization yet; answering 200 with
    `configured: false` lets the console show onboarding instead of an error
    banner, which is what a first-run experience should look like.
    """
    header = request.headers.get("x-org-id")
    try:
        requested = int(header) if header else None
    except ValueError:
        requested = None
    org = _active_org(db, current_user, requested)
    if org is None:
        return {"configured": False, "organizations": []}
    membership = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == org.id,
        OrganizationMember.user_id == current_user.id,
    ).first()
    return {"configured": True, **_org_payload(db, org, membership.role if membership else "admin")}


@router.get("/org/list")
def list_session_orgs(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Every organization the caller can switch into."""
    memberships = db.query(OrganizationMember).filter(
        OrganizationMember.user_id == current_user.id
    ).all()
    rows: list[dict] = []
    for membership in memberships:
        org = db.query(Organization).filter(Organization.id == membership.organization_id).first()
        if org is not None:
            rows.append(_org_payload(db, org, membership.role))
    if not rows and current_user.role == "SUPER_ADMIN":
        for org in db.query(Organization).order_by(Organization.id.asc()).all():
            rows.append(_org_payload(db, org, "admin"))
    return {"organizations": rows, "count": len(rows)}


@router.post("/org/switch")
def switch_org(
    payload: OrgSwitchIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Validate a switch. The console persists the id and sends `X-Org-Id`."""
    org = _active_org(db, current_user, payload.organization_id)
    if org is None:
        raise HTTPException(status_code=404, detail="Organization not found")
    membership = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == org.id,
        OrganizationMember.user_id == current_user.id,
    ).first()
    return {"switched": True, **_org_payload(db, org, membership.role if membership else "admin")}


@router.post("/org/create")
def create_session_org(
    payload: OrgCreateIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Create an organization and make the caller its owner."""
    return create_organization(
        name=payload.name,
        slug=payload.slug,
        billing_email="",
        current_user=current_user,
        db=db,
    )


@router.post("/org/invite")
def invite_to_session_org(
    payload: OrgInviteIn,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Invite a colleague into the active organization."""
    header = request.headers.get("x-org-id")
    try:
        requested = int(header) if header else None
    except ValueError:
        requested = None
    org = _active_org(db, current_user, requested)
    if org is None:
        raise HTTPException(status_code=404, detail="No organization configured")
    return invite_member(
        org_id=org.id,
        email=payload.email,
        role=payload.role,
        current_user=current_user,
        db=db,
    )


@router.post("/org/onboarding/complete")
def complete_onboarding(
    payload: OnboardingIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Record that the operator finished first-run onboarding.

    Stored on the user row rather than in browser storage so the welcome flow is
    shown once per account, on any machine — which is what an audit expects.
    """
    current_user.onboarding_completed = True
    current_user.onboarding_role = payload.role[:32]
    current_user.onboarding_completed_at = datetime.now(timezone.utc)
    db.commit()
    return {"completed": True, "role": payload.role}


@router.get("/org/onboarding")
def onboarding_state(current_user: User = Depends(get_current_user)):
    """Whether this account still needs the first-run flow."""
    return {
        "completed": bool(current_user.onboarding_completed),
        "role": current_user.onboarding_role or "",
        "completed_at": (
            current_user.onboarding_completed_at.isoformat()
            if current_user.onboarding_completed_at
            else None
        ),
    }


# --- Billing (session organization) ------------------------------------------
@router.get("/billing/invoices")
def list_session_invoices(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Invoice history for the active organization."""
    header = request.headers.get("x-org-id")
    try:
        requested = int(header) if header else None
    except ValueError:
        requested = None
    org = _active_org(db, current_user, requested)
    if org is None:
        return {"invoices": [], "count": 0, "configured": False}
    rows = (
        db.query(Invoice)
        .filter(Invoice.organization_id == org.id)
        .order_by(Invoice.created_at.desc())
        .limit(50)
        .all()
    )
    return {
        "configured": True,
        "organization_id": org.id,
        "invoices": [
            {
                "id": inv.id,
                "amount": inv.amount_cents,
                "currency": inv.currency,
                "status": inv.status,
                "created_at": inv.created_at.isoformat() if inv.created_at else None,
                "paid_at": inv.paid_at.isoformat() if inv.paid_at else None,
                "pdf_url": inv.pdf_url,
            }
            for inv in rows
        ],
        "count": len(rows),
    }


@router.post("/billing/checkout")
def create_session_checkout(
    payload: CheckoutIn,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Start a subscription checkout for the active organization.

    Stripe is optional in this deployment. Without keys the endpoint answers with
    a normalised `not_configured` result and the console explains that billing is
    handled offline — the same contract the VirusTotal connector uses, so an
    unconfigured provider is a state, never a 500.
    """
    header = request.headers.get("x-org-id")
    try:
        requested = int(header) if header else None
    except ValueError:
        requested = None
    org = _active_org(db, current_user, requested)
    if org is None:
        raise HTTPException(status_code=404, detail="No organization configured")
    tier = payload.tier
    if tier not in PLAN_QUOTAS:
        raise HTTPException(status_code=422, detail=f"Unknown plan tier: {tier}")

    # `create_subscription` applies the plan locally when Stripe is absent. That
    # is the correct behaviour for an on-premise customer who buys against a
    # purchase order — but it must never be mistaken for a payment, so the
    # response says `applied_offline` and the console labels it as such.
    if not getattr(payment_service, "_enabled", False):
        result = payment_service.create_subscription(db, org, PlanTier(tier))
        if not result.get("success"):
            raise HTTPException(status_code=502, detail=result.get("error", "plan change failed"))
        return {
            "status": "applied_offline",
            "checkout_url": "",
            "tier": tier,
            "organization_id": org.id,
            "subscription_id": result.get("subscription_id", ""),
            "message": (
                f"Plan set to {tier} locally. No payment provider is configured in "
                "this deployment, so billing is handled by invoice rather than "
                "self-service checkout."
            ),
        }

    result = payment_service.create_subscription(db, org, PlanTier(tier))
    if not result.get("success"):
        return {
            "status": "error",
            "checkout_url": "",
            "message": result.get("error", "subscription creation failed"),
            "tier": tier,
            "organization_id": org.id,
        }
    return {
        "status": "ok",
        "checkout_url": "",
        "subscription_id": result.get("subscription_id", ""),
        "tier": tier,
        "organization_id": org.id,
        "message": f"Subscription to the {tier} plan is active.",
    }
