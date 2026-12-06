"""Webhook management endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import User
from ..schemas import MessageOut
from ..security import get_current_user, require_roles
from ..services.webhooks import EVENT_TYPES, webhook_service

router = APIRouter(prefix="/webhooks", tags=["webhooks"])


class WebhookCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    url: str = Field(min_length=10, max_length=2048)
    events: list[str] = Field(min_length=1)
    headers: dict = Field(default_factory=dict)
    secret: str = Field(default="", max_length=256)


@router.get("/events")
def list_event_types():
    """List all available webhook event types."""
    return {"events": EVENT_TYPES}


@router.get("")
def list_webhooks(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """List webhooks for the current user's organization."""
    from ..models_saas import OrganizationMember, Organization
    membership = db.query(OrganizationMember).filter(OrganizationMember.user_id == user.id).first()
    if not membership and user.role != "SUPER_ADMIN":
        return {"webhooks": []}
    org_id = membership.organization_id if membership else 0
    return {"webhooks": webhook_service.list_webhooks(db, org_id)}


@router.post("")
def create_webhook(
    body: WebhookCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Create a new webhook."""
    from ..models_saas import OrganizationMember
    membership = db.query(OrganizationMember).filter(OrganizationMember.user_id == user.id).first()
    if not membership or membership.role not in ("owner", "admin"):
        raise HTTPException(status_code=403, detail="Only org owners/admins can create webhooks")

    invalid = [e for e in body.events if e not in EVENT_TYPES and e != "*"]
    if invalid:
        raise HTTPException(status_code=400, detail=f"Unknown events: {invalid}")

    return webhook_service.create_webhook(
        db, membership.organization_id, body.name, body.url,
        body.events, body.headers, body.secret,
    )


@router.delete("/{webhook_id}")
def delete_webhook(
    webhook_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Delete a webhook."""
    from ..models_saas import OrganizationMember
    membership = db.query(OrganizationMember).filter(OrganizationMember.user_id == user.id).first()
    if not membership:
        raise HTTPException(status_code=403, detail="Not a member of any organization")
    ok = webhook_service.delete_webhook(db, webhook_id, membership.organization_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Webhook not found")
    return {"status": "deleted"}


@router.patch("/{webhook_id}/toggle")
def toggle_webhook(
    webhook_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Toggle a webhook active/inactive."""
    from ..models_saas import OrganizationMember
    membership = db.query(OrganizationMember).filter(OrganizationMember.user_id == user.id).first()
    if not membership:
        raise HTTPException(status_code=403, detail="Not a member of any organization")
    result = webhook_service.toggle_webhook(db, webhook_id, membership.organization_id)
    if not result:
        raise HTTPException(status_code=404, detail="Webhook not found")
    return result
