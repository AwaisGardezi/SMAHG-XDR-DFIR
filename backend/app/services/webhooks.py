"""Webhook dispatch service — delivers event notifications to registered endpoints.

Supports: Slack, Microsoft Teams, PagerDuty, custom HTTP endpoints.
All deliveries are logged for audit and debugging.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import threading
import time
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy.orm import Session

from ..models_webhooks import Webhook, WebhookDelivery

logger = logging.getLogger("smahg.webhooks")

# Available event types
EVENT_TYPES = [
    "analysis.completed",
    "analysis.failed",
    "sample.uploaded",
    "sample.analyzed",
    "ioc.new",
    "ioc.feedback",
    "case.created",
    "case.updated",
    "alert.high_risk",
    "alert.yara_match",
    "retro_hunt.completed",
    "system.health_degraded",
]


class WebhookService:
    """Manages webhook registration, delivery, and retry logic."""

    def list_webhooks(self, db: Session, org_id: int) -> list[dict]:
        hooks = db.query(Webhook).filter(Webhook.organization_id == org_id).all()
        return [{
            "id": h.id,
            "name": h.name,
            "url": h.url[:60] + "..." if len(h.url) > 60 else h.url,
            "events": h.events,
            "is_active": h.is_active,
            "failure_count": h.failure_count,
            "last_triggered_at": h.last_triggered_at.isoformat() if h.last_triggered_at else None,
            "last_status": h.last_status,
        } for h in hooks]

    def create_webhook(self, db: Session, org_id: int, name: str, url: str,
                       events: list[str], headers: dict | None = None, secret: str = "") -> dict:
        import secrets as _secrets
        hook = Webhook(
            organization_id=org_id,
            name=name,
            url=url,
            secret=secret or _secrets.token_urlsafe(32),
            events=events,
            headers=headers or {},
        )
        db.add(hook)
        db.commit()
        db.refresh(hook)
        return {"id": hook.id, "name": hook.name, "secret": hook.secret}

    def delete_webhook(self, db: Session, webhook_id: int, org_id: int) -> bool:
        hook = db.query(Webhook).filter(Webhook.id == webhook_id, Webhook.organization_id == org_id).first()
        if not hook:
            return False
        db.delete(hook)
        db.commit()
        return True

    def toggle_webhook(self, db: Session, webhook_id: int, org_id: int) -> dict | None:
        hook = db.query(Webhook).filter(Webhook.id == webhook_id, Webhook.organization_id == org_id).first()
        if not hook:
            return None
        hook.is_active = not hook.is_active
        db.commit()
        return {"id": hook.id, "is_active": hook.is_active}

    def emit(self, db: Session, org_id: int, event: str, payload: dict[str, Any]) -> None:
        """Fire-and-forget: enqueue webhook delivery in background."""
        hooks = db.query(Webhook).filter(
            Webhook.organization_id == org_id,
            Webhook.is_active == True,
        ).all()
        matching = [h for h in hooks if event in h.events or "*" in h.events]
        if not matching:
            return
        threading.Thread(
            target=self._deliver_batch,
            args=(db, matching, event, payload),
            daemon=True,
        ).start()

    def _deliver_batch(self, db: Session, hooks: list[Webhook], event: str, payload: dict) -> None:
        for hook in hooks:
            self._deliver_one(db, hook, event, payload)

    def _deliver_one(self, db: Session, hook: Webhook, event: str, payload: dict) -> None:
        body = json.dumps({"event": event, "timestamp": datetime.now(timezone.utc).isoformat(), "data": payload}, default=str)
        sig = hmac.new(hook.secret.encode(), body.encode(), hashlib.sha256).hexdigest()

        headers = {
            "Content-Type": "application/json",
            "X-SMAHG-Event": event,
            "X-SMAHG-Signature": sig,
            "User-Agent": "SMAHG-XDR-Webhook/1.0",
            **hook.headers,
        }

        start = time.time()
        status_code = 0
        response_body = ""
        success = False

        try:
            with httpx.Client(timeout=15) as client:
                resp = client.post(hook.url, content=body, headers=headers)
                status_code = resp.status_code
                response_body = resp.text[:500]
                success = 200 <= resp.status_code < 300
        except Exception as exc:
            response_body = str(exc)[:500]

        duration_ms = int((time.time() - start) * 1000)

        try:
            delivery = WebhookDelivery(
                webhook_id=hook.id,
                event=event,
                payload={"event": event, "data": payload},
                status_code=status_code,
                response_body=response_body,
                success=success,
                duration_ms=duration_ms,
            )
            db.add(delivery)
            hook.last_triggered_at = datetime.now(timezone.utc)
            hook.last_status = status_code
            if not success:
                hook.failure_count += 1
            else:
                hook.failure_count = max(0, hook.failure_count - 1)
            db.commit()
        except Exception:
            db.rollback()


webhook_service = WebhookService()
