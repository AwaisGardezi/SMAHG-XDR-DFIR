"""Webhook event dispatcher.

Fires registered webhooks when platform events occur (sample uploaded,
analysis completed, detection found, etc.).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
from datetime import datetime, timezone
from typing import Any

import httpx

from ..config import settings

logger = logging.getLogger("smahg.webhooks")

# Event types that can trigger webhooks
EVENT_TYPES = {
    "sample.uploaded",
    "sample.analyzed",
    "analysis.completed",
    "analysis.failed",
    "detection.found",
    "case.created",
    "case.updated",
    "sandbox.run.completed",
    "sandbox.run.failed",
    "yara.rule.created",
    "yara.rule.updated",
    "org.member.added",
    "org.member.removed",
    "org.subscription.changed",
}


def _sign_payload(payload: bytes, secret: str) -> str:
    """HMAC-SHA256 signature for webhook payload verification."""
    return hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()


def dispatch_webhook(
    organization_id: int,
    event_type: str,
    payload: dict[str, Any],
    db=None,
) -> int:
    """Send webhook to all subscribed endpoints for an organization.

    Returns the number of webhooks attempted.
    """
    if event_type not in EVENT_TYPES:
        return 0

    if db is None:
        from ..database import SessionLocal
        db = SessionLocal()
        close = True
    else:
        close = False

    try:
        from ..models_webhooks import Webhook, WebhookDelivery

        hooks = (
            db.query(Webhook)
            .filter(
                Webhook.organization_id == organization_id,
                Webhook.is_active.is_(True),
            )
            .all()
        )

        attempted = 0
        for hook in hooks:
            if event_type not in (hook.events or []):
                continue
            attempted += 1
            _deliver(hook, event_type, payload, db)

        return attempted
    except Exception:
        logger.exception("Webhook dispatch failed for org %s event %s", organization_id, event_type)
        return 0
    finally:
        if close:
            db.close()


def _deliver(hook, event_type: str, payload: dict, db) -> None:
    """Deliver a single webhook and record the result."""
    from ..models_webhooks import WebhookDelivery

    body = json.dumps({
        "event": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "data": payload,
    }, default=str).encode()

    headers = {
        "Content-Type": "application/json",
        "User-Agent": "SMAHG-XDR-DFIR-Webhook/1.0",
        "X-SMAHG-Event": event_type,
        "X-SMAHG-Delivery": f"{int(time.time()*1000)}",
    }
    if hook.secret:
        headers["X-SMAHG-Signature"] = f"sha256={_sign_payload(body, hook.secret)}"

    delivery = WebhookDelivery(
        webhook_id=hook.id,
        event_type=event_type,
        url=hook.url,
        request_headers=headers,
        request_body=body.decode()[:4096],
    )

    try:
        start = time.perf_counter()
        with httpx.Client(timeout=10) as client:
            resp = client.post(hook.url, content=body, headers=headers)
        elapsed_ms = int((time.perf_counter() - start) * 1000)

        delivery.status_code = resp.status_code
        delivery.response_body = resp.text[:4096]
        delivery.duration_ms = elapsed_ms
        delivery.success = 200 <= resp.status_code < 300
    except Exception as exc:
        delivery.status_code = 0
        delivery.response_body = str(exc)[:4096]
        delivery.success = False

    db.add(delivery)
    hook.last_triggered_at = datetime.now(timezone.utc)
    db.commit()
