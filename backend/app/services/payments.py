"""Stripe payment processing service.

Handles subscription lifecycle:
- Customer creation and management
- Subscription creation/cancellation
- Payment method management
- Invoice generation and tracking
- Webhook handling for async events
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from ..config import settings
from ..models_saas import Invoice, Organization, PaymentMethod, PlanTier, PLAN_QUOTAS

logger = logging.getLogger("smahg.payments")


class PaymentService:
    """Stripe payment processing with fallback for offline mode.

    ``_enabled`` means *this deployment can take money*, not *the SDK imported*.
    The two were conflated, and the consequence was a real defect: on any host
    with the `stripe` package installed but no key configured, every billing
    action skipped the offline fallback, called Stripe unauthenticated, and
    surfaced a raw SDK error ("No API key provided…") to the analyst. Requiring a
    secret key is what makes the offline branch reachable.
    """

    def __init__(self) -> None:
        self._stripe = None
        self._enabled = False
        key = (getattr(settings, "stripe_secret_key", "") or "").strip()
        if not key:
            logger.info(
                "Stripe secret key not configured — billing runs in offline mode "
                "(plan changes are applied locally)"
            )
            return
        try:
            import stripe

            stripe.api_key = key
            stripe.api_version = getattr(settings, "stripe_api_version", None) or None
            self._stripe = stripe
            self._enabled = True
        except ImportError:
            logger.warning("Stripe SDK not available — running in offline mode")

    def create_customer(self, db: Session, org: Organization) -> str:
        """Create a Stripe customer for an organization."""
        if not self._enabled:
            return f"offline_{org.id}"
        try:
            customer = self._stripe.Customer.create(
                name=org.name,
                email=org.billing_email,
                metadata={"organization_id": org.id},
            )
            org.stripe_customer_id = customer.id
            db.commit()
            return customer.id
        except Exception as exc:
            logger.error("Failed to create Stripe customer: %s", exc)
            return ""

    def create_subscription(self, db: Session, org: Organization, tier: PlanTier) -> dict:
        """Create a subscription for an organization."""
        if tier not in PLAN_QUOTAS:
            return {"success": False, "error": f"Unknown plan tier: {tier}"}

        quotas = PLAN_QUOTAS[tier]
        price = quotas["price_monthly"]

        if not self._enabled:
            org.plan_tier = tier.value
            org.quotas = quotas
            org.plan_expires_at = datetime.now(timezone.utc)
            db.commit()
            return {
                "success": True,
                "subscription_id": f"offline_sub_{org.id}",
                "tier": tier.value,
                "price": price,
            }

        try:
            if not org.stripe_customer_id:
                self.create_customer(db, org)

            subscription = self._stripe.Subscription.create(
                customer=org.stripe_customer_id,
                items=[{"price_data": {
                    "currency": "usd",
                    "product_data": {"name": f"SMAHG {tier.value.title()}"},
                    "unit_amount": price * 100,
                    "recurring": {"interval": "month"},
                }}],
                metadata={"organization_id": org.id, "tier": tier.value},
            )
            org.plan_tier = tier.value
            org.stripe_subscription_id = subscription.id
            org.quotas = quotas
            org.plan_expires_at = datetime.fromtimestamp(
                subscription.current_period_end, tz=timezone.utc
            )
            db.commit()
            return {
                "success": True,
                "subscription_id": subscription.id,
                "tier": tier.value,
                "price": price,
                "status": subscription.status,
            }
        except Exception as exc:
            logger.error("Failed to create subscription: %s", exc)
            return {"success": False, "error": str(exc)}

    def cancel_subscription(self, db: Session, org: Organization) -> dict:
        """Cancel an organization's subscription."""
        if not self._enabled:
            org.plan_tier = PlanTier.FREE.value
            org.quotas = PLAN_QUOTAS[PlanTier.FREE]
            org.plan_expires_at = None
            db.commit()
            return {"success": True}

        try:
            if org.stripe_subscription_id:
                self._stripe.Subscription.cancel(org.stripe_subscription_id)
            org.plan_tier = PlanTier.FREE.value
            org.quotas = PLAN_QUOTAS[PlanTier.FREE]
            db.commit()
            return {"success": True}
        except Exception as exc:
            logger.error("Failed to cancel subscription: %s", exc)
            return {"success": False, "error": str(exc)}

    def create_setup_intent(self, org: Organization) -> dict:
        """Create a SetupIntent for collecting payment method."""
        if not self._enabled:
            return {"client_secret": f"offline_setup_{org.id}"}
        try:
            intent = self._stripe.SetupIntent.create(
                customer=org.stripe_customer_id,
                payment_method_types=["card"],
            )
            return {"client_secret": intent.client_secret}
        except Exception as exc:
            logger.error("Failed to create setup intent: %s", exc)
            return {"error": str(exc)}

    def list_payment_methods(self, db: Session, org: Organization) -> list[dict]:
        """List stored payment methods for an organization."""
        methods = db.query(PaymentMethod).filter(
            PaymentMethod.organization_id == org.id
        ).all()
        return [{
            "id": m.id,
            "type": m.type,
            "last4": m.last4,
            "brand": m.brand,
            "exp_month": m.exp_month,
            "exp_year": m.exp_year,
            "is_default": m.is_default,
        } for m in methods]

    def create_invoice(self, db: Session, org: Organization, amount_cents: int, description: str) -> Invoice:
        """Create an invoice for an organization."""
        invoice = Invoice(
            organization_id=org.id,
            amount_cents=amount_cents,
            currency="usd",
            status="draft",
            period_start=datetime.now(timezone.utc),
            period_end=datetime.now(timezone.utc),
        )
        db.add(invoice)
        db.commit()
        db.refresh(invoice)
        return invoice

    def handle_webhook(self, db: Session, payload: bytes, sig_header: str) -> dict:
        """Handle a Stripe webhook event."""
        try:
            import json
            event = json.loads(payload)
            event_type = event.get("type", "")
            if event_type == "invoice.paid":
                pass
            elif event_type == "customer.subscription.deleted":
                pass
            return {"received": True}
        except Exception as exc:
            logger.error("Webhook handling error: %s", exc)
            return {"error": str(exc)}


payment_service = PaymentService()
