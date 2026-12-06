"""SaaS platform models — organizations, plans, payments, and usage metering.

Enterprise multi-tenant architecture:
- Organizations are the top-level tenant container
- Each organization has a subscription plan (free/pro/business/enterprise)
- Plans have quotas (samples/month, sandbox runs, storage, API calls)
- Usage is metered and enforced against plan quotas
- Payments are processed via Stripe
- Admin panel provides platform-wide oversight
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Table,
    Column,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# --- Plan definitions -------------------------------------------------------
class PlanTier(str, Enum):
    FREE = "free"
    PRO = "pro"
    BUSINESS = "business"
    ENTERPRISE = "enterprise"


# Default plan quotas (can be overridden per-organization)
PLAN_QUOTAS: dict[str, dict] = {
    "free": {
        "samples_per_month": 10,
        "sandbox_runs_per_month": 5,
        "storage_mb": 100,
        "api_calls_per_day": 100,
        "max_members": 1,
        "malwarebazaar_lookups": False,
        "windows_sandbox": False,
        "priority_queue": False,
        "sla": None,
        "price_monthly": 0,
        "price_yearly": 0,
    },
    "pro": {
        "samples_per_month": 100,
        "sandbox_runs_per_month": 50,
        "storage_mb": 1024,
        "api_calls_per_day": 1000,
        "max_members": 5,
        "malwarebazaar_lookups": True,
        "windows_sandbox": False,
        "priority_queue": False,
        "sla": None,
        "price_monthly": 99,
        "price_yearly": 990,
    },
    "business": {
        "samples_per_month": 1000,
        "sandbox_runs_per_month": 500,
        "storage_mb": 10240,
        "api_calls_per_day": 10000,
        "max_members": 25,
        "malwarebazaar_lookups": True,
        "windows_sandbox": True,
        "priority_queue": True,
        "sla": "99.9%",
        "price_monthly": 499,
        "price_yearly": 4990,
    },
    "enterprise": {
        "samples_per_month": -1,  # unlimited
        "sandbox_runs_per_month": -1,
        "storage_mb": -1,
        "api_calls_per_day": -1,
        "max_members": -1,
        "malwarebazaar_lookups": True,
        "windows_sandbox": True,
        "priority_queue": True,
        "sla": "99.99%",
        "price_monthly": -1,  # custom
        "price_yearly": -1,
    },
}


class Organization(Base):
    """Top-level tenant container."""
    __tablename__ = "organizations"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255), index=True)
    slug: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    plan_tier: Mapped[str] = mapped_column(String(32), default=PlanTier.FREE)
    plan_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    billing_email: Mapped[str] = mapped_column(String(255), default="")
    stripe_customer_id: Mapped[str] = mapped_column(String(255), default="")
    stripe_subscription_id: Mapped[str] = mapped_column(String(255), default="")
    quotas: Mapped[dict] = mapped_column(JSON, default=dict)
    metadata_: Mapped[dict] = mapped_column("metadata", JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    members: Mapped[list["OrganizationMember"]] = relationship(back_populates="organization", cascade="all, delete-orphan")
    api_keys: Mapped[list["APIKey"]] = relationship(back_populates="organization", cascade="all, delete-orphan")
    usage_records: Mapped[list["UsageRecord"]] = relationship(back_populates="organization", cascade="all, delete-orphan")
    invoices: Mapped[list["Invoice"]] = relationship(back_populates="organization", cascade="all, delete-orphan")


class OrganizationMember(Base):
    """User membership in an organization with role."""
    __tablename__ = "organization_members"

    id: Mapped[int] = mapped_column(primary_key=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    role: Mapped[str] = mapped_column(String(32), default="member")
    joined_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    organization: Mapped[Organization] = relationship(back_populates="members")


class APIKey(Base):
    """API key for programmatic access to the platform."""
    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(primary_key=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(128))
    key_hash: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    key_prefix: Mapped[str] = mapped_column(String(8), index=True)
    scopes: Mapped[list] = mapped_column(JSON, default=list)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    organization: Mapped[Organization] = relationship(back_populates="api_keys")


class UsageRecord(Base):
    """Metered usage for an organization."""
    __tablename__ = "usage_records"

    id: Mapped[int] = mapped_column(primary_key=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"))
    metric: Mapped[str] = mapped_column(String(64), index=True)
    quantity: Mapped[int] = mapped_column(Integer, default=1)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    organization: Mapped[Organization] = relationship(back_populates="usage_records")


class Invoice(Base):
    """Billing invoice for an organization."""
    __tablename__ = "invoices"

    id: Mapped[int] = mapped_column(primary_key=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"))
    stripe_invoice_id: Mapped[str] = mapped_column(String(255), default="")
    amount_cents: Mapped[int] = mapped_column(Integer, default=0)
    currency: Mapped[str] = mapped_column(String(8), default="usd")
    status: Mapped[str] = mapped_column(String(32), default="draft")
    period_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    period_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    pdf_url: Mapped[str] = mapped_column(String(1024), default="")
    metadata_: Mapped[dict] = mapped_column("metadata", JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    paid_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    organization: Mapped[Organization] = relationship(back_populates="invoices")


class PaymentMethod(Base):
    """Stored payment method for an organization."""
    __tablename__ = "payment_methods"

    id: Mapped[int] = mapped_column(primary_key=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"))
    stripe_payment_method_id: Mapped[str] = mapped_column(String(255), default="")
    type: Mapped[str] = mapped_column(String(32), default="card")
    last4: Mapped[str] = mapped_column(String(4), default="")
    brand: Mapped[str] = mapped_column(String(32), default="")
    exp_month: Mapped[int] = mapped_column(Integer, default=0)
    exp_year: Mapped[int] = mapped_column(Integer, default=0)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
