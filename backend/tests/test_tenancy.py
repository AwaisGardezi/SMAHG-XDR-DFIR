"""Tenant isolation.

The platform modelled organizations, plans, invoices and quotas before any of
its *forensic* data carried a tenant key: `Sample`, `Case`, `Evidence`,
`Analysis`, `IOC` and `YARARule` had no `organization_id`. Organizations were a
billing concept, not a security boundary, so every authenticated user on the
instance could read every other organization's cases, samples and indicators.

Two properties are tested separately, because they fail separately:

* **Isolation** — org A cannot read org B's rows, including by asking for them
  with an explicit `X-Org-Id`.
* **Attribution** — a row that is written lands in exactly one organization, and
  an authenticated user who belongs to none sees nothing rather than everything.

The last test is a guard rather than a behaviour: it fails when a new model is
added without a tenancy decision, which is how this gap opened in the first
place.
"""
from __future__ import annotations

import hashlib

import pytest
from fastapi.testclient import TestClient

from app.database import SessionLocal
from app.main import app
from app.models import Case, Role, Sample, User
from app.models_saas import Organization, OrganizationMember, PlanTier, PLAN_QUOTAS
from app.security import create_access_token, hash_password
from app.tenancy import (
    GLOBAL_TABLES,
    DEFAULT_ORG_SLUG,
    NO_ORG,
    as_tenant,
    bypass_tenant,
    tenant_models,
)

PASSWORD = "Isolation!2026"


def _org(db, name: str, slug: str) -> Organization:
    org = Organization(
        name=name,
        slug=slug,
        plan_tier=PlanTier.FREE.value,
        quotas=PLAN_QUOTAS[PlanTier.FREE.value],
    )
    db.add(org)
    db.commit()
    db.refresh(org)
    return org


def _user(db, username: str, role: str = Role.SOC_MANAGER) -> User:
    user = User(
        username=username,
        email=f"{username}@example.test",
        password_hash=hash_password(PASSWORD),
        role=role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _join(db, org: Organization, user: User, role: str = "owner") -> None:
    db.add(OrganizationMember(organization_id=org.id, user_id=user.id, role=role))
    db.commit()


def _two_tenants(suffix: str):
    """Two organizations, each with one member. Written in one place so every
    test exercises the same shape rather than its own idea of a tenant."""
    db = SessionLocal()
    try:
        alpha = _org(db, f"Alpha {suffix}", f"alpha-{suffix}")
        beta = _org(db, f"Beta {suffix}", f"beta-{suffix}")
        alice = _user(db, f"alice_{suffix}")
        bob = _user(db, f"bob_{suffix}")
        _join(db, alpha, alice)
        _join(db, beta, bob)
        return (
            (alpha.id, alice.id, create_access_token(alice)),
            (beta.id, bob.id, create_access_token(bob)),
        )
    finally:
        db.close()


def _h(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_cases_do_not_cross_organizations():
    """The original bug: Alpha's case was listed to Beta."""
    with TestClient(app) as client:
        (alpha_id, _, alpha_token), (beta_id, _, beta_token) = _two_tenants("cases")

        created = client.post(
            "/api/v1/cases",
            json={"title": "Alpha ransomware intrusion", "severity": "CRITICAL"},
            headers=_h(alpha_token),
        )
        assert created.status_code == 201, created.text
        case_number = created.json()["case_number"]

        alpha_titles = [c["title"] for c in client.get("/api/v1/cases", headers=_h(alpha_token)).json()]
        beta_titles = [c["title"] for c in client.get("/api/v1/cases", headers=_h(beta_token)).json()]

        assert "Alpha ransomware intrusion" in alpha_titles
        assert "Alpha ransomware intrusion" not in beta_titles, (
            "Beta can read Alpha's case — tenant isolation is not enforced"
        )

        # Fetching by identifier must not be a way around the list filter.
        assert client.get(f"/api/v1/cases/{case_number}", headers=_h(beta_token)).status_code == 404


def test_samples_do_not_cross_organizations():
    with TestClient(app) as client:
        (alpha_id, _, alpha_token), (beta_id, _, beta_token) = _two_tenants("samples")

        digest = hashlib.sha256(b"alpha-only-malware").hexdigest()
        db = SessionLocal()
        try:
            with as_tenant(alpha_id):
                db.add(
                    Sample(
                        sample_id="SMP-TENANT-A",
                        filename="alpha.exe",
                        sha256=digest,
                        status="COMPLETED",
                    )
                )
                db.commit()
        finally:
            db.close()

        alpha_hashes = [s["sha256"] for s in client.get("/api/v1/samples", headers=_h(alpha_token)).json()]
        beta_hashes = [s["sha256"] for s in client.get("/api/v1/samples", headers=_h(beta_token)).json()]

        assert digest in alpha_hashes
        assert digest not in beta_hashes, (
            "Beta can read Alpha's sample — tenant isolation is not enforced"
        )
        assert client.get(f"/api/v1/samples/{digest}", headers=_h(beta_token)).status_code == 404


def test_an_explicit_org_header_grants_nothing():
    """`X-Org-Id` selects among organizations you already own. Asking for
    someone else's must not be a read primitive."""
    with TestClient(app) as client:
        (_, _, alpha_token), (beta_id, _, _) = _two_tenants("header")

        created = client.post(
            "/api/v1/cases",
            json={"title": "Alpha secret case"},
            headers=_h(alpha_token),
        )
        assert created.status_code == 201

        # Alpha's own member points the header at Beta.
        resp = client.get("/api/v1/cases", headers={**_h(alpha_token), "X-Org-Id": str(beta_id)})
        titles = [c["title"] for c in resp.json()]
        assert "Alpha secret case" not in titles
        assert titles == [], (
            "pointing X-Org-Id at a foreign organization returned data — the "
            "header must be validated against membership"
        )

        # And it must not become a way to *write* into another organization.
        # Either the request is refused, or it is treated as Alpha acting as
        # Alpha. What it must never do is land a row in Beta.
        forged = client.post(
            "/api/v1/cases",
            json={"title": "Forged into Beta"},
            headers={**_h(alpha_token), "X-Org-Id": str(beta_id)},
        )
        assert forged.status_code in (201, 403)
        db = SessionLocal()
        try:
            with bypass_tenant():
                row = db.query(Case).filter(Case.title == "Forged into Beta").first()
            if row is not None:
                assert row.organization_id != beta_id, (
                    "a forged X-Org-Id wrote a row into another tenant"
                )
        finally:
            db.close()


def test_a_user_in_no_organization_sees_nothing():
    """The dangerous alternative is denying by omission: an unaffiliated user
    must not fall back to an unfiltered view of every tenant."""
    with TestClient(app) as client:
        (alpha_id, _, alpha_token), _ = _two_tenants("unaffiliated")

        created = client.post(
            "/api/v1/cases", json={"title": "Alpha case"}, headers=_h(alpha_token)
        )
        assert created.status_code == 201

        db = SessionLocal()
        try:
            orphan = _user(db, "orphan_no_org")
            orphan_token = create_access_token(orphan)
        finally:
            db.close()

        resp = client.get("/api/v1/cases", headers=_h(orphan_token))
        assert resp.status_code in (200, 403)
        assert resp.json() == [] if resp.status_code == 200 else True, (
            "a user with no organization received rows — absence of a tenant "
            "must deny, not fall through to unfiltered access"
        )


def test_written_rows_are_attributed_to_the_active_organization():
    with TestClient(app) as client:
        (alpha_id, _, alpha_token), (beta_id, _, _) = _two_tenants("attribution")

        created = client.post(
            "/api/v1/cases",
            json={"title": "Attribution probe"},
            headers=_h(alpha_token),
        )
        assert created.status_code == 201, created.text
        case_number = created.json()["case_number"]

        db = SessionLocal()
        try:
            with bypass_tenant():
                row = db.query(Case).filter(Case.case_number == case_number).one()
                assert row.organization_id == alpha_id, (
                    f"row landed in organization {row.organization_id}, expected {alpha_id}"
                )
                assert row.organization_id != beta_id
        finally:
            db.close()


def test_the_tenant_filter_is_absent_without_an_active_tenant():
    """Background jobs and CLI tooling run outside a request. They must keep
    working — the filter is scoped to a tenant, not always-on."""
    db = SessionLocal()
    try:
        with bypass_tenant():
            total = db.query(Case).count()
        with as_tenant(NO_ORG):
            denied = db.query(Case).count()
        assert total >= denied
    finally:
        db.close()


def test_the_operator_can_span_tenants_only_through_the_escape_hatch():
    with TestClient(app) as client:
        (alpha_id, _, alpha_token), (beta_id, _, _) = _two_tenants("bypass")

        assert client.post(
            "/api/v1/cases", json={"title": "Alpha"}, headers=_h(alpha_token)
        ).status_code == 201

        db = SessionLocal()
        try:
            # Unscoped: the default context, as a background job would see it.
            assert db.query(Case).filter(Case.title == "Alpha").count() == 1
            # Scoped to the wrong tenant: invisible.
            with as_tenant(beta_id):
                assert db.query(Case).filter(Case.title == "Alpha").count() == 0
            # Explicit, narrow, and it does not outlive the block.
            with bypass_tenant():
                assert db.query(Case).filter(Case.title == "Alpha").count() == 1
            with as_tenant(beta_id):
                assert db.query(Case).filter(Case.title == "Alpha").count() == 0
        finally:
            db.close()


def test_existing_rows_were_backfilled_into_the_default_organization():
    """An upgrade must not hide the corpus an instance already had."""
    with TestClient(app) as client:
        db = SessionLocal()
        try:
            from app.models_saas import Organization as Org

            org = db.query(Org).filter(Org.slug == DEFAULT_ORG_SLUG).first()
            assert org is not None, "bootstrap did not create the default organization"

            admin = db.query(User).filter(User.username == "admin").first()
            assert admin is not None
            member = (
                db.query(OrganizationMember)
                .filter(
                    OrganizationMember.user_id == admin.id,
                    OrganizationMember.organization_id == org.id,
                )
                .first()
            )
            assert member is not None, (
                "the bootstrap admin is not a member of the default organization "
                "and would therefore see none of the instance's existing data"
            )
        finally:
            db.close()


def test_every_tenant_owned_model_declares_its_tenancy():
    """Guard against the original mistake.

    Scoping reads at the session only protects models that opted in, so a model
    added without the mixin would be silently global. This fails on that.
    """
    from sqlalchemy import inspect as sa_inspect

    from app.models_saas import Organization  # noqa: F401  (ensure mapped)

    from app.database import Base

    unscoped = []
    for mapper in Base.registry.mappers:
        cls = mapper.class_
        table = getattr(cls, "__tablename__", "")
        if table in GLOBAL_TABLES:
            continue
        columns = {c.key for c in sa_inspect(cls).columns}
        if "organization_id" not in columns:
            unscoped.append(table)

    assert not unscoped, (
        "these tables are neither globally shared nor tenant-scoped: "
        f"{sorted(unscoped)}. Add TenantMixin, or add the table to "
        "app.tenancy.GLOBAL_TABLES with a reason."
    )
    assert len(tenant_models()) >= 18
