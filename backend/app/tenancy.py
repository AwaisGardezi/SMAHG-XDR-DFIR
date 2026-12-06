"""Multi-tenant isolation.

The platform models organizations, plans and invoices, but until now the
*forensic data* carried no tenant key at all: `Sample`, `Case`, `Evidence`,
`Analysis`, `IOC`, `YARARule` and friends had no `organization_id`, so every
authenticated user could read every other organization's cases, samples and
indicators. Organizations were a billing concept, not a security boundary.

This module supplies the missing boundary, in three parts:

1. `TenantMixin` gives a model an indexed `organization_id`.
2. A session-level hook **automatically filters every read** of a tenant-owned
   model to the active organization. New query sites are therefore safe by
   default — forgetting to add a `.filter()` cannot leak, because the filter is
   applied at the session, not in the router.
3. `before_flush` stamps `organization_id` on new rows, so a row cannot be
   created orphaned from its tenant.

Two independent properties matter and are deliberately kept separate:

* **Isolation** — a query for another tenant's row returns nothing.
* **Attribution** — a row that is written belongs to exactly one tenant.

`isolation` is the security property; `attribution` is what makes it possible.

The escape hatch is explicit and narrow: `bypass_tenant()` is for the operator
console and the organization-management endpoints, which legitimately span
tenants. It is a context manager, not a global flag, so a bypass cannot leak
across requests even under a thread pool.

Filtering is skipped when no tenant is active (a request with no credentials,
a CLI script, a unit test that never logs in). That keeps background jobs and
single-tenant deployments working, and it is why the test suite can exercise
both modes. It is *not* a licence for a router to skip resolution: the request
middleware resolves a tenant whenever credentials are present, and
`tests/test_tenancy.py` asserts cross-tenant reads stay empty.
"""
from __future__ import annotations

import logging
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator

from sqlalchemy import ForeignKey, bindparam, event
from sqlalchemy.orm import Mapped, Session, mapped_column, with_loader_criteria

from .database import Base, register_models

logger = logging.getLogger("smahg.tenancy")

#: Slug of the organization that pre-dates multi-tenancy. Every row created
#: before isolation existed is backfilled into it, so an existing deployment
#: upgrades without losing visibility of its own corpus.
DEFAULT_ORG_SLUG = "default"

#: The organization the current unit of work may touch. `None` means no tenant
#: is active, in which case no filtering is applied — see the module docstring.
_current_org: ContextVar[int | None] = ContextVar("smahg_current_org", default=None)
_bypass: ContextVar[bool] = ContextVar("smahg_tenant_bypass", default=False)

#: The organization that *unattributed writes* belong to.
#:
#: Set once at boot by `_bootstrap_tenancy`, after it has created the default
#: organization. It exists because "no tenant is active" and "belongs to nobody"
#: are different answers, and conflating them is a silent blackout: a row written
#: by a background thread, a seed script or a CLI carries a NULL
#: `organization_id`, and because reads are filtered at the session every
#: authenticated caller then filters it out. The row exists, is used by the
#: analyzer, and never appears in the interface.
#:
#: This is the write-time counterpart of `backfill_tenant_column`, which
#: attributes the rows that predate isolation. Doing it at write time is what
#: stops the blackout from recurring for rows created *after* the upgrade — the
#: analyzer runs on a worker thread, and `ContextVar`s are not inherited by new
#: threads, so `_current_org` is empty there no matter what the request set.
#:
#: A plain module global rather than a `ContextVar` on purpose: every thread must
#: see it, and it is written once.
_default_org_id: int | None = None


def set_default_organization(org_id: int | None) -> None:
    """Record which organization unattributed writes belong to.

    Called at boot once the default organization exists. Idempotent.
    """
    global _default_org_id
    _default_org_id = org_id


def default_organization_id() -> int | None:
    """The organization unattributed writes are attributed to, or None."""
    return _default_org_id

#: Models that are deliberately shared by every tenant. Listed explicitly so
#: that adding a model is a decision rather than an oversight: anything not
#: here and not a SaaS container gets the mixin.
GLOBAL_TABLES = frozenset(
    {
        "users",  # identity is platform-wide; membership carries the tenant
        "user_api_keys",  # personal provider credentials, keyed by user
        "news_items",  # one public RSS feed serves everyone
        "ml_models",  # installed model artefacts are shared, not case evidence
        "intel_records",  # shared threat intelligence: a corpus, not a secret
        "intel_samples",
        "id_counters",  # global human-readable ID minting
        "organizations",  # the tenant containers themselves
        "organization_members",
        "api_keys",
        "invoices",
        "payment_methods",
        "webhooks",  # already scoped by its own organization_id
        "webhook_deliveries",
    }
)

_tenant_models_cache: list[type] | None = None


def _load_model_graph() -> None:
    """Import every module that maps a table, before the registry is read.

    `TenantMixin` puts a foreign key on `organizations.id`, but that table is
    declared in `models_saas`, which `models` never imports. A process that
    imports only `app.models` therefore builds a metadata whose tenant tables
    point at a table that does not exist, and the first flush of a tenant row
    dies with::

        NoReferencedTableError: Foreign key associated with column
        'yara_rules.organization_id' could not find table 'organizations'

    — a message that names the wrong thing entirely, since the FK is fine and the
    *import* is what is missing. It bit a probe within a minute of being written,
    so it would have bitten a script, a CLI entry point or a future test helper.

    Done here rather than in each caller because `tenant_models()` already has to
    be the point at which the registry is known to be populated, which makes it
    the right place to make sure it *can* be. Nothing calls `tenant_models()` at
    import time.

    The module list and the imports now live in `database.register_models`, so
    that this path and the schema-creation path cannot disagree about which
    modules constitute "the model graph" — they used to keep separate lists, and
    this one omitted `models_webhooks`. The swallow is kept: `tenant_models()` is
    called during normal reads and must not raise, and the empty-registry guard
    in its caller already fails closed and loudly. `create_schema()` is the
    opposite case and deliberately does *not* swallow.
    """
    try:
        register_models()
    except Exception:  # pragma: no cover - defensive
        logger.debug("could not preload the model graph", exc_info=True)


def _enumerate_tenant_models() -> list[type]:
    """Scan the mapper registry for classes carrying the tenant mixin.

    Split out from :func:`tenant_models` so the "an empty result is never
    cached" invariant can be tested directly: a test can make this return `[]`
    and assert the cache stays empty, which is otherwise impossible to reach
    without unimporting `app.models`.
    """
    found: list[type] = []
    for mapper in Base.registry.mappers:
        cls = mapper.class_
        table = getattr(cls, "__tablename__", "")
        if table in GLOBAL_TABLES:
            continue
        if issubclass(cls, TenantMixin):
            found.append(cls)
    return found


def tenant_models() -> list[type]:
    """Every mapped class that carries the tenant mixin.

    Resolved lazily from the mapper registry because `models.py` is still being
    imported while this module loads — enumerating at import time would see only
    the models defined so far.

    An **empty** result is never cached. It does not mean "this platform has no
    tenant tables"; it means the registry has not been populated yet, i.e.
    `app.models` has not been imported by whoever called this. Caching that
    answer disables two things at once for the life of the process:

    * :func:`migrate_tenant_columns` becomes a silent no-op, so a database that
      predates tenant isolation keeps its schema and every ORM query against it
      fails with `no such column: <table>.organization_id`;
    * the `do_orm_execute` filter below returns early, so **tenant isolation
      stops being applied** and every organization reads every other
      organization's rows.

    Both were observed: a probe that imported `app.tenancy` without `app.models`
    got `tenant_models() == []`, the migration reported `added: []` on a
    database missing all 18 columns, and the fail-open branch was one line away
    from serving cross-tenant data. Returning an empty list without caching it
    lets the next caller — which will have the models loaded — get the real
    answer.
    """
    global _tenant_models_cache
    if _tenant_models_cache is None:
        _load_model_graph()
        found = _enumerate_tenant_models()
        if not found:
            return []
        _tenant_models_cache = found
    return _tenant_models_cache


class TenantMixin:
    """Marks a model as owned by exactly one organization.

    `nullable=True` is deliberate: it lets a pre-existing database be upgraded
    with a plain `ADD COLUMN` and then backfilled, instead of requiring a table
    rebuild. New rows are stamped at flush time, and the isolation tests assert
    that an unbackfilled row is invisible rather than universally visible.
    """

    organization_id: Mapped[int | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"),
        index=True,
        nullable=True,
    )


# --- Context management -----------------------------------------------------
def current_organization_id() -> int | None:
    return _current_org.get()


def set_current_organization(org_id: int | None) -> None:
    """Set the active tenant for the rest of this task/request."""
    _current_org.set(org_id)


@contextmanager
def bypass_tenant() -> Iterator[None]:
    """Run a query without tenant filtering.

    For the operator console and organization management only. Scoped to a
    `with` block so it cannot outlive the statement that needed it.
    """
    token = _bypass.set(True)
    try:
        yield
    finally:
        _bypass.reset(token)


@contextmanager
def as_tenant(org_id: int | None) -> Iterator[None]:
    """Run a block as a specific organization (seed scripts, tests, migration)."""
    token = _current_org.set(org_id)
    try:
        yield
    finally:
        _current_org.reset(token)


# --- Automatic scoping ------------------------------------------------------
@event.listens_for(Session, "do_orm_execute")
def _scope_statement_to_tenant(state) -> None:
    """Attach a tenant predicate to every read of a tenant-owned model.

    Applied to the session rather than to each router, which is the whole point:
    a new endpoint cannot forget to scope itself. `include_aliases` extends the
    predicate to aliased and joined forms, and relationship loads are covered
    too, so `case.samples` cannot smuggle another tenant's rows in.
    """
    if not (state.is_select or state.is_relationship_load or state.is_update or state.is_delete):
        return
    if _bypass.get():
        return
    org_id = _current_org.get()
    if org_id is None:
        return

    models = tenant_models()
    if not models:
        # Fail closed, not open. A query is executing against a tenant-scoped
        # model, so the registry demonstrably is populated — an empty list here
        # means `app.models` was never imported, and `return`ing would run the
        # statement with no organization filter and hand one tenant another's
        # rows. A loud failure is the only safe answer.
        raise RuntimeError(
            "tenant filtering is active but no tenant models are mapped — "
            "app.models must be imported before any session is used"
        )

    # The tenant id is passed as an explicit bind parameter rather than closed
    # over in a lambda. A lambda's captured value is rendered into the criteria
    # at construction and — with the statement cache in play — the *first* value
    # that compiled a given query shape is the one reused. In practice that meant
    # the second request in a process still filtered on the first request's
    # organization, so tenant B read tenant A's rows while the emitted SQL looked
    # correct (`WHERE cases.organization_id = ?`) and the bound value was stale.
    # A named bindparam is part of the execution parameters, so it cannot go
    # stale between requests.
    tenant_param = bindparam("smahg_tenant_id", org_id)
    criteria = [
        with_loader_criteria(
            model,
            model.organization_id == tenant_param,
            include_aliases=True,
        )
        for model in models
    ]
    state.statement = state.statement.options(*criteria)


@event.listens_for(Session, "before_flush")
def _stamp_new_rows_with_tenant(session: Session, flush_context, instances) -> None:
    """Attribute every new tenant-owned row to the active organization.

    Rows are stamped here rather than at each `Model(...)` call site for the same
    reason reads are filtered at the session: there are dozens of creation sites
    and only one flush.

    With no request context the default organization is used instead of leaving
    the column NULL. NULL is not "unknown", it is *invisible*: the read filter
    compares against the caller's organization, so an unattributed row is hidden
    from everyone. The analyzer runs on a worker thread — where `ContextVar`s set
    by the request are absent, since a new thread starts from the defaults — so
    leaving it NULL meant every sample, detection and indicator produced by an
    analysis was written and then never shown.

    When even the default organization is unknown (a bare script that never went
    through the app lifespan) the row is left alone rather than guessed at.
    """
    org_id = _current_org.get()
    if org_id is None:
        org_id = _default_org_id
    # `<= 0` also covers NO_ORG: a caller who belongs to no organization must
    # not have rows attributed to a sentinel that no organization owns.
    if org_id is None or org_id <= 0:
        return
    for obj in session.new:
        if not isinstance(obj, TenantMixin):
            continue
        if getattr(obj, "organization_id", None) is None:
            obj.organization_id = org_id


# --- Resolution -------------------------------------------------------------
#: Filter value used when a tenant is being enforced but the caller has none.
#: Chosen over "no filter" deliberately: an authenticated user who belongs to no
#: organization must see *nothing*, not *everything*.
NO_ORG = -1


def resolve_organization_id(db: Session, user, requested: int | None = None) -> int | None:
    """Decide which organization a request acts as.

    Order: an explicit request (validated against membership, so the header is
    not a way to read someone else's tenant), then the caller's own membership.
    A user in no organization resolves to `None`, which is a *denial*, not a
    pass — the middleware converts it to `NO_ORG`.
    """
    from .models import Role  # local import: models.py imports this module
    from .models_saas import Organization, OrganizationMember

    if requested is not None:
        if user.role == Role.SUPER_ADMIN:
            org = db.get(Organization, requested)
            if org is not None and org.is_active:
                return org.id
        member = (
            db.query(OrganizationMember)
            .filter(
                OrganizationMember.user_id == user.id,
                OrganizationMember.organization_id == requested,
            )
            .first()
        )
        if member is not None:
            return member.organization_id
        # An explicit request for an organization the caller does not belong to
        # is refused rather than silently downgraded — a downgrade would look
        # like "the data is gone" instead of "you may not read that".
        raise PermissionError(
            f"User {user.id} is not a member of organization {requested}"
        )

    membership = (
        db.query(OrganizationMember)
        .filter(OrganizationMember.user_id == user.id)
        .order_by(OrganizationMember.id)
        .first()
    )
    return membership.organization_id if membership else None


def ensure_default_organization(db: Session, org_name: str = "Default Organization"):
    """Return the pre-multi-tenancy organization, creating it if needed.

    Exists so an existing deployment upgrades in place: every row that predates
    isolation is backfilled into this organization, and the bootstrap admin is
    made its owner, so the corpus that was visible yesterday is visible today.
    """
    from .models_saas import Organization, OrganizationMember, PlanTier, PLAN_QUOTAS

    org = db.query(Organization).filter(Organization.slug == DEFAULT_ORG_SLUG).first()
    if org is not None:
        return org
    org = Organization(
        name=org_name,
        slug=DEFAULT_ORG_SLUG,
        plan_tier=PlanTier.ENTERPRISE.value,
        # The default organization holds whatever the instance already had, so a
        # plan quota here would lock an existing user out of their own data.
        quotas={k: -1 for k in PLAN_QUOTAS[PlanTier.ENTERPRISE.value]},
        is_active=True,
    )
    db.add(org)
    db.commit()
    db.refresh(org)
    return org


def migrate_tenant_columns(engine) -> list[str]:
    """Add `organization_id` to tenant tables that predate isolation.

    Dialect-agnostic on purpose. `Base.metadata.create_all()` adds the column to
a green-field database but never alters an existing table, so an instance
    that already holds a corpus needs an explicit `ADD COLUMN`. `nullable=True`
    on the mixin is what makes this a cheap ALTER instead of a table rebuild;
    the backfill below then fills it in.
    """
    from sqlalchemy import inspect as sa_inspect, text

    models = tenant_models()
    if not models:
        # Without this the loop below has nothing to iterate and the function
        # reports `added: []` — indistinguishable from "already migrated" — on a
        # database that is missing every column it was supposed to add. That
        # exact silent success is how `data/smahg.db` came to be unreadable.
        raise RuntimeError(
            "tenant migration cannot run: no tenant models are mapped. "
            "Import app.models before calling this."
        )

    inspector = sa_inspect(engine)
    present = set(inspector.get_table_names())
    added: list[str] = []

    with engine.begin() as conn:
        for model in models:
            table = model.__tablename__
            if table not in present:
                continue
            columns = {c["name"] for c in inspector.get_columns(table)}
            if "organization_id" not in columns:
                conn.execute(
                    text(f"ALTER TABLE {table} ADD COLUMN organization_id INTEGER")
                )
                added.append(table)
            # `create_all` also will not add an index to an existing table, and
            # every tenant-scoped read filters on this column.
            conn.execute(
                text(
                    f"CREATE INDEX IF NOT EXISTS ix_{table}_organization_id "
                    f"ON {table}(organization_id)"
                )
            )
    if added:
        logger.info("tenancy: added organization_id to %d table(s): %s", len(added), added)
    return added


def backfill_tenant_column(engine, org_id: int) -> dict[str, int]:
    """Attribute every pre-isolation row to `org_id`.

    Only rows that are still NULL are touched, so the migration is idempotent
    and will never move a row that already belongs to a tenant.
    """
    from sqlalchemy import inspect as sa_inspect, text

    inspector = sa_inspect(engine)
    present = set(inspector.get_table_names())
    moved: dict[str, int] = {}

    with engine.begin() as conn:
        for model in tenant_models():
            table = model.__tablename__
            if table not in present:
                continue
            columns = {c["name"] for c in inspector.get_columns(table)}
            if "organization_id" not in columns:
                continue
            result = conn.execute(
                text(
                    f"UPDATE {table} SET organization_id = :org "
                    f"WHERE organization_id IS NULL"
                ),
                {"org": org_id},
            )
            if result.rowcount:
                moved[table] = result.rowcount
    if moved:
        logger.info("tenancy: backfilled %s into organization %s", moved, org_id)
    return moved


def ensure_membership(db: Session, user, org, role: str = "member") -> None:
    """Idempotently add `user` to `org`."""
    from .models_saas import OrganizationMember

    existing = (
        db.query(OrganizationMember)
        .filter(
            OrganizationMember.user_id == user.id,
            OrganizationMember.organization_id == org.id,
        )
        .first()
    )
    if existing is not None:
        return
    db.add(OrganizationMember(organization_id=org.id, user_id=user.id, role=role))
    db.commit()
