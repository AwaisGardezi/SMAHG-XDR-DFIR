"""Tenant-isolation invariants that a live database actually broke.

Each test here corresponds to a defect observed on the running platform rather
than a hypothetical. The shared shape is a *silent* failure: the code reported
success, or simply stopped filtering, and nothing raised.

1. `tenant_models()` memoised an empty list. Because `models.py` is still being
   imported while `tenancy` loads, a caller that imported `app.tenancy` without
   `app.models` saw an empty mapper registry. Caching `[]` then disabled two
   things for the life of the process: `migrate_tenant_columns` became a no-op
   (so `data/smahg.db` ended up missing `organization_id` on all 18 tenant
   tables and every ORM query failed with `no such column`), and the
   `do_orm_execute` filter returned early — **tenant isolation failed open**.
2. `migrate_tenant_columns` reported `added: []` on a database it had not
   touched, which is indistinguishable from "already migrated".
3. `TenantMixin`'s foreign key targets `organizations`, a table declared in
   `models_saas` that `models` never imports, so a bare `app.tenancy` import
   produced a metadata whose tenant tables pointed at a table that does not
   exist.
4. The fix for (3) went in at the *read* path — `tenant_models()` preloads the
   graph — which left the same hole one layer down. `Base.metadata.create_all()`
   sees only the modules that have already been imported and never calls
   `tenant_models()`, so a caller that went straight to schema creation still
   built an incomplete metadata. Nothing in the application looked wrong,
   because an unrelated router import happened to pull `models_saas` in first.
   It surfaced as `pytest tests/test_services.py` failing on its own and passing
   in a full run — a test file whose result depended on which *other* files
   pytest collected. `database.register_models()` now owns the one list of model
   modules and `create_schema()` goes through it.
"""
from __future__ import annotations

import ast
import inspect
import subprocess
import sys
from pathlib import Path

import pytest

from app import database, models, models_saas, tenancy  # noqa: F401 - models must be mapped
from app.database import Base, SessionLocal, engine

BACKEND = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module", autouse=True)
def _schema():
    """Create the tables.

    These are unit tests of the tenancy hooks, so they do not go through the app
    lifespan — which is what normally calls `create_all`. Without this the
    unfiltered-read test fails with `no such table`, which would look like the
    hook is broken when the schema is simply absent.
    """
    Base.metadata.create_all(bind=engine)
    yield


# --- 1. an empty registry is never memoised ---------------------------------
def test_an_empty_model_registry_is_never_cached(monkeypatch):
    """`[]` means "not loaded yet", not "this platform has no tenant tables"."""
    monkeypatch.setattr(tenancy, "_tenant_models_cache", None)
    monkeypatch.setattr(tenancy, "_enumerate_tenant_models", lambda: [])

    assert tenancy.tenant_models() == []
    # The defect: assigning `[]` to the cache made the empty answer permanent.
    assert tenancy._tenant_models_cache is None


def test_the_real_registry_is_cached_once_it_is_readable():
    tenancy._tenant_models_cache = None

    found = tenancy.tenant_models()

    assert len(found) >= 18
    # Caching the *real* answer is the whole point — this runs per request.
    assert tenancy._tenant_models_cache is found
    assert found is tenancy.tenant_models()


def test_a_tenant_scoped_read_fails_closed_when_no_models_are_mapped(monkeypatch):
    """The fail-open branch this replaced returned the unfiltered statement.

    A query executing against a tenant-owned model means the registry is
    demonstrably populated, so an empty list can only mean `app.models` was never
    imported. Running the statement anyway would hand one organization another's
    rows, so the only safe answer is a loud failure.
    """
    monkeypatch.setattr(tenancy, "tenant_models", lambda: [])

    db = SessionLocal()
    try:
        with tenancy.as_tenant(1):
            with pytest.raises(RuntimeError, match="no tenant models are mapped"):
                db.query(models.Sample).all()
    finally:
        db.close()


def test_an_unfiltered_read_sees_rows_that_a_tenant_scoped_read_does_not():
    """Single-tenant use keeps working; a scoped read genuinely filters.

    Two halves of one property. With no tenant active the hook must step aside —
    a CLI, a background job and the analyzer all run that way, and filtering them
    to nothing would break the platform in a way that looks like data loss. With
    a tenant active the predicate must actually apply, which is what "fails
    closed" means in practice.
    """
    db = SessionLocal()
    try:
        db.add(models.YARARule(
            name="tenancy_invariant_probe", source="test",
            content="rule tenancy_invariant_probe { condition: true }",
            compile_status="compiled", enabled=True,
        ))
        db.commit()

        unfiltered = db.query(models.YARARule).count()
        with tenancy.as_tenant(999_999):
            scoped = db.query(models.YARARule).count()

        assert unfiltered > 0
        assert scoped == 0
    finally:
        db.rollback()
        db.query(models.YARARule).filter(
            models.YARARule.name == "tenancy_invariant_probe"
        ).delete()
        db.commit()
        db.close()


# --- 2. the migration refuses to report a false success ----------------------
def test_the_migration_refuses_to_run_without_models(monkeypatch):
    """`added: []` must never mean "I did nothing and cannot tell you"."""
    monkeypatch.setattr(tenancy, "tenant_models", lambda: [])

    with pytest.raises(RuntimeError, match="no tenant models are mapped"):
        tenancy.migrate_tenant_columns(engine)


def test_the_migration_is_idempotent_on_an_already_migrated_database():
    """On a database that genuinely has the columns it reports no additions."""
    assert tenancy.migrate_tenant_columns(engine) == []


# --- 3. the foreign key target must be mapped -------------------------------
def test_the_tenant_foreign_key_target_is_mapped():
    assert "organizations" in Base.metadata.tables
    keys = Base.metadata.tables["yara_rules"].c.organization_id.foreign_keys
    assert {fk.target_fullname for fk in keys} == {"organizations.id"}


def test_a_bare_tenancy_import_still_maps_the_whole_graph():
    """Import order must not be able to produce an unusable metadata.

    Runs in a subprocess because the failure depends on which modules have been
    imported, and inside pytest's process `app.models` always already has been.
    Before `tenant_models()` preloaded the graph, this printed `0` and `False`,
    and the first flush of a tenant row died with `NoReferencedTableError: ...
    could not find table 'organizations'`.
    """
    script = (
        "from app import tenancy\n"
        "from app.database import Base\n"
        "print(len(tenancy.tenant_models()))\n"
        "print('organizations' in Base.metadata.tables)\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(BACKEND), capture_output=True, text=True, timeout=180,
    )
    assert result.returncode == 0, result.stderr
    lines = result.stdout.split()
    assert int(lines[0]) >= 18, result.stdout
    assert lines[1] == "True", result.stdout


# --- 3b. the *schema* path must not depend on import order either ------------
#
# The tests above cover the read path: `tenant_models()` preloads the graph
# before reading the registry. That left the same hole one layer down, at
# `Base.metadata.create_all()`, which sees only the modules that happen to have
# been imported and does not go through `tenant_models()` at all. It was found
# by running `tests/test_services.py` on its own — a file about hashing, entropy
# and the detection rules, which failed with a message about
# `cases.organization_id` and `organizations`. In a full run it passed, because
# `app.main` had been imported by an earlier file.
def test_the_model_module_list_covers_every_model_module():
    """A new `models_*.py` must be registered, not merely created.

    `MODEL_MODULES` is the one place that defines "the model graph". If a module
    is added to the package and not to that list, `create_schema()` silently
    leaves its tables out — and any FK pointing at them then fails the same way,
    naming a table the caller never mentioned.
    """
    package = Path(database.__file__).resolve().parent
    on_disk = {path.stem for path in package.glob("models*.py")}

    assert on_disk == set(database.MODEL_MODULES), (
        "every `models*.py` in the package must be listed in "
        "`database.MODEL_MODULES` so that `create_schema()` maps it"
    )


def test_a_cold_interpreter_creates_the_whole_schema():
    """Import order must not be able to produce an incomplete schema.

    Runs in a subprocess because the defect *is* import order, and inside
    pytest's process `app.main` has always already been imported — so an
    in-process assertion here would pass whether or not the fix exists. This
    imports `app.database` and nothing else from the app, which is exactly the
    situation a script, a CLI entry point or a test helper is in.
    """
    script = (
        "from app.database import Base, register_models\n"
        "from sqlalchemy import create_engine\n"
        "register_models()\n"
        "engine = create_engine('sqlite://')\n"
        "Base.metadata.create_all(bind=engine)\n"
        "print(len(Base.metadata.tables))\n"
        "print('organizations' in Base.metadata.tables)\n"
        "print('webhooks' in Base.metadata.tables)\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(BACKEND), capture_output=True, text=True, timeout=180,
    )
    assert result.returncode == 0, result.stderr
    count, organizations, webhooks = result.stdout.split()
    assert organizations == "True", result.stdout
    assert webhooks == "True", result.stdout
    assert int(count) >= 30, result.stdout


def test_the_tenancy_preload_and_the_schema_path_share_one_module_list():
    """Two lists would drift, and this one already had.

    `tenancy._load_model_graph` used to import its own tuple of modules and
    omitted `models_webhooks`, whose `Webhook` also carries an FK to
    `organizations`. It now delegates, so the two paths cannot disagree about
    what the model graph is.
    """
    calls = []
    original = database.register_models

    def _spy():
        calls.append(True)
        original()

    database.register_models = _spy
    try:
        # `tenancy` imported the name directly, so patch it there too — that is
        # the binding `_load_model_graph` actually calls.
        tenancy.register_models = _spy
        tenancy._load_model_graph()
    finally:
        database.register_models = original
        tenancy.register_models = original

    assert calls, "the tenancy preload must go through register_models"


def _called_names(source: str) -> set[str]:
    """Dotted names of every function this source actually *calls*.

    Parsed rather than grepped on purpose. The first version of the test below
    asserted `"Base.metadata.create_all" not in source`, and failed on the
    module that had already been fixed — because the explanatory comment next to
    the replacement contained the forbidden text. A check that a comment can
    satisfy or violate is checking the wrong thing; comments and string literals
    are not calls.
    """
    names: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        parts: list[str] = []
        func = node.func
        while isinstance(func, ast.Attribute):
            parts.append(func.attr)
            func = func.value
        if isinstance(func, ast.Name):
            parts.append(func.id)
            names.add(".".join(reversed(parts)))
    return names


def test_the_app_does_not_call_create_all_directly():
    """The raw call is import-order-dependent, so the app must not use it.

    `Base.metadata.create_all` in the lifespan worked only because the router
    import block further up pulled in `routers/saas.py`, which imports
    `models_saas`. Reordering that block would have broken startup with a
    `NoReferencedTableError` naming a tenancy table. The working case is silent,
    so nothing else would catch a regression to the raw call.
    """
    from app import main

    called = _called_names(inspect.getsource(main))

    assert "Base.metadata.create_all" not in called, (
        "the app must create its schema through `database.create_schema()`, "
        "which registers every model module first"
    )
    assert "create_schema" in called


# --- 4. unattributed writes belong to the default organization ---------------
def _a_sample(sample_id: str) -> "models.Sample":
    return models.Sample(
        sample_id=sample_id, filename="dropper.exe",
        sha256="a" * 64, md5="b" * 32, status="PENDING",
    )


def test_a_row_written_with_no_tenant_belongs_to_the_default_organization():
    """The write-time counterpart of the boot backfill.

    This is the path that decides whether analysis output is visible at all: the
    analyzer runs on a worker thread, and `ContextVar`s are not inherited by new
    threads, so `_current_org` is empty there however the request set it. Leaving
    the column NULL is not "unknown" — it is invisible, because the read filter
    compares against the caller's organization.
    """
    db = SessionLocal()
    previous = tenancy.default_organization_id()
    try:
        org = tenancy.ensure_default_organization(db)
        tenancy.set_default_organization(org.id)

        db.add(_a_sample("tenancy-default-org-probe"))
        db.commit()

        row = db.query(models.Sample).filter(
            models.Sample.sample_id == "tenancy-default-org-probe"
        ).one()
        assert row.organization_id == org.id

        # And it is therefore reachable by a tenant-scoped read.
        with tenancy.as_tenant(org.id):
            assert db.query(models.Sample).filter(
                models.Sample.sample_id == "tenancy-default-org-probe"
            ).count() == 1
    finally:
        db.rollback()
        db.query(models.Sample).filter(
            models.Sample.sample_id == "tenancy-default-org-probe"
        ).delete()
        db.commit()
        tenancy.set_default_organization(previous)
        db.close()


def test_without_a_known_default_organization_a_row_is_left_unattributed(monkeypatch):
    """A bare script that never went through the app lifespan must not guess.

    Attributing to an organization that may not exist would be worse than leaving
    the row unattributed, so the hook does nothing rather than inventing an owner.
    """
    monkeypatch.setattr(tenancy, "_default_org_id", None)
    db = SessionLocal()
    try:
        db.add(_a_sample("tenancy-no-default-probe"))
        db.commit()

        row = db.query(models.Sample).filter(
            models.Sample.sample_id == "tenancy-no-default-probe"
        ).one()
        assert row.organization_id is None
    finally:
        db.rollback()
        db.query(models.Sample).filter(
            models.Sample.sample_id == "tenancy-no-default-probe"
        ).delete()
        db.commit()
        db.close()


def test_an_active_tenant_wins_over_the_default_organization():
    """A request's organization is never overridden by the fallback."""
    db = SessionLocal()
    previous = tenancy.default_organization_id()
    try:
        default_org = tenancy.ensure_default_organization(db)
        tenancy.set_default_organization(default_org.id)
        other = models_saas.Organization(
            name="Second Tenant", slug="second-tenant", plan_tier="free",
            quotas={}, is_active=True,
        )
        db.add(other)
        db.commit()
        db.refresh(other)
        assert other.id != default_org.id

        with tenancy.as_tenant(other.id):
            db.add(_a_sample("tenancy-active-wins-probe"))
            db.commit()

        row = db.query(models.Sample).filter(
            models.Sample.sample_id == "tenancy-active-wins-probe"
        ).one()
        assert row.organization_id == other.id
    finally:
        db.rollback()
        db.query(models.Sample).filter(
            models.Sample.sample_id == "tenancy-active-wins-probe"
        ).delete()
        db.query(models_saas.Organization).filter(
            models_saas.Organization.slug == "second-tenant"
        ).delete()
        db.commit()
        tenancy.set_default_organization(previous)
        db.close()
