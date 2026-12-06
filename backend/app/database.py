"""SQLAlchemy engine/session wiring.

Default backend is SQLite (zero setup). Set DATABASE_URL to a PostgreSQL URL
(e.g. postgresql+psycopg://user:pass@localhost:5432/smahg) for production.
"""
from __future__ import annotations

import importlib
import logging
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import settings

logger = logging.getLogger("smahg.database")


class Base(DeclarativeBase):
    pass


def _prepare_sqlite_parent(url: str) -> None:
    """Create the directory that will hold a SQLite file, if needed."""
    if url.startswith("sqlite"):
        path = url.split(":///", 1)[-1]
        if path and path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)


_prepare_sqlite_parent(settings.database_url)

connect_args = (
    {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
)

engine = create_engine(
    settings.database_url,
    connect_args=connect_args,
    pool_pre_ping=True,
    future=True,
)

SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


#: Every module in this package that maps a table onto :class:`Base`.
#:
#: A list here rather than a plain `import` at the top of this file because the
#: model modules import ``Base`` from here — the import has to happen after this
#: module has finished defining it. Kept as data so the "is every model module
#: accounted for?" invariant is testable (see
#: ``tests/test_tenancy_invariants.py``).
MODEL_MODULES = ("models", "models_ml", "models_saas", "models_webhooks")


def register_models() -> None:
    """Import every module that maps a table onto :class:`Base`.

    ``create_all()`` creates the tables that are in ``Base.metadata`` *at the
    moment it is called*, and SQLAlchemy resolves a foreign key by looking its
    target up in the same place. A model module that was never imported
    therefore does not merely go missing: if anything else points at one of its
    tables, ``create_all`` dies with::

        NoReferencedTableError: Foreign key associated with column
        'cases.organization_id' could not find table 'organizations'

    — a message that names the wrong thing entirely, since the FK is correct and
    the *import* is what is missing. `models.Case` and `tenancy.TenantMixin` both
    point at `organizations`, which `models_saas` declares and `models` never
    imports.

    This is not hypothetical, and it is not confined to tests:

    * ``pytest tests/test_services.py`` failed on its own while passing in a full
      run. Nothing in that file concerns tenancy — it tests hashing, entropy and
      the detection rules — but its ``_db_session()`` helper calls ``create_all``,
      and the full run happened to import ``app.main`` first. Whether a test file
      passed depended on which *other* files pytest collected, which is the same
      defect as a suite whose result depends on its own wall-clock duration.
    * The application itself was safe only by accident: ``main.py``'s own imports
      (``models``, ``models_webhooks``, ``tenancy``) leave ``organizations``
      unmapped, and the schema worked because the router block further down pulls
      in ``routers/saas.py``, which imports ``models_saas``. Reordering that
      import block would have broken startup.

    Callers that only need the metadata populated can call this directly;
    :func:`create_schema` is the usual entry point. Idempotent, and cheap after
    the first call — ``import_module`` returns the cached module.

    Failures are **not** swallowed. A model module that cannot be imported must
    surface as itself; suppressing it would restore exactly the misleading
    ``NoReferencedTableError`` this function exists to prevent.
    """
    for name in MODEL_MODULES:
        importlib.import_module(f"{__package__}.{name}")


def create_schema() -> None:
    """Create every mapped table on the application engine.

    Goes through :func:`register_models` so that the resulting schema cannot
    depend on which model modules the caller happened to import first.
    """
    register_models()
    Base.metadata.create_all(bind=engine)