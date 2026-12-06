"""SMAHG XDR-DFIR — FastAPI application entrypoint.

Run (from repo root):
    .venv/Scripts/python -m uvicorn backend.app.main:app --reload --port 8000

Or with the venv active:
    uvicorn backend.app.main:app --reload --port 8000
"""
from __future__ import annotations

import json
import logging
import re
import secrets
import smtplib
import time
from contextlib import asynccontextmanager
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import urlencode

import jwt
import requests
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from . import models
from . import models_webhooks  # noqa: F401 — register webhook tables
from . import tenancy
from .config import settings
from .database import Base, SessionLocal, create_schema, engine
from .models import Role, User, AuditLog
from .routers import (
    analyses,
    auth,
    cases,
    confidence,
    dashboard,
    evidence,
    intelligence,
    media,
    ml,
    operations,
    news,
    samples,
    saas,
    sandbox,
    settings as settings_router,
    timeline,
    yara_rules,
    webhooks,
    stix_export,
    navigator_export,
    misp_export,
    cef_export,
    elastic_export,
    splunk_export,
    analytics,
    retro_hunt,
    exhibition,
    nexus,
    autopsy,
    arena,
    strata,
    council,
    veritas,
)
from .services import analyzer as analyzer_service
from .services import news as news_service
from .services import sandbox as sandbox_service
from .security import (
    create_access_token,
    get_current_user,
    hash_password,
    require_roles,
    sso_role_from_claims,
)
from .services.yara_engine import engine_available
from .services.audit import audit


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s [%(correlation_id)s]: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("smahg")

# --- Request correlation ID middleware ---
import uuid as _uuid
from starlette.middleware.base import BaseHTTPMiddleware
from contextvars import ContextVar

_correlation_id: ContextVar[str] = ContextVar("correlation_id", default="-")


class CorrelationIDMiddleware(BaseHTTPMiddleware):
    """Attach a unique correlation ID to every request for traceability."""

    async def dispatch(self, request, call_next):
        corr_id = request.headers.get("X-Request-ID", str(_uuid.uuid4())[:12])
        _correlation_id.set(corr_id)
        response = await call_next(request)
        response.headers["X-Request-ID"] = corr_id
        return response


class LoggingFilter(logging.Filter):
    """Inject correlation_id into all log records."""

    def filter(self, record):
        record.correlation_id = _correlation_id.get("-")
        return True

_META_RE = {
    "family": re.compile(r'family\s*=\s*"([^"]+)"'),
    "severity": re.compile(r'severity\s*=\s*"([^"]+)"'),
    "tags": re.compile(r'tags\s*=\s*"([^"]+)"'),
    "description": re.compile(r'description\s*=\s*"([^"]+)"'),
    "author": re.compile(r'author\s*=\s*"([^"]+)"'),
}


def send_email(subject: str, body: str, to_email: str) -> bool:
    """Send an email via SMTP. Returns True on success."""
    if not settings.smtp_enabled:
        return False
    try:
        msg = EmailMessage()
        msg["From"] = settings.smtp_from
        msg["To"] = to_email
        msg["Subject"] = subject
        msg.set_content(body)
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
            if settings.smtp_use_tls:
                smtp.starttls()
            if settings.smtp_user:
                smtp.login(settings.smtp_user, settings.smtp_password)
            smtp.send_message(msg)
        logger.info("Email sent to %s: %s", to_email, subject)
        return True
    except Exception as e:
        logger.error("Failed to send email to %s: %s", to_email, e)
        return False


def _bootstrap_tenancy() -> None:
    """Give the instance a default organization and attribute its existing data.

    Multi-tenancy arrived after the data model did. Without this step the
    upgrade would be a silent blackout rather than an additive change: every new
    `organization_id` would read NULL, every read would filter to the caller's
    organization, and an operator would open the platform to find their entire
    corpus missing.

    Attributing pre-existing accounts to the default organization keeps a
    single-tenant instance behaving exactly as it did before.
    """
    db = SessionLocal()
    try:
        org = tenancy.ensure_default_organization(db)
        # Tell the session hook which organization unattributed writes belong to,
        # before anything can write one. Without this, rows created outside a
        # request — the analyzer's worker thread, the hunt scheduler, a seed
        # script — get a NULL `organization_id`, and a NULL is not "unknown" but
        # *invisible*: the read filter compares against the caller's organization,
        # so the row would be written, used by scans, and hidden from every user.
        tenancy.set_default_organization(org.id)
        for user in db.query(User).all():
            tenancy.ensure_membership(
                db, user, org, "owner" if user.role == Role.SUPER_ADMIN else "member"
            )
        moved = tenancy.backfill_tenant_column(engine, org.id)
        if moved:
            logger.info("tenancy: attributed pre-existing rows to %r", org.slug)
    except Exception:  # noqa: BLE001 - never block startup on a backfill
        logger.exception("tenancy bootstrap failed; existing data may be unscoped")
    finally:
        db.close()


def migrate_sqlite() -> None:
    """Lightweight schema migration for SQLite dev databases created before the
    SSO columns existed (ALTER TABLE ADD COLUMN). PostgreSQL gets the columns
    via create_all — no migration needed there."""
    if not settings.database_url.startswith("sqlite"):
        return
    from .database import SessionLocal

    db = SessionLocal()
    try:
        cols = {
            row[1]
            for row in db.execute(
                text("PRAGMA table_info(users)")
            ).fetchall()
        }
        if "is_sso" not in cols:
            db.execute(text("ALTER TABLE users ADD COLUMN is_sso BOOLEAN DEFAULT 0"))
        if "sso_sub" not in cols:
            db.execute(text("ALTER TABLE users ADD COLUMN sso_sub VARCHAR(128)"))
        # Later-added columns on existing tables (SQLite ADD COLUMN).
        for table, col, decl in (
            ("news_items", "image_url", "VARCHAR(1024) DEFAULT ''"),
            ("sandbox_runs", "artifacts", "JSON"),
            ("sandbox_runs", "baseline", "JSON"),
            ("sandbox_runs", "vrde_port", "INTEGER"),
            # IOC triage columns (score/filtered/reasons). Without these every
            # sample-detail request fails with
            # `sqlite3.OperationalError: no such column: iocs.score` -> a 500 in
            # the UI that looks like a broken upload.
            ("iocs", "score", "FLOAT"),
            ("iocs", "filtered", "BOOLEAN DEFAULT 0"),
            ("iocs", "reasons", "JSON"),
            # Provenance for a derived YARA family/severity. Without the ALTER the
            # drift check below reports it and every query touching the column
            # fails with `no such column: yara_rules.label_source`.
            ("yara_rules", "label_source", "VARCHAR(16) DEFAULT 'default'"),
        ):
            cols = {row[1] for row in db.execute(text(f"PRAGMA table_info({table})")).fetchall()}
            if col not in cols:
                db.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {decl}"))

        # Create user_api_keys table if it doesn't exist
        tables = {row[0] for row in db.execute(text("SELECT name FROM sqlite_master WHERE type='table'")).fetchall()}
        if "user_api_keys" not in tables:
            db.execute(text("""CREATE TABLE user_api_keys (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                provider VARCHAR(32) NOT NULL,
                api_key_encrypted VARCHAR(512) NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )"""))
            db.execute(text("CREATE INDEX ix_user_api_keys_user_id ON user_api_keys(user_id)"))
            db.execute(text("CREATE INDEX ix_user_api_keys_provider ON user_api_keys(provider)"))

        # New SaaS/Enterprise columns on users table
        for col, decl in (
            ("email_verified", "BOOLEAN DEFAULT 0"),
            ("email_verification_token", "VARCHAR(255) DEFAULT ''"),
            ("mfa_enabled", "BOOLEAN DEFAULT 0"),
            ("mfa_secret_encrypted", "VARCHAR(256) DEFAULT ''"),
            ("deletion_token", "VARCHAR(255) DEFAULT ''"),
            ("deletion_requested_at", "DATETIME"),
            ("onboarding_completed", "BOOLEAN DEFAULT 0"),
            ("onboarding_role", "VARCHAR(32) DEFAULT ''"),
            ("onboarding_completed_at", "DATETIME"),
        ):
            if col not in {row[1] for row in db.execute(text("PRAGMA table_info(users)")).fetchall()}:
                db.execute(text(f"ALTER TABLE users ADD COLUMN {col} {decl}"))

        db.commit()

        # Catch the *next* one of these at startup instead of as a 500 in the
        # UI. `create_all()` never alters an existing table, so a model column
        # with no ALTER above means every query touching it raises "no such
        # column" at request time — with nothing in the logs until a user hits
        # it. Loudly name any remaining drift.
        missing: dict[str, list[str]] = {}
        for table in Base.metadata.tables.values():
            actual = {
                row[1]
                for row in db.execute(text(f"PRAGMA table_info({table.name})")).fetchall()
            }
            if not actual:
                continue  # table not created yet
            gap = sorted({c.name for c in table.columns} - actual)
            if gap:
                missing[table.name] = gap
        if missing:
            logger.warning(
                "SQLite schema drift: these model columns are missing from the "
                "database and any query using them will fail: %s. Add ALTER "
                "TABLE entries to migrate_sqlite().",
                missing,
            )
        else:
            logger.info("SQLite schema migrated and verified (no missing columns)")
    finally:
        db.close()


def seed_admin() -> None:
    from .database import SessionLocal

    db = SessionLocal()
    try:
        if db.query(User).count() == 0:
            db.add(
                User(
                    username=settings.bootstrap_admin_username,
                    email="admin@localhost",
                    full_name="Platform Administrator",
                    password_hash=hash_password(settings.bootstrap_admin_password),
                    role=Role.SUPER_ADMIN,
                    # The bootstrap admin is created already verified. `login`
                    # refuses an unverified account while
                    # `email_verification_required` is set, and this account can
                    # never complete a verification flow: its token would be
                    # mailed to `admin@localhost`, which is not a deliverable
                    # address. Creating it unverified locked the operator out of
                    # the platform they had just installed.
                    email_verified=True,
                )
            )
            db.commit()
            logger.warning(
                "Created bootstrap admin '%s' — CHANGE THE DEFAULT PASSWORD.",
                settings.bootstrap_admin_username,
            )
            # Send welcome email if SMTP is configured
            send_email(
                "Welcome to SMAHG XDR-DFIR",
                f"Hello {settings.bootstrap_admin_username},\n\nYour account has been created. Please change your password after first login.",
                "admin@localhost",
            )
        else:
            # Repair an instance seeded before the verification gate existed:
            # the row is already there with `email_verified=0`, so the branch
            # above cannot help it and the operator stays locked out.
            admin = (
                db.query(User)
                .filter(User.username == settings.bootstrap_admin_username)
                .first()
            )
            if admin is not None and not admin.email_verified:
                admin.email_verified = True
                db.commit()
                logger.info(
                    "Marked bootstrap admin '%s' as email-verified (pre-verification upgrade)",
                    settings.bootstrap_admin_username,
                )
    finally:
        db.close()


def seed_rules() -> dict:
    """Sync YARA rules from rules/yara/** into the rule manager (idempotent).

    Returns the sync summary so the caller can tell whether the rule set
    actually *changed* — a no-op sync must not trigger a corpus hunt, or every
    restart would re-scan every sample for nothing.
    """
    from .database import SessionLocal

    db = SessionLocal()
    try:
        if not settings.rules_dir.exists():
            logger.info("No rules directory at %s — skipping rule seeding", settings.rules_dir)
            return {"added": 0, "updated": 0, "disabled": 0, "unchanged": 0}
        from .services.yara_library import sync_rules_to_db

        summary = sync_rules_to_db(db)
        logger.info(
            "Seeded YARA rules — added=%d updated=%d disabled=%d unchanged=%d",
            summary["added"], summary["updated"], summary["disabled"], summary["unchanged"],
        )
        return summary
    finally:
        db.close()


def _seed_news_async() -> None:
    """Populate the news feed from live RSS in the background on startup."""
    import threading

    def _run() -> None:
        try:
            db = SessionLocal()
            try:
                if db.query(models.NewsItem).count() == 0:
                    stats = news_service.refresh(db)
                    logger.info("News feed seeded: %s", stats.get("sources"))
            finally:
                db.close()
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("news seeding failed: %s", exc)

    threading.Thread(target=_run, daemon=True).start()


def _warm_yara_cache_async() -> None:
    """Compile the enabled rule set off the request path, at startup.

    `compile_all` memoises, so from the second analysis onward compiling is nearly
    free (0.03s for a cached set). The *first* one after every restart is not:
    measured against the ingested corpus, compiling 1267 files costs 15.6s and
    building the single-pass artifact adds 7.7s — about 23s before the first YARA
    match can possibly be reported. Without this, that cost lands on whoever
    submits the first sample after a deploy, where it is indistinguishable from a
    hang, and it lands again on every restart.

    Started after `seed_rules()` so it compiles the set the sync just settled, and
    on a daemon thread so startup never waits for it. If the same rule change also
    triggered a hunt, the two simply race for one cache entry: `compile_all` holds
    its lock across the compile, so the loser blocks and then takes a hit rather
    than doing the work twice.

    Gated on `settings.yara_warm_cache_on_startup`, which the test suite turns
    off: a daemon thread that opens its own session and outlives the `TestClient`
    that started it makes the suite nondeterministic, and that is not a trade
    worth making for the seconds it saves.
    """
    if not settings.yara_warm_cache_on_startup:
        return

    def _run() -> None:
        try:
            from .services import yara_engine
            from .services.yara_library import enabled_rule_payloads

            if not yara_engine.engine_available():
                return
            db = SessionLocal()
            try:
                payloads = enabled_rule_payloads(db)
            finally:
                db.close()
            if not payloads:
                return
            started = time.perf_counter()
            compiled, errors = yara_engine.compile_all(payloads)
            logger.info(
                "YARA cache warmed: %d rule(s), %d error(s), single-pass=%s, %.2fs",
                len(compiled),
                len(errors),
                compiled.combined is not None,
                time.perf_counter() - started,
            )
        except Exception as exc:  # noqa: BLE001 - a warm-up must never be fatal
            logger.warning("YARA cache warm-up failed: %s", exc)

    import threading

    threading.Thread(target=_run, daemon=True).start()


def _start_news_scheduler() -> None:
    """Background daemon that refreshes RSS feeds every news_refresh_minutes."""
    import threading

    def _loop() -> None:
        while True:
            interval = max(1, settings.news_refresh_minutes) * 60
            threading.Event().wait(interval)
            try:
                db = SessionLocal()
                try:
                    news_service.refresh(db)
                finally:
                    db.close()
            except Exception:
                logger.warning("scheduled news refresh failed", exc_info=True)

    threading.Thread(target=_loop, daemon=True).start()
    logger.info("News auto-refresh scheduler started (interval: %sm)", settings.news_refresh_minutes)


def _hunt_after_rule_change(summary: dict) -> None:
    """Kick a corpus hunt when a rule sync actually changed the rule set.

    This is the moment retro-hunting exists for: a rule was added or updated and
    the samples already on disk deserve a second look under it. Guarded on
    added+updated>0 so an unchanged sync (the common case on every restart) does
    not turn startup into a full-corpus rescan.
    """
    if not settings.retro_hunt_enabled:
        return
    if (summary.get("added", 0) + summary.get("updated", 0)) <= 0:
        return
    from .services import retro_hunt as retro_hunt_service

    logger.info(
        "Rule set changed (added=%d updated=%d) — starting retro-hunt over the corpus",
        summary.get("added", 0), summary.get("updated", 0),
    )
    # Automatic hunts never re-check network intel: the sweep would otherwise
    # fire one throttled provider call per sample on every restart after a rule
    # update. Intel re-checks are a deliberate manual action.
    retro_hunt_service.run_in_background(triggered_by="rule-sync")


def _start_retro_hunt_scheduler() -> None:
    """Periodic corpus hunt, so a rule change that arrived without a restart is
    still applied to history.

    A `threading.Lock` guards the sweep: a previous hunt that is still running
    (a large corpus, a slow disk) must not overlap the next tick and double the
    load. The lock is non-blocking — a skipped tick is correct, because the
    running hunt is executing the exact same work.
    """
    import threading

    if not settings.retro_hunt_enabled:
        logger.info("Retro-hunt scheduler disabled (retro_hunt_enabled=false)")
        return

    from .services import retro_hunt as retro_hunt_service

    lock = threading.Lock()

    def _loop() -> None:
        while True:
            interval = max(1, settings.retro_hunt_interval_minutes) * 60
            threading.Event().wait(interval)
            if not lock.acquire(blocking=False):
                logger.info("retro-hunt tick skipped: a hunt is already running")
                continue
            try:
                from .database import SessionLocal

                db = SessionLocal()
                try:
                    retro_hunt_service.run(
                        db,
                        kinds=["yara", "sigma"],  # never intel on an automatic sweep
                        limit=settings.retro_hunt_max_samples,
                        triggered_by="scheduler",
                    )
                finally:
                    db.close()
            except Exception:
                logger.warning("scheduled retro-hunt failed", exc_info=True)
            finally:
                lock.release()

    threading.Thread(target=_loop, daemon=True).start()
    logger.info(
        "Retro-hunt scheduler started (interval: %sm, max %s samples)",
        settings.retro_hunt_interval_minutes, settings.retro_hunt_max_samples,
    )


def _recover_sandbox_state() -> None:
    """Reclaim sandbox state orphaned by a crash, kill or host reboot.

    Runs on a daemon thread because purging a stuck clone can take a few
    seconds; startup must never wait on VirtualBox.
    """
    import threading

    def _run() -> None:
        db = SessionLocal()
        try:
            summary = sandbox_service.recover_stale(db)
        except Exception:  # noqa: BLE001 - recovery must never block startup
            logger.warning("sandbox state recovery failed", exc_info=True)
            return
        finally:
            db.close()
        if summary["runs_failed"]:
            logger.warning(
                "sandbox recovery: marked %d interrupted run(s) FAILED: %s",
                len(summary["runs_failed"]), ", ".join(summary["runs_failed"]),
            )
        if summary["orphans_purged"]:
            logger.warning(
                "sandbox recovery: reclaimed %d orphaned clone VM(s): %s",
                len(summary["orphans_purged"]), ", ".join(summary["orphans_purged"]),
            )
        # Enforce artifact retention on every boot: runs interrupted by a
        # crash were never pruned post-run, and their 4 GiB memory dumps can
        # fill the host disk until every new detonation fails mid-run.
        try:
            from .services.sandbox import retention as retention_service

            retention_service.enforce_retention()
        except Exception:  # noqa: BLE001 - retention must never block startup
            logger.warning("sandbox artifact retention failed", exc_info=True)

    threading.Thread(target=_run, daemon=True).start()


def _start_sandbox_reconciler() -> None:
    """Sweep for detonations whose worker thread died without finalising.

    `recover_stale()` reconciles at startup only. That is enough when the
    *process* died, but a worker *thread* can die while the server keeps
    running — and a `BaseException` does exactly that, silently, because every
    guard on the path is `except Exception`. The run row then reads RUNNING
    forever, with `finished_at=None` and no error recorded, which is the
    platform misreporting its own state to the analyst.

    Runs on a daemon thread; the sweep is one indexed SELECT in the common case.
    """
    import threading

    interval = int(getattr(settings, "sandbox_reconcile_seconds", 30) or 0)
    if not settings.sandbox_enabled:
        # No detonation can start, so there is nothing to reconcile.
        return
    if interval <= 0:
        logger.info("Sandbox reconciliation disabled (sandbox_reconcile_seconds=0)")
        return

    def _loop() -> None:
        while True:
            time.sleep(interval)
            db = SessionLocal()
            try:
                summary = sandbox_service.reconcile_abandoned(db)
            except Exception:  # noqa: BLE001 - a sweep must never kill the thread
                logger.warning("sandbox reconciliation failed", exc_info=True)
                continue
            finally:
                db.close()
            for run_id in summary["runs_failed"]:
                logger.warning(
                    "sandbox reconciliation: marked %s FAILED — %s",
                    run_id, summary["reasons"].get(run_id, ""),
                )

    threading.Thread(target=_loop, daemon=True, name="smahg-sandbox-reconciler").start()
    logger.info("Sandbox reconciler started (interval: %ss)", interval)


def _recover_analysis_state() -> None:
    """Fail analyses orphaned by a crash, kill or restart.

    Quick and DB-only, so it runs inline (unlike sandbox recovery, which has to
    talk to VirtualBox). An analysis left in SUBMITTED/RUNNING would otherwise
    never advance and the sample would show a spinner that never resolves.
    """
    db = SessionLocal()
    try:
        recovered = analyzer_service.recover_stale_analyses(db)
        fixed = analyzer_service.reconcile_sample_statuses(db)
    except Exception:  # noqa: BLE001 - recovery must never block startup
        logger.warning("analysis state recovery failed", exc_info=True)
        return
    finally:
        db.close()
    if recovered:
        logger.warning(
            "analysis recovery: marked %d interrupted analysis(es) FAILED: %s",
            len(recovered), ", ".join(recovered),
        )
    if fixed:
        logger.warning(
            "analysis recovery: re-synced %d sample status(es): %s",
            len(fixed), ", ".join(fixed),
        )


def _log_rule_inventory() -> None:
    """Report the detection rule inventory at boot.

    Sigma rules load lazily on first use, so a corpus that fails to translate
    would otherwise surface only during an analysis — as a quietly thinner
    ruleset nobody notices. Loading it here puts the count and every skip in the
    startup log. Never fatal: a broken corpus must not stop the app booting.
    """
    try:
        from .services import behavior_rules, sigma_rules

        sigma = sigma_rules.load()
        skipped = sigma_rules.diagnostics()
        logger.info(
            "detection rules: %d built-in, %d sigma (%d skipped)",
            len(behavior_rules.BUILTIN_RULES), len(sigma), len(skipped),
        )
        for diagnostic in skipped:
            logger.warning("sigma rule skipped: %s", diagnostic)
    except Exception:  # noqa: BLE001 - an inventory must never block startup
        logger.exception("could not load the detection rule inventory")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    settings.storage_dir.mkdir(parents=True, exist_ok=True)

    # Initialize Redis connection pool
    try:
        from .services import redis_client
        await redis_client.ping()
        logger.info("Redis connection pool initialized")
    except Exception:
        logger.warning("Redis initialization failed — running without cache")

    # Initialize Celery
    try:
        from .services.celery_app import is_celery_available, register_tasks
        register_tasks()
        if is_celery_available():
            logger.info("Celery broker available")
        else:
            logger.info("Celery unavailable — using threaded background tasks")
    except Exception:
        pass

    # Enable structured JSON logging for production
    try:
        from .middleware.logging import setup_structured_logging
        if settings.redis_url:
            setup_structured_logging()
            logger.info("Structured JSON logging enabled")
    except Exception:
        pass

    # Schedule audit log pruning (daily)
    try:
        from .services.audit_pruning import run_pruning_job
        import asyncio as _asyncio
        async def _daily_prune():
            while True:
                await _asyncio.sleep(86400)
                try:
                    run_pruning_job()
                except Exception:
                    logger.exception("Audit pruning failed")
        _asyncio.get_running_loop().call_soon(lambda: _asyncio.ensure_future(_daily_prune()))
    except Exception:
        pass
    # `create_schema` rather than `Base.metadata.create_all` because the latter
    # only sees the model modules that have already been imported, and a model
    # whose FK target is unmapped makes it die naming the wrong thing. It also
    # has to run before the drift check below, which iterates the same metadata
    # and silently skips any table that was never mapped.
    create_schema()
    # Tenant columns are added before the SQLite drift check below, so that a
    # pre-isolation database is upgraded rather than reported as drifted.
    tenancy.migrate_tenant_columns(engine)
    migrate_sqlite()
    seed_admin()
    _bootstrap_tenancy()
    rule_summary = seed_rules()
    _seed_news_async()
    _start_news_scheduler()
    # A rule change means every historical sample deserves a re-scan; a hunt is
    # the only path by which a post-analysis rule reaches them (rederive never
    # re-runs YARA). Started after the scheduler so the two cannot both sweep.
    _start_retro_hunt_scheduler()
    _hunt_after_rule_change(rule_summary)
    # Pay the corpus compile cost here rather than on the first user's analysis.
    # A no-op when the rule set is small; ~23s of background CPU at corpus scale.
    _warm_yara_cache_async()
    # Remember the running loop: detonation happens on worker threads, and
    # pushing live telemetry to a WebSocket from there requires
    # `run_coroutine_threadsafe` against *this* loop.
    import asyncio

    from .routers import sandbox as sandbox_router

    _loop = asyncio.get_running_loop()
    sandbox_router.set_main_loop(_loop)
    # Same reason: sync endpoints (e.g. MalwareBazaar import) run in a
    # threadpool and have no running loop of their own, so the analyzer needs
    # this one to schedule its background analysis task.
    analyzer_service.set_main_loop(_loop)
    _recover_sandbox_state()
    # Startup recovery cannot help a worker that dies later, while the server is
    # up — so keep watching for abandoned runs instead of trusting a single
    # pass at boot.
    _start_sandbox_reconciler()
    _recover_analysis_state()
    _log_rule_inventory()
    logger.info(
        "SMAHG XDR-DFIR v%s ready - YARA engine: %s, sandbox: %s, intel: malwarebazaar, SMTP: %s, Keycloak: %s, Redis: %s, Celery: %s",
        settings.version,
        "available" if engine_available() else "unavailable (graceful)",
        (sandbox_service.pick(settings.sandbox_backend).name if sandbox_service.pick(settings.sandbox_backend) else "none available - stages skipped"),
        "enabled" if settings.smtp_enabled else "disabled",
        "enabled" if settings.keycloak_enabled else "disabled",
        "connected" if settings.redis_url else "disabled",
        "available" if bool(getattr(analyzer_service, '_main_loop', None)) else "threaded",
    )
    yield
    # Cleanup Redis on shutdown
    try:
        from .services import redis_client
        await redis_client.close()
    except Exception:
        pass


app = FastAPI(
    title=settings.app_name,
    version=settings.version,
    description="Enterprise malware intelligence, dynamic analysis & DFIR platform (v0.2).",
    lifespan=lifespan,
)

# Correlation ID middleware for request tracing
app.add_middleware(CorrelationIDMiddleware)

# Structured logging filter
_log_filter = LoggingFilter()
for h in logging.root.handlers:
    h.addFilter(_log_filter)
for name in ("smahg", "uvicorn", "uvicorn.access"):
    logging.getLogger(name).addFilter(_log_filter)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Tenant resolution: sets the active organization for the request so that the
# session-level filter in `tenancy.py` can scope every read. Added *inside* CORS
# and the rate limiter so error responses still carry CORS headers and a caller
# that is over quota is rejected before any tenant work happens.
from .middleware.tenancy import TenantMiddleware
app.add_middleware(TenantMiddleware)

# Rate limiting middleware (Redis-backed with plan-tier quotas)
from .middleware.rate_limit import RateLimitMiddleware
app.add_middleware(RateLimitMiddleware, default_rpd=1000)

# Security headers middleware
from .middleware.security import SecurityHeadersMiddleware
app.add_middleware(SecurityHeadersMiddleware)

# Prometheus metrics middleware (must be outermost for accurate latency)
from .middleware.metrics import MetricsMiddleware
app.add_middleware(MetricsMiddleware)


for module in (auth, dashboard, samples, analyses, cases, evidence, intelligence, timeline, yara_rules, sandbox, news, saas, settings_router, webhooks, stix_export, navigator_export, misp_export, cef_export, elastic_export, splunk_export, analytics, retro_hunt, exhibition, nexus, ml, confidence, media, operations, autopsy, arena, strata, council, veritas):
    app.include_router(module.router, prefix=settings.api_prefix)


# --- WebSocket: Analysis Notifications --------------------------------------
@app.websocket(f"{settings.api_prefix}/ws/analysis/{{analysis_id}}")
async def analysis_ws(websocket, analysis_id: str):
    """WebSocket endpoint for real-time analysis status notifications.

    Clients receive stage_update events as the analysis progresses.
    Authenticate via ?token=<jwt> query parameter.
    """
    from fastapi import WebSocketDisconnect
    from .security import decode_token
    from .services.analyzer import subscribe_analysis, unsubscribe_analysis

    token = websocket.query_params.get("token", "")
    if not token:
        await websocket.close(code=1008, reason="missing token")
        return
    try:
        decode_token(token)
    except Exception:
        await websocket.close(code=1008, reason="invalid token")
        return

    await websocket.accept()
    q = subscribe_analysis(analysis_id)
    try:
        while True:
            try:
                event = q.get(timeout=30)
                await websocket.send_json(event)
            except Exception:
                # Send keepalive ping
                try:
                    await websocket.send_json({"type": "ping"})
                except Exception:
                    break
    except WebSocketDisconnect:
        pass
    finally:
        unsubscribe_analysis(analysis_id, q)

@app.get("/health")
def health():
    import time as _time

    from .database import SessionLocal

    start = _time.time()
    db_ok = True
    db_latency_ms = 0
    try:
        db = SessionLocal()
        t0 = _time.time()
        db.execute(text("SELECT 1"))
        db_latency_ms = round((_time.time() - t0) * 1000, 2)
        db.close()
    except Exception:
        db_ok = False

    # Check disk space
    import shutil
    data_dir = str(settings.data_dir)
    try:
        disk = shutil.disk_usage(data_dir)
        disk_free_gb = round(disk.free / (1024**3), 2)
        disk_total_gb = round(disk.total / (1024**3), 2)
        disk_pct_free = round((disk.free / disk.total) * 100, 1)
    except Exception:
        disk_free_gb = disk_total_gb = disk_pct_free = 0

    # Check sample storage
    sample_count = 0
    try:
        sample_dir = settings.storage_dir / "samples"
        if sample_dir.exists():
            sample_count = sum(1 for _ in sample_dir.iterdir())
    except Exception:
        pass

    # Check active analyses
    active_analyses = 0
    try:
        db = SessionLocal()
        from .models import Analysis
        active_analyses = db.query(Analysis).filter(
            Analysis.status.in_(["SUBMITTED", "RUNNING"])
        ).count()
        db.close()
    except Exception:
        pass

    # Check YARA rules
    yara_rules_count = 0
    try:
        db = SessionLocal()
        from .models import YARARule, UserAPIKey
        yara_rules_count = db.query(YARARule).count()
        vt_configured = bool(settings.virustotal_api_key) or db.query(UserAPIKey).filter(UserAPIKey.provider == "virustotal").count() > 0
        mb_configured = db.query(UserAPIKey).filter(UserAPIKey.provider == "malwarebazaar").count() > 0
        ab_configured = db.query(UserAPIKey).filter(UserAPIKey.provider == "abusech").count() > 0
        db.close()
    except Exception:
        yara_rules_count = 0
        vt_configured = bool(settings.virustotal_api_key)
        mb_configured = False
        ab_configured = False

    # Check Redis. The app already caches the real ping verdict at startup;
    # a second sync client here would add a fresh socket timeout to every
    # health poll, which is exactly what an operator needs to be fast.
    try:
        from .services import redis_client

        redis_ok = redis_client.is_available()
    except Exception:
        redis_ok = False

    # Check Celery. Broker reachability alone is not "usable": with no worker
    # consuming the queue, dispatches are accepted and never run, so /health
    # must report the worker, not the broker.
    celery_ok = False
    try:
        from .services.celery_app import worker_available
        celery_ok = worker_available()
    except Exception:
        pass

    # Check S3/MinIO
    s3_ok = False
    try:
        from .services.s3_storage import is_s3_available
        s3_ok = is_s3_available()
    except Exception:
        pass

    # A large host disk can be 98% full while still holding tens of GB — the
    # percentage alone would mark a perfectly usable platform "critical".
    # Gate on an absolute floor as well: we need room for reports and artefacts,
    # not a fixed fraction of the volume.
    disk_healthy = disk_free_gb >= 5 or disk_pct_free > 5
    overall = "ok" if db_ok and disk_healthy else "degraded"
    total_ms = round((_time.time() - start) * 1000, 2)

    return {
        "status": overall,
        "version": settings.version,
        "uptime_check_ms": total_ms,
        "components": {
            "database": {
                "status": "ok" if db_ok else "down",
                "latency_ms": db_latency_ms,
            },
            "redis": {
                "status": "ok" if redis_ok else "unavailable",
            },
            "celery": {
                "status": "ok" if celery_ok else "unavailable",
            },
            "s3_minio": {
                "status": "ok" if s3_ok else "unavailable",
            },
            "disk": {
                "status": "ok" if disk_pct_free > 10 or disk_free_gb >= 20 else "warning" if disk_pct_free > 5 or disk_free_gb >= 5 else "critical",
                "free_gb": disk_free_gb,
                "total_gb": disk_total_gb,
                "pct_free": disk_pct_free,
            },
            "storage": {"sample_count": sample_count},
            "analyses": {"active": active_analyses},
            "yara_rules": {"count": yara_rules_count},
        },
        "features": {
            "yara_engine": engine_available(),
            # A registered driver is not the same as a host that can detonate.
            # Reporting the static check let this flag read `true` while every
            # run died on SSH; the cached preflight answers the real question.
            "sandbox": bool(sandbox_service.preflight().get("ok")),
            "sandbox_preflight": sandbox_service.preflight().get("reason", ""),
            "malwarebazaar": mb_configured,
            "threatfox": ab_configured,
            "urlhaus": ab_configured,
            "virustotal": vt_configured,
            "smtp": settings.smtp_enabled,
            "keycloak": settings.keycloak_enabled,
            "google_oauth": settings.google_client_id != "",
            "redis": redis_ok,
            "celery": celery_ok,
            "s3": s3_ok,
            "mfa": settings.mfa_enabled,
            "email_verification": settings.email_verification_required,
            "news": news_service.get_status(),
        },
        "config": {
            "max_upload_mb": settings.max_upload_mb,
            "jwt_expire_minutes": settings.jwt_expire_minutes,
            "sandbox_timeout": settings.sandbox_timeout_seconds,
        },
    }


# --- OAuth 2.0 / SSO (Keycloak + Google) ------------------------------------
# OAuth state store: Redis-backed for multi-worker deployments, in-memory fallback.
_OAUTH_STATES: dict[str, dict] = {}
_OAUTH_STATE_TTL = 600.0


async def _new_oauth_state_async(provider: str) -> str:
    state = secrets.token_urlsafe(32)
    try:
        from .services import redis_client
        if await redis_client.ping():
            await redis_client.set_json(
                f"oauth_state:{state}",
                {"provider": provider, "created": time.time()},
                ex=int(_OAUTH_STATE_TTL),
            )
            return state
    except Exception:
        pass
    _OAUTH_STATES[state] = {"provider": provider, "created": time.time()}
    return state


async def _consume_oauth_state_async(state: str, provider: str) -> bool:
    try:
        from .services import redis_client
        if await redis_client.ping():
            rec = await redis_client.get_json(f"oauth_state:{state}")
            if rec and rec.get("provider") == provider:
                await redis_client.delete(f"oauth_state:{state}")
                return True
            return False
    except Exception:
        pass
    rec = _OAUTH_STATES.pop(state, None)
    return bool(
        rec
        and rec["provider"] == provider
        and time.time() - rec["created"] < _OAUTH_STATE_TTL
    )


def _new_oauth_state(provider: str) -> str:
    state = secrets.token_urlsafe(32)
    _OAUTH_STATES[state] = {"provider": provider, "created": time.time()}
    return state


def _consume_oauth_state(state: str, provider: str) -> bool:
    rec = _OAUTH_STATES.pop(state, None)
    return bool(
        rec
        and rec["provider"] == provider
        and time.time() - rec["created"] < _OAUTH_STATE_TTL
    )


@app.get(f"{settings.api_prefix}/auth/providers")
def auth_providers():
    """Advertise which sign-in methods are configured (drives the login UI)."""
    return {
        "local": True,
        "keycloak": bool(settings.keycloak_enabled and settings.keycloak_server_url),
        "google": bool(settings.google_client_id and settings.google_client_secret),
    }


@app.get(f"{settings.api_prefix}/auth/oauth/google")
async def google_oauth_login():
    """Start the Google OAuth 2.0 authorization-code flow (302 redirect)."""
    if not (settings.google_client_id and settings.google_client_secret):
        raise HTTPException(status_code=503, detail="Google OAuth not configured")
    state = await _new_oauth_state_async("google")
    params = urlencode(
        {
            "client_id": settings.google_client_id,
            "redirect_uri": settings.oauth_google_redirect_uri,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "prompt": "select_account",
        }
    )
    return RedirectResponse(f"https://accounts.google.com/o/oauth2/v2/auth?{params}")


@app.get(f"{settings.api_prefix}/auth/oauth/keycloak")
async def keycloak_oauth_login():
    """Start the Keycloak OIDC authorization-code flow (302 redirect)."""
    if not settings.keycloak_enabled:
        raise HTTPException(status_code=503, detail="Keycloak not configured")
    state = await _new_oauth_state_async("keycloak")
    params = urlencode(
        {
            "client_id": settings.keycloak_client_id,
            "redirect_uri": settings.oauth_keycloak_redirect_uri,
            "response_type": "code",
            "scope": "openid profile email",
            "state": state,
        }
    )
    endpoint = (
        f"{settings.keycloak_server_url}/realms/{settings.keycloak_realm}"
        "/protocol/openid-connect/auth"
    )
    return RedirectResponse(f"{endpoint}?{params}")


def _verify_oidc_id_token(
    provider: str, token: str, require_audience: bool = True
) -> dict:
    """Verify an IdP-issued JWT: signature against the provider JWKS, plus
    issuer/expiry (and audience for ID tokens — OIDC requires it; Keycloak's
    access tokens legitimately omit aud). No unverified decode path exists.
    """
    if provider == "google":
        jwks_uri = "https://www.googleapis.com/oauth2/v3/certs"
        expected_issuers = {"accounts.google.com", "https://accounts.google.com"}
        expected_audience = settings.google_client_id
    elif provider == "keycloak":
        jwks_uri = (
            f"{settings.keycloak_server_url}/realms/{settings.keycloak_realm}"
            "/protocol/openid-connect/certs"
        )
        expected_issuers = {f"{settings.keycloak_server_url}/realms/{settings.keycloak_realm}"}
        expected_audience = settings.keycloak_client_id
    else:
        raise HTTPException(status_code=400, detail=f"Unknown provider: {provider}")

    try:
        from jwt import PyJWKClient

        jwks_client = PyJWKClient(jwks_uri)
        signing_key = jwks_client.get_signing_key_from_jwt(token)
        # Signature is verified above; iss/aud are checked explicitly below
        # (PyJWT's built-in audience matching fights Keycloak's aud semantics).
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            options={"require": ["exp"], "verify_aud": False, "verify_iss": False},
        )
    except jwt.PyJWTError as e:
        raise HTTPException(status_code=400, detail=f"Token verification failed: {e}")

    if claims.get("iss") not in expected_issuers:
        raise HTTPException(status_code=400, detail="Token issuer mismatch")
    if require_audience and claims.get("aud") != expected_audience:
        raise HTTPException(status_code=400, detail="Token audience mismatch")
    return claims


def _sso_token_exchange(provider: str, code: str) -> dict:
    """Exchange an authorization code for an ID token and verify it against the
    provider's JWKS. Returns the verified identity claims.
    """
    if provider == "google":
        token_resp = requests.post(
            "https://oauth2.googleapis.com/token",
            data={
                "client_id": settings.google_client_id,
                "client_secret": settings.google_client_secret,
                "code": code,
                "grant_type": "authorization_code",
                "redirect_uri": settings.oauth_google_redirect_uri,
            },
            timeout=10,
        )
    elif provider == "keycloak":
        endpoint = (
            f"{settings.keycloak_server_url}/realms/{settings.keycloak_realm}"
            "/protocol/openid-connect/token"
        )
        payload = {
            "client_id": settings.keycloak_client_id,
            "code": code,
            "grant_type": "authorization_code",
            "redirect_uri": settings.oauth_keycloak_redirect_uri,
        }
        if settings.keycloak_client_secret:
            payload["client_secret"] = settings.keycloak_client_secret
        token_resp = requests.post(endpoint, data=payload, timeout=10)
    else:
        raise HTTPException(status_code=400, detail=f"Unknown provider: {provider}")

    if token_resp.status_code != 200:
        raise HTTPException(
            status_code=400, detail=f"Token exchange failed: {token_resp.text[:200]}"
        )
    tokens = token_resp.json()
    id_token = tokens.get("id_token")
    access_token = tokens.get("access_token")
    if not id_token:
        raise HTTPException(status_code=400, detail="No ID token received")
    claims = _verify_oidc_id_token(provider, id_token)
    # Keycloak places realm roles in the ACCESS token, so verify it against the
    # same JWKS and merge its claims (identity already proven by the ID token).
    if access_token:
        try:
            access_claims = _verify_oidc_id_token(
                provider, access_token, require_audience=False
            )
            claims = {**claims, **access_claims}
        except HTTPException:
            pass  # role extraction is best-effort; identity is already verified
    return claims


def _sso_finish(provider: str, claims: dict, tokens: dict) -> RedirectResponse:
    """Provision (or update) the local user, issue the SMAHG JWT and bounce the
    browser back to the frontend with the session in the URL fragment."""
    from .database import SessionLocal

    email = claims.get("email") or ""
    username = (
        claims.get("preferred_username")
        or claims.get("email")
        or f"{provider}-{str(claims.get('sub', ''))[:8]}"
    )
    sub = str(claims.get("sub", ""))
    role = sso_role_from_claims(claims) if provider == "keycloak" else Role.VIEWER

    db = SessionLocal()
    try:
        user = (
            db.query(User)
            .filter((User.sso_sub == sub) | (User.username == username))
            .first()
        )
        if user is None:
            user = User(
                username=username,
                email=email,
                full_name=claims.get("name") or "",
                password_hash=hash_password(secrets.token_urlsafe(24)),
                role=role,
                is_active=True,
                is_sso=True,
                sso_sub=sub,
            )
            db.add(user)
            db.commit()
            db.refresh(user)
            logger.info(
                "Provisioned SSO user '%s' via %s (role=%s)", username, provider, role
            )
            send_email(
                "Welcome to SMAHG XDR-DFIR",
                f"Hello {username},\n\nYour account was provisioned via {provider} SSO.",
                email or "no-reply@smahg.local",
            )
        else:
            user.sso_sub = user.sso_sub or sub
            if user.is_sso and role != Role.VIEWER:
                user.role = role  # sync IdP role on login
            db.commit()
    finally:
        db.close()

    token = create_access_token(user)
    fragment = urlencode(
        {
            "token": token,
            "user": json.dumps({"username": user.username, "role": user.role}),
        }
    )
    return RedirectResponse(f"{settings.frontend_url}/#oauth={fragment}")


@app.get(f"{settings.api_prefix}/auth/oauth/google/callback")
async def google_oauth_callback(code: str = Query(...), state: str = Query(...)):
    if not await _consume_oauth_state_async(state, "google"):
        raise HTTPException(status_code=400, detail="Invalid or expired OAuth state")
    claims = _sso_token_exchange("google", code)
    if not claims.get("sub"):
        raise HTTPException(status_code=400, detail="Missing subject in ID token")
    return _sso_finish("google", claims, {})


@app.get(f"{settings.api_prefix}/auth/oauth/keycloak/callback")
async def keycloak_oauth_callback(code: str = Query(...), state: str = Query(...)):
    if not await _consume_oauth_state_async(state, "keycloak"):
        raise HTTPException(status_code=400, detail="Invalid or expired OAuth state")
    claims = _sso_token_exchange("keycloak", code)
    if not claims.get("sub"):
        raise HTTPException(status_code=400, detail="Missing subject in ID token")
    return _sso_finish("keycloak", claims, {})


@app.post(f"{settings.api_prefix}/auth/send-email")
def send_email_endpoint(
    subject: str,
    body: str,
    to_email: str,
    current_user: User = Depends(require_roles("SUPER_ADMIN")),
):
    """Send an email (SUPER_ADMIN only)."""
    success = send_email(subject, body, to_email)
    return {"sent": success, "to": to_email, "subject": subject}


# --- Email verification endpoints -------------------------------------------
@app.post(f"{settings.api_prefix}/auth/verify-email")
def verify_email_endpoint(token: str):
    """Verify email address with a one-time token."""
    from .database import SessionLocal
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email_verification_token == token).first()
        if not user:
            raise HTTPException(status_code=400, detail="Invalid or expired verification token")
        if user.email_verified:
            return {"already_verified": True}
        user.email_verified = True
        user.email_verification_token = ""
        db.commit()
        return {"verified": True, "username": user.username}
    finally:
        db.close()


@app.post(f"{settings.api_prefix}/auth/resend-verification")
def resend_verification_endpoint(current_user: User = Depends(get_current_user)):
    """Resend email verification link."""
    import secrets as _secrets
    from .database import SessionLocal
    if current_user.email_verified:
        return {"already_verified": True}
    token = _secrets.token_urlsafe(48)
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == current_user.id).first()
        user.email_verification_token = token
        db.commit()
        verification_url = f"{settings.frontend_url}/#verify-email={token}"
        send_email(
            "Verify your SMAHG XDR-DFIR email",
            f"Please verify your email by clicking: {verification_url}\n\nThis link expires in {settings.email_verification_token_minutes} minutes.",
            current_user.email,
        )
        return {"sent": True}
    finally:
        db.close()


# --- MFA endpoints ---------------------------------------------------------
@app.post(f"{settings.api_prefix}/auth/mfa/setup")
def mfa_setup(current_user: User = Depends(get_current_user)):
    """Generate a TOTP secret and QR code URL for MFA enrollment."""
    import hashlib
    from .database import SessionLocal
    if not settings.mfa_enabled:
        raise HTTPException(status_code=503, detail="MFA is not enabled")
    import pyotp
    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(
        name=current_user.email or current_user.username,
        issuer_name=settings.totp_issuer,
    )
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == current_user.id).first()
        user.mfa_secret_encrypted = secret
        user.mfa_enabled = False
        db.commit()
    finally:
        db.close()
    return {
        "secret": secret,
        "provisioning_uri": provisioning_uri,
        "qr_url": f"https://api.qrserver.com/v1/create-qr-code/?data={provisioning_uri}&size=200x200",
    }


@app.post(f"{settings.api_prefix}/auth/mfa/verify")
def mfa_verify(code: str, current_user: User = Depends(get_current_user)):
    """Verify a TOTP code and enable MFA."""
    import pyotp
    from .database import SessionLocal
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == current_user.id).first()
        if not user.mfa_secret_encrypted:
            raise HTTPException(status_code=400, detail="No MFA setup in progress")
        totp = pyotp.TOTP(user.mfa_secret_encrypted)
        if not totp.verify(code, valid_window=1):
            raise HTTPException(status_code=400, detail="Invalid MFA code")
        user.mfa_enabled = True
        db.commit()
        return {"mfa_enabled": True}
    finally:
        db.close()


@app.post(f"{settings.api_prefix}/auth/mfa/disable")
def mfa_disable(code: str, current_user: User = Depends(get_current_user)):
    """Disable MFA (requires current TOTP code for confirmation)."""
    import pyotp
    from .database import SessionLocal
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == current_user.id).first()
        if not user.mfa_enabled:
            return {"already_disabled": True}
        totp = pyotp.TOTP(user.mfa_secret_encrypted)
        if not totp.verify(code, valid_window=1):
            raise HTTPException(status_code=400, detail="Invalid MFA code")
        user.mfa_enabled = False
        user.mfa_secret_encrypted = ""
        db.commit()
        return {"mfa_disabled": True}
    finally:
        db.close()


# --- GDPR endpoints --------------------------------------------------------
@app.get(f"{settings.api_prefix}/auth/export-data")
def export_user_data(current_user: User = Depends(get_current_user)):
    """GDPR: Export all user data as JSON."""
    from .database import SessionLocal
    from .models import Sample, Case, AuditLog
    db = SessionLocal()
    try:
        samples = db.query(Sample).filter(Sample.submitted_by == current_user.username).all()
        cases = db.query(Case).filter(Case.created_by == current_user.id).all()
        audit = db.query(AuditLog).filter(AuditLog.user_id == current_user.id).all()
        return {
            "user": {
                "username": current_user.username,
                "email": current_user.email,
                "full_name": current_user.full_name,
                "role": current_user.role,
                "created_at": str(current_user.created_at),
            },
            "samples": [{"sample_id": s.sample_id, "filename": s.filename, "sha256": s.sha256} for s in samples],
            "cases": [{"case_number": c.case_number, "title": c.title} for c in cases],
            "audit_logs": [{"action": a.action, "resource": a.resource, "created_at": str(a.created_at)} for a in audit],
        }
    finally:
        db.close()


@app.post(f"{settings.api_prefix}/auth/request-deletion")
def request_account_deletion(current_user: User = Depends(get_current_user)):
    """GDPR: Request account deletion (30-day grace period)."""
    from .database import SessionLocal
    from .models import utcnow
    import secrets as _secrets
    token = _secrets.token_urlsafe(48)
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == current_user.id).first()
        user.deletion_token = token
        user.deletion_requested_at = utcnow()
        db.commit()
        send_email(
            "Account Deletion Request - SMAHG XDR-DFIR",
            f"Your account deletion request has been received. To confirm, visit: {settings.frontend_url}/#confirm-deletion={token}\n\nThis will be processed in {settings.account_deletion_grace_days} days.",
            current_user.email,
        )
        return {"grace_days": settings.account_deletion_grace_days}
    finally:
        db.close()


# --- Stripe webhook endpoint -----------------------------------------------
@app.post(f"{settings.api_prefix}/saas/stripe/webhook")
async def stripe_webhook(request):
    """Handle Stripe webhook events with signature verification."""
    from .database import SessionLocal
    from .services.payments import payment_service
    payload = await request.body()
    sig_header = request.headers.get("stripe-signature", "")
    if settings.stripe_webhook_secret:
        try:
            import stripe
            event = stripe.Webhook.construct_event(
                payload, sig_header, settings.stripe_webhook_secret
            )
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid Stripe signature")
    else:
        import json
        event = json.loads(payload)
    event_type = event.get("type", "")
    db = SessionLocal()
    try:
        if event_type == "invoice.paid":
            data = event.get("data", {}).get("object", {})
            sub_id = data.get("subscription")
            if sub_id:
                from .models_saas import Organization
                org = db.query(Organization).filter(Organization.stripe_subscription_id == sub_id).first()
                if org:
                    from .models_saas import Invoice
                    inv = Invoice(
                        organization_id=org.id,
                        stripe_invoice_id=data.get("id", ""),
                        amount_cents=data.get("amount_paid", 0),
                        currency=data.get("currency", "usd"),
                        status="paid",
                    )
                    db.add(inv)
                    db.commit()
        elif event_type == "customer.subscription.deleted":
            data = event.get("data", {}).get("object", {})
            from .models_saas import Organization, PlanTier, PLAN_QUOTAS
            org = db.query(Organization).filter(
                Organization.stripe_subscription_id == data.get("id")
            ).first()
            if org:
                org.plan_tier = PlanTier.FREE.value
                org.quotas = PLAN_QUOTAS[PlanTier.FREE.value]
                org.stripe_subscription_id = ""
                db.commit()
        elif event_type == "customer.subscription.updated":
            data = event.get("data", {}).get("object", {})
            from .models_saas import Organization
            org = db.query(Organization).filter(
                Organization.stripe_subscription_id == data.get("id")
            ).first()
            if org:
                from datetime import datetime, timezone
                period_end = data.get("current_period_end")
                if period_end:
                    org.plan_expires_at = datetime.fromtimestamp(period_end, tz=timezone.utc)
                db.commit()
    finally:
        db.close()
    return {"received": True}


# ---------------------------------------------------------------------------
# Production SPA serving — registered LAST so it never shadows API routes
# (/api/v1/*, /health, /docs) or the SSO/OAuth endpoints above.
# In dev, Vite serves the UI on :5173 and proxies /api to :8000.
# ---------------------------------------------------------------------------
_FRONTEND_DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
if _FRONTEND_DIST.exists() and (_FRONTEND_DIST / "index.html").exists():
    # Serve hashed assets (JS/CSS) with aggressive caching — they carry
    # content hashes in their filenames.
    app.mount(
        "/assets",
        StaticFiles(directory=str(_FRONTEND_DIST / "assets")),
        name="spa-assets",
    )

    @app.get("/")
    def spa_root():
        return FileResponse(str(_FRONTEND_DIST / "index.html"))

    # SPA fallback: any non-API, non-asset GET returns index.html so that
    # client-side routes (/sandbox/live, /samples/:id, etc.) work on refresh.
    @app.get("/{full_path:path}")
    def spa_fallback(full_path: str):
        # Never shadow API routes or real files.
        if (
            full_path.startswith("api/")
            or full_path.startswith("docs")
            or full_path == "health"
        ):
            raise HTTPException(status_code=404, detail="Not found")
        candidate = _FRONTEND_DIST / full_path
        if candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(_FRONTEND_DIST / "index.html"))

    logger.info("Serving production frontend from %s", _FRONTEND_DIST)
else:
    logger.info("No frontend/dist found — running API-only (dev mode)")