"""Celery application for background task distribution.

Uses Redis as the broker. Falls back to in-process threads when
Celery/Redis is unavailable (single-worker dev mode).
"""
from __future__ import annotations

import logging
import time

from ..config import settings

logger = logging.getLogger("smahg.celery")

_app = None

#: (checked_at_epoch, result) for the most recent worker probe.
_worker_probe: tuple[float, bool] = (0.0, False)


def get_celery_app():
    global _app
    if _app is not None:
        return _app
    try:
        from celery import Celery
        from ..config import settings
        _app = Celery(
            "smahg",
            broker=settings.redis_url,
            backend=settings.redis_url,
        )
        _app.conf.update(
            task_serializer="json",
            accept_content=["json"],
            result_serializer="json",
            timezone="UTC",
            enable_utc=True,
            task_track_started=True,
            task_acks_late=True,
            worker_prefetch_multiplier=1,
            task_soft_time_limit=600,
            task_time_limit=900,
        )
        _app.autodiscover_tasks(["backend.app.services"])
        logger.info("Celery app created with Redis broker")
    except Exception as exc:
        logger.warning("Celery unavailable (%s) - using threaded fallback", exc)
        _app = None
    return _app


def is_celery_available() -> bool:
    """True when the Celery *broker* is reachable (app can be constructed).

    This deliberately says nothing about whether a worker is consuming the
    queue — see `worker_available` for that.
    """
    return get_celery_app() is not None


def invalidate_worker_probe() -> None:
    """Forget the cached worker probe (used after config changes / in tests)."""
    global _worker_probe
    _worker_probe = (0.0, False)


def worker_available(timeout: float | None = None, *, force: bool = False) -> bool:
    """True when at least one live Celery worker answers the broker.

    `is_celery_available()` only proves the broker is reachable, and that is not
    enough to *dispatch*: with Redis running for caching but no Celery worker
    started, `send_task` succeeds — the task is queued — and then nothing ever
    consumes it. The analysis stays SUBMITTED forever while the API reports
    success, which is the worst possible failure mode. A worker ping is the only
    honest check, so dispatch gates on it.

    The result is cached for `celery_worker_probe_ttl_seconds` because the ping
    is a broker round-trip and dispatch sits on the request path.
    """
    global _worker_probe
    app = get_celery_app()
    if app is None:
        return False
    now = time.time()
    checked_at, ok = _worker_probe
    if not force and (now - checked_at) < settings.celery_worker_probe_ttl_seconds:
        return ok
    try:
        replies = app.control.ping(timeout=timeout if timeout is not None else 0.5)
        ok = bool(replies)
    except Exception:  # noqa: BLE001 - a probe failure means "no worker", not a crash
        ok = False
    _worker_probe = (now, ok)
    return ok


def dispatch_task(task_name: str, *args, **kwargs):
    app = get_celery_app()
    if app is None:
        return None
    try:
        return app.send_task(task_name, args=args, kwargs=kwargs)
    except Exception:
        return None


def register_tasks():
    """Register Celery tasks. Call once at app startup."""
    app = get_celery_app()
    if app is None:
        return
    try:
        from .analyzer import run_analysis_task
        app.task(run_analysis_task, name="backend.app.services.analyzer.run")
    except Exception:
        pass

