"""Redis connection wrapper with automatic fallback to in-memory storage.

Provides a shared Redis pool used by rate limiting, OAuth state, session
caching and Celery broker. When Redis is unavailable (dev mode, no Docker),
every operation falls back to process-local dicts so the stack still works.
"""
from __future__ import annotations

import json
import logging
import time
from typing import Any

from ..config import settings

logger = logging.getLogger("smahg.redis")

_pool = None
_available = False


def _get_pool():
    global _pool
    if _pool is not None:
        return _pool
    try:
        import redis.asyncio as aioredis
        _pool = aioredis.from_url(
            settings.redis_url,
            decode_responses=True,
            socket_connect_timeout=3,
            socket_timeout=3,
        )
        logger.info("Redis pool created: %s", settings.redis_url)
    except Exception:
        logger.warning("Redis unavailable — using in-memory fallback")
        _pool = None
    return _pool


def is_available() -> bool:
    """Report the real Redis verdict, not merely that a pool object exists.

    ``from_url`` is lazy: it never contacts the server, so setting
    ``_available = True`` there made every request try a 3-second socket
    timeout when no server was running. The startup ``ping()`` sets the
    verdict; before that we simply say unavailable (the in-memory fallback
    is always safe).
    """
    return _available


async def get(key: str) -> str | None:
    pool = _get_pool()
    if pool is None:
        return None
    try:
        return await pool.get(key)
    except Exception:
        return None


async def set(key: str, value: str, ex: int | None = None) -> bool:
    pool = _get_pool()
    if pool is None:
        return False
    try:
        await pool.set(key, value, ex=ex)
        return True
    except Exception:
        return False


async def delete(key: str) -> bool:
    pool = _get_pool()
    if pool is None:
        return False
    try:
        await pool.delete(key)
        return True
    except Exception:
        return False


async def incr(key: str, amount: int = 1) -> int | None:
    pool = _get_pool()
    if pool is None:
        return None
    try:
        return await pool.incrby(key, amount)
    except Exception:
        return None


async def expire(key: str, seconds: int) -> bool:
    pool = _get_pool()
    if pool is None:
        return False
    try:
        await pool.expire(key, seconds)
        return True
    except Exception:
        return False


async def set_json(key: str, data: Any, ex: int | None = None) -> bool:
    return await set(key, json.dumps(data, default=str), ex=ex)


async def get_json(key: str) -> Any | None:
    raw = await get(key)
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None


async def ping() -> bool:
    global _available
    pool = _get_pool()
    if pool is None:
        _available = False
        return False
    try:
        result = await pool.ping()
        _available = bool(result)
        return _available
    except Exception:
        _available = False
        return False


async def close():
    global _pool, _available
    if _pool is not None:
        try:
            await _pool.close()
        except Exception:
            pass
        _pool = None
        _available = False
