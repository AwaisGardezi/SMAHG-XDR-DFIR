"""Per-organization rate limiting by plan tier.

Replaces the global rate limiter with plan-aware quotas.
Uses Redis when available, falls back to in-memory sliding window.
"""
from __future__ import annotations

import logging
import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

logger = logging.getLogger("smahg.rate_limit")


@dataclass
class _Bucket:
    tokens: int
    last_refill: float
    capacity: int
    refill_rate: float


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Per-key sliding window rate limiter with plan-tier quotas.

    When Redis is available, quotas are enforced across workers.
    Falls back to in-memory per-process limits otherwise.
    """

    def __init__(self, app, default_rpd: int = 1000):
        super().__init__(app)
        self._buckets: dict[str, _Bucket] = {}
        self._default_rpd = default_rpd
        self._last_cleanup = time.time()
        self._cleanup_interval = 300
        self._redis = None
        self._redis_checked = False

    def _get_redis(self):
        if not self._redis_checked:
            self._redis_checked = True
            try:
                from ..services.redis_client import is_available, _get_pool
                if is_available():
                    self._redis = _get_pool()
            except Exception:
                pass
        return self._redis

    def _get_key(self, request: Request) -> str:
        auth = request.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            return f"bearer:{auth[7:]}"
        api_key = request.headers.get("x-api-key", "")
        if api_key:
            return f"apikey:{api_key}"
        return f"ip:{request.client.host if request.client else 'unknown'}"

    def _get_or_create_bucket(self, key: str, rpd: int) -> _Bucket:
        now = time.time()
        if key not in self._buckets:
            self._buckets[key] = _Bucket(
                tokens=rpd, last_refill=now, capacity=rpd, refill_rate=rpd / 86400
            )
        bucket = self._buckets[key]
        elapsed = now - bucket.last_refill
        bucket.tokens = min(bucket.capacity, bucket.tokens + elapsed * bucket.refill_rate)
        bucket.last_refill = now
        return bucket

    def _cleanup(self) -> None:
        now = time.time()
        if now - self._last_cleanup > self._cleanup_interval:
            stale = [k for k, v in self._buckets.items() if now - v.last_refill > 86400]
            for k in stale:
                del self._buckets[k]
            self._last_cleanup = now

    def _get_org_rpd(self, request: Request) -> int:
        org_rpd = getattr(request.state, "org_api_calls_per_day", None)
        if org_rpd and org_rpd > 0:
            return org_rpd
        return self._default_rpd

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if request.url.path in ("/health", "/docs", "/openapi.json", "/redoc"):
            return await call_next(request)

        self._cleanup()
        key = self._get_key(request)
        rpd = self._get_org_rpd(request)

        redis = self._get_redis()
        if redis:
            try:
                return await self._redis_rate_limit(redis, key, rpd, request, call_next)
            except Exception:
                pass

        bucket = self._get_or_create_bucket(key, rpd)
        remaining = int(bucket.tokens)
        if bucket.tokens < 1:
            retry_after = int((1 - bucket.tokens) / bucket.refill_rate) + 1
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded", "retry_after_seconds": retry_after},
                headers={
                    "X-RateLimit-Limit": str(bucket.capacity),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(int(time.time()) + retry_after),
                    "Retry-After": str(retry_after),
                },
            )
        bucket.tokens -= 1
        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(bucket.capacity)
        response.headers["X-RateLimit-Remaining"] = str(int(bucket.tokens))
        response.headers["X-RateLimit-Reset"] = str(
            int(time.time()) + int((bucket.capacity - bucket.tokens) / bucket.refill_rate)
        )
        return response

    async def _redis_rate_limit(self, redis, key: str, rpd: int, request: Request, call_next):
        import redis.asyncio as aioredis
        redis_key = f"rl:{key}"
        now = time.time()
        pipe = redis.pipeline()
        pipe.zremrangebyscore(redis_key, 0, now - 86400)
        pipe.zadd(redis_key, {str(now): now})
        pipe.zcard(redis_key)
        pipe.expire(redis_key, 86401)
        _, _, count, _ = await pipe.execute()

        if count > rpd:
            retry_after = int((count - rpd) / (rpd / 86400)) + 1
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded", "retry_after_seconds": retry_after},
                headers={
                    "X-RateLimit-Limit": str(rpd),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(int(now) + retry_after),
                    "Retry-After": str(retry_after),
                },
            )

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(rpd)
        response.headers["X-RateLimit-Remaining"] = str(max(0, rpd - count))
        response.headers["X-RateLimit-Reset"] = str(int(now) + 86400)
        return response
