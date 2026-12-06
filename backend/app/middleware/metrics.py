"""Prometheus metrics middleware for request tracking.

Exposes /metrics endpoint with request counts, latencies, and error rates.
"""
from __future__ import annotations

import time
from typing import Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import PlainTextResponse

try:
    from prometheus_client import (
        Counter,
        Histogram,
        Gauge,
        generate_latest,
        CONTENT_TYPE_LATEST,
        REGISTRY,
    )

    REQUEST_COUNT = Counter(
        "smahg_http_requests_total",
        "Total HTTP requests",
        ["method", "endpoint", "status"],
    )
    REQUEST_LATENCY = Histogram(
        "smahg_http_request_duration_seconds",
        "HTTP request latency in seconds",
        ["method", "endpoint"],
        buckets=[0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0],
    )
    ACTIVE_REQUESTS = Gauge(
        "smahg_active_requests",
        "Number of active requests",
    )
    ANALYSIS_COUNT = Counter(
        "smahg_analyses_total",
        "Total analyses started",
        ["status"],
    )
    SAMPLE_UPLOADS = Counter(
        "smahg_sample_uploads_total",
        "Total sample uploads",
    )
    YARA_MATCHES = Counter(
        "smahg_yara_matches_total",
        "Total YARA matches",
    )
    SANDBOX_RUNS = Counter(
        "smahg_sandbox_runs_total",
        "Total sandbox runs",
        ["status"],
    )
    _PROMETHEUS_AVAILABLE = True
except ImportError:
    _PROMETHEUS_AVAILABLE = False


class MetricsMiddleware(BaseHTTPMiddleware):
    """Collect Prometheus metrics for every request."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if request.url.path == "/metrics":
            if _PROMETHEUS_AVAILABLE:
                return PlainTextResponse(
                    generate_latest(REGISTRY),
                    media_type=CONTENT_TYPE_LATEST,
                )
            return PlainTextResponse("# prometheus_client not installed\n")

        if not _PROMETHEUS_AVAILABLE:
            return await call_next(request)

        ACTIVE_REQUESTS.inc()
        start = time.perf_counter()
        try:
            response = await call_next(request)
            elapsed = time.perf_counter() - start
            endpoint = request.url.path
            REQUEST_COUNT.labels(
                method=request.method, endpoint=endpoint, status=response.status_code
            ).inc()
            REQUEST_LATENCY.labels(method=request.method, endpoint=endpoint).observe(elapsed)
            return response
        except Exception:
            elapsed = time.perf_counter() - start
            REQUEST_COUNT.labels(
                method=request.method, endpoint=request.url.path, status=500
            ).inc()
            raise
        finally:
            ACTIVE_REQUESTS.dec()
