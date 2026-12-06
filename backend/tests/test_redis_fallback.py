"""A lazy Redis pool object is NOT a live Redis server.

`redis.asyncio.from_url()` never connects. Treating its return value as proof of
availability made every request attempt a 3-second socket timeout when no
server was running — every API call in the default (no Docker) setup stalled.
The in-memory fallback must kick in immediately instead.
"""
from __future__ import annotations

from app.main import app
from app.services import redis_client
from fastapi.testclient import TestClient

from tests.test_analytics import _headers, _login


def test_is_available_is_false_when_no_server_has_been_pinged():
    # Reset the module verdict to the state after a failed startup ping.
    redis_client._available = False
    assert redis_client.is_available() is False


def test_is_available_tracks_a_successful_ping():
    previous = redis_client._available
    try:
        redis_client._available = True
        assert redis_client.is_available() is True
    finally:
        redis_client._available = previous


def test_unauthenticated_request_is_not_delayed_by_redis_probe():
    """The rate-limit middleware must not probe Redis per request."""
    with TestClient(app) as client:
        # First request warms middleware state; measure the next one.
        client.get("/api/v1/auth/providers")
        import time

        start = time.monotonic()
        response = client.get("/api/v1/auth/providers")
        elapsed = time.monotonic() - start

    assert response.status_code == 200
    assert elapsed < 1.0, f"request stalled for {elapsed:.2f}s — Redis probe on hot path"


def test_authenticated_api_stays_fast_without_redis():
    """Normal API traffic must not inherit the Redis socket timeout."""
    with TestClient(app) as client:
        token = _login(client)
        client.get("/api/v1/samples", headers=_headers(token))
        import time

        start = time.monotonic()
        response = client.get("/api/v1/samples", headers=_headers(token))
        elapsed = time.monotonic() - start

    assert response.status_code == 200
    assert elapsed < 1.0, f"API stalled for {elapsed:.2f}s"


def test_health_stays_fast_without_redis():
    """Health must reuse the cached ping verdict, not open a new socket."""
    with TestClient(app) as client:
        client.get("/health")
        import time

        start = time.monotonic()
        response = client.get("/health")
        elapsed = time.monotonic() - start

    assert response.status_code == 200
    assert elapsed < 2.0, f"health stalled for {elapsed:.2f}s"
