"""Tests for the analytics endpoints.

`/analytics/trends` bucketed rows with `cast(created_at, Date)`. On the default
SQLite database the stored value is an ISO string, SQLite's DATE affinity
coerces it to the leading integer — `'2026-09-26 11:21:41'` becomes `2026` —
and SQLAlchemy's Date result processor then raises
`TypeError: fromisoformat: argument must be str`. Every host running the
default database got a 500 from the charts endpoint as soon as one row fell in
range, which is why these tests seed rows *and* assert the bucket keys are
calendar dates rather than year numbers: an empty result set never ran the
processor, so only the populated path pins the defect.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.database import Base, SessionLocal, engine
from app.main import app
from app.models import Analysis, Sample

# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------

def _login(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _seed(*, created_at: datetime) -> Sample:
    """One sample with one analysis, stamped at `created_at`."""
    Base.metadata.create_all(engine)
    token = uuid.uuid4().hex
    with SessionLocal() as db:
        sample = Sample(
            sample_id=f"analytics-{token[:10]}",
            filename="charts.exe",
            sha256=uuid.uuid4().hex + uuid.uuid4().hex,
            status="COMPLETED",
            submitted_by="admin",
            created_at=created_at,
        )
        db.add(sample)
        db.flush()
        db.add(
            Analysis(
                analysis_id=f"ANL-AN-{token[:8].upper()}",
                sample_id=sample.id,
                status="COMPLETED",
                current_stage="COMPLETED",
                created_at=created_at,
            )
        )
        db.commit()
        db.refresh(sample)
        return sample


# ---------------------------------------------------------------------------
# /analytics/trends
# ---------------------------------------------------------------------------

def test_trends_buckets_rows_by_calendar_day():
    """The regression: a populated window used to 500 on SQLite."""
    today = datetime.now(timezone.utc)
    before = today - timedelta(days=2)
    _seed(created_at=before)
    _seed(created_at=today)

    with TestClient(app) as client:
        token = _login(client)
        resp = client.get("/api/v1/analytics/trends?days=7", headers=_headers(token))

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert set(body) == {"samples", "analyses"}

    for series in (body["samples"], body["analyses"]):
        assert series, "the seeded rows must produce at least one bucket"
        for row in series:
            # A calendar date, not the year SQLite's DATE affinity produced.
            assert len(row["date"]) == 10, row
            assert row["date"][4] == "-" and row["date"][7] == "-", row
            assert row["count"] >= 1

    sample_days = {row["date"] for row in body["samples"]}
    assert before.strftime("%Y-%m-%d") in sample_days
    assert today.strftime("%Y-%m-%d") in sample_days


def test_trends_respects_the_window():
    """Rows older than `days` are not counted, and `days` is bounded."""
    _seed(created_at=datetime.now(timezone.utc) - timedelta(days=30))

    with TestClient(app) as client:
        token = _login(client)
        resp = client.get("/api/v1/analytics/trends?days=2", headers=_headers(token))
        assert resp.status_code == 200, resp.text
        body = resp.json()
        outside = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d")
        assert all(row["date"] != outside for row in body["samples"])
        assert all(row["date"] != outside for row in body["analyses"])

        assert client.get("/api/v1/analytics/trends?days=0", headers=_headers(token)).status_code == 422


# ---------------------------------------------------------------------------
# /analytics/overview and friends stay 200 with data present
# ---------------------------------------------------------------------------

def test_overview_and_topology_render_with_data():
    _seed(created_at=datetime.now(timezone.utc))

    with TestClient(app) as client:
        token = _login(client)
        for path in (
            "/api/v1/analytics/overview",
            "/api/v1/analytics/trends?days=30",
            "/api/v1/analytics/ioc-topology",
            "/api/v1/analytics/user-activity",
        ):
            resp = client.get(path, headers=_headers(token))
            assert resp.status_code == 200, f"{path}: {resp.text}"

        overview = client.get(
            "/api/v1/analytics/overview", headers=_headers(token)
        ).json()
    assert overview["totals"]["samples"] >= 1
    assert overview["totals"]["analyses"] >= 1
