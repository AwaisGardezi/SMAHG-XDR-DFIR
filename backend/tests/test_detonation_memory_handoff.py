"""The handoff of host RAM from the YARA cache to the guest.

`YARA_ANALYSIS` runs before the sandbox stages, so by the time the driver's
host-memory preflight asks for `guest_mb x 0.5` of free RAM the compiled rule
set is still resident — 1266 community rules measure at ~1.4 GB. On a host that
can only just afford one of the two, the detonation was refused for a reason
that had nothing to do with the sample.

`sandbox._release_host_memory_for_guest` drops the cache when the host is short.
These tests pin the two halves that matter: it releases *only* when the host is
genuinely short (a roomy host keeps the warm cache that makes the corpus
affordable), and it runs *before* the driver is asked to detonate — a release
that landed after `d.detonate` would free the memory too late to help the
preflight, which runs inside it.

The ordering test drives the real `detonate()` with the backend picked and the
driver's `detonate` replaced by a sentinel exception, so it asserts the call site
rather than the helper in isolation.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.services import sandbox as sandbox_service


def _patch_probe(monkeypatch, payload: dict | Exception) -> None:
    def probe() -> dict:
        if isinstance(payload, Exception):
            raise payload
        return payload

    monkeypatch.setattr(sandbox_service, "_host_memory", probe)


def _patch_cache(monkeypatch, *, entries: int, calls: list[str] | None = None) -> None:
    from app.services import yara_engine

    monkeypatch.setattr(
        yara_engine, "cache_info", lambda: {"rule_sets": {"entries": entries}}
    )

    def clear() -> dict:
        if calls is not None:
            calls.append("release")
        return {"rule_sets": entries, "sources": 0}

    monkeypatch.setattr(yara_engine, "clear_cache", clear)


TIGHT = {"sufficient": False, "free_mb": 700, "guest_mb": 2048, "required_free_mb": 1024}
ROOMY = {"sufficient": True, "free_mb": 4000, "guest_mb": 2048, "required_free_mb": 1024}


def test_a_tight_host_releases_the_ruleset(monkeypatch):
    calls: list[str] = []
    _patch_probe(monkeypatch, TIGHT)
    _patch_cache(monkeypatch, entries=1, calls=calls)

    sandbox_service._release_host_memory_for_guest()

    assert calls == ["release"]


def test_a_roomy_host_keeps_the_ruleset(monkeypatch):
    """The warm cache is what makes a 1266-rule corpus affordable. A host that
    can spare the RAM must not pay a recompile for nothing."""
    calls: list[str] = []
    _patch_probe(monkeypatch, ROOMY)
    _patch_cache(monkeypatch, entries=1, calls=calls)

    sandbox_service._release_host_memory_for_guest()

    assert calls == []


def test_an_unmeasurable_host_keeps_the_ruleset(monkeypatch):
    """`None` means "could not tell", which is not a reason to drop a warm
    cache — the same rule the driver's own preflight follows."""
    calls: list[str] = []
    _patch_probe(monkeypatch, {"sufficient": None, "free_mb": None, "guest_mb": 2048})
    _patch_cache(monkeypatch, entries=1, calls=calls)

    sandbox_service._release_host_memory_for_guest()

    assert calls == []


def test_an_empty_cache_is_not_cleared(monkeypatch):
    """Nothing to free: clearing would log a release that released nothing."""
    calls: list[str] = []
    _patch_probe(monkeypatch, TIGHT)
    _patch_cache(monkeypatch, entries=0, calls=calls)

    sandbox_service._release_host_memory_for_guest()

    assert calls == []


def test_a_failed_probe_never_raises(monkeypatch):
    calls: list[str] = []
    _patch_probe(monkeypatch, RuntimeError("could not read host RAM"))
    _patch_cache(monkeypatch, entries=1, calls=calls)

    sandbox_service._release_host_memory_for_guest()

    assert calls == []


class _Boom(Exception):
    """Sentinel: the driver was reached, so ordering can be asserted."""


def test_detonate_releases_before_the_driver_runs(monkeypatch, tmp_path):
    """Ordering is the point: freeing RAM after `d.detonate` is too late.

    `d.detonate` is replaced by an exception rather than a return value, so the
    assertion does not depend on the telemetry half of `detonate()` running.
    """
    order: list[str] = []
    _patch_probe(monkeypatch, TIGHT)
    _patch_cache(monkeypatch, entries=1, calls=order)

    monkeypatch.setattr(sandbox_service.settings, "sandbox_workdir", tmp_path)
    # The live sink builds a baseline from the database; this test is about the
    # order of two calls, so it is stubbed rather than stood up.
    monkeypatch.setattr(
        sandbox_service, "LiveRecorder",
        lambda run: SimpleNamespace(event=lambda ev: None, phase=lambda *a, **k: None),
    )

    def driver_detonate(*args, **kwargs):
        order.append("driver")
        raise _Boom()

    fake_driver = SimpleNamespace(name="vbox-win10", detonate=driver_detonate)
    monkeypatch.setattr(sandbox_service, "pick", lambda _name: fake_driver)

    db = SimpleNamespace(commit=lambda: None)
    run = SimpleNamespace(
        run_id="SBX-TEST-1", status="QUEUED", started_at=None, backend=None,
        # `sample=None` sends `detonate()` down its in-memory fallback, so the
        # test never touches object storage.
        sample=None, timeout_seconds=60,
    )

    with pytest.raises(_Boom):
        sandbox_service.detonate(db, run, b"MZ", "s.bin", "application/octet-stream")

    assert order == ["release", "driver"]


def test_the_public_accessor_is_the_status_reading(monkeypatch):
    """`host_memory_status()` must be the same reading `status()` reports, or a
    caller could act on a different host than the console describes."""
    monkeypatch.setattr(sandbox_service, "_host_memory", lambda: dict(ROOMY))

    assert sandbox_service.host_memory_status() == ROOMY


@pytest.mark.parametrize("payload", [TIGHT, ROOMY, {"sufficient": None}, {}])
def test_the_accessor_never_raises(monkeypatch, payload):
    monkeypatch.setattr(sandbox_service, "_host_memory", lambda: payload)

    assert sandbox_service.host_memory_status() == payload
