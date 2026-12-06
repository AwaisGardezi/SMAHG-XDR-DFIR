"""The enabled-rule loader, and the startup warm-up that depends on it.

Three call sites compile the enabled rule set — `analyzer._run_stage_yara`,
`retro_hunt._hunt_yara`, `sandbox.local_driver._scan_yara` — and a fourth does so
at boot purely to pay the cost early. `compile_all` memoises on a fingerprint of
the `{name: content}` mapping, so all four must load the *same* set or each one
compiles under its own cache key and none of them benefits. Nothing would look
broken: the cache would report hits for somebody else's key while every analysis
paid the full 15.6s cold compile.

These tests pin the loader's contract and the warm-up's behaviour, plus a
source-level guard so the query cannot quietly be re-duplicated.
"""
from __future__ import annotations

import threading
from pathlib import Path

import pytest

from app import main, models, models_saas  # noqa: F401 - both map tables
from app.database import Base, SessionLocal, engine
from app.models import YARARule
from app.services import yara_engine, yara_library

RULE_A = 'rule alpha { strings: $s = "smahg-alpha" condition: $s }'
RULE_B = 'rule beta { strings: $s = "smahg-beta" condition: $s }'


@pytest.fixture(scope="session", autouse=True)
def _schema():
    """The loader tests drive the service directly, so they never reach the
    lifespan that normally calls `create_all`."""
    Base.metadata.create_all(bind=engine)
    yield


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        session.query(YARARule).delete()
        session.commit()
        yield session
    finally:
        session.close()


def _add(db, name: str, content: str, *, enabled: bool = True) -> YARARule:
    rule = YARARule(
        name=name,
        content=content,
        enabled=enabled,
        family="TestFam",
        severity="HIGH",
        source=f"seeded:{name}.yar",
    )
    db.add(rule)
    db.commit()
    return rule


# --- the loader contract -----------------------------------------------------
def test_the_enabled_rule_set_is_loaded_in_the_compile_shape(db):
    _add(db, "loader_alpha", RULE_A)

    payloads = yara_library.enabled_rule_payloads(db)

    assert len(payloads) == 1
    # Exactly the two keys `compile_all` reads. Extra keys are not hashed by the
    # fingerprint, so a caller that added them would not *diverge* -- but the
    # shape is the contract, and `local_driver` used to pass four keys.
    assert set(payloads[0]) == {"name", "content"}
    assert payloads[0]["name"] == "loader_alpha"
    assert payloads[0]["content"] == RULE_A


def test_a_disabled_rule_is_not_part_of_the_compiled_set(db):
    _add(db, "loader_on", RULE_A)
    _add(db, "loader_off", RULE_B, enabled=False)

    assert [p["name"] for p in yara_library.enabled_rule_payloads(db)] == ["loader_on"]


def test_rule_payloads_is_a_pure_projection(db):
    """`rule_payloads` exists so a caller that also needs the rows queries once."""
    rows = [_add(db, "loader_proj", RULE_A)]

    assert yara_library.rule_payloads(rows) == [
        {"name": "loader_proj", "content": RULE_A}
    ]


@pytest.mark.skipif(not yara_engine.engine_available(), reason="yara-x is not installed")
def test_the_shared_loader_feeds_one_cache_entry(db):
    """Two calls through the shared loader must compile the set exactly once."""
    _add(db, "loader_cache", RULE_A)
    yara_engine.clear_cache()
    before = yara_engine.cache_info()["rule_sets"]["compiles"]

    yara_engine.compile_all(yara_library.enabled_rule_payloads(db))
    yara_engine.compile_all(yara_library.enabled_rule_payloads(db))

    assert yara_engine.cache_info()["rule_sets"]["compiles"] - before == 1


# --- the warm-up -------------------------------------------------------------
def _run_thread_inline(monkeypatch) -> None:
    """Make `threading.Thread(...).start()` execute the target on this thread.

    The warm-up is deliberately asynchronous, which makes it untestable without
    either sleeping or joining. Running the target inline keeps the test
    deterministic and still exercises the real closure.
    """

    class _InlineThread:
        def __init__(self, target, *args, **kwargs):
            # `Thread(target=..., daemon=True)` passes both as keywords; only
            # `target` is meant for the callee.
            kwargs.pop("daemon", None)
            kwargs.pop("name", None)
            self._target, self._args, self._kwargs = target, args, kwargs

        def start(self):
            self._target(*self._args, **self._kwargs)

        def join(self, *args, **kwargs):
            return None

    monkeypatch.setattr(threading, "Thread", _InlineThread)


@pytest.fixture
def warm_enabled(monkeypatch):
    """The suite disables the warm-up (see `conftest.py`); these tests need it on."""
    monkeypatch.setattr(main.settings, "yara_warm_cache_on_startup", True)


def test_the_warm_up_compiles_the_same_set_the_analyzer_uses(db, monkeypatch, warm_enabled):
    _add(db, "warm_alpha", RULE_A)
    _add(db, "warm_beta", RULE_B)
    _add(db, "warm_disabled", RULE_B, enabled=False)

    captured: dict = {}

    def fake_compile_all(payloads):
        captured["payloads"] = payloads
        return yara_engine.CompiledSet({p["name"]: object() for p in payloads}, {}, None), []

    monkeypatch.setattr(yara_engine, "compile_all", fake_compile_all)
    _run_thread_inline(monkeypatch)

    main._warm_yara_cache_async()

    assert sorted(p["name"] for p in captured["payloads"]) == ["warm_alpha", "warm_beta"]


def test_the_warm_up_is_a_no_op_when_no_rules_are_enabled(db, monkeypatch, warm_enabled):
    _add(db, "warm_off", RULE_A, enabled=False)
    calls: list = []
    monkeypatch.setattr(yara_engine, "compile_all", lambda payloads: calls.append(payloads))
    _run_thread_inline(monkeypatch)

    main._warm_yara_cache_async()

    assert calls == []


def test_the_warm_up_never_raises_into_the_caller(monkeypatch, warm_enabled):
    """A warm-up is an optimisation; it must not be able to stop startup."""

    def exploding_session():
        raise RuntimeError("database is not ready yet")

    monkeypatch.setattr(main, "SessionLocal", exploding_session)
    _run_thread_inline(monkeypatch)

    main._warm_yara_cache_async()  # must not raise


def test_the_warm_up_can_be_switched_off(db, monkeypatch):
    """The setting the test suite uses to keep a background thread out of it.

    A daemon thread that opens its own session and outlives the `TestClient` that
    started it competes with whatever the next test is writing. Pinned here so the
    switch cannot silently stop being honoured.
    """
    _add(db, "warm_gated", RULE_A)
    calls: list = []
    monkeypatch.setattr(yara_engine, "compile_all", lambda payloads: calls.append(payloads))
    monkeypatch.setattr(main.settings, "yara_warm_cache_on_startup", False)
    _run_thread_inline(monkeypatch)

    main._warm_yara_cache_async()

    assert calls == []


# --- the guard against the query being re-duplicated -------------------------
def test_only_the_library_queries_the_enabled_rule_set():
    """Every caller must go through the shared loader.

    Re-introducing a private copy is invisible in behaviour until the copies
    disagree — an added filter, a changed ordering — at which point the compile
    cache silently stops helping the callers that diverged. Cheaper to catch here.
    """
    services = Path(yara_library.__file__).resolve().parent
    needle = "YARARule.enabled.is_(True)"
    offenders = []

    for path in services.rglob("*.py"):
        if path.name == "yara_library.py":
            continue
        if needle in path.read_text("utf-8", "replace"):
            offenders.append(path.relative_to(services).as_posix())

    assert offenders == [], f"these modules bypass the shared loader: {offenders}"
