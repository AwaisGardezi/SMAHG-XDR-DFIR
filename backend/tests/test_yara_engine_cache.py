"""The YARA compile caches and the single-pass scan path.

`analyzer._run_stage_yara` compiles the entire enabled rule set on every
analysis, and `retro_hunt` does the same for every hunt step. With 13 curated
rules that is 0.035s and invisible; with the community corpus ingested it is
~6.4s for ~1160 rules, paid per sample and per hunt. The cache is what makes the
corpus affordable, which makes these tests load-bearing: a cache that returned a
stale or empty rule set would reproduce the worst bug this platform has had
(every scan raising, zero matches stored, no error surfaced).

The second half covers the other half of that cost. `scan_file` used to build one
`Scanner` per rule file, so a scan traversed the sample once per file -- fine at
13 rules, 1267 passes at corpus scale. `CompiledSet.combined` collapses that into
a single pass, and these tests hold it to the standard that matters: the fast path
must be indistinguishable from the slow one, and it must never be *required* for a
detection to happen.

The suite runs on a machine where the engine may be unavailable, so the tests
that need a real compile are skipped rather than faked — a fake engine would
test the fake.
"""
from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest

from app.services import yara_engine

requires_engine = pytest.mark.skipif(
    not yara_engine.engine_available(), reason="yara-x is not installed"
)

MZ = 'rule mz_rule { strings: $s = "MZ" condition: $s }'
PK = 'rule pk_rule { strings: $s = "PK\\x03\\x04" condition: $s }'
BROKEN = "rule broken_rule { condition: this_identifier_does_not_exist }"
DATA = b"MZ" + b"\x00" * 8 + b"PK\x03\x04" + b"\x00" * 16

_COUNTERS = (
    ("rule_sets", "compiles"),
    ("rule_sets", "hits"),
    ("rule_sets", "misses"),
    ("rule_sets", "evictions"),
    ("sources", "status_hits"),
    ("sources", "status_misses"),
)


@pytest.fixture(autouse=True)
def _clean_caches():
    yara_engine.clear_cache()
    yield
    yara_engine.clear_cache()


@pytest.fixture
def delta():
    """Cache counters *since this test started*.

    `cache_info()` is process-lifetime telemetry and `clear_cache()` deliberately
    does not reset it — an operator watching a hit rate should not have it zeroed
    by a maintenance call. Tests therefore measure deltas rather than absolutes,
    which also stops them from depending on the order pytest happens to run them.
    """
    before = {(scope, key): yara_engine.cache_info()[scope][key] for scope, key in _COUNTERS}

    def read(scope: str, key: str) -> int:
        return yara_engine.cache_info()[scope][key] - before[(scope, key)]

    return read


def _rules(**named: str) -> list[dict]:
    return [{"name": name, "content": content} for name, content in named.items()]


# --- the rule-set cache ------------------------------------------------------
@requires_engine
def test_an_identical_rule_set_is_compiled_once(delta):
    first, first_errors = yara_engine.compile_all(_rules(a=MZ, b=PK))
    second, second_errors = yara_engine.compile_all(_rules(a=MZ, b=PK))

    assert first_errors == second_errors == []
    # Identity, not equality: the point is that the 1160-rule dict is not rebuilt.
    assert first is second
    assert delta("rule_sets", "compiles") == 1
    assert delta("rule_sets", "hits") == 1


@requires_engine
def test_the_order_of_the_rule_list_does_not_change_the_fingerprint(delta):
    """Callers build the list from a database query; row order is not a contract."""
    forward, _ = yara_engine.compile_all(_rules(a=MZ, b=PK))
    backward, _ = yara_engine.compile_all(_rules(b=PK, a=MZ))

    assert forward is backward
    assert delta("rule_sets", "compiles") == 1


@requires_engine
def test_a_changed_rule_body_is_a_different_rule_set(delta):
    first, _ = yara_engine.compile_all(_rules(a=MZ))
    second, _ = yara_engine.compile_all(_rules(a=PK))

    assert first is not second
    assert delta("rule_sets", "misses") == 2


@requires_engine
def test_a_renamed_rule_is_a_different_rule_set():
    """The name is the compile key, so a rename must invalidate the entry."""
    first, _ = yara_engine.compile_all(_rules(a=MZ))
    second, _ = yara_engine.compile_all(_rules(renamed=MZ))

    assert first is not second


@requires_engine
def test_a_duplicate_name_compiles_last_wins_and_fingerprints_the_effective_set(delta):
    """`compile_all` keys by name, so a duplicated name compiles only the last.

    Fingerprinting the raw list instead of the deduplicated mapping would give
    two different cache keys to two inputs that produce identical output.
    """
    deduped, _ = yara_engine.compile_all(_rules(a=PK))
    duplicated, _ = yara_engine.compile_all(
        [{"name": "a", "content": MZ}, {"name": "a", "content": PK}]
    )

    assert duplicated is deduped
    assert sorted(duplicated) == ["a"]
    assert delta("rule_sets", "compiles") == 1


@requires_engine
def test_one_bad_rule_does_not_break_the_batch():
    compiled, errors = yara_engine.compile_all(_rules(good=MZ, bad=BROKEN))

    assert sorted(compiled) == ["good"]
    assert [e["rule"] for e in errors] == ["bad"]
    assert errors[0]["error"]


@requires_engine
def test_errors_are_cached_with_the_rule_set(delta):
    """A bad rule must not be recompiled on every analysis to re-learn it fails."""
    first, first_errors = yara_engine.compile_all(_rules(bad=BROKEN))
    second, second_errors = yara_engine.compile_all(_rules(bad=BROKEN))

    assert first is second
    assert first_errors is second_errors
    assert delta("rule_sets", "compiles") == 1


def test_an_empty_rule_set_is_not_cached():
    """An empty set is the answer for "no rules enabled", not a cache entry.

    `compile_all` returns a `CompiledSet` rather than a bare dict now, so this
    asserts on its contents rather than on tuple equality — the property under
    test is "no cache entry", not the container type.
    """
    compiled, errors = yara_engine.compile_all([])

    assert errors == []
    assert len(compiled) == 0
    assert list(compiled) == []
    assert yara_engine.cache_info()["rule_sets"]["entries"] == 0


@requires_engine
def test_the_cache_is_bounded():
    for i in range(yara_engine._CACHE_MAX + 3):
        yara_engine.compile_all(_rules(**{f"r{i}": MZ}))

    info = yara_engine.cache_info()["rule_sets"]
    assert info["entries"] <= yara_engine._CACHE_MAX
    assert info["evictions"] > 0


@requires_engine
def test_clear_cache_empties_both_caches():
    yara_engine.compile_all(_rules(a=MZ))
    yara_engine.check_source(PK)
    assert yara_engine.cache_info()["rule_sets"]["entries"] == 1

    cleared = yara_engine.clear_cache()

    assert cleared == {"rule_sets": 1, "sources": 1}
    assert yara_engine.cache_info()["rule_sets"]["entries"] == 0
    assert yara_engine.cache_info()["sources"]["entries"] == 0


# --- the per-source verdict cache -------------------------------------------
@requires_engine
def test_check_source_memoises_a_verdict(delta):
    assert yara_engine.check_source(MZ) is None
    assert yara_engine.check_source(MZ) is None
    assert delta("sources", "status_misses") == 1
    assert delta("sources", "status_hits") == 1


@requires_engine
def test_check_source_memoises_a_failure(delta):
    first = yara_engine.check_source(BROKEN)
    second = yara_engine.check_source(BROKEN)

    assert first and first == second
    assert delta("sources", "status_misses") == 1


@requires_engine
def test_check_source_and_compile_all_reach_the_same_verdict():
    """The admission gate and the scan path must not be able to disagree.

    This is the invariant the whole community updater rests on: a rule the
    updater admits has to be a rule the scanner can compile. If these ever
    diverge, a rule lands reporting `compiled` and never fires.
    """
    for content in (MZ, PK, BROKEN, 'import "magic"\nrule m { condition: true }'):
        admitted = yara_engine.check_source(content) is None
        compiled, errors = yara_engine.compile_all(_rules(probe=content))
        assert admitted == (not errors), f"disagreement on {content!r}"
        assert compiled or errors


# --- the property that makes caching safe -----------------------------------
@requires_engine
def test_a_cached_rule_set_still_matches(tmp_path):
    """A cached `Rules` must match exactly as a freshly compiled one does."""
    target = tmp_path / "sample.bin"
    target.write_bytes(DATA)

    compiled, _ = yara_engine.compile_all(_rules(mz=MZ, pk=PK))
    first = yara_engine.scan_file(target, compiled)
    again = yara_engine.scan_file(target, compiled)  # cache hit path

    assert first == again
    assert sorted(m["source_rule"] for m in first) == ["mz", "pk"]


@requires_engine
def test_concurrent_scans_over_one_cached_rule_set_agree(tmp_path):
    """yara-x documents `Rules` as immutable; eight threads must not change that."""
    target = tmp_path / "sample.bin"
    target.write_bytes(DATA)
    compiled, _ = yara_engine.compile_all(_rules(mz=MZ, pk=PK))

    results: list[object] = [None] * 8
    errors: list[str] = []

    def worker(idx: int) -> None:
        try:
            for _ in range(10):
                results[idx] = yara_engine.scan_file(target, compiled)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{type(exc).__name__}: {exc}")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert not errors
    assert all(r == results[0] for r in results)
    assert len(results[0]) == 2


# --- the single-pass scan path ----------------------------------------------
# `scan_file` used to build one `Scanner` per rule file and therefore traversed
# the sample once per file. That is nothing at 13 rules and 1267 passes at
# corpus scale -- measured 1.44s for a 2 MB sample, and the cost scales with the
# corpus rather than the sample. `CompiledSet.combined` is one `Rules` holding
# every file, scanned once. These tests are what makes that safe to rely on: the
# fast path must be *indistinguishable* from the slow one, including attribution.

# The body identifier deliberately differs from the key it is filed under, which
# is exactly the case that used to leave `family`/`severity` silently defaulted.
LABELLED = 'rule body_identifier_not_the_db_name { strings: $s = "MARKER" condition: $s }'
OTHER = 'rule other_body { strings: $s = "SECOND" condition: $s }'
MARKED = b"..MARKER..SECOND.."


def _normalized(matches: list[dict]) -> list[dict]:
    """Everything a caller persists, in a comparable form."""
    return sorted(
        (
            {
                "rule_name": m["rule_name"],
                "source_rule": m["source_rule"],
                "tags": m["tags"],
                "meta": m["meta"],
                "match_count": m["match_count"],
                "strings": sorted(
                    (s["identifier"], s["offset"], s["data"]) for s in m["matched_strings"]
                ),
            }
            for m in matches
        ),
        key=lambda m: (m["source_rule"], m["rule_name"]),
    )


def _stub_engine(*, ignored=(), raise_on_build=False):
    """A `yara_x` stand-in whose *combined* build misbehaves on demand.

    The refusal branches in `_build_combined` guard against a silently dropped
    rule -- a missing detection is invisible, whereas a slower scan is merely
    slower -- and they cannot be reached with a healthy engine, because every
    file passed to the combined build already compiled on its own. So they are
    driven directly.
    """
    real = yara_engine.yara_x

    class StubCompiler:
        def __init__(self):
            self._inner = real.Compiler()

        def ignore_invalid_rules(self, yes):  # noqa: D102 - mirrors yara-x
            return self._inner.ignore_invalid_rules(yes)

        def new_namespace(self, namespace):
            return self._inner.new_namespace(namespace)

        def add_source(self, source):
            return self._inner.add_source(source)

        def build(self):
            if raise_on_build:
                raise RuntimeError("simulated build failure")
            return self._inner.build()

        def ignored_rules(self):
            # Real yara-x would report the rules it dropped; the point of the
            # test is that *any* report makes the optimisation stand down.
            return list(ignored)

    return SimpleNamespace(compile=real.compile, Scanner=real.Scanner, Compiler=StubCompiler)


@requires_engine
def test_a_compiled_set_behaves_like_the_mapping_it_replaced():
    """Callers were written against `{name: Rules}`; they must not need changing."""
    compiled, _ = yara_engine.compile_all(_rules(alpha=MZ, beta=PK))

    assert len(compiled) == 2
    assert sorted(compiled) == ["alpha", "beta"]
    assert "alpha" in compiled
    assert "missing" not in compiled
    assert compiled.get("missing") is None
    assert sorted(compiled.keys()) == ["alpha", "beta"]
    assert len(list(compiled.values())) == 2
    assert sorted(k for k, _ in compiled.items()) == ["alpha", "beta"]


@requires_engine
def test_the_combined_artifact_is_built_for_a_good_rule_set():
    compiled, errors = yara_engine.compile_all(_rules(alpha=MZ, beta=PK))

    assert errors == []
    assert compiled.combined is not None
    # Every file is in its own namespace and the index recovers the caller's label.
    assert sorted(compiled.index.values()) == ["alpha", "beta"]
    assert len(compiled.index) == len(compiled)


@requires_engine
def test_single_pass_and_per_file_produce_identical_matches():
    """The optimisation must be invisible in the output, down to match offsets."""
    compiled, _ = yara_engine.compile_all(_rules(marked=LABELLED, other=OTHER))
    assert compiled.combined is not None, "this test is meaningless without the fast path"

    fast = yara_engine._scan_combined(MARKED, compiled)
    slow = yara_engine._scan_per_file(MARKED, compiled.by_name)

    assert _normalized(fast) == _normalized(slow)
    assert sorted(m["source_rule"] for m in fast) == ["marked", "other"]


@requires_engine
def test_a_match_is_attributed_to_the_caller_label_not_the_rule_body():
    """`source_rule` is the DB `YARARule.name`; `rule_name` is what the body says.

    Callers look the rule up by `source_rule`. The per-file path got this for
    free because it knew which file it had compiled; the single-pass path has to
    recover it from the namespace, and getting it wrong is silent -- the lookup
    misses and `family`/`severity` come back defaulted.
    """
    compiled, _ = yara_engine.compile_all(_rules(marked=LABELLED))

    matches = yara_engine._scan_combined(MARKED, compiled)

    assert [m["source_rule"] for m in matches] == ["marked"]
    assert [m["rule_name"] for m in matches] == ["body_identifier_not_the_db_name"]


@requires_engine
def test_a_plain_rule_mapping_takes_the_per_file_route(tmp_path):
    """Backwards compatibility: a bare `{name: Rules}` still scans correctly."""
    target = tmp_path / "sample.bin"
    target.write_bytes(MARKED)
    compiled, _ = yara_engine.compile_all(_rules(marked=LABELLED))

    via_set = yara_engine.scan_file(target, compiled)
    via_dict = yara_engine.scan_file(target, dict(compiled.by_name))

    assert _normalized(via_dict) == _normalized(via_set)
    assert sorted(m["source_rule"] for m in via_dict) == ["marked"]


@requires_engine
def test_a_scan_falls_back_when_the_combined_artifact_is_absent(tmp_path):
    """`combined is None` is the documented signal to use the per-file loop."""
    target = tmp_path / "sample.bin"
    target.write_bytes(MARKED)
    compiled, _ = yara_engine.compile_all(_rules(marked=LABELLED, other=OTHER))

    refused = yara_engine.CompiledSet(dict(compiled.by_name), {}, None)

    assert _normalized(yara_engine.scan_file(target, refused)) == _normalized(
        yara_engine.scan_file(target, compiled)
    )


@requires_engine
def test_the_combined_build_is_refused_when_a_rule_was_ignored(monkeypatch):
    """A silently dropped rule would never fire, so the fast path stands down."""
    monkeypatch.setattr(yara_engine, "yara_x", _stub_engine(ignored=["dropped_rule"]))

    rules, index = yara_engine._build_combined({"a": MZ}, {"a": MZ})

    assert rules is None
    assert index == {}


@requires_engine
def test_the_combined_build_is_refused_when_it_raises(monkeypatch):
    """One pathological rule set must not take the whole scan down."""
    monkeypatch.setattr(yara_engine, "yara_x", _stub_engine(raise_on_build=True))

    rules, index = yara_engine._build_combined({"a": MZ}, {"a": MZ})

    assert rules is None
    assert index == {}


@requires_engine
def test_a_refused_combined_build_still_detects_everything(monkeypatch, tmp_path):
    """The safety property: detection never depends on the optimisation working."""
    target = tmp_path / "sample.bin"
    target.write_bytes(MARKED)
    compiled, _ = yara_engine.compile_all(_rules(marked=LABELLED, other=OTHER))
    expected = _normalized(yara_engine.scan_file(target, compiled))

    monkeypatch.setattr(yara_engine, "yara_x", _stub_engine(raise_on_build=True))
    refused = yara_engine.CompiledSet(dict(compiled.by_name), {}, None)

    assert _normalized(yara_engine.scan_file(target, refused)) == expected


@requires_engine
def test_an_empty_rule_set_has_no_combined_artifact():
    compiled, _ = yara_engine.compile_all([])

    assert compiled.combined is None
    assert compiled.index == {}


@requires_engine
def test_a_bad_rule_does_not_keep_the_rest_out_of_the_combined_build():
    """Only files that compiled individually are added, so the batch still speeds up."""
    compiled, errors = yara_engine.compile_all(_rules(good=MZ, bad=BROKEN))

    assert [e["rule"] for e in errors] == ["bad"]
    assert sorted(compiled) == ["good"]
    assert compiled.combined is not None
    assert list(compiled.index.values()) == ["good"]


@requires_engine
def test_the_single_pass_route_is_the_one_actually_used(monkeypatch, tmp_path):
    """Guard against the fast path existing but never being reached."""
    target = tmp_path / "sample.bin"
    target.write_bytes(DATA)
    compiled, _ = yara_engine.compile_all(_rules(mz=MZ, pk=PK))

    def explode(*args, **kwargs):  # pragma: no cover - only runs on regression
        raise AssertionError("the per-file fallback was used for a healthy rule set")

    monkeypatch.setattr(yara_engine, "_scan_per_file", explode)

    assert sorted(m["source_rule"] for m in yara_engine.scan_file(target, compiled)) == [
        "mz",
        "pk",
    ]
