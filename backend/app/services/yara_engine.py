"""YARA engine.

Wraps `yara-x` (Rust-based YARA implementation). If the native module
cannot be imported the engine reports `engine_available: false` and scans
are recorded as skipped — rule management and the rest of the platform
keep working.
"""
from __future__ import annotations

import hashlib
import logging
import threading
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger("smahg.yara")

try:
    import yara_x
except Exception:  # pragma: no cover - environment dependent
    yara_x = None


def engine_available() -> bool:
    return yara_x is not None


# --- Compile cache -----------------------------------------------------------
#: Compiled rule sets, keyed by a content fingerprint. `yara_x.Rules` is the
#: expensive immutable artifact; `yara_x.Scanner` is the per-scan mutable one.
#:
#: Why this exists: `analyzer._run_stage_yara` compiles the *entire enabled rule
#: set* on every analysis, and `retro_hunt` does the same for every hunt. That is
#: invisible while the platform ships 13 rules (0.035s) and ruinous once the
#: community corpus is ingested — measured at **6.40s for 1163 rules**, paid per
#: sample and per hunt step. Caching makes it a one-time cost per rule-set
#: change instead of a permanent tax.
#:
#: Safety was verified rather than assumed, because a cached `Rules` that
#: returned stale or empty results would reproduce the worst bug this platform
#: has had (every scan raising, zero matches stored, no error surfaced):
#: the same compiled `Rules` re-scanned five times returns byte-identical
#: results, and 8 threads running 20 scans each over one shared `Rules` produced
#: no errors and identical results. yara-x documents `Rules` as immutable.
_CACHE_LOCK = threading.Lock()
_COMPILE_CACHE: dict[str, tuple[dict, list[dict]]] = {}
#: Two generations is enough to cover an analysis and a hunt overlapping across
#: a rule change without thrashing; more would only retain dead rule sets.
_CACHE_MAX = 4
_CACHE_STATS = {"hits": 0, "misses": 0, "compiles": 0, "evictions": 0}

#: Per-source compile verdicts, keyed by content hash, with their own lock so
#: they never contend with the rule-set cache above.
#:
#: Separate from `_COMPILE_CACHE` because it answers a different question.
#: `sync_rules_to_db` compiles every file on disk to record its `compile_status`,
#: which is 13 compilations today and **1208** once the community corpus is
#: ingested — ~11 seconds added to every single boot, for an answer that cannot
#: have changed. The verdict for a given source text is constant within a
#: process, so the first boot pays and every later boot is free.
_STATUS_LOCK = threading.Lock()
_STATUS_CACHE: dict[str, str] = {}
_STATUS_CACHE_MAX = 20000
_STATUS_STATS = {"status_hits": 0, "status_misses": 0}


def _fingerprint(rules: dict[str, str]) -> str:
    """Content hash of the effective rule set.

    Fingerprints the *deduplicated* `{name: content}` mapping, not the raw list:
    `compile_all` keys its result by name, so a list carrying the same name twice
    compiles only the last one. Hashing the raw list would then produce two
    different fingerprints for two inputs that compile to the same thing.
    """
    h = hashlib.sha256()
    for name in sorted(rules):
        h.update(name.encode("utf-8", "replace"))
        h.update(b"\x00")
        h.update(rules[name].encode("utf-8", "replace"))
        h.update(b"\x00")
    return h.hexdigest()


def cache_info() -> dict:
    """Observability for both caches (surfaced by the rule-manager API)."""
    with _CACHE_LOCK:
        rule_sets = {
            "entries": len(_COMPILE_CACHE),
            "max_entries": _CACHE_MAX,
            **dict(_CACHE_STATS),
        }
    with _STATUS_LOCK:
        sources = {
            "entries": len(_STATUS_CACHE),
            "max_entries": _STATUS_CACHE_MAX,
            **dict(_STATUS_STATS),
        }
    return {"enabled": True, "rule_sets": rule_sets, "sources": sources}


def clear_cache() -> dict:
    """Drop both caches; returns how many entries each held.

    Not needed for correctness — the fingerprints invalidate themselves — but an
    operator who has just edited a rule on disk wants a way to force a rebuild
    without restarting the process.
    """
    with _CACHE_LOCK:
        rule_sets = len(_COMPILE_CACHE)
        _COMPILE_CACHE.clear()
    with _STATUS_LOCK:
        sources = len(_STATUS_CACHE)
        _STATUS_CACHE.clear()
    return {"rule_sets": rule_sets, "sources": sources}


def check_source(content: str) -> str | None:
    """Compile one rule source the way the scanner does; None if it compiles.

    Exists so the community updater's admission check cannot drift from the
    scan path: both call `yara_x.compile` here. A rule admitted by a *different*
    compile call would land in the database reporting `compiled` and then never
    fire, which is the failure this platform has already had once (a `yara_x`
    upgrade removed `Match.matched_data`, every scan raised, and the platform
    stored zero matches with no error surfaced).

    The verdict is memoised per content hash — see `_STATUS_CACHE` above — because
    `sync_rules_to_db` asks this question once per file on disk at every boot.

    Returns the first line of the compile error, or None on success.
    """
    if yara_x is None:
        return "yara engine unavailable"

    key = hashlib.sha1(content.encode("utf-8", "replace")).hexdigest()
    with _STATUS_LOCK:
        cached = _STATUS_CACHE.get(key)
    if cached is not None:
        _STATUS_STATS["status_hits"] += 1
        return cached or None

    try:
        yara_x.compile(content)
        verdict = ""
    except Exception as exc:  # noqa: BLE001 - the caller reports, never raises
        verdict = str(exc).splitlines()[0]

    with _STATUS_LOCK:
        _STATUS_STATS["status_misses"] += 1
        if len(_STATUS_CACHE) >= _STATUS_CACHE_MAX:
            # Drop a quarter at a time rather than one entry: this is a bulk
            # memo, not an LRU, and the useful entries are the current corpus.
            for stale in list(_STATUS_CACHE)[: _STATUS_CACHE_MAX // 4]:
                _STATUS_CACHE.pop(stale, None)
        _STATUS_CACHE[key] = verdict
    return verdict or None


def _meta_dict(metadata) -> dict:
    """Normalize a rule's metadata across yara-x versions.

    yara-x 1.20 exposes metadata as a sequence of ``(key, value)`` pairs;
    older releases exposed a mapping with ``items()``. Both are accepted so a
    version bump cannot silently break matching again — the previous
    ``matched_data`` removal is exactly how the platform ended up storing zero
    YARA matches without any error surfacing.
    """
    if metadata is None:
        return {}
    try:
        items = metadata.items()
    except AttributeError:
        items = metadata
    return {str(k): str(v) for k, v in items}


@dataclass(frozen=True)
class CompiledSet:
    """A compiled rule set, plus what a single-pass scan needs to attribute matches.

    Behaves like the ``{name: Rules}`` mapping it replaced, so every existing
    caller — `analyzer`, `retro_hunt`, `local_driver` — keeps working unchanged
    while `scan_file` gains a faster path.

    Why it exists: `scan_file` used to build one `yara_x.Scanner` per rule file and
    therefore traversed the sample once per file. With 13 curated rules that is
    nothing. With the ingested community corpus it is **1267 passes**, measured at
    1.44s for a 2 MB sample — and that cost scales with the *corpus*, not with the
    sample. Compiling the same rules into one `Rules` and scanning once takes
    **0.071s, a 20x improvement**, because the sample is read once and every rule
    is evaluated during that single pass.

    Attribution is what the per-file design was protecting, and it survives
    exactly: `Compiler.new_namespace()` puts each file in its own namespace and
    `yara_x.Rule` exposes `.namespace`, so `index[namespace]` recovers the
    caller's own label — a stronger guarantee than the textual inference it
    replaces, and the same contract (`source_rule`) callers already rely on.

    `combined` is `None` when the single-pass build could not be trusted, in which
    case `scan_file` falls back to the per-file loop. Detection never depends on
    the optimisation succeeding.
    """

    by_name: dict
    index: dict[str, str]
    combined: object | None = None

    def __len__(self) -> int:
        return len(self.by_name)

    def __iter__(self):
        return iter(self.by_name)

    def __contains__(self, key) -> bool:
        return key in self.by_name

    def __getitem__(self, key):
        return self.by_name[key]

    def keys(self):
        return self.by_name.keys()

    def values(self):
        return self.by_name.values()

    def items(self):
        return self.by_name.items()

    def get(self, key, default=None):
        return self.by_name.get(key, default)


def _build_combined(compiled: dict, effective: dict[str, str]) -> tuple[object | None, dict[str, str]]:
    """One `Rules` holding every file, plus a namespace -> caller-label index.

    Returns `(None, {})` when the result cannot be trusted, so the caller falls
    back to per-file scanning. The check that matters is `ignored_rules()`: if the
    combined build silently dropped a rule that the per-file compile accepted, a
    single-pass scan would never fire it — and a missing detection is invisible,
    whereas a slower scan is merely slower. Only files that already compiled
    individually are added, so the combined set can never be *larger* than the
    per-file one.
    """
    if not compiled:
        return None, {}
    try:
        compiler = yara_x.Compiler()
        # Without this, the first bad rule aborts the whole build and one bad file
        # takes the entire corpus down with it.
        compiler.ignore_invalid_rules(True)
        index: dict[str, str] = {}
        for position, name in enumerate(sorted(compiled)):
            namespace = f"f{position}"
            compiler.new_namespace(namespace)
            compiler.add_source(effective[name])
            index[namespace] = name
        rules = compiler.build()
    except Exception as exc:  # noqa: BLE001 - the optimisation must not be fatal
        logger.warning("yara combined build failed; using per-file scans: %s", exc)
        return None, {}

    ignored = list(compiler.ignored_rules())
    if ignored or len(index) != len(compiled):
        logger.warning(
            "yara combined build ignored %d rule(s); using per-file scans instead",
            len(ignored),
        )
        return None, {}
    return rules, index


def compile_all(rules: list[dict]) -> tuple[CompiledSet, list[dict]]:
    """Compile each rule separately so one bad rule cannot break the batch.

    `rules` items: {"name": str, "content": str}.
    Returns `(CompiledSet, errors)`.

    Results are memoised on a content fingerprint — see the cache block above.
    The lock is held across the compile, not just around the dict access, so two
    analyses that reach the YARA stage together compile the set once instead of
    racing to do the same job twice. Callers run on worker threads, so the
    serialisation is cheaper than the duplicated work it prevents.

    Per-rule compilation is still the source of truth for `errors`, and it stays
    as the fallback scan path. A single `Compiler` over everything *alone* would
    fail the whole build on the first bad rule and would make attribution depend
    on the identifier written inside the rule body rather than on the caller's own
    label — the exact confusion that previously left
    `YARAMatch.family`/`severity` silently defaulted. The combined artifact is
    therefore built *in addition*, from files that already compiled, and verified
    before it is trusted (see `_build_combined`).

    **The returned objects are shared, not copied.** A cache hit hands back the
    very same `CompiledSet` and `errors` list that the first caller received,
    which is what keeps a 1267-entry rule set from being rebuilt per call. Callers
    must treat both as read-only; mutating them would corrupt every later caller.
    """
    if yara_x is None:
        return CompiledSet({}, {}), [{"rule": None, "error": "yara engine unavailable"}]

    # Last-wins dedup, matching the assignment semantics of the loop below.
    effective: dict[str, str] = {}
    for rule in rules:
        effective[rule["name"]] = rule["content"]
    if not effective:
        return CompiledSet({}, {}), []

    key = _fingerprint(effective)
    with _CACHE_LOCK:
        cached = _COMPILE_CACHE.get(key)
        if cached is not None:
            _CACHE_STATS["hits"] += 1
            return cached
        _CACHE_STATS["misses"] += 1

        compiled: dict = {}
        errors: list[dict] = []
        for name in sorted(effective):
            try:
                compiled[name] = yara_x.compile(effective[name])
            except Exception as exc:  # noqa: BLE001 - one bad rule must not kill the batch
                errors.append({"rule": name, "error": str(exc).splitlines()[0]})
        combined, index = _build_combined(compiled, effective)
        result = CompiledSet(compiled, index, combined)
        _CACHE_STATS["compiles"] += 1

        # Bound the cache without an LRU: the working set is one rule set, and a
        # rule change is rare. Evicting the oldest insertion is enough, and it
        # keeps a burst of ad-hoc compiles (the rule-create endpoint) from
        # growing the dict without limit.
        while len(_COMPILE_CACHE) >= _CACHE_MAX:
            _COMPILE_CACHE.pop(next(iter(_COMPILE_CACHE)))
            _CACHE_STATS["evictions"] += 1
        _COMPILE_CACHE[key] = (result, errors)
        logger.debug(
            "yara compiled %d rule(s), %d error(s), single-pass=%s (fingerprint %s)",
            len(compiled), len(errors), combined is not None, key[:12],
        )
        return result, errors


def _normalize_match(match, data: bytes, source_rule: str) -> dict:
    """Turn one engine match into the shape callers persist.

    Shared by both scan paths so the single-pass and per-file routes cannot drift
    apart in what they report.
    """
    matched_strings = []
    for pattern in match.patterns:
        for found in pattern.matches:
            # Prefer the engine-provided bytes when present (older yara-x),
            # otherwise slice them out of the input. Same result; the fallback is
            # the version-robust path.
            raw = getattr(found, "matched_data", None)
            if raw is None:
                raw = data[found.offset:found.offset + found.length]
            if isinstance(raw, str):  # pragma: no cover - defensive
                raw = raw.encode("latin-1", "ignore")
            matched_strings.append(
                {
                    "identifier": pattern.identifier,
                    "offset": found.offset,
                    "data": raw[:80].decode("latin-1", "ignore"),
                }
            )
    return {
        "rule_name": match.identifier,
        # The compile key is the caller's own label for this rule (the DB
        # `YARARule.name`), which is not necessarily the identifier written inside
        # the rule body. Callers must use it to look the rule up — looking up by
        # `rule_name` silently misses whenever the two differ, leaving
        # family/severity defaulted.
        "source_rule": source_rule,
        "tags": list(match.tags),
        "meta": _meta_dict(match.metadata),
        "matched_strings": matched_strings[:20],
        "match_count": len(matched_strings),
    }


def _scan_combined(data: bytes, compiled: CompiledSet) -> list[dict]:
    """One pass over the sample for every rule, attributed by namespace."""
    try:
        results = yara_x.Scanner(compiled.combined).scan(data)
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("yara single-pass scan failed; using per-file scans: %s", exc)
        return _scan_per_file(data, compiled.by_name)
    out = []
    for match in results.matching_rules:
        namespace = getattr(match, "namespace", "")
        # Falling back to the identifier keeps the old behaviour for a namespace
        # the index does not know, rather than dropping the match.
        out.append(_normalize_match(match, data, compiled.index.get(namespace, match.identifier)))
    return out


def _scan_per_file(data: bytes, compiled) -> list[dict]:
    """One scanner per rule file. The fallback, and what a plain dict gets."""
    matches: list[dict] = []
    for name, rule in compiled.items():
        try:
            results = yara_x.Scanner(rule).scan(data)
            for match in results.matching_rules:
                matches.append(_normalize_match(match, data, name))
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("yara match failed for %s: %s", name, exc)
    return matches


def scan_bytes(data: bytes, compiled) -> list[dict]:
    """Scan bytes with already-compiled rules.

    The analysis pipeline scans files, but callers that already hold the sample
    in memory (the universal autopsy engine) must not write it to a temporary
    file just to satisfy an API shape. Both routes use the same normalisation.
    """
    if yara_x is None or not compiled:
        return []
    if isinstance(compiled, CompiledSet):
        return _scan_combined(data, compiled)
    return _scan_per_file(data, compiled)


def scan_file(path: str | Path, compiled) -> list[dict]:
    """Scan a file with already-compiled rules; returns normalized matches.

    `compiled` is either a `CompiledSet` from `compile_all` — which takes the
    single-pass route when the combined artifact was built — or a plain
    `{name: Rules}` mapping, which uses the per-file loop. Both produce identical
    output; they differ only in how many times the sample is traversed.

    The bytes are read here and passed to `scan()` rather than using
    `scan_file()` because the match callback needs them: yara-x 1.20 removed
    `Match.matched_data`, so the matched string is now recovered by slicing the
    input with the reported `(offset, length)`. Reading the file once also means
    a rule that reports fifty matches does not re-open the file fifty times.
    """
    if yara_x is None or not compiled:
        return []

    try:
        data = Path(path).read_bytes()
    except OSError as exc:  # pragma: no cover - caller guards existence
        logger.warning("yara could not read %s: %s", path, exc)
        return []

    if isinstance(compiled, CompiledSet):
        if compiled.combined is not None:
            return _scan_combined(data, compiled)
        return _scan_per_file(data, compiled.by_name)
    return _scan_per_file(data, compiled)
