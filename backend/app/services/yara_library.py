"""YARA rule library — disk -> database sync and catalog helpers.

The rule manager stores rules in the ``yara_rules`` table. Rules are authored
in ``rules/yara/**/*.yar`` (this repo) plus an optional ``community/`` subtree
populated by ``scripts/update_yara_rules.py`` from public open-source signer
repositories. This module is the single place that knows how to turn loose
files on disk into upserted ``YARARule`` rows, so both the boot path
(``main.seed_rules``) and the API sync endpoints stay consistent.

Conventions
-----------
* One YARA rule per file keeps metadata unambiguous and scan results easy to
  attribute. Files may technically contain several rules; only the *first*
  rule identifier is used as the DB name, and the whole file is compiled as
  one unit (matching the engine's behaviour in ``analyzer._run_stage_yara``).
* Meta fields are free-form: ``description``, ``author``, ``family``,
  ``severity``, ``tags``, ``reference``. These mirror the fields of
  ``YARARule``/``YARAMatch``.
* ``source`` is the relative path of the rule file ("seeded:..."), so the same
  file can be re-synced idempotently across restarts and updates.
"""
from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy.orm import Session

from ..config import settings
from .yara_metadata import classify

logger = logging.getLogger("smahg.yara_library")

# Meta field defaults when a rule file omits them.
_META_DEFAULTS = {
    "author": "",
    "family": "",
    "severity": "MEDIUM",
    "tags": "",
    "description": "",
    "reference": "",
}

_META_VALUE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"', re.M)


@dataclass
class RuleFile:
    """One YARA rule file on disk plus its parsed metadata."""

    path: Path
    content: str
    name: str
    author: str = ""
    family: str = ""
    severity: str = "MEDIUM"
    tags: list[str] = field(default_factory=list)
    description: str = ""
    reference: str = ""
    source: str = ""
    #: Where `family` and `severity` came from: `declared`, `derived`, `mixed` or
    #: `default`. Persisted so a derived label is never mistaken for one the rule
    #: author wrote — the community corpora declare neither field on 94% of their
    #: rules, so almost every community rule's severity is this platform's
    #: inference and should be auditable as such.
    label_source: str = "default"
    #: How many `rule <name>` blocks the file declares. One file is one DB row,
    #: but a community file commonly carries several rules — the two corpora
    #: average seven identifiers per file — so "1150 rules" and "1150 files
    #: covering 7891 rules" are very different claims about coverage.
    rule_count: int = 0


def _compile_status(content: str) -> str:
    """Compile a rule body against the native engine; return a status string.

    Delegates to :func:`yara_engine.check_source` so the status recorded here is
    the same verdict the updater's admission gate reaches and the scanner acts
    on — one compile call, three consumers, no room for them to disagree. That
    delegation also memoises the verdict per content hash, which is what keeps
    `sync_rules_to_db` from recompiling 1208 community files on every boot.

    The returned strings are the existing vocabulary (`compiled`,
    `error: ...`, `uncompiled (engine unavailable)`) because the rule manager's
    UI and tests read them.
    """
    from .yara_engine import check_source, engine_available

    if not engine_available():
        return "uncompiled (engine unavailable)"
    problem = check_source(content)
    return "compiled" if problem is None else f"error: {problem}"


#: `YARARule.name` and `YARARule.source` are `String(128)`. SQLite does not
#: enforce a VARCHAR length; PostgreSQL does. An over-long value therefore works
#: on the dev box and fails at a customer's deployment, so both are bounded here.
MAX_NAME = 128
MAX_SOURCE = 128
#: Room reserved for the `#abcdef` disambiguator appended to a colliding name.
_TAG_LEN = 7


def _tag(source: str) -> str:
    """A short, stable, source-derived suffix used to break a name collision.

    Derived from the source path rather than from a counter, so the same rule
    gets the same disambiguated name on every run and on every machine.
    """
    return hashlib.sha1(source.encode("utf-8", "replace")).hexdigest()[:_TAG_LEN - 1]


def _bounded(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[:limit]


def _base_name(rule: "RuleFile") -> str:
    """The rule's preferred name, shortened enough to leave room for a tag."""
    return _bounded(rule.name, MAX_NAME - _TAG_LEN)


def _assign_names(
    desired: dict[str, "RuleFile"],
    taken: set[str],
    current: dict[str, str] | None = None,
) -> dict[str, str]:
    """Decide the `YARARule.name` for every rule about to be written.

    `yara_rules.name` carries a real UNIQUE index, and `sync_rules_to_db`
    commits once at the end — so a single duplicate name raises
    `IntegrityError`, rolls back the entire batch (including the disable pass)
    and, because `seed_rules()` runs inside the app lifespan, takes startup down
    with it. That is not hypothetical: the two community corpora together ship
    7891 rule identifiers of which 1429 are duplicated across repositories.

    Names are therefore assigned rather than trusted, in two passes.

    **Pass one** is a pure function of the desired set plus the names held
    outside it, so a given corpus always produces the same names:

    * a base name is used bare only when a single source claims it;
    * when exactly one *curated* rule claims a contested base name it keeps the
      bare form, and every downloaded claimant is tagged — a curated rule is the
      stable label, and renaming it because an unrelated download happens to
      declare the same identifier would silently re-attribute future matches;
    * anything else gets ``#<source tag>``, derived from the source path.

    **Pass two** protects against the case pass one cannot see: a name that is
    being *vacated* by another row in the same flush. `A: alpha -> beta`
    alongside `B: beta -> alpha` is a perfectly reasonable-looking assignment
    until SQLAlchemy emits the two UPDATEs, at which point one of them hits the
    unique index depending purely on statement order. This is reachable whenever
    two files exchange identifiers — a real occurrence, since a rule file is
    named after its first rule and a corpus re-organisation renames files. Both
    rows therefore fall back to their tagged forms, which are disjoint by
    construction.

    `current` is the name each source already holds; omit it and pass two is a
    no-op.
    """
    current = current or {}
    claimants: dict[str, list[str]] = {}
    for source, rule in desired.items():
        claimants.setdefault(_base_name(rule), []).append(source)

    # Which source, if any, may use each base name without a tag.
    owner: dict[str, str] = {}
    for base, sources in claimants.items():
        if len(sources) == 1:
            owner[base] = sources[0]
            continue
        curated = [s for s in sources if not _is_community(s)]
        if len(curated) == 1:
            owner[base] = curated[0]

    def candidates_for(source: str) -> list[str]:
        base = _base_name(desired[source])
        out = [base] if owner.get(base) == source else []
        out.append(f"{base}#{_tag(source)}")
        return out

    # --- pass one: stable, independent of the database's current contents -----
    provisional: dict[str, str] = {}
    used = set(taken)
    for source in sorted(desired):
        options = candidates_for(source)
        chosen = next((c for c in options if c not in used), None)
        if chosen is None:
            # Only reachable if the tagged form is itself held — by an API-created
            # rule that copied it. Numeric suffixes are order-dependent, which is
            # acceptable here: there is no in-place row left to transfer from.
            n = 2
            while f"{options[-1]}-{n}" in used:
                n += 1
            chosen = f"{options[-1]}-{n}"
        provisional[source] = _bounded(chosen, MAX_NAME)
        used.add(provisional[source])

    # --- pass two: never take a name another row is giving up in this flush ---
    vacating = {
        current[source]
        for source, name in provisional.items()
        if current.get(source) and current[source] != name
    }
    final: dict[str, str] = {}
    used = set(taken)
    for source in sorted(desired):
        name = provisional[source]
        if name != current.get(source) and name in vacating:
            name = f"{_base_name(desired[source])}#{_tag(source)}"
        if name in used:
            n = 2
            while f"{name}-{n}" in used:
                n += 1
            name = f"{name}-{n}"
        final[source] = _bounded(name, MAX_NAME)
        used.add(final[source])
    return final


def sync_rules_to_db(db: Session) -> dict:
    """Sync every rule on disk into the rule manager, as the instance's tenant.

    Rules are attributed to the default organization before anything is written.
    Without that step a sync running with no active tenant — which is every boot,
    every script and every CLI — writes rows with a NULL `organization_id`, and
    because tenant filtering is applied at the session every authenticated caller
    then filters them out. The rules would exist, compile, and be used by scans
    while the rule manager displayed an empty list: a blackout that looks like a
    failed download rather than an attribution bug.

    `ensure_default_organization` is idempotent, and `_bootstrap_tenancy` has
    already created the organization by the time the boot path reaches
    `seed_rules()`, so in practice this only reads it back.
    """
    from .. import tenancy

    org_id = tenancy.current_organization_id()
    if org_id is None or org_id <= 0:
        org_id = tenancy.ensure_default_organization(db).id

    # `bypass_tenant` for the duration, and the reason is not incidental:
    # `yara_rules.name` is UNIQUE across the whole table, not per organization, so
    # the query that decides which names are already taken must see every row.
    # Tenant-filtered it would miss an unattributed rule — or another
    # organization's — conclude the name was free, and then collide with it on
    # insert. That is exactly how the first version of this failed: a rule with a
    # NULL `organization_id` was invisible to the sync that was trying to avoid
    # clashing with it.
    #
    # Reads are unfiltered; writes are still attributed, because `before_flush`
    # stamps new rows from the *active organization*, which `as_tenant` sets and
    # `bypass_tenant` does not touch.
    with tenancy.as_tenant(org_id), tenancy.bypass_tenant():
        return _sync_rules(db)


def _sync_rules(db: Session) -> dict:
    """Upsert every rule on disk into the rule manager database.

    Idempotent: rules are keyed by ``source`` (the file's repo-relative path),
    so the same file can be applied any number of times. Rules whose file
    disappeared are disabled rather than deleted (keeps historical matches
    resolvable). Changed files get their content and metadata updated.

    Names are assigned by :func:`_assign_names` rather than taken from the rule
    body, because the column is UNIQUE and a collision would abort the whole
    batch. A rule that keeps its content, its enabled flag *and* its name is
    reported as ``unchanged``; a pure rename is reported as ``updated`` and
    counted separately in ``renamed``, so the caller can tell "the rule set
    changed" from "the labels settled".

    ``relabelled`` counts rows whose only change was the derived
    ``family``/``severity``/``label_source``. Those are deliberately *not* folded
    into ``updated``: a relabel cannot produce a match that was not already
    there, and the startup hunt gate keys on ``added + updated``, so counting a
    relabel as an update would make every re-sync re-scan the whole corpus to
    find exactly nothing.

    A failed commit is rolled back and reported (`ok: False`, `error: ...`)
    rather than raised: this runs inside the app lifespan, and a bad rule file
    must not stop the platform from starting with the rules it already has. The
    counters are zeroed on failure so a caller cannot read a rollback as success
    — the same mistake that let `migrate_tenant_columns` report `added: []` on a
    database it had not touched.
    """
    from sqlalchemy.exc import SQLAlchemyError

    from .. import tenancy

    from ..models import YARARule

    org_id = tenancy.current_organization_id()
    summary = {
        "added": 0, "updated": 0, "disabled": 0, "unchanged": 0, "errors": 0,
        "total": 0, "renamed": 0, "attributed": 0, "relabelled": 0,
        "ok": True, "error": "",
    }

    disk = rules_from_disk()
    by_source = {r.source: r for r in disk}
    existing = {r.source: r for r in db.query(YARARule).all() if r.source}
    # A name held by a rule this sync does not own is off limits. `existing` is
    # read with tenant filtering bypassed (see `sync_rules_to_db`), so this set is
    # the whole table's, which is what the unique index actually enforces.
    taken = {row.name for source, row in existing.items() if source not in by_source}
    names = _assign_names(
        by_source,
        taken,
        {source: row.name for source, row in existing.items()},
    )

    for source in sorted(by_source):
        rule = by_source[source]
        name = names[source]
        status = _compile_status(rule.content)
        if status != "compiled":
            summary["errors"] += 1
        row = existing.get(source)
        if row is None:
            db.add(
                YARARule(
                    name=name,
                    author=rule.author,
                    version="1.0",
                    source=_bounded(source, MAX_SOURCE),
                    family=rule.family,
                    severity=rule.severity,
                    label_source=rule.label_source,
                    tags=rule.tags,
                    description=rule.description,
                    content=rule.content,
                    compile_status=status,
                    enabled=True,
                )
            )
            summary["added"] += 1
            logger.info("yara rule added: %s (%s)", name, source)
            continue
        if row.organization_id is None and org_id is not None and org_id > 0:
            # Re-claim a rule that was written before this instance had an
            # organization, or by a process that ran without one. `before_flush`
            # only stamps *new* rows, so an existing NULL-organization rule would
            # otherwise stay invisible to every tenant-filtered read forever.
            row.organization_id = org_id
            summary["attributed"] += 1
        # A change to *any* stored field makes the row stale, not just the content.
        # The labels are derived from the rule's own text, so a classifier
        # improvement has to be able to reach rules whose bytes have not changed —
        # otherwise the 1208 community rules ingested before the classifier
        # existed could never be relabelled by re-running the sync, and the only
        # way to fix them would be to delete and re-ingest the corpus.
        labels_stale = (
            row.family != rule.family
            or row.severity != rule.severity
            or row.label_source != rule.label_source
        )
        # "The signatures changed" and "we changed how we describe them" are
        # different events, and only the first warrants a retro hunt: a relabel
        # cannot produce a match that was not already there, so counting it as
        # `updated` would make every re-sync re-scan the whole corpus for nothing.
        signatures_changed = row.content != rule.content or row.name != name or not row.enabled
        if not signatures_changed and not labels_stale:
            summary["unchanged"] += 1
            # Keep compile status fresh even when content is unchanged — an
            # engine upgrade may now be able to compile it.
            if row.compile_status != status:
                row.compile_status = status
            continue
        if signatures_changed:
            summary["updated"] += 1
        else:
            summary["relabelled"] += 1
        if row.name != name:
            summary["renamed"] += 1
            logger.info("yara rule renamed: %s -> %s (%s)", row.name, name, source)
        row.name = name
        row.author = rule.author
        row.family = rule.family
        row.severity = rule.severity
        row.label_source = rule.label_source
        row.tags = rule.tags
        row.description = rule.description
        row.content = rule.content
        row.compile_status = status
        row.enabled = True
        logger.info(
            "yara rule %s: %s (%s)",
            "updated" if signatures_changed else "relabelled", name, source,
        )

    # Files that vanished from disk are disabled (never deleted).
    for source, row in existing.items():
        if source not in by_source and row.enabled:
            row.enabled = False
            summary["disabled"] += 1
            logger.info("yara rule disabled (file gone): %s (%s)", row.name, source)

    try:
        db.commit()
    except SQLAlchemyError as exc:  # noqa: BLE001 - a bad rule must not stop startup
        db.rollback()
        summary.update(
            added=0, updated=0, disabled=0, unchanged=0, renamed=0, relabelled=0,
            ok=False, error=f"{type(exc).__name__}: {str(exc).splitlines()[0]}",
        )
        logger.error("yara rule sync failed and was rolled back: %s", summary["error"])
        return summary

    summary["total"] = db.query(YARARule).count()
    logger.info(
        "yara rule sync complete: +%d added, %d updated (%d renamed), %d relabelled, "
        "%d disabled, %d unchanged, %d attributed, %d errors (total %d)",
        summary["added"], summary["updated"], summary["renamed"], summary["relabelled"],
        summary["disabled"], summary["unchanged"], summary["attributed"],
        summary["errors"], summary["total"],
    )
    return summary


def summary(db: Session) -> dict:
    """Rule-manager inventory: totals per severity/family/status (for the UI).

    Reports files *and* the rule identifiers they contain, because the two are
    not the same number and the difference is easy to misread: one DB row is one
    file, but a community file commonly declares several rules, so a corpus of
    1150 rows covers ~7891 identifiers. "Signatures available" should mean the
    second number.

    Also reports provenance, so an operator can see how much of the rule set is
    theirs versus downloaded, and the compile-cache state, because a cache that
    is not being hit is the difference between a 6-second and a 35-millisecond
    YARA stage.
    """
    from collections import Counter

    from ..models import YARARule
    from .yara_engine import cache_info

    rows = db.query(YARARule).all()
    enabled = [r for r in rows if r.enabled]
    compiled = [r for r in enabled if r.compile_status == "compiled"]
    families_enabled = Counter((r.family or "unclassified").lower() for r in enabled)
    provenance = Counter(
        "community" if (r.source or "").startswith("community:") else "curated"
        for r in enabled
    )
    # How the labels were established. The community corpora declare neither
    # `family` nor `severity` on ~94% of their rules, so in a corpus-scale
    # deployment almost every label here is this platform's inference — an
    # operator filtering on `severity` deserves to know that.
    label_sources = Counter((r.label_source or "default") for r in enabled)
    rules_covered = sum(len(_rule_identifiers(r.content or "")) for r in enabled)
    return {
        "total": len(rows),
        "enabled": len(enabled),
        "disabled": len(rows) - len(enabled),
        "compiled": len(compiled),
        "compile_errors": len(enabled) - len(compiled),
        "rules_covered": rules_covered,
        "by_severity": dict(Counter((r.severity or "MEDIUM").upper() for r in enabled)),
        "by_provenance": dict(provenance),
        "by_label_source": dict(label_sources),
        "unclassified": sum(1 for r in enabled if not r.family),
        "top_families": dict(families_enabled.most_common(25)),
        "engine_available": engine_available(),
        "compile_cache": cache_info(),
    }


def engine_available() -> bool:
    """Convenience passthrough so callers do not need the engine import."""
    from .yara_engine import engine_available as _avail

    return _avail()


#: Every `rule <name>` declaration. Accepts the tag form (`rule foo : a b {`),
#: which community rules use heavily. This is a *textual* count, not a parse:
#: it feeds the file/rule distinction in the summary, and the compile check in
#: `sync_rules_to_db` is what decides whether a file is actually usable.
_RULE_NAME = re.compile(r"\brule\s+([A-Za-z_][A-Za-z0-9_.]*)\s*(?::|\{)")


def _first_rule_name(content: str) -> str | None:
    """Name of the first ``rule <name> {`` block, or None."""
    m = _RULE_NAME.search(content)
    return m.group(1) if m else None


def _source_label(rel: str) -> str:
    """Provenance label for a rule file, from its path inside the rules tree.

    Files under ``community/`` were downloaded from a public repository by
    ``scripts/update_yara_rules.py``; everything else is a curated rule that
    ships with the platform. The distinction lives in ``source`` because that is
    the field the rule manager keys on, and because an operator needs to be able
    to tell "we wrote this" from "upstream wrote this" without opening the file.

    ``source`` also decides which names a sync may touch: a rule outside the
    synced set keeps its name (see :func:`_assign_names`).

    The ``community/`` directory is dropped from the label because the prefix
    already states it — ``community:owner__repo/a.yar`` maps back to
    ``<rules_dir>/community/owner__repo/a.yar``.
    """
    if rel.startswith("community/"):
        return "community:" + rel[len("community/"):]
    return "seeded:" + rel


def _is_community(source: str) -> bool:
    """True for a rule downloaded from a public repository."""
    return source.startswith("community:")


def _rule_identifiers(content: str) -> list[str]:
    """Every ``rule <name>`` identifier declared in a file, in order."""
    return _RULE_NAME.findall(content)


def parse_rule_file(path: Path, root: Path | None = None) -> RuleFile:
    """Read one rule file and extract its metadata for the rule manager.

    `family` and `severity` come from `yara_metadata.classify`, which prefers what
    the rule declares and otherwise derives both from the rule's own identifier,
    file path, description and `maltype`/`score` metadata. The community corpora
    declare neither field on ~94% of their rules, so without that derivation the
    rule manager could not say what a detection was — see the `yara_metadata`
    module docstring for the measured numbers and the precedence order.
    """
    content = path.read_text(encoding="utf-8", errors="replace")
    meta: dict[str, str] = {}
    for m in _META_VALUE.finditer(content):
        key = m.group(1)
        if meta.get(key) is None:
            meta[key] = m.group(2)
    identifiers = _rule_identifiers(content)
    rel = path.relative_to(root).as_posix() if root else path.name
    name = meta.get("rule_name") or (identifiers[0] if identifiers else path.stem)
    label = classify(
        name=name,
        path=rel,
        description=meta.get("description", ""),
        metadata=meta,
        content=content,
    )
    return RuleFile(
        path=path,
        content=content,
        name=name,
        author=meta.get("author", _META_DEFAULTS["author"]),
        family=label.family,
        severity=label.severity,
        label_source=label.source,
        tags=(meta.get("tags") or _META_DEFAULTS["tags"]).split(),
        description=meta.get("description", _META_DEFAULTS["description"]),
        reference=meta.get("reference", _META_DEFAULTS["reference"]),
        source=_source_label(rel),
        rule_count=len(identifiers),
    )


def rules_from_disk(root: Path | None = None, *, include_community: bool | None = None) -> list[RuleFile]:
    """Recursively collect every ``*.yar``/``*.yara`` file under the rules dir.

    ``include_community`` defaults to ``settings.yara_community_enabled``. When
    it is false the downloaded subtree is skipped entirely, which is the switch
    an air-gapped or tightly-scoped deployment wants: the curated rules keep
    working and the community corpus is simply not part of the set.
    """
    root = root or settings.rules_dir
    if not root.exists():
        return []
    if include_community is None:
        include_community = getattr(settings, "yara_community_enabled", True)
    community_root = (root / "community").resolve()
    files = sorted(root.rglob("*.yar")) + sorted(root.rglob("*.yara"))
    out: list[RuleFile] = []
    for path in files:
        if not include_community and community_root in path.resolve().parents:
            continue
        try:
            out.append(parse_rule_file(path, root=root))
        except Exception as exc:  # noqa: BLE001 - a bad file must not kill the batch
            logger.warning("could not parse rule file %s: %s", path, exc)
    return out


def enabled_rules(db: Session) -> list:
    """Every enabled `YARARule` row, in one place.

    Four callers need this set — `analyzer._run_stage_yara`, `retro_hunt`,
    `sandbox.local_driver._scan_yara` and the boot-time cache warm-up — and
    before this they each carried their own copy of the same query.

    Why the duplication was not harmless: `compile_all` memoises on a fingerprint
    of the `{name: content}` mapping. A caller that loaded rules even slightly
    differently — an extra filter, or a different ordering that changed which
    duplicate name won — would compile under a *different* cache key and pay the
    full cold cost on every single call, while the cache reported a healthy hit
    rate for somebody else's key. Nothing would look broken. `retro_hunt` also
    reports `stats["rules"]` to the operator, so a divergence would make that
    number disagree with the set the analyzer actually used.

    The query is intentionally not tenant-scoped beyond what the session applies.
    The analyzer, the sandbox driver and the hunt scheduler all run on worker
    threads, where `ContextVar`s set by the request are absent and reads are
    therefore unscoped — so resolving a tenant here would hand the callers
    different rule sets and defeat the cache.
    """
    from ..models import YARARule

    return db.query(YARARule).filter(YARARule.enabled.is_(True)).all()


def rule_payloads(rows) -> list[dict]:
    """`[{"name", "content"}]` from `YARARule` rows — the shape `compile_all` takes."""
    return [{"name": r.name, "content": r.content} for r in rows]


def enabled_rule_payloads(db: Session) -> list[dict]:
    """`enabled_rules` + `rule_payloads`, for a caller that needs nothing else."""
    return rule_payloads(enabled_rules(db))