"""Community YARA corpus updater — keep the signature set current.

The platform ships a small curated rule set that it owns, and that set only
changes when somebody writes a rule. This module is the other half: it pulls the
public community corpora so the detector tracks what the industry is actually
seeing, instead of tracking what was hand-copied into the repository once.

The consumer gate, probed before any of this was designed
---------------------------------------------------------
Four exporters each taught the same lesson in a different way, and the rule here
is the same one: find whatever will *consume* the artefact and make that the
test. For a downloaded rule the consumer is :mod:`app.services.yara_engine`, so
the admission check is :func:`yara_engine.check_source` — literally the call the
scanner makes, not a copy of it.

A live run against both default repositories, in a dry run so nothing was
written:

======================  ==========  ======  ========  ==================================
repository              in scope    kept    refused   reasons
======================  ==========  ======  ========  ==================================
Neo23x0/signature-base     751       738        13    13 x ``E009 unknown identifier``
YARA-Rules/rules           493       470        23    12 x ``E043 include file not found``
                                                        7 x ``E009 unknown identifier``
                                                        3 x ``E014 invalid regular expression``
                                                        1 x ``E002 wrong type``
======================  ==========  ======  ========  ==================================

**1244 considered, 1208 kept (97.1%), 36 refused, 11.0 MB, 11.4 seconds** for the
whole refresh. The refusals are not silent: each one is reported with a path and
a bucketed reason, so an operator can see what the platform will *not* detect.

That ratio is the reason the feature is worth having; the refusal reasons are the
reason it is safe to trust. The `E009` group is rules that reference an external
variable (`..._ext_vars.yar`) or an identifier defined in another file, neither
of which this scanner supplies.

What is deliberately *not* done
-------------------------------
`yara_x.Compiler` can resolve ``include`` directives through
``add_include_dir()``, which would admit the 12 remaining files. It is not used,
on purpose, and the live run is what justifies the choice rather than a guess:
**every single one of the 12 is an ``*_index.yar`` aggregator** — a manifest whose
body is a list of includes and which contains no detection logic of its own.
`index.yar`, `crypto_index.yar`, `email_index.yar` and the rest are not rules the
platform wants. So the strictness costs nothing measurable, and buys this:

`compile_all` compiles each rule separately so one bad rule cannot break the
batch, and it attributes a match by the caller's own label rather than by the
identifier written inside the rule body. One ``Compiler.build()`` over everything
would fail the whole set on the first bad rule and reintroduce the attribution
bug that once left ``YARAMatch.family``/``severity`` silently defaulted. A rule
that compiles here but not in the scanner is the worst possible outcome, so the
scanner's call decides.

Transport
---------
One ``codeload.github.com`` tarball per repository rather than one request per
file: ``signature-base`` alone has 752 rule files, and 752 individual fetches
would be slower *and* would burn the 60-per-hour unauthenticated API budget.
Measured: 1.87 MB and 1.46 MB, roughly a second each.

Honesty rules this module obeys
-------------------------------
* A source that cannot be fetched is reported as ``offline`` with a reason and
  its existing files are **left alone**. A network blip must never be able to
  delete a corpus.
* ``ok`` is false unless every requested source succeeded, so a partial update
  cannot be mistaken for a complete one.
* Pruning happens only for a source that fetched successfully, and only within
  that source's own directory.
"""
from __future__ import annotations

import hashlib
import io
import json
import logging
import re
import tarfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from ..config import settings
from .yara_engine import check_source

logger = logging.getLogger("smahg.yara_updater")

USER_AGENT = "smahg-xdr-dfir-yara-updater"
MANIFEST_NAME = "_smahg_manifest.json"
RULE_SUFFIXES = (".yar", ".yara")


@dataclass(frozen=True)
class YaraSource:
    """One public signature repository to track."""

    repo: str
    branch: str = "master"
    #: Include only these path prefixes. Empty means the whole repository.
    prefixes: tuple[str, ...] = ()
    #: Always skip these path prefixes, applied after `prefixes`.
    exclude: tuple[str, ...] = ()
    note: str = ""

    @property
    def slug(self) -> str:
        return self.repo.replace("/", "__")

    @property
    def tarball_url(self) -> str:
        return f"https://codeload.github.com/{self.repo}/tar.gz/refs/heads/{self.branch}"

    def accepts(self, rel: str) -> bool:
        if not rel.lower().endswith(RULE_SUFFIXES):
            return False
        if self.prefixes and not any(rel.startswith(p) for p in self.prefixes):
            return False
        return not any(rel.startswith(p) for p in self.exclude)


SOURCES: tuple[YaraSource, ...] = (
    YaraSource(
        repo="Neo23x0/signature-base",
        branch="master",
        prefixes=("yara/",),
        note=(
            "APT and crimeware signatures maintained by Florian Roth. `vendor/` "
            "is excluded because it re-bundles other projects' rules."
        ),
    ),
    YaraSource(
        repo="YARA-Rules/rules",
        branch="master",
        exclude=("deprecated/", "utils/"),
        note=(
            "Broad community set. `deprecated/` holds rules the project itself "
            "superseded and `utils/` holds helper snippets rather than detectors."
        ),
    ),
)

#: Transport failures that mean "no network", as opposed to "no such repo".
_OFFLINE_MARKERS = (
    "ConnectionError", "Timeout", "ProxyError", "SSLError",
    "NewConnectionError", "MaxRetryError", "ConnectTimeout",
    "ReadTimeout", "NameResolutionError", "getaddrinfo failed",
)

_ERROR_RE = re.compile(r"error\[(E\d+)\]:\s*(.*)")


# --- fetch / extract ---------------------------------------------------------
def _requests():
    """Import `requests` lazily so an offline install still imports this module."""
    try:
        import requests

        return requests
    except ImportError:  # pragma: no cover - requests is a hard dependency
        return None


def fetch_tarball(source: YaraSource, *, timeout: float | None = None) -> bytes:
    """Download a repository tarball in one request."""
    requests = _requests()
    if requests is None:
        raise RuntimeError("the `requests` package is not installed")
    response = requests.get(
        source.tarball_url,
        timeout=timeout if timeout is not None else settings.yara_update_timeout,
        headers={"User-Agent": USER_AGENT},
    )
    response.raise_for_status()
    return response.content


def extract_rules(blob: bytes, source: YaraSource) -> dict[str, str]:
    """Every rule file in a tarball that this source accepts, as {path: text}.

    GitHub tarballs nest everything under ``<repo>-<branch>/``, which is stripped
    so the key is the repository-relative path — the same string that ends up in
    ``YARARule.source`` and therefore the rule's stable identity across updates.
    """
    out: dict[str, str] = {}
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            parts = member.name.split("/", 1)
            rel = parts[1] if len(parts) > 1 else parts[0]
            if not source.accepts(rel):
                continue
            handle = tf.extractfile(member)
            if handle is None:  # pragma: no cover - defensive
                continue
            out[rel] = handle.read().decode("utf-8", errors="replace")
    return out


def _classify(message: str) -> str:
    """Bucket a compile error into a reason an operator can act on.

    yara-x reports ``error[E009]: unknown identifier `x```; the identifier varies
    per rule, so it is masked to ``X`` and the codes aggregate into a short list
    instead of thousands of one-off strings.
    """
    first = message.splitlines()[0] if message else "unknown error"
    match = _ERROR_RE.search(first)
    if match is None:
        return first[:80]
    detail = re.sub(r"`[^`]*`", "`X`", match.group(2)).strip()
    return f"{match.group(1)} {detail[:56]}"


def _looks_offline(exc: BaseException) -> bool:
    text = f"{type(exc).__name__}: {exc}"
    return any(marker in text for marker in _OFFLINE_MARKERS)


# --- planning ----------------------------------------------------------------
@dataclass
class SourcePlan:
    """What a single source would contribute, before anything is written."""

    source: YaraSource
    status: str = "ok"  # ok | offline | error
    error: str = ""
    kept: dict[str, str] = field(default_factory=dict)
    rejected: list[tuple[str, str]] = field(default_factory=list)
    considered: int = 0
    bytes: int = 0
    sha: str = ""

    @property
    def slug(self) -> str:
        return self.source.slug

    def rejection_reasons(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for _path, reason in self.rejected:
            counts[reason] = counts.get(reason, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: -kv[1]))

    def as_dict(self, *, written: int = 0, removed: int = 0, unchanged: int = 0) -> dict:
        out = {
            "repo": self.source.repo,
            "branch": self.source.branch,
            "status": self.status,
            "considered": self.considered,
            "kept": len(self.kept),
            "rejected": len(self.rejected),
            "written": written,
            "unchanged": unchanged,
            "removed": removed,
            "bytes": self.bytes,
            "sha": self.sha[:16],
            "reasons": self.rejection_reasons(),
            "rejected_examples": [
                {"path": p, "reason": r} for p, r in self.rejected[:8]
            ],
            "note": self.source.note,
        }
        if self.error:
            out["error"] = self.error
        return out


def plan_source(
    source: YaraSource,
    *,
    limit: int | None = None,
    fetcher: Callable[[YaraSource], bytes] | None = None,
) -> SourcePlan:
    """Fetch one repository and decide, per file, whether the scanner can use it.

    Nothing is written here. Separating the plan from the write is what makes
    ``--dry-run`` a real dry run rather than a write that is undone, and it lets
    the endpoint report exactly what a change would do before doing it.
    """
    plan = SourcePlan(source=source)
    fetch = fetcher or fetch_tarball
    try:
        blob = fetch(source)
    except Exception as exc:  # noqa: BLE001 - reported, never raised
        plan.status = "offline" if _looks_offline(exc) else "error"
        plan.error = f"{type(exc).__name__}: {str(exc).splitlines()[0][:160]}"
        logger.warning("yara update: %s -> %s (%s)", source.repo, plan.status, plan.error)
        return plan

    plan.sha = hashlib.sha256(blob).hexdigest()
    files = extract_rules(blob, source)
    plan.considered = len(files)
    logger.info("yara update: %s -> %d rule file(s) in scope", source.repo, len(files))

    for rel in sorted(files):
        if limit is not None and len(plan.kept) >= limit:
            plan.rejected.append((rel, "skipped: update limit reached"))
            continue
        content = files[rel]
        problem = check_source(content) if settings.yara_update_verify_compile else None
        if problem is None:
            plan.kept[rel] = content
            plan.bytes += len(content.encode("utf-8", "replace"))
        else:
            plan.rejected.append((rel, _classify(problem)))

    logger.info(
        "yara update: %s -> %d kept, %d refused", source.repo, len(plan.kept), len(plan.rejected)
    )
    return plan


# --- writing -----------------------------------------------------------------
def _existing_files(root: Path) -> set[str]:
    if not root.exists():
        return set()
    return {
        p.relative_to(root).as_posix()
        for p in list(root.rglob("*.yar")) + list(root.rglob("*.yara"))
    }


def apply_plan(plan: SourcePlan, dest_root: Path, *, dry_run: bool = False) -> dict:
    """Write a plan's survivors and prune files upstream no longer ships.

    Pruning is scoped to this source's own directory and only runs when the
    source actually fetched. A source that came back ``offline`` returns here
    with an empty ``kept``, and the guard below is what stops a network blip
    from deleting a corpus that is still perfectly good.
    """
    dest = dest_root / plan.slug
    written = unchanged = removed = 0
    if plan.status != "ok":
        return {"written": 0, "unchanged": 0, "removed": 0}

    existing = _existing_files(dest)
    stale = sorted(existing - set(plan.kept))

    if dry_run:
        return {"written": len(plan.kept), "unchanged": 0, "removed": len(stale)}

    for rel in sorted(plan.kept):
        target = dest / rel
        content = plan.kept[rel]
        try:
            if target.exists() and target.read_text(encoding="utf-8", errors="replace") == content:
                unchanged += 1
                continue
        except OSError:  # pragma: no cover - unreadable, rewrite it
            pass
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        written += 1

    for rel in stale:
        try:
            (dest / rel).unlink()
            removed += 1
        except OSError as exc:  # pragma: no cover - defensive
            logger.warning("could not prune %s: %s", rel, exc)

    # Drop directories the prune emptied, so the tree reflects the corpus.
    for path in sorted(dest.rglob("*"), reverse=True):
        if path.is_dir() and not any(path.iterdir()):
            try:
                path.rmdir()
            except OSError:  # pragma: no cover - defensive
                pass

    dest.mkdir(parents=True, exist_ok=True)
    manifest = {
        "repo": plan.source.repo,
        "branch": plan.source.branch,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "tarball_sha256": plan.sha,
        "files": len(plan.kept),
        "bytes": plan.bytes,
        "rejected": len(plan.rejected),
        "reasons": plan.rejection_reasons(),
        "note": plan.source.note,
    }
    (dest / MANIFEST_NAME).write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    logger.info(
        "yara update: %s -> %d written, %d unchanged, %d pruned",
        plan.source.repo, written, unchanged, removed,
    )
    return {"written": written, "unchanged": unchanged, "removed": removed}


def community_root(dest_root: Path | None = None) -> Path:
    """Where the downloaded corpus lives, inside the rules directory."""
    return (dest_root or settings.rules_dir) / "community"


def update(
    *,
    sources: tuple[YaraSource, ...] | None = None,
    limit: int | None = None,
    dry_run: bool = False,
    dest_root: Path | None = None,
    fetcher: Callable[[YaraSource], bytes] | None = None,
) -> dict:
    """Refresh the community corpus. Never raises for a network problem.

    ``ok`` is true only when every requested source succeeded. ``offline`` is
    true only when *no* source produced a tarball — the distinction matters
    because "everything is down" and "one repository moved" need different
    responses, and neither may be reported as a quiet zero.
    """
    chosen = sources if sources is not None else SOURCES
    cap = limit if limit is not None else settings.yara_update_max_rules
    root = community_root(dest_root)
    started = time.time()

    plans: list[SourcePlan] = []
    remaining = cap
    for source in chosen:
        plan = plan_source(source, limit=remaining, fetcher=fetcher)
        if plan.status == "ok":
            remaining = max(0, remaining - len(plan.kept))
        plans.append(plan)

    results = []
    for plan in plans:
        outcome = apply_plan(plan, root, dry_run=dry_run)
        results.append(plan.as_dict(**outcome))

    fetched = [p for p in plans if p.status == "ok"]
    offline = not fetched
    report = {
        "ok": bool(plans) and all(p.status == "ok" for p in plans),
        "offline": offline,
        "dry_run": dry_run,
        "dest": str(root),
        "sources": results,
        "kept": sum(len(p.kept) for p in plans),
        "considered": sum(p.considered for p in plans),
        "rejected": sum(len(p.rejected) for p in plans),
        "written": sum(r["written"] for r in results),
        "unchanged": sum(r["unchanged"] for r in results),
        "removed": sum(r["removed"] for r in results),
        "bytes": sum(p.bytes for p in plans),
        "elapsed_s": round(time.time() - started, 2),
        "admission": "yara_engine.check_source — the same call the scanner uses",
        "limit": cap,
    }
    if offline:
        report["reason"] = "; ".join(
            f"{p.source.repo}: {p.error or 'no data'}" for p in plans
        ) or "no sources requested"
    logger.info(
        "yara community update: ok=%s offline=%s kept=%d rejected=%d written=%d removed=%d",
        report["ok"], report["offline"], report["kept"], report["rejected"],
        report["written"], report["removed"],
    )
    return report


def status(dest_root: Path | None = None) -> dict:
    """What is currently on disk, per source, plus its refresh manifest.

    Read-only, and it never touches the network — it answers "what do I have",
    not "is there something newer", which is what makes it safe to call from a
    dashboard.
    """
    root = community_root(dest_root)
    out = []
    for source in SOURCES:
        dest = root / source.slug
        manifest_path = dest / MANIFEST_NAME
        manifest: dict = {}
        if manifest_path.exists():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:  # pragma: no cover - defensive
                manifest = {"error": str(exc)}
        files = _existing_files(dest)
        out.append(
            {
                "repo": source.repo,
                "branch": source.branch,
                "present": bool(files),
                "files": len(files),
                "bytes": sum((dest / f).stat().st_size for f in files) if files else 0,
                "fetched_at": manifest.get("fetched_at", ""),
                "rejected_at_last_fetch": manifest.get("rejected", 0),
                "note": source.note,
            }
        )
    return {
        "dest": str(root),
        "enabled": settings.yara_community_enabled,
        "sources": out,
        "total_files": sum(s["files"] for s in out),
        "total_bytes": sum(s["bytes"] for s in out),
    }
