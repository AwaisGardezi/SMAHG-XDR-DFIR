#!/usr/bin/env python
"""Refresh the platform's YARA signature set from public repositories.

Downloads the community corpora into ``rules/yara/community/<owner>__<repo>/``,
then syncs the rule manager so the new signatures are live. Every downloaded file
is compile-checked with the *same call the scanner uses* before it is written, so
"the rule is on disk" and "the rule will actually fire" are the same statement.

    # See what a refresh would do, without touching anything.
    .venv/Scripts/python.exe scripts/update_yara_rules.py --dry-run

    # Refresh, then re-scan the corpus so the new rules meet the old samples.
    .venv/Scripts/python.exe scripts/update_yara_rules.py --hunt

    # What is on disk right now, and when it was fetched.
    .venv/Scripts/python.exe scripts/update_yara_rules.py --status

Exit codes: 0 success, 1 the update could not complete (offline, or a source
failed), 2 bad usage. A partial update is exit 1: a caller must not read "some
sources worked" as "the signature set is current".
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    from app.services.yara_updater import SOURCES

    known = [s.repo for s in SOURCES]
    parser = argparse.ArgumentParser(
        prog="update_yara_rules.py",
        description="Refresh the YARA signature set from public repositories.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Known sources (pass with --source):\n"
            + "\n".join(f"  {s.repo}  ({s.branch})  {s.note}" for s in SOURCES)
            + "\n\nEvery downloaded rule is compiled with the scanner's own call; a\n"
            "file the scanner could not compile is refused and reported rather\n"
            "than written. That gate is not optional — a rule that lands but\n"
            "cannot compile reports 'compiled' and never fires.\n"
        ),
    )
    parser.add_argument("--source", action="append", metavar="OWNER/REPO",
                        help=f"restrict to one repository (repeatable). Known: {', '.join(known)}")
    parser.add_argument("--limit", type=int, metavar="N",
                        help="cap how many rule files are written (default: settings.yara_update_max_rules)")
    parser.add_argument("--dry-run", action="store_true",
                        help="report what would change and write nothing")
    parser.add_argument("--no-sync", action="store_true",
                        help="write the corpus but leave the rule manager database untouched")
    parser.add_argument("--hunt", action="store_true",
                        help="after a changed rule set, re-scan the stored corpus with the new rules")
    parser.add_argument("--status", action="store_true",
                        help="print the on-disk corpus and its manifests, then exit")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--quiet", action="store_true", help="only print errors")
    return parser.parse_args(argv)


def _print_report(report: dict, *, quiet: bool) -> None:
    if quiet:
        return
    print(f"destination : {report['dest']}")
    print(f"mode        : {'dry-run (nothing written)' if report['dry_run'] else 'applied'}")
    print(f"admission   : {report['admission']}")
    print()
    for src in report["sources"]:
        print(f"  {src['repo']} @ {src['branch']}  ->  {src['status']}")
        print(f"      in scope {src['considered']:>5}   kept {src['kept']:>5}   "
              f"refused {src['rejected']:>4}")
        if not report["dry_run"]:
            print(f"      written {src['written']:>5}   unchanged {src['unchanged']:>5}   "
                  f"pruned {src['removed']:>4}")
        if src.get("error"):
            print(f"      error: {src['error']}")
        for reason, count in (src.get("reasons") or {}).items():
            print(f"      refused {count:>4} x  {reason}")
        for example in (src.get("rejected_examples") or [])[:3]:
            print(f"          e.g. {example['path']}")
    print()
    print(f"  TOTAL kept {report['kept']} / {report['considered']}   "
          f"refused {report['rejected']}   {report['bytes'] / 1048576:.1f} MB   "
          f"in {report['elapsed_s']}s")
    if report["offline"]:
        print(f"\n  OFFLINE — nothing was downloaded, existing files untouched.")
        print(f"  reason: {report.get('reason', '')}")


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    # Importing the app pulls in the whole model graph; `models_saas` must be
    # imported too because TenantMixin's foreign key targets `organizations`,
    # which is declared there. `tenant_models()` now does this itself, so the
    # explicit import is belt-and-braces rather than a requirement.
    from app import models, models_saas  # noqa: F401
    from app.database import SessionLocal
    from app.services import yara_library, yara_updater

    if args.status:
        st = yara_updater.status()
        if args.json:
            print(json.dumps(st, indent=2))
            return 0
        print(f"community corpus: {st['dest']}")
        print(f"enabled in rule set: {st['enabled']}")
        for src in st["sources"]:
            print(f"  {src['repo']:<26} files={src['files']:<5} "
                  f"bytes={src['bytes']:<10} fetched_at={src['fetched_at'] or '(never)'}")
            print(f"      refused at last fetch: {src['rejected_at_last_fetch']}")
        print(f"  total: {st['total_files']} file(s), {st['total_bytes'] / 1048576:.1f} MB")
        return 0

    sources = None
    if args.source:
        by_repo = {s.repo: s for s in yara_updater.SOURCES}
        unknown = [r for r in args.source if r not in by_repo]
        if unknown:
            print(f"unknown source(s): {', '.join(unknown)}", file=sys.stderr)
            print(f"known: {', '.join(by_repo)}", file=sys.stderr)
            return 2
        sources = tuple(by_repo[r] for r in args.source)

    report = yara_updater.update(sources=sources, limit=args.limit, dry_run=args.dry_run)

    sync_summary = None
    hunt = None
    if not args.dry_run and not args.no_sync:
        db = SessionLocal()
        try:
            sync_summary = yara_library.sync_rules_to_db(db)
            changed = sync_summary.get("added", 0) + sync_summary.get("updated", 0)
            if args.hunt and changed and sync_summary.get("ok"):
                # Synchronous on purpose: a background thread would be killed when
                # this process exits, and the operator asked for the re-scan.
                from app.services import retro_hunt

                hunt = retro_hunt.run(db, triggered_by="cli-update")
        finally:
            db.close()

    if args.json:
        print(json.dumps(
            {"update": report, "sync": sync_summary, "hunt": hunt}, indent=2, default=str
        ))
        return 0 if report["ok"] else 1

    _print_report(report, quiet=args.quiet)

    if sync_summary is not None:
        print()
        if not sync_summary.get("ok"):
            print(f"  RULE SYNC FAILED and was rolled back: {sync_summary['error']}")
        else:
            print(f"  rule manager: +{sync_summary['added']} added, "
                  f"{sync_summary['updated']} updated ({sync_summary['renamed']} renamed), "
                  f"{sync_summary['disabled']} disabled, "
                  f"{sync_summary['unchanged']} unchanged, "
                  f"{sync_summary['attributed']} attributed, "
                  f"{sync_summary['errors']} compile error(s) — "
                  f"{sync_summary['total']} rule file(s) total")
            inv_db = SessionLocal()
            try:
                inv = yara_library.summary(inv_db)
            finally:
                inv_db.close()
            print(f"  coverage    : {inv['rules_covered']} rule identifiers across "
                  f"{inv['enabled']} enabled file(s); provenance {inv['by_provenance']}")
            if hunt:
                print(f"  retro-hunt  : {hunt.get('findings', 0)} novel finding(s) "
                      f"over {hunt.get('samples_scanned', 0)} sample(s), "
                      f"status {hunt.get('status', '?')}")
            elif sync_summary["added"] + sync_summary["updated"] and not args.hunt:
                print("  next step   : the rule set changed — pass --hunt (or POST "
                      "/api/v1/retro/hunt) to apply the new rules to stored samples")

    return 0 if report["ok"] and (sync_summary is None or sync_summary.get("ok")) else 1


if __name__ == "__main__":
    raise SystemExit(main())
