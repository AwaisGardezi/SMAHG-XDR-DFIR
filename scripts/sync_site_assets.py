"""Keep the brochure site's downloadable assets in step with the docs build.

The site deploys from `site/` alone, so anything it links must live inside that
directory. Copies the two generated PDFs across under stable download names and
then verifies that every local `assets/...` reference in `index.html` resolves —
the check that would have caught the Arena screenshot being added to the page
but not to the submission archiver's allowlist.

Usage:
    python scripts/sync_site_assets.py [--check]
"""
from __future__ import annotations

import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
ASSETS = SITE / "assets"

#: (source in docs/) -> (download name served by the site)
COPIES = {
    "PROJECT_MANUAL.pdf": "SMAHG-Project-Manual.pdf",
    "SMAHG_Exhibition_Deck.pdf": "SMAHG-Exhibition-Deck.pdf",
}


def referenced_assets() -> set[str]:
    """Every `assets/...` path referenced from the brochure page."""
    html = (SITE / "index.html").read_text(encoding="utf-8")
    refs: set[str] = set()
    for quote in ('"', "'"):
        for chunk in html.split(f"{quote}assets/")[1:]:
            refs.add(chunk.split(quote, 1)[0])
    return refs


def mirror_manual(check_only: bool, problems: list[str]) -> None:
    """Copy the manual HTML to the site and make its figures local.

    The manual is generated for `docs/`, where `screenshots/…` is a sibling.
    The site deploys from `site/` alone, so each referenced screenshot is copied
    to `site/assets/manual/` and the HTML is rewritten to point there.
    """
    source = ROOT / "docs" / "PROJECT_MANUAL.html"
    target = SITE / "manual.html"
    if not source.exists():
        problems.append("missing source: docs/PROJECT_MANUAL.html")
        return

    markup = source.read_text(encoding="utf-8")
    refs = sorted(set(re.findall(r"src=[\"'](screenshots/[^\"']+)[\"']", markup)))
    markup = re.sub(
        r"(src=[\"'])screenshots/",
        r"\1assets/manual/",
        markup,
    )

    for ref in refs:
        name = Path(ref).name
        src = ROOT / "docs" / ref
        dst = ASSETS / "manual" / name
        if not src.exists():
            problems.append(f"missing figure: docs/{ref}")
            continue
        if check_only:
            if not dst.exists() or dst.stat().st_mtime < src.stat().st_mtime:
                problems.append(f"stale: site/assets/manual/{name}")
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    if not check_only:
        target.write_text(markup, encoding="utf-8")
        print(f"wrote site/manual.html ({len(refs)} figures mirrored)")


def main(argv: list[str]) -> int:
    check_only = "--check" in argv
    problems: list[str] = []

    mirror_manual(check_only, problems)

    for source, target in COPIES.items():
        src = ROOT / "docs" / source
        dst = ASSETS / target
        if not src.exists():
            problems.append(f"missing source: docs/{source}")
            continue
        if check_only:
            if not dst.exists() or dst.stat().st_mtime < src.stat().st_mtime:
                problems.append(f"stale: site/assets/{target}")
            continue
        shutil.copy2(src, dst)
        print(f"copied docs/{source} -> site/assets/{target}")

    for ref in sorted(referenced_assets()):
        if not (ASSETS / ref).exists():
            problems.append(f"referenced but missing: site/assets/{ref}")

    if problems:
        print("\n".join(f"  FAIL  {p}" for p in problems))
        return 1
    print(f"site assets OK ({len(referenced_assets())} references resolved)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
