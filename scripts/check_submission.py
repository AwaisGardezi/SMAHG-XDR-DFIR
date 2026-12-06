"""Probe every public submission surface over anonymous HTTPS.

Every link in the submission can 404 for a reason that has nothing to do with
the code — most commonly the repository losing its public visibility, which
disables Pages and takes the site, the manual and the deck down at once while
the local tree looks perfectly healthy. This script answers, in one command,
"is the thing I am about to submit actually live right now?"

Run it after any publish, and again on the morning of the exhibition:

    python scripts/check_submission.py

Exit status is 0 only when every URL answers 200.
"""
from __future__ import annotations

import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO = "AwaisGardezi/SMAHG-XDR-DFIR"
SITE = "https://awaisgardezi.github.io/SMAHG-XDR-DFIR"
RAW = f"https://raw.githubusercontent.com/{REPO}/master"

CHECKS = [
    ("repository page", f"https://github.com/{REPO}"),
    ("repository README", f"{RAW}/README.md"),
    ("security policy", f"{RAW}/SECURITY.md"),
    ("manual PDF", f"{RAW}/docs/PROJECT_MANUAL.pdf"),
    ("exhibition deck PDF", f"{RAW}/docs/SMAHG_Exhibition_Deck.pdf"),
    ("website", f"{SITE}/"),
    ("website manual", f"{SITE}/manual.html"),
    ("website manual PDF", f"{SITE}/assets/SMAHG-Project-Manual.pdf"),
    ("website deck PDF", f"{SITE}/assets/SMAHG-Exhibition-Deck.pdf"),
    ("Arena screenshot", f"{SITE}/assets/arena.png"),
]

HEADERS = {"User-Agent": "SMAHG-submission-check/1.0"}


def probe(url: str) -> tuple[int | None, str]:
    request = urllib.request.Request(url, headers=HEADERS, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            # Read a small prefix only. The status is what matters, and a large
            # HTML page can end the chunked stream early (`IncompleteRead`),
            # which is not a broken link.
            response.read(2048)
            length = response.headers.get("Content-Length")
            return response.status, f"{length} B" if length else "ok"
    except urllib.error.HTTPError as exc:
        return exc.code, exc.reason
    except Exception as exc:  # DNS, TLS, timeout
        return None, type(exc).__name__


def package_integrity() -> int:
    """Every package initializer on disk must actually be committed.

    The submission is only as good as the clone a reviewer gets. An unanchored
    `_*.*` ignore rule once excluded every `__init__.py` from the repository;
    this check fails locally, before the push, instead of in the reviewer's
    traceback.
    """
    root = Path(__file__).resolve().parents[1]
    on_disk = {
        p.relative_to(root).as_posix() for p in root.glob("backend/**/__init__.py")
    }
    try:
        tracked = set(
            subprocess.run(
                ["git", "ls-files", "backend"],
                cwd=root,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.splitlines()
        )
    except Exception:
        print("SKIP  package integrity        (git unavailable)")
        return 0

    missing = sorted(on_disk - tracked)
    if missing:
        print(f"FAIL  package integrity        {len(missing)} untracked __init__.py")
        for path in missing:
            print(f"      never committed: {path}")
        return 1
    print(f"PASS  package integrity        {len(on_disk)} initializers tracked")
    return 0


def main() -> int:
    failures = package_integrity()
    failures = 1 if failures else 0
    for label, url in CHECKS:
        status, detail = probe(url)
        ok = status == 200
        failures += 0 if ok else 1
        print(f"{'PASS' if ok else 'FAIL'}  {label:<22} {status or '---':>4}  {detail}")

    if failures:
        print(
            f"\n{failures} surface(s) unreachable. First thing to check: is the "
            f"repository still public? A private repo 404s every link below it."
        )
        return 1
    print("\nAll submission surfaces are live.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
