"""Build the competition submission archive.

Produces a single ZIP containing the source tree, the documentation set
(including the rendered manual PDF) and the deployable brochure site — without
runtime data, virtualenvs, node_modules, model caches, databases or third-party
binaries. The archive is reproducible enough to inspect: a MANIFEST.txt lists
every included path and a SHA256SUMS file lets a reviewer verify it.

Usage:
    python scripts/package_submission.py
"""
from __future__ import annotations

import fnmatch
import hashlib
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "submission"
VERSION = "0.1"
NAME = f"SMAHG-XDR-DFIR-Submission-v{VERSION}"
ZIP_PATH = OUT_DIR / f"{NAME}.zip"

INCLUDE_ROOTS = [
    "README.md",
    "SECURITY.md",
    "LICENSE",
    ".env.example",
    ".gitignore",
    "Dockerfile",
    "docker-compose.yml",
    "Makefile",
    "START_PLATFORM.bat",
    "STOP_PLATFORM.bat",
    "backend",
    "frontend",
    "site",
    "docs",
    "rules",
    "scripts",
    "infrastructure",
    ".github",
]

EXCLUDE_DIRS = {
    ".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", "dist", "build", "submission", ".run",
    "_archive", "_build", "tools", "storage", "data", "output", ".superdesign",
}

EXCLUDE_GLOBS = [
    "*.pyc", "*.pyo", "*.db", "*.sqlite", "*.sqlite3", "*.log",
    "*.zip", "*.exe", "*.dll", "*.so", "*.dylib", "*.pcap", "*.png",
    "*.jpg", "*.jpeg", "*.webp", "*.woff", "*.woff2", "*.ttf",
    "NUL", "$null", "*.tmp", "*.bak", "z_*.txt", "z_*.err",
]

# Images are excluded in bulk above, but the brochure needs every screenshot it
# references — a missing allowlist entry ships a site with a broken image, which
# is exactly what happened when the Arena capture was added to `site/index.html`
# and not here. The manual needs none (its diagrams are ASCII/CSS).
ALLOW = {
    "site/assets/dashboard.png",
    "site/assets/arena.png",
    "site/assets/strata.png",
    "site/assets/consilium.png",
    "site/assets/veritas.png",
    # The README gallery embeds these eight; without them the archived README
    # renders eight broken images, which is the same defect the site assets hit.
    "docs/screenshots/22-landing.png",
    "docs/screenshots/01-dashboard.png",
    "docs/screenshots/31-arena-report.png",
    "docs/screenshots/24-strata-playbook.png",
    "docs/screenshots/25-consilium-roster.png",
    "docs/screenshots/30-veritas-verified.png",
    "docs/screenshots/06-nexus-graph.png",
    "docs/screenshots/04-sample-investigation.png",
}

# A competition archive does not need the vendored community YARA corpus
# (11 MB, refetchable) or the 34 raw screenshots (the site carries the curated
# four, and docs/ links to the rest in the repository).
EXCLUDE_SUBTREES = {
    "rules/yara/community",
    "docs/screenshots",
    "docs/figures",
    "infrastructure/_downloads",
    "frontend/dist",
}


def ignored(rel: str, _is_dir: bool = False) -> bool:
    # Explicit allows are evaluated first: they exist to carve files out of
    # excluded subtrees (the README gallery lives under docs/screenshots, which
    # is otherwise excluded wholesale), so they must outrank both rules.
    if rel in ALLOW:
        return False
    # The site mirrors the manual's figures beside it, so every image the
    # archived manual references must travel with the archive.
    if rel.startswith("site/assets/manual/"):
        return False
    parts = rel.split("/")
    if any(p in EXCLUDE_DIRS for p in parts):
        return True
    for sub in EXCLUDE_SUBTREES:
        if rel == sub or rel.startswith(sub + "/"):
            return True
    name = parts[-1]
    return any(fnmatch.fnmatch(name, pattern) for pattern in EXCLUDE_GLOBS)


def iter_files() -> list[Path]:
    files: list[Path] = []
    for entry in INCLUDE_ROOTS:
        path = ROOT / entry
        if not path.exists():
            continue
        if path.is_file():
            if not ignored(entry, False):
                files.append(path)
            continue
        for child in path.rglob("*"):
            rel = child.relative_to(ROOT).as_posix()
            if child.is_dir():
                continue
            if ignored(rel, False):
                continue
            # prune excluded subtrees early, but never an explicitly allowed file
            if rel not in ALLOW and any(
                rel.startswith(sub + "/") for sub in EXCLUDE_SUBTREES
            ):
                continue
            files.append(child)
    return sorted(set(files))


def main() -> int:
    OUT_DIR.mkdir(exist_ok=True)
    if ZIP_PATH.exists():
        ZIP_PATH.unlink()

    files = iter_files()
    manifest = [
        f"{NAME}",
        f"built: {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"files: {len(files)}",
        "",
        "Included:",
    ]

    digests: list[str] = []
    with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in files:
            rel = path.relative_to(ROOT).as_posix()
            data = path.read_bytes()
            arc = f"{NAME}/{rel}"
            zf.writestr(arc, data)
            manifest.append(f"  {rel}  ({len(data):,} B)")
            digests.append(f"{hashlib.sha256(data).hexdigest()}  {rel}")

        zf.writestr(f"{NAME}/MANIFEST.txt", "\n".join(manifest) + "\n")
        zf.writestr(f"{NAME}/SHA256SUMS", "\n".join(digests) + "\n")

    size_mb = ZIP_PATH.stat().st_size / (1024 * 1024)
    print(f"wrote {ZIP_PATH.relative_to(ROOT)}  ({size_mb:.1f} MB, {len(files)} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
