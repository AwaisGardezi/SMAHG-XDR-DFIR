#!/usr/bin/env python3
"""Fetch the EMBER 2018 dataset and install its benchmark model, signed.

Two jobs, in one deliberate order:

1. **Acquire the bytes and prove what they are.** The archive is downloaded
   over HTTPS, its SHA-256 is compared with Elastic's published digest, and the
   model member is extracted without unpacking 1.5 GB of JSONL to disk.
2. **Sign the import, not the upstream author.** The manifest records the
   upstream URL, archive digest and member name, and is then signed with this
   installation's Ed25519 key. That signature attests *this host imported these
   bytes*; it is not a claim that Elastic signed anything for us.

The active model lives in ``data/ml/sentinel.txt``. Re-running is idempotent:
an already-installed model with the same digest is left alone unless ``--force``.

Usage::

    .venv\\Scripts\\python.exe scripts\\fetch_ember.py
    .venv\\Scripts\\python.exe scripts\\fetch_ember.py --archive D:\\ember.tar.bz2
    .venv\\Scripts\\python.exe scripts\\fetch_ember.py --extract-only
    .venv\\Scripts\\python.exe scripts\\fetch_ember.py --train   # custom model

``--train`` is a shortcut for ``scripts/train_sentinel.py --dataset <archive>``
and is the only path that produces locally measured metrics, because EMBER's
published test split ships without labels.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import tarfile
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

DATASET_URL = "https://ember.elastic.co/ember_dataset_2018_2.tar.bz2"
DATASET_SHA256 = "b6052eb8d350a49a8d5a5396fbe7d16cf42848b86ff969b77464434cf2997812"
DATASET_SIZE = 1_696_539_273
MODEL_MEMBER = "ember2018/ember_model_2018.txt"
MODEL_NAME = "sentinel-ember"
MODEL_VERSION = "ember2018-v2"


def log(message: str) -> None:
    print(message, flush=True)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, destination: Path, expected: str) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        log(f"archive exists: {destination}")
        log("verifying SHA-256 ...")
        if sha256_file(destination) == expected:
            log("archive digest matches Elastic's published value")
            return destination
        log("digest mismatch — downloading a fresh copy")
        destination.unlink()

    partial = destination.with_suffix(destination.suffix + ".part")
    log(f"downloading {url}")
    log(f"          -> {destination} ({DATASET_SIZE / 1024 ** 3:.2f} GiB)")
    started = time.time()
    with urllib.request.urlopen(url, timeout=60) as response, partial.open("wb") as out:
        total = int(response.headers.get("Content-Length") or DATASET_SIZE)
        written = 0
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
            written += len(chunk)
            if written % (32 * 1024 * 1024) < 1024 * 1024:
                rate = written / max(1.0, time.time() - started) / 1024 / 1024
                log(f"  {written / total * 100:5.1f}%  {rate:5.2f} MiB/s")

    log("verifying SHA-256 ...")
    digest = sha256_file(partial)
    if digest != expected:
        partial.unlink()
        raise SystemExit(
            f"downloaded archive failed verification:\n  expected {expected}\n  got      {digest}"
        )
    partial.replace(destination)
    log("archive digest matches Elastic's published value")
    return destination


def extract_model(archive: Path, destination: Path) -> Path:
    """Stream the tar until the model member, never unpacking the JSONL."""
    if destination.exists():
        log(f"model already extracted: {destination}")
        return destination
    destination.parent.mkdir(parents=True, exist_ok=True)
    log("streaming archive to the benchmark model (this decompresses ~1.6 GB) ...")
    started = time.time()
    with tarfile.open(archive, "r|bz2") as tar:
        for member in tar:
            if not member.isfile():
                continue
            if not member.name.endswith(Path(MODEL_MEMBER).name):
                continue
            source = tar.extractfile(member)
            if source is None:
                continue
            tmp = destination.with_suffix(".tmp")
            with tmp.open("wb") as out:
                shutil.copyfileobj(source, out, length=1024 * 1024)
            tmp.replace(destination)
            log(
                f"extracted {member.name} ({member.size / 1024 ** 2:.1f} MiB) "
                f"in {time.time() - started:.0f}s"
            )
            return destination
    raise SystemExit(f"model member {MODEL_MEMBER!r} not found in {archive}")


def build_manifest(model_path: Path, archive: Path, archive_sha: str) -> dict:
    from backend.app.services.ml import attestation  # noqa: PLC0415

    model_sha = sha256_file(model_path)
    # Read the header without importing LightGBM: the manifest must be writable
    # on a host that has the dataset but not the optional runtime.
    header: dict[str, str] = {}
    with model_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if line.startswith("Tree="):
                break
            key, _, value = line.partition("=")
            if _:
                header[key.strip()] = value.strip()

    return {
        "schema": attestation.MANIFEST_SCHEMA,
        "name": MODEL_NAME,
        "version": MODEL_VERSION,
        "algorithm": "LightGBM",
        "feature_version": 2,
        "feature_count": 2381,
        "model_sha256": model_sha,
        "source": DATASET_URL,
        "source_sha256": archive_sha,
        "source_member": MODEL_MEMBER,
        "license": "MIT",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "notes": [
            "Elastic EMBER 2018 benchmark model, imported from the published dataset.",
            "The manifest signature attests this installation imported these bytes; "
            "it is not an Elastic signature.",
            "Trained on the EMBER 2018 training split; the published test split is "
            "unlabeled, so this installation cannot independently compute ROC AUC.",
        ],
        "thresholds": {
            "uncertain_low": 0.35,
            "decision": 0.5,
            "malicious": 0.9,
        },
        "calibration": {},
        "training": {
            "upstream": True,
            "corpus": "Elastic EMBER 2018 (1,000,000 PE files; 800,000 train / 200,000 test)",
            "objective": header.get("objective", "binary sigmoid:1"),
            "num_trees": _tree_count(header),
            "max_feature_idx": _int_header(header, "max_feature_idx"),
            "num_class": _int_header(header, "num_class"),
            # `version` in a LightGBM text model is the *model format* (v2), not
            # the library version that trained it. Recording it as the library
            # version was wrong, and a manifest that misstates provenance is
            # worse than one that omits it.
            "model_format": header.get("version", ""),
        },
        "metrics": {
            "evaluation": "upstream",
            "held_out": False,
            "note": (
                "Upstream benchmark model; not re-evaluated locally because the "
                "published EMBER test split is unlabeled."
            ),
        },
    }


def _int_header(header: dict[str, str], key: str) -> int | None:
    try:
        return int(header.get(key, ""))
    except (TypeError, ValueError):
        return None


def _tree_count(header: dict[str, str]) -> int | None:
    # ``tree_sizes`` is one byte size per tree, with no count field. The number
    # of tokens *is* the number of trees. (Reading ``parts[0]`` reported the
    # first tree's size as a tree count — 121 280 instead of 1 000.)
    parts = header.get("tree_sizes", "").split()
    if not parts:
        return None
    try:
        [int(part) for part in parts]
    except ValueError:
        return None
    return len(parts)


def install(model_path: Path, manifest: dict) -> Path:
    from backend.app.config import settings  # noqa: PLC0415
    from backend.app.services.ml import attestation  # noqa: PLC0415

    target_dir = Path(settings.ml_model_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / "sentinel.txt"
    shutil.copy2(model_path, target)

    manifest_path = target_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    envelope = attestation.sign_document(manifest, schema=attestation.MANIFEST_SCHEMA)
    (target_dir / "manifest.sig").write_text(
        json.dumps(envelope, indent=2) + "\n", encoding="utf-8"
    )
    log(f"installed {target} ({target.stat().st_size / 1024 ** 2:.1f} MiB)")
    log(f"signed manifest with key {envelope['key_id']} -> {target_dir / 'manifest.sig'}")
    return target


def register(model_path: Path, manifest: dict) -> None:
    """Best-effort DB row so the console lists the model before first use."""
    try:
        from backend.app.database import SessionLocal, create_schema  # noqa: PLC0415
        from backend.app.models_ml import MLModel  # noqa: PLC0415
        from backend.app.services.ml import attestation  # noqa: PLC0415

        create_schema()
        db = SessionLocal()
        try:
            existing = (
                db.query(MLModel)
                .filter(MLModel.model_sha256 == manifest["model_sha256"])
                .first()
            )
            if existing is not None:
                log(f"model row already present: #{existing.id} {existing.version}")
                return
            row = MLModel(
                name=manifest["name"],
                version=manifest["version"],
                algorithm=manifest["algorithm"],
                feature_version=manifest["feature_version"],
                feature_count=manifest["feature_count"],
                model_sha256=manifest["model_sha256"],
                model_path=str(model_path),
                source=manifest["source"],
                license=manifest["license"],
                manifest=manifest,
                metrics=manifest.get("metrics") or {},
                signature_valid=True,
                signature_key_id=attestation.key_id(),
                active=True,
            )
            db.add(row)
            db.commit()
            log(f"registered model row #{row.id}")
        finally:
            db.close()
    except Exception as exc:  # noqa: BLE001 - registration is a convenience
        log(f"note: could not register the model row yet ({exc}); "
            "it will be created on the first prediction")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--archive",
        type=Path,
        default=Path(tempfile.gettempdir()) / "ember" / "ember_dataset_2018_2.tar.bz2",
        help="dataset archive (downloaded there if missing)",
    )
    parser.add_argument("--no-download", action="store_true", help="require an existing archive")
    parser.add_argument("--extract-only", action="store_true", help="extract the model, do not install")
    parser.add_argument("--force", action="store_true", help="reinstall an identical model")
    parser.add_argument("--train", action="store_true", help="train a local model instead")
    args = parser.parse_args(argv)

    if args.train:
        import subprocess  # noqa: PLC0415

        command = [
            sys.executable,
            str(REPO_ROOT / "scripts" / "train_sentinel.py"),
            "--dataset",
            str(args.archive),
            "--install",
        ]
        log("handing over to scripts/train_sentinel.py")
        return subprocess.call(command)

    archive = args.archive
    if args.no_download and not archive.exists():
        raise SystemExit(f"archive not found: {archive}")
    if not archive.exists():
        download(DATASET_URL, archive, DATASET_SHA256)
    else:
        log(f"using archive: {archive}")

    log("verifying archive digest ...")
    archive_sha = sha256_file(archive)
    if archive_sha != DATASET_SHA256:
        raise SystemExit(
            f"archive digest mismatch:\n  expected {DATASET_SHA256}\n  got      {archive_sha}"
        )
    log("archive digest matches Elastic's published value")

    extracted = extract_model(archive, archive.with_name("ember_model_2018.txt"))
    manifest = build_manifest(extracted, archive, archive_sha)

    if args.extract_only:
        log(json.dumps(manifest, indent=2))
        return 0

    from backend.app.config import settings  # noqa: PLC0415

    active = Path(settings.ml_model_dir) / "sentinel.txt"
    if active.exists() and not args.force:
        from backend.app.services.ml import registry  # noqa: PLC0415

        existing = registry.read_manifest()
        if existing.get("model_sha256") == manifest["model_sha256"]:
            log(f"model already installed and identical: {active}")
            log("use --force to reinstall and re-sign")
            return 0

    target = install(extracted, manifest)
    register(target, manifest)
    log("")
    log("Sentinel model installed. Restart the backend (or POST /api/v1/ml/reload).")
    log("Verify with: GET /api/v1/ml/status and GET /api/v1/ml/public-key")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
