"""Build the compact Mobile ATT&CK index used by the universal autopsy engine.

The enterprise index (``build_attack_index.py``) cannot answer for mobile-only
techniques such as ``T1407`` (Download New Code at Runtime) or ``T1412``
(Capture SMS Messages): they simply do not exist in the enterprise domain. The
autopsy engine maps Android capabilities to mobile techniques, so it validates
the same way the Navigator export validates enterprise techniques - against the
release itself, never against a hand-typed table.

Usage::

    .venv/Scripts/python.exe infrastructure/build_mobile_attack_index.py

The script downloads the pinned release by default. The distilled index is small
enough to commit; the raw STIX bundle is not.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
import urllib.request

ATTACK_VERSION = "19.2"
DOMAIN = "mobile-attack"
SOURCE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    f"{DOMAIN}/{DOMAIN}-{ATTACK_VERSION}.json"
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_OUT = (
    REPO_ROOT / "backend" / "app" / "data"
    / f"attack_mobile_{ATTACK_VERSION}.json"
)


def _external_id(obj: dict) -> str | None:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") in ("mitre-mobile-attack", "mitre-attack"):
            return ref.get("external_id")
    return None


def _download(url: str, dest: pathlib.Path) -> pathlib.Path:
    print(f"downloading {url}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(url, timeout=300) as resp, dest.open("wb") as fh:
        while chunk := resp.read(1 << 20):
            fh.write(chunk)
    print(f"  -> {dest} ({dest.stat().st_size / 1e6:.1f} MB)")
    return dest


def build(bundle_path: pathlib.Path) -> dict:
    raw = bundle_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    bundle = json.loads(raw)
    objects = bundle.get("objects") or []

    tactics: dict[str, str] = {}
    tactic_ids: dict[str, str] = {}
    tactic_external: dict[str, str] = {}
    for obj in objects:
        if obj.get("type") == "x-mitre-tactic":
            short = obj.get("x_mitre_shortname")
            if short:
                tactics[short] = obj.get("name") or short
                tactic_ids[obj.get("id")] = short
                external = _external_id(obj)
                if external:
                    tactic_external[short] = external

    order: list[str] = []
    matrix_tactic_refs = 0
    for obj in objects:
        if obj.get("type") != "x-mitre-matrix":
            continue
        for ref in obj.get("tactic_refs") or []:
            matrix_tactic_refs += 1
            short = tactic_ids.get(ref)
            if short and short not in order:
                order.append(short)

    if matrix_tactic_refs == 0 or len(order) < len(tactics):
        print(
            f"WARNING: matrix tactic_refs resolved {len(order)}/{len(tactics)} tactics "
            f"({matrix_tactic_refs} refs) - tactic order is not authoritative",
            file=sys.stderr,
        )
        for short in tactics:
            if short not in order:
                order.append(short)

    techniques: dict[str, dict] = {}
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        tid = _external_id(obj)
        if not tid:
            continue
        phases = [
            p.get("phase_name")
            for p in (obj.get("kill_chain_phases") or [])
            if p.get("kill_chain_name") == "mitre-mobile-attack" and p.get("phase_name")
        ]
        parent = tid.split(".")[0] if "." in tid else None
        techniques[tid] = {
            "name": obj.get("name") or tid,
            "tactics": sorted(
                {p for p in phases if p in tactics},
                key=lambda s: order.index(s) if s in order else len(order),
            ),
            "revoked": bool(obj.get("revoked")),
            "deprecated": bool(obj.get("x_mitre_deprecated")),
        }
        if parent:
            techniques[tid]["parent"] = parent

    return {
        "provenance": {
            "attack_version": ATTACK_VERSION,
            "domain": DOMAIN,
            "source": SOURCE_URL,
            "source_file": bundle_path.name,
            "source_sha256": digest,
            "generator": "infrastructure/build_mobile_attack_index.py",
            "technique_count": len(techniques),
            "tactic_count": len(tactics),
        },
        "tactic_order": order,
        "tactics": {
            short: {
                "name": name,
                "order": order.index(short) if short in order else None,
                "external_id": tactic_external.get(short),
            }
            for short, name in tactics.items()
        },
        "techniques": dict(sorted(techniques.items())),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source", type=pathlib.Path, help="local mobile ATT&CK STIX bundle")
    ap.add_argument("--out", type=pathlib.Path, default=DEFAULT_OUT)
    ap.add_argument(
        "--download-to",
        type=pathlib.Path,
        default=REPO_ROOT / "infrastructure" / "_downloads" / "mobile_attack_bundle.json",
    )
    args = ap.parse_args()

    src = args.source
    if src is None:
        src = _download(SOURCE_URL, args.download_to)
    if not src.exists():
        print(f"source not found: {src}", file=sys.stderr)
        return 2

    index = build(src)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(index, indent=1, sort_keys=False) + "\n", encoding="utf-8")
    prov = index["provenance"]
    print(f"wrote {args.out} ({args.out.stat().st_size / 1024:.0f} KB)")
    print(f"  ATT&CK {prov['attack_version']} / {prov['domain']}")
    print(f"  techniques={prov['technique_count']} tactics={prov['tactic_count']}")
    print(f"  sha256={prov['source_sha256'][:16]}...")
    print(f"  tactic order: {' -> '.join(index['tactic_order'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
