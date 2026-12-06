"""Build the compact ECS field index the Elastic exporter validates against.

ECS is a *schema*, not a file format, so "is this valid ECS?" has no parser to
delegate to — Elasticsearch itself is the only thing that answers it, and it
answers by *rejecting or silently dropping* a document rather than by returning a
verdict we can test in CI. So the answer has to be read off the schema, and the
schema is published: ``elastic/ecs`` ships ``generated/ecs/ecs_flat.yml``, one
entry per field, with its type, its level, its allowed values and its
``ignore_above``.

This script distils that into a small JSON index. Nothing in the exporter is
hand-typed, for the same reason nothing in ``attck.py`` is: a hand-typed field
name is a field name that can be wrong, and the failure mode is a document that
Elasticsearch stores but cannot search.

What the index has to carry, and why
------------------------------------
Four things in ECS are *not* stylistic — getting them wrong loses data, and none
of them is visible in the emitted JSON:

* **``required``** — ECS marks exactly two fields required (``@timestamp`` and
  ``ecs.version``). This is the only hard, machine-readable constraint in the
  whole schema, so it is carried verbatim rather than reimplemented.
* **``ignore_above``** — a ``keyword`` field declares the longest value it will
  index. A longer value is **not indexed at all**: the document is stored, the
  field is present in ``_source``, and the field is invisible to search,
  aggregation and detection rules. There is no error anywhere. This is the same
  defect class as a YARA scan that reports zero matches because the API changed
  shape, and it is why the exporter gates on it.
* **``allowed_values``** — ``event.category``, ``event.kind``, ``event.type``
  and ``event.outcome`` are enums. ECS treats a value outside the enum as a
  *mapping violation*; a consumer's dashboards keyed on the enum silently stop
  matching.
* **``type: constant_keyword``** — ``data_stream.*`` must hold the **same** value
  in every document of an index. Sending two different datasets to one index is
  an ingest failure, not a per-document one, so the exporter pins them.

Usage::

    .venv/Scripts/python.exe infrastructure/build_ecs_index.py [--source <ecs_flat.yml>]

With no ``--source`` the pinned release is downloaded.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
import urllib.request

#: Pinned deliberately, and recorded in the index's provenance. A document
#: declares ``ecs.version`` and the index validates against a specific release,
#: so the two must agree — the same reason ``build_attack_index`` pins ATT&CK.
ECS_VERSION = "9.5.0"
SOURCE_URL = (
    "https://raw.githubusercontent.com/elastic/ecs/"
    f"v{ECS_VERSION}/generated/ecs/ecs_flat.yml"
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO_ROOT / "backend" / "app" / "data" / f"ecs_{ECS_VERSION}.json"

#: Fields the exporter treats as closed enums. Read from the schema rather than
#: listed there, so this is only used to warn when a release stops carrying one.
#:
#: ``threat.indicator.type`` is the reason the check accepts *either* vocabulary:
#: ECS models it with ``expected_values`` (the STIX observable types) while
#: ``event.*`` uses ``allowed_values``. Checking only ``allowed_values``
#: reported it as missing — a false alarm about a field that was present and
#: correct all along, which is the same class of defect as a validator whose
#: explanation is wrong while its verdict is right.
_ENUM_HINT = (
    "event.category",
    "event.kind",
    "event.type",
    "event.outcome",
    "threat.indicator.type",
)


def _download(url: str, dest: pathlib.Path) -> pathlib.Path:
    print(f"downloading {url}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(url, timeout=300) as resp, dest.open("wb") as fh:
        while chunk := resp.read(1 << 20):
            fh.write(chunk)
    print(f"  -> {dest} ({dest.stat().st_size / 1e6:.2f} MB)")
    return dest


def _names(entries) -> list[str]:
    """``allowed_values`` entries are objects; only the name is an authority."""
    out: list[str] = []
    for entry in entries or []:
        if isinstance(entry, dict):
            name = entry.get("name")
            if name:
                out.append(str(name))
        elif entry is not None:
            out.append(str(entry))
    return out


def build(source: pathlib.Path) -> dict:
    import yaml

    raw = source.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    flat = yaml.safe_load(raw)

    if not isinstance(flat, dict) or not flat:
        raise SystemExit(f"{source} did not parse into a mapping of fields")

    fields: dict[str, dict] = {}
    required: list[str] = []
    enums: dict[str, list[str]] = {}

    for name, spec in flat.items():
        if not isinstance(spec, dict):
            continue
        entry: dict = {}
        # `flat_name` is the dotted path; `name` is only the last segment. The
        # mapping key is already the flat name in ecs_flat.yml, and a test
        # asserts they agree rather than trusting that they do.
        declared = spec.get("flat_name")
        if declared and declared != name:
            raise SystemExit(
                f"{name}: flat_name {declared!r} disagrees with its key — "
                "the file is not the shape this script expects"
            )
        ftype = spec.get("type")
        if ftype:
            entry["type"] = str(ftype)
        level = spec.get("level")
        if level:
            entry["level"] = str(level)
        fieldset = spec.get("original_fieldset")
        if fieldset:
            entry["fieldset"] = str(fieldset)
        short = spec.get("short")
        if short:
            entry["short"] = str(short)
        # Only carried when present: absent means "no limit declared", which is
        # not the same as a limit of zero, and the exporter distinguishes them.
        if spec.get("ignore_above") is not None:
            entry["ignore_above"] = int(spec["ignore_above"])
        multi = [
            str(m.get("flat_name"))
            for m in (spec.get("multi_fields") or [])
            if isinstance(m, dict) and m.get("flat_name")
        ]
        if multi:
            entry["multi_fields"] = multi
        allowed = _names(spec.get("allowed_values"))
        if allowed:
            entry["allowed"] = allowed
            enums[name] = allowed
        # `expected_event_types` is the schema's own statement of which
        # `event.type` values belong with which `event.category`. It is the only
        # machine-readable link between two enums anywhere in ECS, so it is
        # carried rather than left behind — it turns "which type did we guess"
        # into a pair the gate can check. Note it is *not* uniform:
        # `registry` sanctions no `info` at all, while `threat` sanctions only
        # `indicator`.
        expected_types = {
            str(a["name"]): [str(t) for t in (a.get("expected_event_types") or [])]
            for a in (spec.get("allowed_values") or [])
            if isinstance(a, dict) and a.get("name") and a.get("expected_event_types")
        }
        if expected_types:
            entry["expected_types"] = expected_types
        expected = [str(v) for v in (spec.get("expected_values") or [])]
        if expected:
            entry["expected"] = expected
        if spec.get("required"):
            required.append(name)
        fields[name] = entry

    fieldsets = sorted({e.get("fieldset") or k.split(".")[0] for k, e in fields.items()})

    # The schema is the authority, so a surprise here means the file changed
    # shape — reported rather than smoothed over, exactly as the ATT&CK builder
    # warns when the matrix's tactic_refs stop resolving.
    if not required:
        print(
            "WARNING: no field is marked required — ECS requires @timestamp and "
            "ecs.version, so the source is not the schema this script expects",
            file=sys.stderr,
        )
    for hint in _ENUM_HINT:
        spec = fields.get(hint) or {}
        if not (spec.get("allowed") or spec.get("expected")):
            print(
                f"WARNING: {hint} carries neither allowed_values nor expected_values "
                "in this release",
                file=sys.stderr,
            )

    return {
        "provenance": {
            "ecs_version": ECS_VERSION,
            "source": SOURCE_URL,
            "source_file": source.name,
            "source_sha256": digest,
            "generator": "infrastructure/build_ecs_index.py",
            "field_count": len(fields),
            "fieldset_count": len(fieldsets),
            "enum_count": len(enums),
        },
        "required": sorted(required),
        "fieldsets": fieldsets,
        "fields": dict(sorted(fields.items())),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source", type=pathlib.Path, help="local ecs_flat.yml")
    ap.add_argument("--out", type=pathlib.Path, default=DEFAULT_OUT)
    ap.add_argument(
        "--download-to",
        type=pathlib.Path,
        # Under a `_`-prefixed directory so the repo's `_*/` ignore rule covers
        # it: the raw file is 1.3 MB of upstream YAML and only the distilled
        # index is meant to be committed.
        default=REPO_ROOT / "infrastructure" / "_downloads" / "ecs_flat.yml",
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
    print(f"  ECS {prov['ecs_version']}")
    print(f"  fields={prov['field_count']} fieldsets={prov['fieldset_count']} enums={prov['enum_count']}")
    print(f"  required: {', '.join(index['required'])}")
    print(f"  sha256={prov['source_sha256'][:16]}...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
