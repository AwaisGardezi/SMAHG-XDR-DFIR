"""ATT&CK Navigator layer export.

Emits a layer file (format 4.5) describing the techniques a sample's analysis
observed, scored by confidence.

Why this module does its own validation
---------------------------------------
For STIX the consumer library (:mod:`stix2`) parses strictly and raises, so
round-tripping every object through it was a real gate. The Navigator has no
equivalent: the layer format is specified in prose, and MITRE's own parser
(``mitreattack.navlayers.Layer``) **never raises**. ``Layer._build`` catches
every exception, prints via ``handler()``, sets ``self.__layer = None`` and
returns normally — so ``try/except Layer(...)`` is a no-op gate, and the only
reliable signal is ``to_dict() is None``.

Probing it (``_nav_gate_probe.py``) shows it is a *type* checker, not a
semantic validator. It catches a missing ``name``/``domain``, a malformed
``techniqueID``, a non-integer ``score``, a gradient whose ``maxValue`` is not
greater than its ``minValue``, and unknown properties. It accepts, without
complaint:

* a ``tactic`` given as a display name (``"Command and Control"``) — the
  technique then renders under *no* tactic row;
* a ``tactic`` the technique does not actually have;
* ``techniqueID: "T9999"`` — a technique that does not exist;
* a ``score`` outside the gradient's range, and non-hex ``color`` values;
* duplicate ``(techniqueID, tactic)`` pairs.

Every one of those produces a layer that loads, looks plausible and is wrong,
so :func:`validate_layer` re-checks them against the ATT&CK release itself
(:mod:`app.services.attack_index`) and the parser is used only for what it is
actually good at: type and structure.
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import re

from . import attack_index

#: The layer format version. 4.5 is the newest the format defines and the
#: newest MITRE's parser accepts (it forcibly rewrites anything older to 4.5).
LAYER_FORMAT = "4.5"

#: Navigator release this layer targets. MITRE's parser recognises only 5.x
#: and silently rewrites anything else to 5.0.0, so declaring "4.9.0" — the
#: floor named in the spec prose — would be quietly changed under us.
NAVIGATOR_VERSION = "5.3.2"

DOMAIN = attack_index.DOMAIN

#: White (low confidence) to red (high confidence). Deliberately *not* the
#: format default of red-to-green: on a threat layer "green" reads as "safe",
#: which is the opposite of what a detected technique means.
GRADIENT = {
    "colors": ["#ffffff", "#ffd166", "#e63946"],
    "minValue": 0,
    "maxValue": 100,
}

_LAYOUT = {
    "layout": "side",
    "showID": True,
    "showName": True,
    "showAggregateScores": True,
    "countUnscored": False,
    "aggregateFunction": "max",
    # "annotated" expands exactly the parents whose subtechniques carry
    # annotations, so a subtechnique score is visible without opening the
    # whole matrix.
    "expandedSubtechniques": "annotated",
}

_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_HEX_RE = re.compile(r"^#[0-9a-fA-F]{6}$")

_VALID_DOMAINS = ("enterprise-attack", "mobile-attack", "ics-attack")

#: Comment length ceiling. The layer is a view, not the evidence store — the
#: full evidence stays in the platform and the comment carries the gist.
_COMMENT_MAX = 900


def _is_hex(value: object) -> bool:
    return isinstance(value, str) and bool(_HEX_RE.match(value))


def _as_list(value: object) -> list:
    """Coerce a stored field to a list.

    The ``attack_observations`` table stores ``evidence`` as JSON *text*
    (``'["registry persistence paths in strings"]'``) and ``source`` as either
    a bare token or a comma-joined one (``'behavior, ioc'``). Iterating either
    directly walks its characters or produces a single fused label — the layer
    comment read ``Detected by: behavior, behavior, ioc, ioc`` before this
    existed.
    """
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [v for v in value if v not in (None, "")]
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        if text[0] in "[{":
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = None
            if isinstance(parsed, list):
                return [v for v in parsed if v not in (None, "")]
            if isinstance(parsed, str):
                text = parsed
        return [part.strip() for part in text.split(",") if part.strip()]
    return [value]


def _score(confidence: object) -> int | None:
    """Confidence (0..1) as a gradient score (0..100)."""
    if not isinstance(confidence, (int, float)) or isinstance(confidence, bool):
        return None
    clamped = min(max(float(confidence), 0.0), 1.0)
    return int(round(clamped * 100))


def _parser_check(layer: dict) -> tuple[bool, str | None]:
    """Load the layer with MITRE's parser and report whether it survived.

    Returns ``(loaded, reason)``. The parser never raises, so the verdict is
    ``to_dict() is None``; its captured stdout supplies the reason.
    """
    try:
        from mitreattack.navlayers import Layer
    except Exception as exc:  # noqa: BLE001 - optional dependency
        return True, f"parser unavailable: {type(exc).__name__}"

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        try:
            obj = Layer(init_data=copy.deepcopy(layer), strict=True)
            loaded = obj.to_dict() is not None
        except Exception as exc:  # noqa: BLE001 - defensive; parser swallows these
            loaded = False
            reason = f"{type(exc).__name__}: {exc}"
            return False, reason
    if loaded:
        return True, None
    lines = [ln.strip() for ln in buf.getvalue().splitlines() if ln.strip()]
    # Drop the "Full Traceback" wall; keep the first real diagnosis.
    useful = [ln for ln in lines if "Full Traceback" not in ln and not ln.startswith("File ")]
    return False, (useful[0] if useful else "layer rejected by parser")


def validate_layer(layer: dict, *, require_techniques: bool = False) -> dict:
    """Semantically validate a layer. Returns a report, never raises.

    ``ok`` is True only when nothing of severity ``error`` was found. The
    parser's own verdict is included as one of the checks.
    """
    problems: list[dict] = []

    def err(code: str, detail: str) -> None:
        problems.append({"code": code, "severity": "error", "detail": detail})

    def warn(code: str, detail: str) -> None:
        problems.append({"code": code, "severity": "warning", "detail": detail})

    # --- MITRE's parser: type and structure -------------------------------
    loaded, reason = _parser_check(layer)
    if not loaded:
        err("parser-rejected", reason or "layer rejected by the Navigator parser")

    # --- required scalars -------------------------------------------------
    name = layer.get("name")
    if not isinstance(name, str) or not name.strip():
        err("name-missing", "layer 'name' must be a non-empty string")
    domain = layer.get("domain")
    if domain not in _VALID_DOMAINS:
        err("domain-invalid", f"domain {domain!r} is not one of {list(_VALID_DOMAINS)}")

    versions = layer.get("versions") or {}
    if not isinstance(versions, dict):
        err("versions-invalid", "versions must be an object")
        versions = {}
    if versions.get("layer") != LAYER_FORMAT:
        err("layer-version", f"versions.layer must be {LAYER_FORMAT!r}, got {versions.get('layer')!r}")
    nav = versions.get("navigator")
    if not isinstance(nav, str) or not nav.startswith("5."):
        err("navigator-version",
            f"versions.navigator must be a 5.x release, got {nav!r} "
            "(MITRE's parser silently rewrites anything else to 5.0.0)")
    if attack_index.is_available() and versions.get("attack") != attack_index.ATTACK_VERSION:
        err("attack-version",
            f"versions.attack must be {attack_index.ATTACK_VERSION!r} (the release the "
            f"technique IDs are validated against), got {versions.get('attack')!r}")

    # --- gradient ---------------------------------------------------------
    gradient = layer.get("gradient")
    lo = hi = None
    if not isinstance(gradient, dict):
        err("gradient-missing", "gradient must be present so scores can be coloured")
    else:
        colors = gradient.get("colors")
        if not isinstance(colors, list) or len(colors) < 2:
            err("gradient-colors", "gradient.colors must list at least two colours")
        else:
            bad = [c for c in colors if not _is_hex(c)]
            if bad:
                err("gradient-color-format", f"gradient colours must be #rrggbb, got {bad}")
        lo, hi = gradient.get("minValue"), gradient.get("maxValue")
        if not isinstance(lo, (int, float)) or isinstance(lo, bool):
            err("gradient-min", "gradient.minValue must be a number")
            lo = None
        if not isinstance(hi, (int, float)) or isinstance(hi, bool):
            err("gradient-max", "gradient.maxValue must be a number")
            hi = None
        if lo is not None and hi is not None and not hi > lo:
            err("gradient-range", f"gradient.maxValue ({hi}) must be greater than minValue ({lo})")

    # --- techniques -------------------------------------------------------
    techniques = layer.get("techniques")
    if not isinstance(techniques, list):
        err("techniques-invalid", "techniques must be an array")
        techniques = []
    elif not techniques:
        msg = "layer carries no techniques"
        if require_techniques:
            err("techniques-empty", msg)
        else:
            warn("techniques-empty", msg)

    seen: dict[tuple, int] = {}
    for idx, entry in enumerate(techniques):
        if not isinstance(entry, dict):
            err("technique-not-object", f"techniques[{idx}] is not an object")
            continue
        tid = entry.get("techniqueID")
        where = f"techniques[{idx}] ({tid!r})"

        if not isinstance(tid, str) or not _TECHNIQUE_RE.match(tid):
            err("technique-id-format",
                f"{where}: techniqueID must look like T1234 or T1234.001")
            continue

        known = attack_index.is_known(tid)
        if not known and attack_index.is_available():
            err("technique-unknown",
                f"{where}: no such technique in ATT&CK {attack_index.ATTACK_VERSION}")
        if known and not attack_index.is_usable(tid):
            warn("technique-revoked",
                 f"{where}: technique is revoked or deprecated in ATT&CK "
                 f"{attack_index.ATTACK_VERSION}")

        tactic = entry.get("tactic")
        if tactic is not None:
            if not isinstance(tactic, str):
                err("tactic-type", f"{where}: tactic must be a string")
            else:
                # Strict on *output* even though the builder is lenient on
                # input: our own rows store display names ("Command and
                # Control"), but the layer format wants the shortname, and the
                # Navigator resolves nothing else. Accepting a normalisable
                # value here would have reported a layer as valid that renders
                # the technique under no tactic row at all.
                short = attack_index.tactic_shortname(tactic)
                if short is None:
                    err("tactic-unknown",
                        f"{where}: {tactic!r} is not a tactic in ATT&CK "
                        f"{attack_index.ATTACK_VERSION}")
                elif short != tactic:
                    err("tactic-not-a-shortname",
                        f"{where}: {tactic!r} must be written as the shortname "
                        f"{short!r} — the layer format accepts nothing else")
                elif known and short not in (attack_index.technique(tid) or {}).get("tactics", []):
                    err("tactic-mismatch",
                        f"{where}: {tactic!r} is not a tactic of {tid} "
                        f"({(attack_index.technique(tid) or {}).get('tactics')})")

        key = (tid, tactic)
        if key in seen:
            err("technique-duplicate",
                f"{where}: duplicate of techniques[{seen[key]}] — the same "
                "(techniqueID, tactic) pair appears twice")
        else:
            seen[key] = idx

        score = entry.get("score")
        if score is not None:
            if not isinstance(score, (int, float)) or isinstance(score, bool):
                err("score-type", f"{where}: score must be a number")
            elif lo is not None and hi is not None and not (lo <= score <= hi):
                err("score-range",
                    f"{where}: score {score} is outside the gradient range {lo}..{hi}")

        color = entry.get("color")
        if color is not None and not _is_hex(color):
            err("color-format", f"{where}: color must be #rrggbb, got {color!r}")

        if entry.get("showSubtechniques") and not any(
            other.get("techniqueID", "").startswith(tid + ".")
            for other in techniques
            if isinstance(other, dict)
        ):
            warn("show-subtechniques-unused",
                 f"{where}: showSubtechniques is set but no subtechnique of {tid} is present")

    errors = [p for p in problems if p["severity"] == "error"]
    parser_missing = bool(reason and reason.startswith("parser unavailable"))
    return {
        "ok": not errors,
        "problems": problems,
        "errors": errors,
        "warnings": [p for p in problems if p["severity"] == "warning"],
        # None when the optional parser is not installed — the semantic checks
        # above still ran, but the type/structure layer did not, and callers
        # that care should say so rather than report a bare "validated".
        "parser": None if parser_missing else "mitreattack.navlayers",
        "parser_reason": reason,
        "techniques": len(techniques),
    }


def build_layer(
    observations: list[dict],
    *,
    name: str,
    description: str | None = None,
    domain: str = DOMAIN,
    metadata: list[dict] | None = None,
    sort_by_score: bool = True,
) -> tuple[dict, dict]:
    """Build a Navigator layer from ATT&CK observations.

    ``observations`` are dicts with ``technique_id``, ``tactic``, ``confidence``
    and optionally ``technique_name``, ``sources`` and ``evidence``.

    Returns ``(layer, report)``. The layer is validated before it is returned;
    ``report["validation"]`` carries the verdict and the route refuses to serve
    a layer that failed.
    """
    report: dict = {
        "input": len(observations),
        "entries": 0,
        "unknown_techniques": [],
        "revoked_deprecated": [],
        "tactic_corrected": [],
        "tactic_defaulted": [],
        "malformed": [],
        "merged": 0,
        "parents_added": [],
        "score_range": None,
    }

    grouped: dict[tuple[str, str | None], dict] = {}

    for obs in observations or []:
        tid = str(obs.get("technique_id") or "").strip().upper()
        if not _TECHNIQUE_RE.match(tid):
            report["malformed"].append({"technique_id": obs.get("technique_id")})
            continue
        if not attack_index.is_known(tid):
            report["unknown_techniques"].append(tid)
            continue
        if not attack_index.is_usable(tid):
            report["revoked_deprecated"].append(tid)
            continue

        stored = obs.get("tactic")
        short, reason = attack_index.tactic_for(tid, stored)
        if reason == "corrected":
            report["tactic_corrected"].append(
                {"technique_id": tid, "stored": stored, "used": short,
                 "attack_tactics": (attack_index.technique(tid) or {}).get("tactics")})
        elif reason == "defaulted":
            report["tactic_defaulted"].append({"technique_id": tid, "used": short})

        key = (tid, short)
        slot = grouped.get(key)
        score = _score(obs.get("confidence"))
        sources = _as_list(obs.get("sources")) or _as_list(obs.get("source"))
        evidence = _as_list(obs.get("evidence"))
        if slot is None:
            grouped[key] = {
                "techniqueID": tid,
                "sources": set(sources),
                "evidence": evidence[:4],
                "score": score,
            }
            if short:
                grouped[key]["tactic"] = short
        else:
            report["merged"] += 1
            slot["sources"].update(sources)
            for e in evidence:
                if e not in slot["evidence"] and len(slot["evidence"]) < 4:
                    slot["evidence"].append(e)
            if score is not None and (slot["score"] is None or score > slot["score"]):
                slot["score"] = score

    techniques: list[dict] = []
    for (tid, _short), slot in grouped.items():
        parts = []
        if slot["sources"]:
            parts.append("Detected by: " + ", ".join(sorted(slot["sources"])))
        if slot["evidence"]:
            parts.append("Evidence: " + "; ".join(slot["evidence"]))
        entry: dict = {"techniqueID": tid}
        if "tactic" in slot:
            entry["tactic"] = slot["tactic"]
        if slot["score"] is not None:
            entry["score"] = slot["score"]
        if parts:
            entry["comment"] = (" | ".join(parts))[:_COMMENT_MAX]
        techniques.append(entry)

    # A subtechnique entry is only rendered by the Navigator when its parent is
    # in the layer and expanded, so a scored subtechnique whose parent was
    # never observed would otherwise be invisible. Add those parents unscored
    # (no `score`, so they take no gradient colour) and report them.
    present = {e["techniqueID"] for e in techniques}
    parents_needed: dict[str, list[str]] = {}
    for entry in techniques:
        tid = entry["techniqueID"]
        if "." not in tid:
            continue
        parent = tid.split(".")[0]
        parents_needed.setdefault(parent, []).append(tid)
    for parent in sorted(parents_needed):
        if parent in present:
            for entry in techniques:
                if entry["techniqueID"] == parent:
                    entry["showSubtechniques"] = True
            continue
        if not attack_index.is_known(parent):
            continue
        techniques.append({"techniqueID": parent, "showSubtechniques": True})
        report["parents_added"].append(parent)

    if sort_by_score:
        techniques.sort(key=lambda e: (-(e.get("score") or -1), e["techniqueID"]))

    scores = [e["score"] for e in techniques if e.get("score") is not None]
    report["entries"] = len([e for e in techniques if e.get("score") is not None])
    report["score_range"] = [min(scores), max(scores)] if scores else None

    for key in ("unknown_techniques", "revoked_deprecated", "parents_added"):
        report[key] = sorted(set(report[key]))

    layer: dict = {
        "name": name,
        "versions": {
            "attack": attack_index.ATTACK_VERSION,
            "navigator": NAVIGATOR_VERSION,
            "layer": LAYER_FORMAT,
        },
        "domain": domain,
        "description": description or "",
        "sorting": 3,          # descending by score
        "hideDisabled": False,
        "layout": dict(_LAYOUT),
        "gradient": copy.deepcopy(GRADIENT),
        "techniques": techniques,
    }

    meta = [
        {"name": "Generated by", "value": "SMAHG XDR-DFIR"},
        {"name": "ATT&CK version", "value": attack_index.ATTACK_VERSION},
        {"name": "Score", "value": "confidence x 100, max across observations"},
    ]
    meta.extend(metadata or [])
    if report["tactic_corrected"]:
        meta.append({
            "name": "Tactic corrections",
            "value": f"{len(report['tactic_corrected'])} technique(s) re-filed onto a "
                     "tactic they actually have",
        })
    layer["metadata"] = meta

    report["validation"] = validate_layer(layer, require_techniques=False)
    return layer, report
