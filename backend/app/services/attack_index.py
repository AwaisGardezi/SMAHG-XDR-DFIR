"""Authoritative ATT&CK reference data.

Our own :mod:`app.services.attck` table maps *signals* to technique IDs, but it
also used to carry a hand-typed copy of each technique's name and tactic. That
copy drifted, and an audit against the real ATT&CK release found it was wrong
for 8 of its 28 entries — every one of them filed under ``Defense Evasion``,
a tactic that **no longer exists**: ATT&CK 19 split it into ``Stealth`` and
``Defense Impairment``. Names were wrong too (``T1059.004`` was labelled
"JavaScript"; it is "Unix Shell").

So names and tactics are read from the ATT&CK release itself, indexed by
:mod:`infrastructure.build_attack_index`, and nothing here is hand-typed.

The index is *optional*: if the data file is missing the module degrades to
"unknown technique" rather than raising, so a partial checkout cannot take the
API down. Callers that must not guess should check :func:`is_available`.
"""
from __future__ import annotations

import json
import pathlib
from functools import lru_cache

#: Must match the ``attack`` field written into Navigator layers, and the
#: ``attack_version`` recorded in the index's provenance block.
ATTACK_VERSION = "19.2"
DOMAIN = "enterprise-attack"

_INDEX_PATH = (
    pathlib.Path(__file__).resolve().parent.parent
    / "data"
    / f"attack_{DOMAIN.split('-')[0]}_{ATTACK_VERSION}.json"
)


@lru_cache(maxsize=1)
def load() -> dict:
    """Load the index. Returns an empty structure if it is unavailable."""
    try:
        with _INDEX_PATH.open(encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"provenance": {}, "tactic_order": [], "tactics": {}, "techniques": {}}


def is_available() -> bool:
    return bool(load().get("techniques"))


def provenance() -> dict:
    return dict(load().get("provenance") or {})


def techniques() -> dict:
    return load().get("techniques") or {}


def technique(tid: str) -> dict | None:
    """The index entry for a technique ID, or ``None`` if ATT&CK has no such ID."""
    return techniques().get((tid or "").strip().upper())


def is_known(tid: str) -> bool:
    return technique(tid) is not None


def is_usable(tid: str) -> bool:
    """False for revoked/deprecated techniques — a layer should not cite them."""
    entry = technique(tid)
    if entry is None:
        return False
    return not entry.get("revoked") and not entry.get("deprecated")


def technique_name(tid: str) -> str:
    entry = technique(tid)
    return (entry or {}).get("name") or tid


def tactics() -> dict:
    """shortname -> ``{"name", "order"}``."""
    return load().get("tactics") or {}


def tactic_order() -> list[str]:
    return list(load().get("tactic_order") or [])


def tactic_display(shortname: str) -> str:
    entry = tactics().get(shortname or "")
    return (entry or {}).get("name") or shortname


def tactic_id(shortname: str) -> str | None:
    """The ATT&CK external id for a tactic (``TA0002``), or ``None``.

    ECS's ``threat.tactic.id`` wants the ATT&CK tactic id rather than the
    shortname or the display name, and a SIEM keys its dashboards on it. The id
    comes from the release's own ``external_references``; an index built before
    that field was carried simply has nothing here, which is why this returns
    ``None`` rather than inventing one from the shortname.
    """
    entry = tactics().get(tactic_shortname(shortname) or "")
    return (entry or {}).get("external_id") or None


def tactic_shortname(value: str | None) -> str | None:
    """Normalise a tactic to its shortname.

    Accepts either form, because our stored rows hold *display* names
    (``"Command and Control"``) while the layer format requires the shortname
    (``"command-and-control"``). Emitting the display name is not an error the
    parser reports — the technique simply never appears under a tactic row — so
    the translation has to happen here.
    """
    if not value:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    known = tactics()
    if raw.lower() in known:
        return raw.lower()
    normalised = raw.lower().replace("_", "-").replace(" ", "-")
    if normalised in known:
        return normalised
    for short, entry in known.items():
        if (entry.get("name") or "").lower() == raw.lower():
            return short
    return None


def tactic_for(tid: str, stored: str | None) -> tuple[str | None, str]:
    """Resolve which tactic a technique should be filed under.

    Returns ``(shortname, reason)``. ``reason`` is one of:

    ``ok``                  the stored tactic is one the technique really has
    ``corrected``           the stored tactic was unusable or wrong — replaced
                            with the technique's own primary tactic
    ``defaulted``           no stored tactic — the primary tactic was used
    ``unknown-technique``   ATT&CK has no such ID, so nothing can be resolved
    """
    entry = technique(tid)
    if entry is None:
        return None, "unknown-technique"
    own = list(entry.get("tactics") or [])
    primary = own[0] if own else None
    short = tactic_shortname(stored)
    if short is None:
        return (primary, "defaulted" if not stored else "corrected")
    if short in own:
        return short, "ok"
    # A tactic the technique genuinely does not belong to renders the
    # annotation in the wrong row, so it is worse than useless.
    return primary, "corrected"


# --------------------------------------------------------------------------- #
# Mobile ATT&CK
#
# Mobile-only techniques (T1407, T1412, T1417, ...) do not exist in the
# enterprise index, so an Android finding mapped to one would render as an
# unknown ID. The mobile index is built by
# `infrastructure/build_mobile_attack_index.py` from the same pinned release and
# resolved with the same discipline: names and tactics come from the release,
# never from a hand-typed table.
# --------------------------------------------------------------------------- #
MOBILE_DOMAIN = "mobile-attack"
MOBILE_ATTACK_VERSION = "19.2"
_MOBILE_INDEX_PATH = (
    pathlib.Path(__file__).resolve().parent.parent
    / "data"
    / f"attack_mobile_{MOBILE_ATTACK_VERSION}.json"
)


@lru_cache(maxsize=1)
def load_mobile() -> dict:
    try:
        with _MOBILE_INDEX_PATH.open(encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"provenance": {}, "tactic_order": [], "tactics": {}, "techniques": {}}


def is_mobile_available() -> bool:
    return bool(load_mobile().get("techniques"))


def mobile_technique(tid: str) -> dict | None:
    return (load_mobile().get("techniques") or {}).get((tid or "").strip().upper())


def mobile_tactics() -> dict:
    return load_mobile().get("tactics") or {}


def mobile_tactic_shortname(value: str | None) -> str | None:
    if not value:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    known = mobile_tactics()
    if raw.lower() in known:
        return raw.lower()
    normalised = raw.lower().replace("_", "-").replace(" ", "-")
    if normalised in known:
        return normalised
    for short, entry in known.items():
        if (entry.get("name") or "").lower() == raw.lower():
            return short
    return None


def resolve_technique(tid: str) -> dict | None:
    """Resolve a technique ID across both domains.

    Enterprise is consulted first because shared IDs (``T1027``) carry the same
    meaning there and every existing exporter already validates against it.
    Mobile is the fallback for mobile-only IDs. The returned entry states which
    domain answered, so a caller never has to guess.
    """
    tid = (tid or "").strip().upper()
    entry = technique(tid)
    if entry is not None:
        tactics = list(entry.get("tactics") or [])
        return {
            "id": tid,
            "name": entry.get("name") or tid,
            "tactics": tactics,
            "tactic": tactics[0] if tactics else None,
            "domain": DOMAIN,
            "revoked": bool(entry.get("revoked")),
            "deprecated": bool(entry.get("deprecated")),
        }
    entry = mobile_technique(tid)
    if entry is not None:
        tactics = list(entry.get("tactics") or [])
        return {
            "id": tid,
            "name": entry.get("name") or tid,
            "tactics": tactics,
            "tactic": tactics[0] if tactics else None,
            "domain": MOBILE_DOMAIN,
            "revoked": bool(entry.get("revoked")),
            "deprecated": bool(entry.get("deprecated")),
        }
    return None


def audit_mapping(mapping: dict) -> dict:
    """Compare a ``{tid: {"name", "tactic"}}`` table against ATT&CK.

    Used by the tests and the ``/attack/index`` diagnostics endpoint so the
    drift that produced the ``Defense Evasion`` bug is detectable rather than
    discovered by accident years later.
    """
    wrong_name: list[dict] = []
    wrong_tactic: list[dict] = []
    unknown: list[str] = []
    revoked: list[str] = []
    ok = 0
    for tid, info in sorted(mapping.items()):
        entry = technique(tid)
        if entry is None:
            unknown.append(tid)
            continue
        if entry.get("revoked") or entry.get("deprecated"):
            revoked.append(tid)
        name_matches = (info.get("name") or "") == entry.get("name")
        short = tactic_shortname(info.get("tactic"))
        tactic_matches = short is not None and short in (entry.get("tactics") or [])
        if not name_matches:
            wrong_name.append({"technique_id": tid, "ours": info.get("name"), "attack": entry.get("name")})
        if not tactic_matches:
            wrong_tactic.append({
                "technique_id": tid,
                "ours": info.get("tactic"),
                "attack_tactics": entry.get("tactics") or [],
            })
        if name_matches and tactic_matches:
            ok += 1
    return {
        "attack_version": ATTACK_VERSION,
        "total": len(mapping),
        "correct": ok,
        "wrong_name": wrong_name,
        "wrong_tactic": wrong_tactic,
        "unknown_technique": unknown,
        "revoked_or_deprecated": revoked,
    }
