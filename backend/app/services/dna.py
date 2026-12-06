"""Malware DNA — feature vectors and multi-method similarity.

DNA = static features + string/network features + behavior features + metadata.
Similarity is not a single magic number: it reports per-dimension similarity
(static, behavior, network) and an overall score, so analysts can see WHY two
samples look alike. Behavior similarity activates once sandbox telemetry
(v0.3) produces behavioral events.
"""
from __future__ import annotations

import math


def build_dna(static: dict | None, strings: dict | None, behavior_events: list[dict] | None = None) -> dict:
    dna: dict = {"features": {}, "meta": {}}
    if static:
        sections = static.get("sections") or []
        dna["features"] = {
            "imphash": static.get("imphash"),
            "architecture": static.get("architecture"),
            "section_names": [s.get("name") for s in sections],
            "section_entropies": [s.get("entropy") for s in sections if s.get("entropy") is not None],
            "file_entropy": static.get("entropy"),
            "has_overlay": bool((static.get("overlay") or {}).get("present")),
            "packed": bool((static.get("packer") or {}).get("possible")),
            "imports": sorted(
                f"{i.get('dll')}!{f}"
                for i in (static.get("imports") or [])
                for f in (i.get("functions") or [])[:100]
            ),
            "suspicious_imports": static.get("suspicious_imports") or [],
            "resource_types": [str(r.get("type_name")) for r in (static.get("resources") or [])],
        }
    if strings:
        counts = strings.get("counts") or {}
        dna["features"].update(
            {
                "urls": strings.get("urls") or [],
                "ips": strings.get("ips") or [],
                "domains": strings.get("domains") or [],
                "emails": strings.get("emails") or [],
                "registry_paths": strings.get("registry") or [],
                "string_counts": counts,
            }
        )
    if behavior_events:
        type_counts: dict[str, int] = {}
        processes: set[str] = set()
        endpoints: set[str] = set()
        for ev in behavior_events:
            et = ev.get("event_type", "other")
            type_counts[et] = type_counts.get(et, 0) + 1
            if ev.get("process"):
                processes.add(ev["process"])
            if ev.get("event_type") in ("network_connect", "network_send") and ev.get("target"):
                endpoints.add(ev["target"])
        dna["features"]["behavior"] = {
            "event_counts": type_counts,
            "processes": sorted(processes),
            "network_endpoints": sorted(endpoints),
            "event_total": len(behavior_events),
        }
    return dna


def _jaccard(a: set, b: set) -> float:
    if not a and not b:
        return 0.0
    union = a | b
    if not union:
        return 0.0
    return len(a & b) / len(union)


def _cosine(a: dict, b: dict) -> float:
    keys = set(a) | set(b)
    if not keys:
        return 0.0
    dot = sum(a.get(k, 0) * b.get(k, 0) for k in keys)
    na = math.sqrt(sum(v * v for v in a.values()))
    nb = math.sqrt(sum(v * v for v in b.values()))
    if na == 0 or nb == 0:
        return 0.0
    return dot / (na * nb)


def _entropy_sim(a: float | None, b: float | None) -> float:
    if a is None or b is None:
        return 0.0
    return max(0.0, 1.0 - abs(a - b) / 8.0)


def _clamp_pct(value: float | None) -> float | None:
    """Bound a similarity percentage to the 0..100 the API contract promises."""
    if value is None:
        return None
    return round(max(0.0, min(100.0, value)), 1)


def similarity(dna_a: dict, dna_b: dict) -> dict:
    fa = dna_a.get("features") or {}
    fb = dna_b.get("features") or {}

    # Static similarity
    static_parts = []
    if fa.get("imphash") and fb.get("imphash"):
        static_parts.append((1.0 if fa["imphash"] == fb["imphash"] else 0.0, 0.25))
    imports_a = set(fa.get("imports") or [])
    imports_b = set(fb.get("imports") or [])
    if imports_a or imports_b:
        static_parts.append((_jaccard(imports_a, imports_b), 0.35))
    ent_a, ent_b = fa.get("file_entropy"), fb.get("file_entropy")
    if ent_a is not None and ent_b is not None:
        static_parts.append((_entropy_sim(ent_a, ent_b), 0.15))
    sec_a = set(fa.get("section_names") or [])
    sec_b = set(fb.get("section_names") or [])
    if sec_a or sec_b:
        static_parts.append((_jaccard(sec_a, sec_b), 0.15))
    if fa.get("architecture") and fb.get("architecture"):
        static_parts.append((1.0 if fa["architecture"] == fb["architecture"] else 0.0, 0.10))
    static_score = round(
        sum(w * s for s, w in static_parts) / sum(w for _, w in static_parts) * 100, 1
    ) if static_parts else 0.0

    # Network similarity
    net_parts = []
    for key in ("urls", "ips", "domains"):
        a = set(fa.get(key) or [])
        b = set(fb.get(key) or [])
        if a or b:
            net_parts.append(_jaccard(a, b))
    network_score = round((sum(net_parts) / len(net_parts) * 100), 1) if net_parts else 0.0

    # Behavior similarity — activated by sandbox telemetry (v0.3)
    behavior_score = None
    beh_a = fa.get("behavior") or {}
    beh_b = fb.get("behavior") or {}
    if beh_a and beh_b:
        proc_sim = _jaccard(set(beh_a.get("processes") or []), set(beh_b.get("processes") or []))
        net_sim = _jaccard(set(beh_a.get("network_endpoints") or []), set(beh_b.get("network_endpoints") or []))
        type_sim = _cosine(beh_a.get("event_counts") or {}, beh_b.get("event_counts") or {})
        behavior_score = round(((proc_sim * 0.4) + (net_sim * 0.3) + (type_sim * 0.3)) * 100, 1)

    parts = []
    if static_parts:
        parts.append((static_score, 0.5))
    if net_parts:
        parts.append((network_score, 0.25))
    if behavior_score is not None:
        parts.append((behavior_score, 0.25))
    overall = round(sum(w * s for s, w in parts) / sum(w for _, w in parts), 1) if parts else 0.0

    # The similarity contract is a percentage on 0..100. Every component is built
    # from ratios in [0, 1], so all of these are bounded by construction — but
    # clamp anyway so a future scoring tweak (or a malformed feature vector)
    # can never hand the UI a value above 100 that it would then render as 4870%.
    return {
        "overall": _clamp_pct(overall),
        "static": _clamp_pct(static_score),
        "behavior": None if behavior_score is None else _clamp_pct(behavior_score),
        "network": _clamp_pct(network_score),
        "notes": (
            []
            if behavior_score is not None
            else ["behavior similarity unavailable until sandbox telemetry is collected"]
        ),
    }


def closest(dna: dict, others: list[tuple[object, dict]], limit: int = 8) -> list[dict]:
    scored = []
    for obj, other_dna in others:
        if not other_dna:
            continue
        sim = similarity(dna, other_dna)
        if sim["overall"] < 5:
            continue
        scored.append((sim["overall"], obj, sim))
    scored.sort(key=lambda x: -x[0])
    out = []
    for _, obj, sim in scored[:limit]:
        out.append({"sample": obj, "similarity": sim})
    return out