"""Nexus: a unified, provenance-aware graph over the platform's evidence.

Other views answer ``what does this analysis say?``. Nexus answers
``what connects these findings?``: a sample is linked to the analyses of it,
each analysis to the indicators, detections, ATT&CK techniques, YARA matches
and sandbox runs it produced, and every one of those back to the case that
contains the sample.

Two rules make the view trustworthy:

* Every node is a persisted row. Every edge is a stored relationship; nothing
  is inferred to make the graph look busier than the corpus.
* Low-signal telemetry is marked as such. An unscored indicator from a PCAP is
  still a real observation, but it is drawn as a weak edge so an analyst never
  mistakes volume for confidence.

The graph is deliberately bounded. A single PCAP can contribute thousands of
unscored indicators, which makes a force graph unreadable. Each analysis
contributes at most ``iocs_per_analysis`` indicators, chosen by score and then
by indicator class; the response reports exactly what was omitted and the full
rows remain available through the sample record.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import (
    Analysis,
    AttackObservation,
    BehaviorEvent,
    Detection,
    IOC,
    SandboxRun,
    Sample,
    YARAMatch,
)
from ..security import get_current_user

router = APIRouter(prefix="/nexus", tags=["nexus"])

#: Indicator classes that describe reachable infrastructure or host artefacts.
#: Encoded blobs and arbitrary extracted strings are intentionally excluded:
#: they inflate the graph without adding an investigative pivot.
IOC_TYPES = frozenset(
    {"ip", "domain", "url", "network_endpoint", "registry_path", "file_path"}
)
IOC_TYPE_ORDER = {
    "network_endpoint": 0,
    "domain": 1,
    "url": 2,
    "ip": 3,
    "registry_path": 4,
    "file_path": 5,
}

TYPE_ORDER = {
    "case": 0,
    "sample": 1,
    "analysis": 2,
    "detection": 3,
    "technique": 4,
    "yara": 5,
    "sandbox": 6,
    "ioc": 7,
}


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _number(value: Any) -> float | None:
    try:
        return round(float(value), 2)
    except (TypeError, ValueError):
        return None


def _ioc_sort_key(ioc: IOC) -> tuple[float, int, int]:
    """Highest score first, then network evidence, then stable insertion order."""
    score = ioc.score if ioc.score is not None else -1.0
    return (-float(score), IOC_TYPE_ORDER.get(ioc.type, 99), ioc.id)


def _node(
    node_id: str,
    node_type: str,
    label: str,
    sublabel: str = "",
    *,
    risk: float | None = None,
    risk_level: str = "",
    href: str = "",
    meta: dict[str, Any] | None = None,
) -> dict:
    node: dict[str, Any] = {
        "id": node_id,
        "type": node_type,
        "label": label,
        "sublabel": sublabel,
        "meta": meta or {},
    }
    if risk is not None:
        node["risk"] = risk
    if risk_level:
        node["risk_level"] = risk_level
    if href:
        node["href"] = href
    return node


class _Graph:
    """Small accumulator so IDs, deduplication and stats stay consistent."""

    def __init__(self) -> None:
        self.nodes: dict[str, dict] = {}
        self.edges: list[dict] = []
        self._edge_keys: set[tuple[str, str, str]] = set()

    def add_node(self, node: dict) -> dict:
        existing = self.nodes.get(node["id"])
        if existing is None:
            self.nodes[node["id"]] = node
            return node
        return existing

    def add_edge(
        self,
        source: str,
        target: str,
        relation: str,
        provenance: str,
        *,
        weak: bool = False,
        weight: int = 1,
    ) -> None:
        key = (source, target, relation)
        if key in self._edge_keys:
            return
        self._edge_keys.add(key)
        self.edges.append(
            {
                "id": "|".join(key),
                "source": source,
                "target": target,
                "relation": relation,
                "provenance": provenance,
                "weak": weak,
                "weight": weight,
            }
        )

    def finish(self) -> None:
        degree: Counter[str] = Counter()
        for edge in self.edges:
            degree[edge["source"]] += 1
            degree[edge["target"]] += 1
        for node_id, node in self.nodes.items():
            node["degree"] = degree[node_id]


@router.get("/graph")
def nexus_graph(
    max_analyses: int = Query(40, ge=1, le=200),
    iocs_per_analysis: int = Query(12, ge=0, le=50),
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
) -> dict:
    """Return the persisted evidence graph, bounded for legibility.

    The endpoint is read-only. It does not call external services, execute
    samples, or write anything; a page refresh cannot change the corpus.
    """
    analyses = (
        db.query(Analysis)
        .filter(Analysis.status == "COMPLETED")
        .order_by(func.coalesce(Analysis.completed_at, Analysis.created_at).desc())
        .limit(max_analyses)
        .all()
    )

    if not analyses:
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "source": "persisted SMAHG evidence rows",
            "policy": (
                "Every node and edge is read from a persisted row. There is no "
                "synthetic demo graph."
            ),
            "nodes": [],
            "edges": [],
            "stats": {
                "nodes": 0,
                "edges": 0,
                "samples": 0,
                "analyses": 0,
                "detections": 0,
                "techniques": 0,
                "indicators": 0,
                "yara_rules": 0,
                "sandbox_runs": 0,
                "cases": 0,
                "shared_indicators": 0,
                "behaviour_events": 0,
                "indicators_total": 0,
            },
            "insights": [],
            "default_focus": None,
            "truncated": [],
        }

    analysis_by_row = {analysis.id: analysis for analysis in analyses}
    analysis_row_ids = list(analysis_by_row)
    sample_row_ids = sorted({analysis.sample_id for analysis in analyses})
    samples = db.query(Sample).filter(Sample.id.in_(sample_row_ids)).all()
    sample_by_row = {sample.id: sample for sample in samples}

    graph = _Graph()
    analysis_counts: Counter[int] = Counter(a.sample_id for a in analyses)
    behaviour_counts = dict(
        db.query(BehaviorEvent.analysis_id, func.count(BehaviorEvent.id))
        .filter(BehaviorEvent.analysis_id.in_(analysis_row_ids))
        .group_by(BehaviorEvent.analysis_id)
        .all()
    )

    # ── Cases → samples ────────────────────────────────────────────────
    for sample in samples:
        for case in sample.cases:
            case_node = graph.add_node(
                _node(
                    f"case:{case.case_number}",
                    "case",
                    case.case_number,
                    case.title,
                    risk_level=case.severity,
                    href=f"/cases/{case.case_number}",
                    meta={
                        "case_number": case.case_number,
                        "title": case.title,
                        "status": case.status,
                        "severity": case.severity,
                        "assigned_to": case.assigned_to or "Unassigned",
                        "created_at": _iso(case.created_at),
                    },
                )
            )
            case_node["meta"]["sample_count"] = case_node["meta"].get(
                "sample_count", 0
            ) + 1
            graph.add_edge(
                case_node["id"],
                f"sample:{sample.sample_id}",
                "case evidence",
                f"Linked through case {case.case_number}",
            )

    # ── Samples → analyses ─────────────────────────────────────────────
    for sample in samples:
        graph.add_node(
            _node(
                f"sample:{sample.sample_id}",
                "sample",
                sample.filename,
                sample.sample_id,
                risk=_number(sample.risk_score),
                risk_level=sample.risk_level,
                href=f"/samples/{sample.sample_id}",
                meta={
                    "sample_id": sample.sample_id,
                    "filename": sample.filename,
                    "sha256": sample.sha256,
                    "size": sample.size,
                    "mime_type": sample.mime_type,
                    "verdict": sample.verdict,
                    "risk_score": _number(sample.risk_score),
                    "risk_level": sample.risk_level,
                    "analysis_count": analysis_counts.get(sample.id, 0),
                    "created_at": _iso(sample.created_at),
                },
            )
        )

    for analysis in analyses:
        sample = sample_by_row.get(analysis.sample_id)
        breakdown = analysis.risk_breakdown if isinstance(analysis.risk_breakdown, dict) else {}
        score = _number(breakdown.get("score"))
        if score is None and sample is not None:
            score = _number(sample.risk_score)
        level = str(
            breakdown.get("level")
            or (sample.risk_level if sample else "")
            or "PENDING"
        )
        verdict = str(
            breakdown.get("verdict")
            or (sample.verdict if sample else "")
            or "PENDING"
        )
        graph.add_node(
            _node(
                f"analysis:{analysis.analysis_id}",
                "analysis",
                analysis.analysis_id,
                f"{verdict} · {level}",
                risk=score,
                risk_level=level,
                href=f"/samples/{sample.sample_id}" if sample else "",
                meta={
                    "analysis_id": analysis.analysis_id,
                    "sample_ref": sample.sample_id if sample else "",
                    "status": analysis.status,
                    "verdict": verdict,
                    "risk_score": score,
                    "risk_level": level,
                    "behaviour_events": int(behaviour_counts.get(analysis.id, 0)),
                    "completed_at": _iso(analysis.completed_at),
                    "created_at": _iso(analysis.created_at),
                },
            )
        )
        if sample is not None:
            graph.add_edge(
                f"sample:{sample.sample_id}",
                f"analysis:{analysis.analysis_id}",
                "analysed as",
                f"{analysis.analysis_id} · {analysis.status}",
            )

    # ── Detections and their ATT&CK mapping ────────────────────────────
    detections = (
        db.query(Detection)
        .filter(Detection.analysis_id.in_(analysis_row_ids))
        .all()
    )
    detection_counts: Counter[str] = Counter()
    for detection in detections:
        analysis = analysis_by_row.get(detection.analysis_id)
        if analysis is None:
            continue
        detection_counts[analysis.analysis_id] += 1
        detection_node = graph.add_node(
            _node(
                f"detection:{detection.detection_id}",
                "detection",
                detection.name or detection.detection_id,
                detection.detection_id,
                risk_level=detection.severity,
                meta={
                    "detection_id": detection.detection_id,
                    "name": detection.name,
                    "description": detection.description,
                    "severity": detection.severity,
                    "confidence": _number(detection.confidence),
                    "technique_id": detection.technique_id,
                    "technique_name": detection.technique_name,
                    "tactic": detection.tactic,
                    "count": detection.count,
                    "analysis_id": analysis.analysis_id,
                    "evidence": list(detection.evidence or [])[:3],
                    "created_at": _iso(detection.created_at),
                },
            )
        )
        detection_node["meta"]["match_count"] = (
            detection_node["meta"].get("match_count", 0) + 1
        )
        graph.add_edge(
            f"analysis:{analysis.analysis_id}",
            detection_node["id"],
            "triggered detection",
            f"{detection.severity} · {int((detection.confidence or 0) * 100)}% confidence · "
            f"{detection.count} occurrence(s)",
        )
        if detection.technique_id:
            technique_node = graph.add_node(
                _node(
                    f"technique:{detection.technique_id}",
                    "technique",
                    detection.technique_id,
                    detection.technique_name or detection.tactic,
                    meta={
                        "technique_id": detection.technique_id,
                        "name": detection.technique_name,
                        "tactic": detection.tactic,
                        "analysis_count": 0,
                        "detection_count": 0,
                    },
                )
            )
            technique_node["meta"].setdefault("analysis_ids", set()).add(
                analysis.analysis_id
            )
            technique_node["meta"]["detection_count"] = (
                technique_node["meta"].get("detection_count", 0) + 1
            )
            graph.add_edge(
                detection_node["id"],
                technique_node["id"],
                "maps to",
                f"{detection.detection_id} · {detection.tactic or 'ATT&CK'}",
            )

    # ── Technically observed ATT&CK techniques ─────────────────────────
    observations = (
        db.query(AttackObservation)
        .filter(AttackObservation.analysis_id.in_(analysis_row_ids))
        .all()
    )
    for observation in observations:
        analysis = analysis_by_row.get(observation.analysis_id)
        if analysis is None or not observation.technique_id:
            continue
        technique_node = graph.add_node(
            _node(
                f"technique:{observation.technique_id}",
                "technique",
                observation.technique_id,
                observation.technique_name or observation.tactic,
                meta={
                    "technique_id": observation.technique_id,
                    "name": observation.technique_name,
                    "tactic": observation.tactic,
                    "analysis_count": 0,
                    "detection_count": 0,
                },
            )
        )
        technique_node["meta"].setdefault("analysis_ids", set()).add(
            analysis.analysis_id
        )
        graph.add_edge(
            f"analysis:{analysis.analysis_id}",
            technique_node["id"],
            "observed technique",
            f"{observation.source or 'ATT&CK mapper'} · "
            f"{int((observation.confidence or 0) * 100)}% confidence",
        )

    # ── YARA matches ───────────────────────────────────────────────────
    matches = (
        db.query(YARAMatch)
        .filter(YARAMatch.analysis_id.in_(analysis_row_ids))
        .all()
    )
    yara_analyses: dict[str, set[str]] = defaultdict(set)
    yara_matches: Counter[str] = Counter()
    for match in matches:
        analysis = analysis_by_row.get(match.analysis_id)
        if analysis is None:
            continue
        node_id = f"yara:{match.rule_name}"
        rule_node = graph.add_node(
            _node(
                node_id,
                "yara",
                match.rule_name,
                match.family or "unclassified",
                risk_level=match.severity,
                href="/yara",
                meta={
                    "rule_name": match.rule_name,
                    "family": match.family,
                    "severity": match.severity,
                    "analysis_count": 0,
                    "match_count": 0,
                },
            )
        )
        rule_node["meta"]["match_count"] = rule_node["meta"].get("match_count", 0) + 1
        yara_analyses[node_id].add(analysis.analysis_id)
        yara_matches[node_id] += 1
        graph.add_edge(
            f"analysis:{analysis.analysis_id}",
            node_id,
            "matched rule",
            f"{match.severity} · {match.family or 'unclassified'} · "
            f"{(match.description or 'No rule description stored')[:120]}",
        )

    # ── Sandbox detonations ────────────────────────────────────────────
    runs = (
        db.query(SandboxRun)
        .filter(
            or_(
                SandboxRun.analysis_id.in_(analysis_row_ids),
                SandboxRun.sample_id.in_(sample_row_ids),
            )
        )
        .all()
    )
    for run in runs:
        node = graph.add_node(
            _node(
                f"sandbox:{run.run_id}",
                "sandbox",
                run.run_id,
                run.backend or "sandbox",
                risk_level=run.status,
                href="/sandbox/live",
                meta={
                    "run_id": run.run_id,
                    "backend": run.backend,
                    "status": run.status,
                    "vm_name": run.vm_name,
                    "duration_ms": run.duration_ms,
                    "process_count": run.process_count,
                    "file_event_count": run.file_event_count,
                    "network_event_count": run.network_event_count,
                    "error": run.error or "",
                    "created_at": _iso(run.created_at),
                },
            )
        )
        if run.analysis_id in analysis_by_row:
            source = f"analysis:{analysis_by_row[run.analysis_id].analysis_id}"
        elif run.sample_id in sample_by_row:
            source = f"sample:{sample_by_row[run.sample_id].sample_id}"
        else:
            continue
        graph.add_edge(
            source,
            node["id"],
            "detonated as",
            f"{run.backend or 'sandbox'} · {run.status} · "
            f"{run.process_count} process(es), {run.network_event_count} network event(s)",
            weak=run.status != "COMPLETED",
        )

    # ── Indicators, bounded per analysis ───────────────────────────────
    truncated: list[dict] = []
    indicator_entries: dict[str, dict] = {}
    indicators_total = 0
    indicators_total_by_analysis: dict[str, int] = {}
    if iocs_per_analysis > 0:
        rows = (
            db.query(IOC)
            .filter(
                IOC.analysis_id.in_(analysis_row_ids),
                IOC.filtered.is_(False),
                IOC.type.in_(IOC_TYPES),
            )
            .all()
        )
        unique_by_analysis: dict[int, dict[tuple[str, str], IOC]] = {}
        global_analyses: Counter[tuple[str, str]] = Counter()
        global_best: dict[tuple[str, str], float] = {}
        for ioc in rows:
            key = (ioc.type, ioc.value)
            unique = unique_by_analysis.setdefault(ioc.analysis_id, {})
            current = unique.get(key)
            if current is None or _ioc_sort_key(ioc) < _ioc_sort_key(current):
                unique[key] = ioc
            if ioc.score is not None:
                global_best[key] = max(global_best.get(key, -1.0), float(ioc.score))
        for unique in unique_by_analysis.values():
            global_analyses.update(unique.keys())

        # Reserve part of each budget for indicators another analysis also
        # extracted. Those are the pivots that turn separate runs into one
        # investigation, so they must not be displaced by a noisy local tail.
        shared_slots = max(1, iocs_per_analysis // 2)

        for analysis in analyses:
            unique = unique_by_analysis.get(analysis.id, {})
            candidates = sorted(unique.values(), key=_ioc_sort_key)
            shared = sorted(
                (
                    ioc
                    for key, ioc in unique.items()
                    if global_analyses[key] > 1
                ),
                key=lambda ioc: (
                    -global_best.get((ioc.type, ioc.value), -1.0),
                    _ioc_sort_key(ioc),
                ),
            )
            selected: list[IOC] = []
            seen: set[tuple[str, str]] = set()
            for ioc in shared[:shared_slots]:
                selected.append(ioc)
                seen.add((ioc.type, ioc.value))
            for ioc in candidates:
                if len(selected) >= iocs_per_analysis:
                    break
                key = (ioc.type, ioc.value)
                if key in seen:
                    continue
                selected.append(ioc)
                seen.add(key)
            indicators_total += len(candidates)
            indicators_total_by_analysis[analysis.analysis_id] = len(candidates)
            if len(candidates) > len(selected):
                sample = sample_by_row.get(analysis.sample_id)
                truncated.append(
                    {
                        "analysis_id": analysis.analysis_id,
                        "sample_ref": sample.sample_id if sample else "",
                        "shown": len(selected),
                        "total": len(candidates),
                        "note": (
                            "The graph draws a bounded subset, prioritising "
                            "indicators shared across analyses and then by score. "
                            "Every omitted indicator remains stored and is "
                            "reachable from the sample record."
                        ),
                    }
                )
            for ioc in selected:
                node_id = f"ioc:{ioc.type}:{ioc.value}"
                entry = indicator_entries.get(node_id)
                if entry is None:
                    graph.add_node(
                        _node(
                            node_id,
                            "ioc",
                            ioc.value,
                            ioc.type,
                            meta={
                                "value": ioc.value,
                                "type": ioc.type,
                                "score": _number(ioc.score),
                                "source": ioc.source,
                                "first_seen": _iso(ioc.first_seen),
                                "analysis_count": 0,
                                "sample_count": 0,
                            },
                        )
                    )
                    entry = {
                        "analysis_ids": set(),
                        "sample_refs": set(),
                        "best_score": -1.0,
                    }
                    indicator_entries[node_id] = entry
                entry["analysis_ids"].add(analysis.analysis_id)
                if analysis.sample_id in sample_by_row:
                    entry["sample_refs"].add(
                        sample_by_row[analysis.sample_id].sample_id
                    )
                if ioc.score is not None:
                    entry["best_score"] = max(
                        entry["best_score"], float(ioc.score)
                    )
                    # A value can be scored differently by two analyses. Show the
                    # strongest persisted score rather than whichever row the
                    # database happened to return first.
                    current = graph.nodes[node_id]["meta"].get("score")
                    if current is None or float(ioc.score) > float(current):
                        graph.nodes[node_id]["meta"]["score"] = _number(ioc.score)
                graph.add_edge(
                    f"analysis:{analysis.analysis_id}",
                    node_id,
                    "extracted indicator",
                    f"{ioc.source or 'extractor'} · "
                    f"{'scored' if ioc.score is not None else 'unscored telemetry'}",
                    weak=ioc.score is None or float(ioc.score) < 0.5,
                )

    # ── Roll relationship counts onto nodes ────────────────────────────
    for node_id, entry in indicator_entries.items():
        node = graph.nodes[node_id]
        node["meta"]["analysis_count"] = len(entry["analysis_ids"])
        node["meta"]["sample_count"] = len(entry["sample_refs"])

    for node in graph.nodes.values():
        if node["type"] == "yara":
            node["meta"]["analysis_count"] = len(
                yara_analyses.get(node["id"], set())
            )
            node["meta"]["match_count"] = yara_matches.get(
                node["id"], node["meta"].get("match_count", 0)
            )
        if node["type"] == "technique":
            node["meta"]["analysis_count"] = len(
                node["meta"].pop("analysis_ids", set())
            )

    for analysis in analyses:
        node = graph.nodes.get(f"analysis:{analysis.analysis_id}")
        if node is None:
            continue
        node["meta"]["detection_count"] = detection_counts.get(
            analysis.analysis_id, 0
        )
        node["meta"]["technique_count"] = sum(
            1
            for observation in observations
            if observation.analysis_id == analysis.id
        )
        node["meta"]["indicator_count"] = sum(
            1
            for edge in graph.edges
            if edge["source"] == node["id"] and edge["relation"] == "extracted indicator"
        )
        node["meta"]["indicator_total"] = indicators_total_by_analysis.get(
            analysis.analysis_id, 0
        )

    graph.finish()

    type_counts = Counter(node["type"] for node in graph.nodes.values())
    shared_indicators = sum(
        1
        for entry in indicator_entries.values()
        if len(entry["sample_refs"]) > 1
    )
    shared_indicators_total = sum(
        1
        for entry in indicator_entries.values()
        if len(entry["analysis_ids"]) > 1
    )
    with_telemetry = sum(
        1 for analysis in analyses if behaviour_counts.get(analysis.id, 0) > 0
    )

    stats = {
        "nodes": len(graph.nodes),
        "edges": len(graph.edges),
        "samples": type_counts.get("sample", 0),
        "analyses": type_counts.get("analysis", 0),
        "detections": type_counts.get("detection", 0),
        "techniques": type_counts.get("technique", 0),
        "indicators": type_counts.get("ioc", 0),
        "yara_rules": type_counts.get("yara", 0),
        "sandbox_runs": type_counts.get("sandbox", 0),
        "cases": type_counts.get("case", 0),
        #: Indicators observed in more than one *sample* - the strongest
        #: correlation signal, because it cannot be explained by re-analysing
        #: the same binary.
        "shared_indicators": shared_indicators,
        "shared_indicators_total": shared_indicators_total,
        "behaviour_events": sum(int(v or 0) for v in behaviour_counts.values()),
        "analyses_with_telemetry": with_telemetry,
        "indicators_total": indicators_total,
    }

    # ── Honest, clickable observations about the corpus ───────────────
    insights: list[dict] = []
    shared_ioc_rows = sorted(
        (
            (node_id, entry)
            for node_id, entry in indicator_entries.items()
            if len(entry["sample_refs"]) > 1
        ),
        key=lambda item: (
            -len(item[1]["sample_refs"]),
            -len(item[1]["analysis_ids"]),
            -item[1]["best_score"],
        ),
    )
    for node_id, entry in shared_ioc_rows[:4]:
        node = graph.nodes[node_id]
        insights.append(
            {
                "kind": "shared_indicator",
                "title": node["label"],
                "detail": (
                    f"{node['type'].upper()} · extracted by "
                    f"{len(entry['analysis_ids'])} analyses across "
                    f"{len(entry['sample_refs'])} samples"
                ),
                "node_id": node_id,
            }
        )

    # A single-sample indicator can still be the strongest lead in the corpus.
    # It is labelled as a priority observation, never as "shared", because one
    # sample cannot establish a campaign relationship.
    priority_ioc_rows = sorted(
        (
            (node_id, entry)
            for node_id, entry in indicator_entries.items()
            if len(entry["sample_refs"]) == 1 and entry["best_score"] >= 0.7
        ),
        key=lambda item: -item[1]["best_score"],
    )
    for node_id, entry in priority_ioc_rows[:2]:
        node = graph.nodes[node_id]
        insights.append(
            {
                "kind": "priority_indicator",
                "title": node["label"],
                "detail": (
                    f"{node['type'].upper()} · best score "
                    f"{entry['best_score']:.2f} · seen in "
                    f"{len(entry['analysis_ids'])} analysis"
                ),
                "node_id": node_id,
            }
        )

    shared_techniques = sorted(
        (
            (node_id, node)
            for node_id, node in graph.nodes.items()
            if node["type"] == "technique" and node["meta"].get("analysis_count", 0) > 1
        ),
        key=lambda item: -item[1]["meta"].get("analysis_count", 0),
    )
    for node_id, node in shared_techniques[:3]:
        insights.append(
            {
                "kind": "shared_technique",
                "title": f"{node['label']} · {node['sublabel']}",
                "detail": (
                    f"Observed in {node['meta'].get('analysis_count', 0)} analyses · "
                    f"{node['meta'].get('tactic') or 'ATT&CK'}"
                ),
                "node_id": node_id,
            }
        )

    shared_rules = sorted(
        (
            (node_id, node)
            for node_id, node in graph.nodes.items()
            if node["type"] == "yara" and node["meta"].get("analysis_count", 0) > 1
        ),
        key=lambda item: -item[1]["meta"].get("analysis_count", 0),
    )
    for node_id, node in shared_rules[:3]:
        insights.append(
            {
                "kind": "shared_rule",
                "title": node["label"],
                "detail": (
                    f"{node['sublabel']} · matched in "
                    f"{node['meta'].get('analysis_count', 0)} analyses"
                ),
                "node_id": node_id,
            }
        )

    if not insights:
        insights.append(
            {
                "kind": "summary",
                "title": "No cross-analysis overlap stored yet",
                "detail": (
                    "The corpus contains evidence, but no indicator, technique or "
                    "rule is shared by two analyses. The graph will say so rather "
                    "than invent a relationship."
                ),
                "node_id": None,
            }
        )

    degree = Counter()
    for edge in graph.edges:
        degree[edge["source"]] += 1
        degree[edge["target"]] += 1
    analysis_nodes = [
        node for node in graph.nodes.values() if node["type"] == "analysis"
    ]
    default_focus = (
        max(analysis_nodes, key=lambda node: (degree[node["id"]], node.get("risk") or 0))["id"]
        if analysis_nodes
        else None
    )

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": "persisted SMAHG evidence rows",
        "policy": (
            "Every node and edge is read from a persisted row. An edge is a "
            "stored relationship, not an inference. Dashed edges are unscored "
            "telemetry and should be verified before acting."
        ),
        "nodes": sorted(
            graph.nodes.values(),
            key=lambda node: (TYPE_ORDER.get(node["type"], 99), node["label"].lower()),
        ),
        "edges": graph.edges,
        "stats": stats,
        "insights": insights,
        "default_focus": default_focus,
        "truncated": truncated,
    }
