"""VERITAS — evidence-bound reporting and a Merkle-attested claim ledger.

The problem this solves
-----------------------
An analysis is a pile of structured facts. The thing an exhibition audience
reads is a *narrative* — and that is where accuracy dies. A language model, a
tired analyst or a templating bug can produce a sentence that sounds exactly
like the ten true sentences around it but has nothing behind it.

VERITAS treats that as a data-integrity problem, not a prompt-engineering one:

1. Every structured observation is indexed as an **evidence item** with a
   canonical SHA-256 digest.
2. Claims are generated from those items, or audited from a caller-supplied
   narrative. A submitted sentence is only bound when it shares distinctive
   tokens with a real evidence item, or carries an explicit ``[ev:id]`` marker.
3. A claim with no binding is **struck** — reported as `unsupported` and excluded
   from the provable summary. It is never quietly left in the report.
4. Every claim becomes a Merkle leaf. The signed root binds the entire ledger,
   so changing even a struck sentence invalidates the attestation.

The platform does not claim the verdict is correct. It claims that every
sentence it lets you read is tied to a specific observation, and that you can
prove it without trusting the platform.

Design constraints
------------------
* No language model is used. Claims are derived deterministically; this is a
  provenance engine, not a generator.
* Token matching deliberately requires two shared distinctive tokens so that
  "the sample is malicious" cannot bind itself to "malicious sample indicator"
  on one word of coincidence.
* An explicit evidence marker always binds by id — useful when an analyst adds
  a judgement they can point at precisely.
* The signature is Ed25519 from ``services.ml.attestation``; the same host key
  signs manifests, verdicts and now reports. It attests integrity, not truth.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

from ..ml import attestation

ENGINE = "smahg.veritas/v1"
REPORT_SCHEMA = "smahg.veritas.report/v1"

SUPPORTED = "supported"
PARTIAL = "partial"
UNSUPPORTED = "unsupported"
CONTEXT = "context"  # caveats: honest statements about limits, not file facts

_SUPPORT_RANK = {UNSUPPORTED: 0, PARTIAL: 1, SUPPORTED: 2, CONTEXT: 3}

_SUPPORTS = {
    "identification": "identification",
    "verdict": "verdict",
    "finding": "finding",
    "capability": "capability",
    "indicator": "indicator",
    "model": "model",
    "provenance": "provenance",
    "submitted": "submitted narrative",
    "caveat": "context",
}

_STOPWORDS = frozenset(
    """the a an and or but if then of to in on for with from by is are was were be been
    being this that these those it its as at into has have had do does did not no
    can could may might should will would there here their our your their which who
    what when where why how all any some more most very also only than too""".split()
)

_MARKER = re.compile(r"\[ev:([a-zA-Z0-9_.:-]+)\]")
_SENTENCE = re.compile(r"[^.!?\n]+[.!?]?")


# ── primitives ───────────────────────────────────────────────────────────────

def _digest(value: Any) -> str:
    return hashlib.sha256(attestation.canonical_bytes(value)).hexdigest()


def _short(value: Any) -> str:
    """Short id from canonical content — stable across runs and hosts."""
    return _digest(value)[:14]


def _tokens(text: str) -> set[str]:
    return {
        word
        for word in re.findall(r"[a-z0-9_.-]{4,}", text.lower())
        if word not in _STOPWORDS and not word.isdigit()
    }


def _clip(text: Any, limit: int = 260) -> str:
    value = " ".join(str(text).split())
    return value if len(value) <= limit else value[: limit - 1] + "…"


# ── evidence index ───────────────────────────────────────────────────────────

def _index_value(index: dict[str, dict], *, eid: str, label: str, value: Any) -> None:
    """Register one bindable observation."""
    if eid in index:
        return
    index[eid] = {
        "id": eid,
        "label": label,
        "text": _clip(label),
        "sha256": _digest(value),
        "value": value,
    }


def _index_report(report: dict) -> dict[str, dict]:
    index: dict[str, dict] = {}
    sample = report.get("sample") or {}
    fmt = report.get("format") or {}
    consensus = report.get("consensus") or {}

    if sample.get("sha256"):
        _index_value(
            index,
            eid="sample.sha256",
            label=f"sample sha256 {sample['sha256']}",
            value=sample["sha256"],
        )
    if sample.get("size") is not None:
        _index_value(
            index,
            eid="sample.size",
            label=f"sample size {sample['size']} bytes",
            value=sample["size"],
        )
    if fmt.get("detected_by"):
        _index_value(
            index,
            eid="format.detected_by",
            label=f"format {fmt.get('label', 'unknown')} detected by {fmt['detected_by']}",
            value={"format": fmt.get("format"), "detected_by": fmt["detected_by"]},
        )
    if consensus:
        _index_value(
            index,
            eid="consensus.verdict",
            label=(
                f"consensus verdict {consensus.get('verdict')} "
                f"score {consensus.get('score')} agreement {consensus.get('agreement')}"
            ),
            value={
                "verdict": consensus.get("verdict"),
                "score": consensus.get("score"),
                "probability": consensus.get("probability"),
                "agreement": consensus.get("agreement"),
            },
        )
    for fid in consensus.get("floor_findings") or []:
        _index_value(
            index,
            eid=f"floor.{fid}",
            label=f"deterministic critical floor finding {fid}",
            value={"finding": fid, "floor": consensus.get("floor")},
        )
    for finding in report.get("findings") or []:
        fid = finding.get("id")
        if not fid:
            continue
        label = " ".join(
            str(part)
            for part in (finding.get("title"), finding.get("description"))
            if part
        )
        value = {
            "id": fid,
            "title": finding.get("title"),
            "severity": finding.get("severity"),
            "description": finding.get("description"),
            "evidence": finding.get("evidence") or [],
            "confidence": finding.get("confidence"),
        }
        _index_value(index, eid=f"finding.{fid}", label=label, value=value)
        for position, item in enumerate(finding.get("evidence") or []):
            _index_value(
                index,
                eid=f"finding.{fid}.evidence.{position}",
                label=str(item),
                value=item,
            )
    iocs = report.get("iocs") or {}
    for group in ("urls", "domains", "ips", "emails"):
        values = (iocs.get("counts") or {}).get(group)
        if values:
            _index_value(
                index,
                eid=f"ioc.{group}",
                label=f"{values} {group} indicators extracted",
                value=values,
            )
    for name in ("capabilities", "attack"):
        for item in report.get(name) or []:
            key = item.get("id") or item.get("name") if isinstance(item, dict) else str(item)
            if key:
                _index_value(
                    index,
                    eid=f"{name}.{key}",
                    label=f"{name}: {key}",
                    value=item,
                )
    return index


# ── claim construction ──────────────────────────────────────────────────────

def _claim(
    claims: list[dict],
    *,
    kind: str,
    text: str,
    evidence: Sequence[str],
    source: str,
    support: str,
) -> None:
    """Append one claim with a deterministic id and a stable Merkle leaf."""
    refs = sorted(dict.fromkeys(str(item) for item in evidence if item))
    cid = _short({"kind": kind, "text": text, "evidence": refs})
    claims.append(
        {
            "id": cid,
            "kind": kind,
            "kind_label": _SUPPORTS.get(kind, kind),
            "text": _clip(text),
            "support": support,
            "evidence": refs,
            "source": source,
        }
    )


def _derived_claims(report: dict) -> list[dict]:
    """Deterministic statements built from structured fields only."""
    claims: list[dict] = []
    sample = report.get("sample") or {}
    fmt = report.get("format") or {}
    consensus = report.get("consensus") or {}
    findings = report.get("findings") or []
    iocs = (report.get("iocs") or {}).get("counts") or {}

    if sample.get("sha256"):
        _claim(
            claims,
            kind="provenance",
            text=(
                f"The artefact {sample.get('filename', 'sample')} is {sample.get('size', 0)} bytes "
                f"with SHA-256 {sample['sha256']}."
            ),
            evidence=["sample.sha256", "sample.size"],
            source="sample",
            support=SUPPORTED if sample.get("size") is not None else PARTIAL,
        )
    if fmt.get("detected_by"):
        support = SUPPORTED if (fmt.get("confidence") or 0) >= 0.6 else PARTIAL
        _claim(
            claims,
            kind="identification",
            text=(
                f"The format is {fmt.get('label', 'unrecognised')} "
                f"({fmt.get('format', 'unknown')}), identified by {fmt['detected_by']}."
            ),
            evidence=["format.detected_by"],
            source="format",
            support=support,
        )
    if consensus.get("verdict"):
        _claim(
            claims,
            kind="verdict",
            text=(
                f"The six-classifier consensus is {consensus['verdict']} with score "
                f"{consensus.get('score')}/100 and agreement "
                f"{consensus.get('agreement', 0):.2f}."
            ),
            evidence=["consensus.verdict"],
            source="consensus",
            support=SUPPORTED,
        )
        if consensus.get("floor_findings"):
            _claim(
                claims,
                kind="verdict",
                text=(
                    f"Deterministic critical evidence forced a floor of "
                    f"{consensus.get('floor', 0):.2f} "
                    f"from {len(consensus['floor_findings'])} finding(s); "
                    "this component cannot be averaged away."
                ),
                evidence=[f"floor.{fid}" for fid in consensus["floor_findings"]],
                source="consensus.floor_findings",
                support=SUPPORTED,
            )
        if consensus.get("dissent"):
            _claim(
                claims,
                kind="verdict",
                text=(
                    f"The classifiers dissented: {len(consensus.get('disagreements') or [])} "
                    "disagreement(s) were recorded rather than smoothed over."
                ),
                evidence=["consensus.verdict"],
                source="consensus.disagreements",
                support=SUPPORTED,
            )
    for finding in findings:
        fid = finding.get("id")
        if not fid:
            continue
        refs = [f"finding.{fid}"]
        refs += [
            f"finding.{fid}.evidence.{i}"
            for i in range(len(finding.get("evidence") or []))
        ]
        text = f"{finding.get('severity', 'INFO')} finding — {finding.get('title', fid)}."
        if finding.get("description"):
            text += " " + _clip(finding["description"], 180)
        _claim(
            claims,
            kind="finding",
            text=text,
            evidence=refs,
            source=f"findings[{fid}]",
            support=SUPPORTED if finding.get("evidence") else PARTIAL,
        )
    for kind, label in (
        ("urls", "URL"),
        ("domains", "domain"),
        ("ips", "IP address"),
        ("emails", "email address"),
    ):
        count = iocs.get(kind) or 0
        if count:
            _claim(
                claims,
                kind="indicator",
                text=f"{count} {label} indicator(s) were extracted and filtered.",
                evidence=[f"ioc.{kind}"],
                source=f"iocs.counts.{kind}",
                support=SUPPORTED,
            )
    for caveat in consensus.get("caveats") or []:
        _claim(
            claims,
            kind="caveat",
            text=str(caveat),
            evidence=[],
            source="consensus.caveats",
            support=CONTEXT,
        )
    for warning in report.get("warnings") or []:
        _claim(
            claims,
            kind="caveat",
            text=str(warning),
            evidence=[],
            source="warnings",
            support=CONTEXT,
        )
    return claims


def _sentences(text: str) -> list[str]:
    # findall, not split: the pattern consumes its own terminator, so split
    # would return only the gaps between sentences.
    return [part.strip() for part in _SENTENCE.findall(text) if len(part.strip()) >= 12]


def _bind_sentence(sentence: str, index: dict[str, dict]) -> tuple[list[str], str]:
    """Bind a submitted sentence to evidence. Never guess on one coincidental word."""
    markers = _MARKER.findall(sentence)
    if markers:
        resolved = [eid for eid in markers if eid in index]
        if resolved:
            return sorted(set(resolved)), SUPPORTED
        return [], UNSUPPORTED

    tokens = _tokens(sentence)
    if not tokens:
        return [], UNSUPPORTED
    ranked: list[tuple[int, str]] = []
    for eid, item in index.items():
        overlap = tokens & _tokens(item["text"])
        if len(overlap) >= 2:
            ranked.append((len(overlap), eid))
    if not ranked:
        return [], UNSUPPORTED
    ranked.sort(key=lambda row: (-row[0], row[1]))
    best = ranked[0][0]
    tied = [eid for score, eid in ranked if score == best][:4]
    return tied, SUPPORTED if best >= 3 else PARTIAL


def _submitted_claims(text: str, index: dict[str, dict]) -> list[dict]:
    # A marker like [ev:finding.pe_overlay] contains dots. Protect them before
    # sentence splitting, otherwise the verdict separator cuts the id in half.
    markers = list(dict.fromkeys(_MARKER.findall(text)))
    protected = text
    for position, marker in enumerate(markers):
        protected = protected.replace(f"[ev:{marker}]", f"EVMARK{position}EVMARK")
    claims: list[dict] = []
    for sentence in _sentences(protected):
        for position, marker in enumerate(markers):
            sentence = sentence.replace(f"EVMARK{position}EVMARK", f"[ev:{marker}]")
        refs, support = _bind_sentence(sentence, index)
        _claim(
            claims,
            kind="submitted",
            text=sentence,
            evidence=refs,
            source="narrative",
            support=support,
        )
    return claims


# ── Merkle ledger ───────────────────────────────────────────────────────────

def _leaf(claim: dict, digests: dict[str, str]) -> str:
    return _digest(
        {
            "id": claim["id"],
            "text": claim["text"],
            "support": claim["support"],
            "evidence_sha256": [digests.get(ref, "") for ref in claim["evidence"]],
        }
    )


def _merkle_pair(left: str, right: str) -> str:
    return hashlib.sha256(bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


def merkle_root(leaves: Sequence[str]) -> tuple[str, list[list[str]]]:
    """Return the root and every level, including the leaf level.

    An odd level duplicates its last node rather than promoting it: this is the
    standard Bitcoin-style rule and makes the tree deterministic for any count.
    """
    if not leaves:
        empty = hashlib.sha256(b"veritas-empty-ledger").hexdigest()
        return empty, [[empty]]
    levels: list[list[str]] = [list(leaves)]
    while len(levels[-1]) > 1:
        current = levels[-1]
        if len(current) % 2:
            current = current + [current[-1]]
        levels.append([_merkle_pair(current[i], current[i + 1]) for i in range(0, len(current), 2)])
    return levels[-1][0], levels


def _path(levels: list[list[str]], position: int) -> list[dict]:
    proof: list[dict] = []
    index = position
    for level in levels[:-1]:
        sibling = index ^ 1
        if sibling >= len(level):
            sibling = index  # duplicated odd node
        proof.append(
            {
                "side": "right" if sibling > index else "left",
                "sha256": level[sibling],
            }
        )
        index //= 2
    return proof


def verify_path(leaf: str, proof: Sequence[dict], expected_root: str) -> bool:
    """Recompute a root from one leaf and its sibling path."""
    current = leaf
    for step in proof:
        sibling = step.get("sha256", "")
        if len(sibling) != 64 or step.get("side") not in ("left", "right"):
            return False
        try:
            current = (
                _merkle_pair(sibling, current)
                if step["side"] == "left"
                else _merkle_pair(current, sibling)
            )
        except ValueError:
            return False
    return current == expected_root


# ── public engine ───────────────────────────────────────────────────────────

def audit_schema() -> dict:
    return {
        "engine": ENGINE,
        "claim_kinds": [
            {"id": key, "label": value} for key, value in sorted(_SUPPORTS.items())
        ],
        "support_states": [
            {"id": SUPPORTED, "meaning": "bound to one or more indexed observations"},
            {"id": PARTIAL, "meaning": "weak binding (two shared distinctive tokens) or low format confidence"},
            {"id": UNSUPPORTED, "meaning": "no binding found — the claim is struck from the provable narrative"},
            {"id": CONTEXT, "meaning": "an honest caveat about limits, not a factual claim about the file"},
        ],
        "binding_rule": (
            "An explicit [ev:evidence.id] marker always binds when the id exists. "
            "Otherwise a sentence needs at least two shared distinctive tokens "
            "with an indexed observation; three or more gives full support."
        ),
        "merkle": "SHA-256, odd nodes duplicated, leaves sorted by claim id",
        "attestation": (
            "Ed25519 over the canonical report payload. This proves integrity and "
            "provenance, never that a supported claim is true."
        ),
    }


def build_report(report: dict, *, narrative: str = "", council: dict | None = None) -> dict:
    """Build an evidence-bound, Merkle-attested ledger for an analysis report."""
    if not isinstance(report, dict):
        raise ValueError("report must be a dict")
    index = _index_report(report)
    claims = _derived_claims(report)
    if council:
        digest = council.get("digest") or council.get("model", {}).get("digest")
        if digest:
            eid = "council.digest"
            _index_value(index, eid=eid, label=f"council digest {digest}", value=digest)
            _claim(
                claims,
                kind="model",
                text=(
                    f"The calibrated model council bundle has digest {digest}; "
                    f"combiner {council.get('combiner', 'weighted')}."
                ),
                evidence=[eid],
                source="council",
                support=SUPPORTED,
            )
    if narrative.strip():
        claims.extend(_submitted_claims(narrative, index))

    claims.sort(key=lambda row: row["id"])
    digests = {eid: item["sha256"] for eid, item in index.items()}
    leaves = [_leaf(claim, digests) for claim in claims]
    root, levels = merkle_root(leaves)
    for position, claim in enumerate(claims):
        claim["leaf_sha256"] = leaves[position]
        claim["proof"] = _path(levels, position)

    counts = {state: 0 for state in (SUPPORTED, PARTIAL, UNSUPPORTED, CONTEXT)}
    for claim in claims:
        counts[claim["support"]] = counts.get(claim["support"], 0) + 1
    factual = counts[SUPPORTED] + counts[PARTIAL] + counts[UNSUPPORTED]
    struck = [claim["id"] for claim in claims if claim["support"] == UNSUPPORTED]

    sample = report.get("sample") or {}
    payload = {
        "engine": ENGINE,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "sample_sha256": sample.get("sha256", ""),
        "analysis_report_id": report.get("report_id", ""),
        "analysis_verdict": report.get("verdict", ""),
        "claim_count": len(claims),
        "claims_sha256": _digest([{"id": c["id"], "text": c["text"]} for c in claims]),
        "merkle_root": root,
        "support_counts": counts,
    }
    envelope = attestation.sign_document(payload, schema=REPORT_SCHEMA)

    evidence_rows = [
        {
            "id": item["id"],
            "label": item["label"],
            "sha256": item["sha256"],
        }
        for _, item in sorted(index.items())
    ]

    return {
        "engine": ENGINE,
        "payload": payload,
        "attestation": envelope,
        "sample": {
            "filename": sample.get("filename", "sample"),
            "sha256": sample.get("sha256", ""),
            "size": sample.get("size", 0),
        },
        "analysis": {
            "verdict": report.get("verdict", ""),
            "score": report.get("score", 0),
            "format": (report.get("format") or {}).get("label", ""),
        },
        "coverage": {
            "claims": len(claims),
            "supported": counts[SUPPORTED],
            "partial": counts[PARTIAL],
            "unsupported": counts[UNSUPPORTED],
            "context": counts[CONTEXT],
            "factual_claims": factual,
            "provable_ratio": round(
                (counts[SUPPORTED] + counts[PARTIAL]) / factual, 4
            ) if factual else 0.0,
            "struck_ids": struck,
        },
        "merkle": {
            "algorithm": "sha256-odd-duplicate",
            "root": root,
            "leaf_count": len(leaves),
        },
        "evidence": evidence_rows,
        "claims": claims,
        "claim": (
            "VERITAS proves that each visible claim is bound to a specific "
            "observation and that the ledger was not altered. It does not claim "
            "that a supported observation is correct."
        ),
    }


def verify_report(result: dict) -> dict:
    """Recheck a VERITAS ledger: structure, Merkle root, leaves and signature."""
    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    payload = result.get("payload") if isinstance(result, dict) else None
    envelope = result.get("attestation") if isinstance(result, dict) else None
    claims = result.get("claims") if isinstance(result, dict) else None
    check("payload_present", isinstance(payload, dict), "report carries a signed payload")
    check("attestation_present", isinstance(envelope, dict), "report carries an Ed25519 envelope")
    check("claims_present", isinstance(claims, list), "report carries a claim ledger")

    if not isinstance(payload, dict) or not isinstance(claims, list):
        return {
            "engine": ENGINE,
            "valid": False,
            "checks": checks,
            "verdict": "malformed report",
        }

    signed = attestation.verify_document(payload, envelope or {})
    for row in signed.get("checks") or []:
        check(f"attestation.{row['name']}", row.get("ok"), str(row.get("detail")))

    digests = {row.get("id"): row.get("sha256") for row in result.get("evidence") or [] if isinstance(row, dict)}
    ordered = sorted(claims, key=lambda row: str(row.get("id", "")))
    leaves = [_leaf(claim, digests) for claim in ordered if isinstance(claim, dict)]
    root, levels = merkle_root(leaves)
    check(
        "claim_count",
        payload.get("claim_count") == len(leaves),
        f"declared {payload.get('claim_count')}, computed {len(leaves)}",
    )
    check(
        "claim_texts",
        payload.get("claims_sha256")
        == _digest([{"id": c.get("id"), "text": c.get("text")} for c in ordered]),
        "canonical claim text digest matches the signed payload",
    )
    declared_root = payload.get("merkle_root")
    check(
        "merkle_root",
        declared_root == root,
        f"declared {declared_root}, computed {root}",
    )
    path_ok = True
    for position, claim in enumerate(ordered):
        if not isinstance(claim, dict):
            path_ok = False
            break
        leaf = claim.get("leaf_sha256")
        proof = claim.get("proof") or []
        if leaf != leaves[position] or not verify_path(str(leaf), proof, str(declared_root)):
            path_ok = False
            break
    check("merkle_paths", path_ok, "every claim's sibling path recomputes to the signed root")

    valid = all(row["ok"] for row in checks)
    strikes = sum(1 for c in claims if c.get("support") == UNSUPPORTED)
    return {
        "engine": ENGINE,
        "valid": valid,
        "checks": checks,
        "summary": {
            "claims": len(claims),
            "struck": strikes,
            "key_id": (envelope or {}).get("key_id", ""),
            "merkle_root": root,
        },
        "verdict": (
            "ledger intact — signatures and every claim path verify"
            if valid
            else "ledger rejected — at least one integrity check failed"
        ),
    }
