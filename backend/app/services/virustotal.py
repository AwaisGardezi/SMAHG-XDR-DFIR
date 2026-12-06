"""VirusTotal connector — file hash lookup and enrichment.

Uses VirusTotal API v3 (https://docs.virustotal.com/reference/overview).
Requires a VirusTotal API key (free tier: 4 requests/minute).
Returns normalized IntelRecord schema compatible with MalwareBazaar.
"""
from __future__ import annotations

import json
import logging
import re
import time
from datetime import datetime, timezone

import httpx
from sqlalchemy.orm import Session

from ..config import settings
from ..models import IntelRecord, IOC

logger = logging.getLogger("smahg.intel.virustotal")

VT_BASE_URL = "https://www.virustotal.com/api/v3"

# VirusTotal detection category mappings
_VT_CATEGORIES = {
    "Trojan": "Trojan",
    "Worm": "Worm",
    "Virus": "Virus",
    "Ransomware": "Ransomware",
    "Spyware": "Spyware",
    "Adware": "Adware",
    "Backdoor": "Backdoor",
    "Downloader": "Dropper",
    "Dropper": "Dropper",
    "Exploit": "Exploit",
    "Keylogger": "Keylogger",
    "Rootkit": "Rootkit",
    "Botnet": "Botnet",
    "Phishing": "Phishing",
    "Riskware": "Riskware",
}


def api_key_configured(api_key: str | None = None) -> bool:
    return bool(api_key or settings.virustotal_api_key)


def _headers(api_key: str | None = None) -> dict:
    key = api_key or settings.virustotal_api_key
    return {"x-apikey": key, "Accept": "application/json"}


def _get(path: str, timeout: float | None = None, api_key: str | None = None) -> dict | None:
    """Make an authenticated GET request to VT API v3."""
    key = api_key or settings.virustotal_api_key
    if not key:
        return None
    url = f"{VT_BASE_URL}/{path}"
    try:
        with httpx.Client(timeout=timeout or settings.virustotal_timeout) as client:
            resp = client.get(url, headers=_headers(api_key))
            if resp.status_code == 200:
                return resp.json()
            if resp.status_code == 404:
                return None
            if resp.status_code == 429:
                logger.warning("VirusTotal rate limit hit — retry after 60s")
                return None
            logger.warning("VirusTotal API %s returned %d", path, resp.status_code)
            return None
    except Exception as exc:
        logger.warning("VirusTotal request failed: %s", exc)
        return None


def _engine_total(analysis_stats: dict) -> int:
    """Total engines that cast a verdict.

    VT's ``last_analysis_stats`` has NO ``total`` key — it reports the categories
    (``malicious``/``suspicious``/``undetected``/``harmless``/...) separately.
    Reading ``total`` collapsed to a fallback of 1, so the detection ratio came
    back ``66/0`` and the score clamped to 100 for any file with one detection.
    """
    total = analysis_stats.get("total")
    if total:
        return int(total)
    return sum(
        v for k, v in analysis_stats.items()
        if isinstance(v, int) and k not in ("total",)
    )


def _normalize_verdict(analysis_stats: dict) -> tuple[str, float]:
    """Map VT analysis stats to verdict + score (0-100)."""
    malicious = analysis_stats.get("malicious", 0)
    suspicious = analysis_stats.get("suspicious", 0)
    total = _engine_total(analysis_stats) or 1

    if malicious > 0:
        # Score proportional to detection ratio
        raw = ((malicious + suspicious * 0.5) / total) * 100
        score = min(100, max(1, round(raw)))
        if malicious >= 10:
            verdict = "malicious"
        elif malicious >= 3:
            verdict = "suspicious"
        else:
            verdict = "suspicious"
    elif suspicious > 0:
        score = min(50, max(1, round((suspicious / total) * 100)))
        verdict = "suspicious"
    else:
        score = 0
        verdict = "clean"
    return verdict, score


def _extract_tags(analysis_results: dict) -> list[str]:
    """Extract meaningful tags from VT engine names."""
    tags = []
    known_families = {
        "emotet", "trickbot", "qbot", "icedid", "cobaltstrike",
        "mimikatz", "metasploit", "powershell", "amsi", "cobalt",
        "mirai", "wannacry", "ryuk", "conti", "lockbit", "revil",
        "darkside", "avaddon", "maze", "ryuk", "dridex", "fehut",
    }
    for engine_name in analysis_results:
        name_lower = engine_name.lower()
        for family in known_families:
            if family in name_lower:
                tags.append(family)
    return list(set(tags))


def lookup(db: Session, sha256: str, force: bool = False, api_key: str | None = None) -> dict:
    """Look up a file hash on VirusTotal and return a normalized intel record.

    Returns a dict with keys: provider, object_type, object_id, verdict, score,
    categories, relationships, first_seen, last_seen, raw_reference, data.
    """
    cache_key = f"vt:{sha256}"
    if not force:
        existing = (
            db.query(IntelRecord)
            .filter(IntelRecord.provider == "virustotal", IntelRecord.object_id == sha256)
            .order_by(IntelRecord.retrieved_at.desc())
            .first()
        )
        if existing:
            return {
                "provider": existing.provider,
                "object_type": existing.object_type,
                "object_id": existing.object_id,
                "verdict": existing.verdict,
                "score": existing.score,
                "categories": existing.categories or [],
                "relationships": existing.relationships or {},
                "first_seen": existing.first_seen,
                "last_seen": existing.last_seen,
                "raw_reference": existing.raw_reference,
                "data": existing.data or {},
            }

    data = _get(f"files/{sha256}", api_key=api_key)
    if not data:
        return {
            "provider": "virustotal",
            "object_type": "hash",
            "object_id": sha256,
            "verdict": "unknown",
            "score": None,
            "categories": [],
            "relationships": {},
            "first_seen": "",
            "last_seen": "",
            "raw_reference": "",
            "data": {},
        }

    attrs = data.get("data", {}).get("attributes", {})
    analysis_stats = attrs.get("last_analysis_stats", {})
    analysis_results = attrs.get("last_analysis_results", {})

    verdict, score = _normalize_verdict(analysis_stats)
    tags = _extract_tags(analysis_results)
    categories = [_VT_CATEGORIES.get(t, t) for t in tags] if tags else ["Unknown"]

    # Build relationships
    relationships = {}
    if tags:
        relationships["signature"] = tags[0]
    relationships["detection_ratio"] = f"{analysis_stats.get('malicious', 0)}/{_engine_total(analysis_stats)}"
    relationships["engine_count"] = _engine_total(analysis_stats)

    # Extract IOCs from network results
    iocs = []
    for engine, result in analysis_results.items():
        category = result.get("category", "")
        result_str = result.get("result", "")
        if category in ("malicious", "suspicious") and result_str:
            iocs.append({"engine": engine, "result": result_str, "category": category})

    first_seen = attrs.get("first_submission_date", "")
    last_seen = attrs.get("last_analysis_date", "")

    # Store in database
    record = IntelRecord(
        provider="virustotal",
        object_type="hash",
        object_id=sha256,
        verdict=verdict,
        score=score,
        categories=categories,
        relationships=relationships,
        first_seen=str(first_seen) if first_seen else "",
        last_seen=str(last_seen) if last_seen else "",
        raw_reference=f"https://www.virustotal.com/gui/file/{sha256}",
        data={
            "tags": tags,
            "analysis_stats": analysis_stats,
            "file_type": attrs.get("type_description", ""),
            "file_size": attrs.get("size", 0),
            "names": attrs.get("names", [])[:5],
            "iocs": iocs[:20],
            "reputation": attrs.get("reputation", 0),
            "crowd_src_id": attrs.get("crowd_src_id", ""),
        },
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return {
        "provider": "virustotal",
        "object_type": "hash",
        "object_id": sha256,
        "verdict": verdict,
        "score": score,
        "categories": categories,
        "relationships": relationships,
        "first_seen": str(first_seen) if first_seen else "",
        "last_seen": str(last_seen) if last_seen else "",
        "raw_reference": f"https://www.virustotal.com/gui/file/{sha256}",
        "data": {
            "tags": tags,
            "analysis_stats": analysis_stats,
            "file_type": attrs.get("type_description", ""),
            "file_size": attrs.get("size", 0),
            "names": attrs.get("names", [])[:5],
            "iocs": iocs[:20],
        },
    }


def lookup_url(url: str) -> dict:
    """Look up a URL on VirusTotal."""
    data = _get(f"urls/{url}")
    if not data:
        return {"provider": "virustotal", "status": "not_found", "url": url}
    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    verdict, score = _normalize_verdict(stats)
    return {
        "provider": "virustotal",
        "url": url,
        "verdict": verdict,
        "score": score,
        "detection_ratio": f"{stats.get('malicious', 0)}/{stats.get('total', 0)}",
        "categories": attrs.get("categories", {}),
        "title": attrs.get("title", ""),
        "last_analysis_date": attrs.get("last_analysis_date", ""),
    }
