"""URLhaus connector — recent malicious URL feed from abuse.ch.

URLhaus is a project from abuse.ch that shares malicious URLs used for
malware distribution and C2 communication. This module fetches the recent
URL export (CSV) and normalizes entries into the platform's intel schema.

CSV format (fields):
  firstseen, url, url_status, threat, tags, reporter

Graceful degradation: network failures are logged and returned as empty
results — the platform never hard-fails on URLhaus unavailability.

Calls are routed through a circuit breaker (`services.resilience`): a feed that
is down must not cost a worker thread a minute per request, and the last good
pull keeps being served (marked `stale`) instead of blanking the console.
"""
from __future__ import annotations

import csv
import io
import logging
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any

import httpx

from ..config import settings
from .resilience import ProviderUnavailable, StaleCache, breaker

logger = logging.getLogger("smahg.intel.urlhaus")

# Regex patterns for IOC extraction from URL entries
_DOMAIN_RE = re.compile(r"https?://([^/:]+)")
_PATH_RE = re.compile(r"https?://[^/]+(/.*)")

# Threat category normalization (URLhaus tags -> standard categories)
_THREAT_MAP = {
    "malware_download": "Malware Download",
    "malware_distribution": "Malware Distribution",
    "c2": "Command & Control",
    "botnet": "Botnet",
    "ransomware": "Ransomware",
    "stealer": "Information Stealer",
    "phishing": "Phishing",
    "exe": "Executable Delivery",
    "jar": "Java Archive Delivery",
    "doc": "Document Delivery",
    "xls": "Spreadsheet Delivery",
    "apk": "Android Package Delivery",
    "elf": "ELF Binary Delivery",
    "windows": "Windows Malware",
    "linux": "Linux Malware",
    "macos": "macOS Malware",
    "android": "Android Malware",
}


def _normalize_threat(tags: str) -> list[str]:
    """Convert URLhaus tags to standardized threat categories."""
    if not tags:
        return ["Unknown Threat"]
    raw = [t.strip().lower() for t in tags.split(",") if t.strip()]
    matched = []
    for tag in raw:
        for key, label in _THREAT_MAP.items():
            if key in tag and label not in matched:
                matched.append(label)
    return matched or ["Unknown Threat"]


def _extract_domain(url: str) -> str:
    m = _DOMAIN_RE.search(url)
    return m.group(1) if m else ""


# --- API client ---------------------------------------------------------------
def fetch_recent_csv(timeout: float = 20.0, api_key: str | None = None) -> str:
    """Fetch the recent URL export CSV from URLhaus.

    Requires the user's abuse.ch API key (same key as MalwareBazaar).
    Returns the raw CSV text.

    The timeout is a *total* budget, and the connect budget is deliberately much
    shorter: a DNS or TCP failure should surface in seconds, not after the whole
    read window. The previous 60 s default meant one unreachable provider could
    hold an HTTP worker for a minute on every page flip.
    """
    key = api_key or settings.malwarebazaar_api_key
    if not key:
        raise RuntimeError(
            "No abuse.ch API key configured. Add your key in Settings."
        )
    url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
    limits = httpx.Timeout(connect=4.0, read=max(4.0, timeout), write=4.0, pool=4.0)
    with httpx.Client(timeout=limits) as client:
        resp = client.get(url)
        resp.raise_for_status()
        return resp.text


_URLHAUS_HEADER = (
    "id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter"
)


def parse_csv(csv_text: str) -> list[dict]:
    """Parse the URLhaus CSV export into a list of raw dicts.

    The abuse.ch export begins with a block of ``#`` comment lines and the
    *real* column header is itself a comment line (``# id,dateadded,url,...``).
    Naive ``csv.DictReader`` therefore treats the first ``####`` line as the
    header and every row comes back empty. We strip comment lines, promote the
    column-header comment to the header row, and only then run the reader.
    """
    header: str | None = None
    body: list[str] = []
    for line in csv_text.splitlines():
        stripped = line.lstrip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            candidate = stripped.lstrip("#").strip()
            if candidate and "url" in candidate and "dateadded" in candidate:
                header = candidate
            continue
        body.append(stripped)

    if header is None:  # defensive fallback for a plain (header-first) CSV
        header = _URLHAUS_HEADER
    fieldnames = [f.strip() for f in header.split(",")]

    entries: list[dict] = []
    for row in csv.DictReader(body, fieldnames=fieldnames):
        entries.append({
            "id": (row.get("id") or "").strip(),
            "firstseen": (row.get("dateadded") or row.get("firstseen") or "").strip(),
            "url": (row.get("url") or "").strip(),
            "url_status": (row.get("url_status") or "").strip(),
            "last_online": (row.get("last_online") or "").strip(),
            "threat": (row.get("threat") or "").strip(),
            "tags": (row.get("tags") or "").strip(),
            "urlhaus_link": (row.get("urlhaus_link") or "").strip(),
            "reporter": (row.get("reporter") or "").strip(),
        })
    return entries


def normalize_entry(entry: dict) -> dict:
    """Normalize a single URLhaus entry into the platform intel schema."""
    url = entry["url"]
    tags = entry["tags"]
    threat_categories = _normalize_threat(tags)
    domain = _extract_domain(url)

    # Basic risk scoring based on threat type and tags
    score = 0.0
    risk_factors = []
    threat_lower = entry["threat"].lower() if entry["threat"] else ""
    if "malware" in threat_lower:
        score += 15
        risk_factors.append("malware_distribution")
    if "c2" in threat_lower or "botnet" in threat_lower:
        score += 20
        risk_factors.append("c2")
    if "phishing" in threat_lower:
        score += 10
        risk_factors.append("phishing")
    if "exe" in tags.lower() or "jar" in tags.lower():
        score += 8
        risk_factors.append("executable_delivery")

    return {
        "url": url,
        "domain": domain,
        "url_status": entry["url_status"],
        "threat": entry["threat"],
        "tags": [t.strip() for t in tags.split(",") if t.strip()] if tags else [],
        "threat_categories": threat_categories,
        "firstseen": entry["firstseen"],
        "reporter": entry["reporter"],
        "score": round(min(score, 100.0), 1),
        "verdict": "malicious" if entry["url_status"] == "online" else "offline",
        "risk_factors": risk_factors,
    }


# --- feed health ---------------------------------------------------------------
# Keyed by key fingerprint, not a single global slot: a stale/global key's
# failure must not be reported against a different user's valid key.
_feed_health: dict = {}


def _key_fingerprint(api_key: str | None) -> str:
    key = api_key or settings.malwarebazaar_api_key
    return key[:8] if key else ""


def _check_feed_health(force: bool = False, api_key: str | None = None) -> dict:
    """Probe the URLhaus feed with *the caller's* key; cache per key for 15 min."""
    now = time.time()
    fp = _key_fingerprint(api_key)
    cached = _feed_health.get(fp)
    if not force and cached and cached["status"] != "unknown" and now - cached["checked_at"] < 900:
        return cached

    entry = {"status": "unknown", "checked_at": now, "detail": ""}
    try:
        csv_text = fetch_recent_csv(timeout=20, api_key=api_key)
        entries = parse_csv(csv_text)
        entry.update(status="ok", checked_at=now, detail=f"{len(entries)} entries")
    except Exception as exc:
        entry.update(status="error", checked_at=now, detail=str(exc)[:300])
    _feed_health[fp] = entry
    return entry


def recent(limit: int = 200, api_key: str | None = None) -> dict:
    """Fetch and normalize recent URLhaus entries.

    Returns a dict with:
      - source: "urlhaus"
      - status: "ok" | "error" | "no_key"
      - entries: list of normalized URL entries
      - raw_count: total entries in the CSV
    """
    health = _check_feed_health(api_key=api_key)
    if health["status"] != "ok":
        return {
            "source": "urlhaus",
            "status": "error",
            "error": health.get("detail", "URLhaus feed unreachable"),
            "entries": [],
            "raw_count": 0,
        }

    try:
        csv_text = fetch_recent_csv(timeout=20, api_key=api_key)
        entries = parse_csv(csv_text)
        normalized = [normalize_entry(e) for e in entries[:limit]]
        return {
            "source": "urlhaus",
            "status": "ok",
            "entries": normalized,
            "raw_count": len(entries),
        }
    except Exception as exc:
        logger.warning("URLhaus recent fetch failed: %s", exc)
        return {
            "source": "urlhaus",
            "status": "error",
            "error": str(exc)[:200],
            "entries": [],
            "raw_count": 0,
        }


# --- paginated feed (page through the full normalized corpus) -------------------
_normalized_cache: dict = {"entries": [], "at": 0.0}
_NORMALIZED_TTL = 600  # seconds — page flips reuse the same CSV pull

# One pull backs every page. Kept separately from `_normalized_cache` so a failed
# refresh can fall back to the last good corpus and say so.
_pull_cache = StaleCache(ttl_s=_NORMALIZED_TTL, max_stale_s=6 * 3600)
_urlhaus_breaker = breaker("urlhaus", failure_threshold=3, cooldown_s=90)


def _all_normalized(force: bool = False, api_key: str | None = None) -> tuple[list[dict], bool, str]:
    """Return every normalized URLhaus entry.

    Returns ``(entries, stale, reason)``. ``stale`` is true when the provider
    could not be reached and the previous pull is being served instead — the
    caller passes that through to the UI so the analyst is never looking at old
    data that claims to be current.
    """
    if not force and _pull_cache.fresh():
        return _pull_cache.get(), False, ""

    try:
        csv_text = _urlhaus_breaker.call(
            lambda: fetch_recent_csv(timeout=20, api_key=api_key),
            what="recent.csv",
        )
        entries = parse_csv(csv_text)
        normalized = [normalize_entry(e) for e in entries]
        _pull_cache.set(normalized)
        _normalized_cache.update(entries=normalized, at=time.time())
        return normalized, False, ""
    except ProviderUnavailable as exc:
        reason = str(exc)
    except Exception as exc:  # noqa: BLE001 - provider failure is a state
        reason = f"{type(exc).__name__}: {exc}"[:200]

    logger.warning("URLhaus pull failed, serving stale if available: %s", reason)
    if _pull_cache.usable_stale():
        return _pull_cache.get(), True, reason
    raise RuntimeError(reason or "URLhaus feed unavailable")


_warm_thread: threading.Thread | None = None
_warm_lock = threading.Lock()


def _warm_in_background(api_key: str | None) -> None:
    """Fill the pull cache off the request path.

    A cold cache used to mean the analyst's *first* page load paid the entire
    provider round trip — up to 20 s of an HTTP worker waiting on abuse.ch, on a
    screen that then rendered exactly the same way it would have three seconds
    later. The pull is idempotent, so doing it on a daemon thread and answering
    `warming` immediately is strictly better: the UI shows a progress state and
    polls, and the work happens once no matter how many tabs are open.
    """
    global _warm_thread
    with _warm_lock:
        if _warm_thread is not None and _warm_thread.is_alive():
            return
        def _run() -> None:
            try:
                _all_normalized(force=True, api_key=api_key)
            except Exception as exc:  # noqa: BLE001 - reported on the next poll
                logger.warning("URLhaus background warm failed: %s", exc)

        _warm_thread = threading.Thread(target=_run, name="urlhaus-warm", daemon=True)
        _warm_thread.start()


def recent_paged(
    page: int = 1,
    page_size: int = 100,
    status_filter: str | None = None,
    force: bool = False,
    api_key: str | None = None,
) -> dict:
    """Server-side pagination over the full URLhaus corpus.

    One CSV pull (cached) backs every page, so the analyst can walk thousands
    of URLs without re-downloading 2+ MB per page flip. A cold cache answers
    `warming` and fetches in the background rather than blocking the request.
    """
    if not force and not _pull_cache.fresh() and not _pull_cache.usable_stale():
        warm_alive = _warm_thread is not None and _warm_thread.is_alive()
        # Only report progress while a pull is genuinely in flight. A warm thread
        # that already died without filling the cache means the provider refused
        # us, and telling the analyst "loading…" forever is the kind of
        # dishonesty this module exists to avoid.
        if warm_alive or _urlhaus_breaker.allow():
            _warm_in_background(api_key)
            return {
                "source": "urlhaus",
                "status": "warming",
                "error": "",
                "samples": [],
                "count": 0,
                "page": page,
                "page_size": page_size,
                "total": 0,
                "total_pages": 0,
                "raw_count": 0,
                "stale": False,
                "retry_after_s": 3,
                "circuit": _urlhaus_breaker.snapshot().as_dict(),
            }

    try:
        entries, stale, reason = _all_normalized(force=force, api_key=api_key)
    except Exception as exc:  # noqa: BLE001
        logger.warning("URLhaus paged fetch failed: %s", exc)
        return {
            "source": "urlhaus",
            "status": "error",
            "error": str(exc)[:200],
            "samples": [],
            "count": 0,
            "page": page,
            "page_size": page_size,
            "total": 0,
            "total_pages": 0,
            "raw_count": 0,
            "stale": False,
            "circuit": _urlhaus_breaker.snapshot().as_dict(),
        }

    if status_filter and status_filter != "all":
        entries = [e for e in entries if e.get("url_status") == status_filter]

    total = len(entries)
    online_count = sum(1 for e in entries if e.get("url_status") == "online")
    offline_count = total - online_count
    page_size = min(max(10, page_size), 500)
    total_pages = max(1, (total + page_size - 1) // page_size)
    page = max(1, min(page, total_pages))
    chunk = entries[(page - 1) * page_size : page * page_size]

    return {
        "source": "urlhaus",
        "status": "ok",
        "samples": chunk,
        "count": len(chunk),
        "page": page,
        "page_size": page_size,
        "total": total,
        "total_pages": total_pages,
        "raw_count": total,
        "online_count": online_count,
        "offline_count": offline_count,
        # `stale` is set when the provider could not be reached and the previous
        # pull is being served; the UI badges it rather than pretending freshness.
        "stale": stale,
        "stale_reason": reason,
        "cache_age_s": _pull_cache.age_s(),
    }


def lookup_url(url: str, api_key: str | None = None) -> dict:
    """Look up a specific URL on URLhaus.

    Uses the v1 ``/url/`` endpoint with the caller's ``Auth-Key``: the previous
    v2 ``/host/`` call 404'd (that path does not exist) *and* sent no key, so
    every lookup failed regardless of the URL. v1 accepts either a full URL or a
    host, and reports a miss as ``query_status: no_results``.
    """
    key = api_key or settings.malwarebazaar_api_key
    if not key:
        return {"status": "no_key", "error": "No abuse.ch API key configured."}
    api_url = "https://urlhaus-api.abuse.ch/v1/url/"
    try:
        with httpx.Client(timeout=20) as client:
            resp = client.post(api_url, data={"url": url}, headers={"Auth-Key": key})
            resp.raise_for_status()
            data = resp.json()
            if data.get("query_status") in ("no_results", "illegal_url"):
                return {"status": "not_found", "url": url, "data": None}
            return {"status": "ok", "url": url, "data": data}
    except Exception as exc:
        logger.warning("URLhaus lookup failed for %s: %s", url, exc)
        return {"status": "error", "error": str(exc)[:200]}
