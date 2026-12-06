"""Security news aggregation.

Fetches real articles from public security RSS feeds (TheHackerNews,
BleepingComputer, Malwarebytes, SANS ISC, Krebs), classifies each story into
platform categories (Malware / Digital Forensics / Threat Intelligence /
Vulnerability / Breach / Research / General), and upserts by GUID so the News
page stays current without duplicating stories.

Fully optional: a failed fetch degrades to the previously stored feed.
"""
from __future__ import annotations

import logging
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import feedparser
import httpx
from sqlalchemy.orm import Session

from ..config import settings
from ..models import NewsItem

logger = logging.getLogger("smahg.news")

_user_agent = "SMAHG-XDR-DFIR/0.2 (+research)"

# --- Live refresh state (shared with /health and /news/status) -------------
_last_refresh: datetime | None = None
_last_refresh_stats: dict = {}


_CATEGORY_KEYWORDS: list[tuple[str, list[str]]] = [
    ("Malware", ["malware", "trojan", "botnet", "ransomware", "stealer", "worm",
                 "keylogger", "dropper", "malicious", "banking trojan", "spyware",
                 "backdoor", "wipers", "loader", "infostealer"]),
    ("Digital Forensics", ["forensic", "dfir", "incident response", "memory analysis",
                           "artifact", "evidence", "disk imaging", "timeline",
                           "carving", "chain of custody"]),
    ("Threat Intelligence", ["threat actor", "apt", "campaign", "intelligence",
                             "indicators", "ioc", "group", "c2", "infrastructure",
                             "phishing"]),
    ("Vulnerability", ["cve", "vulnerability", "exploit", "zero-day", "patch",
                       "advisory", "flaw", "remote code execution", "rce"]),
    ("Breach", ["breach", "data leak", "leaked", "exposed", "hacked", "attack on",
                "stolen data", "compromised"]),
    ("Research", ["research", "analysis", "report", "researchers", "laboratory",
                  "study", "paper", "discovered"]),
]

_FAMILY_RE = re.compile(
    r"\b(agenttesla|lockbit|conti|blackcat|clop|emotet|qakbot|trickbot|dridex|"
    r"formbook|lokibot|redline|stealc|raccoon|njrat|nanocore|remcos|cobalt strike|"
    r"beacon|amadey|icedid|bazar|ryuk|revil|blackbasta|rhysida|play ransomware|"
    r"medusa|azeroth|vidar|danabot|zerobot)\b",
    re.IGNORECASE,
)

_SEVERITY_KEYWORDS = {
    "critical": "Critical",
    "severe": "High",
    "widespread": "High",
    "active exploitation": "High",
    "urgent": "High",
}


def _feeds() -> list[tuple[str, str]]:
    """Return (name, url) pairs from the configured feed list."""
    out = []
    for url in (u.strip() for u in settings.news_feeds.split(",") if u.strip()):
        name = _feed_name(url)
        out.append((name, url))
    return out


def _feed_name(url: str) -> str:
    domain = re.sub(r"^https?://(www\.)?", "", url).split("/")[0]
    return domain


def _classify(title: str, summary: str) -> tuple[str, list[str]]:
    haystack = f"{title} {summary}".lower()
    for category, keywords in _CATEGORY_KEYWORDS:
        if any(k in haystack for k in keywords):
            tags = []
            families = _FAMILY_RE.findall(haystack)
            if families:
                tags = sorted({f.lower().replace(" ", "-") for f in families})
            return category, tags
    return "General", []


def _severity(title: str, summary: str) -> str:
    haystack = f"{title} {summary}".lower()
    for kw, level in _SEVERITY_KEYWORDS.items():
        if kw in haystack:
            return level
    return "Info"


def _published(entry) -> datetime | None:
    for attr in ("published_parsed", "updated_parsed"):
        ts = getattr(entry, attr, None)
        if not ts:
            continue
        try:
            return datetime(*ts[:6]).replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            continue
    return None


def _guid(entry, source: str) -> str:
    g = entry.get("id") or entry.get("guid") or entry.get("link") or entry.get("title") or ""
    if g.startswith("http"):
        return g
    return f"{source}::{g}"


def _image_url(entry) -> str:
    """Best-effort hero image from RSS enclosures / media extensions."""
    for key in ("media_content", "media_thumbnail"):
        items = entry.get(key) or []
        for it in items:
            url = (it or {}).get("url") if isinstance(it, dict) else getattr(it, "url", None)
            if url:
                return str(url)
    for enc in entry.get("enclosures") or []:
        url = enc.get("href") if isinstance(enc, dict) else getattr(enc, "href", "")
        typ = enc.get("type") if isinstance(enc, dict) else getattr(enc, "type", "")
        if url and ("image" in str(typ) or "/" not in str(url).split("?")[0].split(".")[-1] or str(url).lower().split("?")[0].endswith((".jpg", ".jpeg", ".png", ".webp", ".gif"))):
            return str(url)
    return ""


def _fetch(url: str, timeout: float = 15.0) -> str | None:
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(url, headers={"User-Agent": _user_agent})
            resp.raise_for_status()
            return resp.text
    except Exception as exc:
        logger.warning("news feed %s unreachable: %s", url, exc)
        return None


def refresh(db: Session, max_per_feed: int | None = None) -> dict:
    """Fetch all feeds and upsert articles. Returns per-feed stats.

    Feeds are fetched concurrently: several of the configured sources are
    unreachable from a typical network and each miss costs the whole 15 s
    timeout, so fetching them one after another made the News Desk's Refresh
    button wait ~33 s for a result that arrives in about as long as the slowest
    single feed. The upsert below stays sequential on purpose — one SQLAlchemy
    session is not a concurrency primitive.
    """
    max_per_feed = max_per_feed or settings.news_max_per_feed
    stats: dict = {"sources": {}, "added": 0, "updated": 0, "failed": 0}
    feeds = _feeds()
    with ThreadPoolExecutor(max_workers=max(1, min(8, len(feeds))), thread_name_prefix="news-feed") as pool:
        fetched = list(pool.map(lambda pair: (pair[0], pair[1], _fetch(pair[1])), feeds))

    for name, url, content in fetched:
        try:
            if content is None:
                stats["failed"] += 1
                stats["sources"][name] = {"status": "unreachable", "items": 0}
                continue
            parsed = feedparser.parse(content)
            entries = parsed.entries[:max_per_feed]
            added = updated = 0
            for entry in entries:
                title = (entry.get("title") or "").strip()
                link = entry.get("link") or ""
                if not title or not link:
                    continue
                g = _guid(entry, name)
                summary = (entry.get("summary") or entry.get("description") or "")[:1200]
                category, tags = _classify(title, summary)
                existing = db.query(NewsItem).filter(NewsItem.guid == g).first()
                if existing is None:
                    db.add(
                        NewsItem(
                            guid=g,
                            title=title[:500],
                            url=link,
                            image_url=_image_url(entry),
                            source=name,
                            source_url=url,
                            summary=summary,
                            category=category,
                            tags=tags,
                            severity=_severity(title, summary),
                            author=(entry.get("author") or "")[:120],
                            published_at=_published(entry),
                        )
                    )
                    added += 1
                else:
                    # Backfill hero images on older stories, keep the rest fresh.
                    if not existing.image_url:
                        existing.image_url = _image_url(entry)
                    if existing.title != title[:500] or existing.url != link:
                        existing.title = title[:500]
                        existing.url = link
                        existing.summary = summary
                        existing.category = category
                        existing.published_at = _published(entry)
                        updated += 1
            db.commit()
            stats["added"] += added
            stats["updated"] += updated
            stats["sources"][name] = {"status": "ok", "items": len(entries)}
        except Exception as exc:  # pragma: no cover - defensive
            logger.exception("news refresh failed for %s", name)
            stats["failed"] += 1
            stats["sources"][name] = {"status": f"error: {exc}", "items": 0}

    global _last_refresh, _last_refresh_stats
    _last_refresh = datetime.now(timezone.utc)
    _last_refresh_stats = stats
    return stats


def get_status() -> dict:
    """Return live status for the News page and /health endpoint."""
    return {
        "last_refresh": _last_refresh.isoformat() if _last_refresh else None,
        "stats": _last_refresh_stats,
        "feeds": [name for name, _ in _feeds()],
    }


def list_items(db: Session, limit: int = 50, category: str | None = None) -> list[NewsItem]:
    q = db.query(NewsItem)
    if category:
        q = q.filter(NewsItem.category == category)
    return (
        q.order_by(NewsItem.published_at.desc().nullslast(), NewsItem.created_at.desc())
        .limit(min(limit, 200))
        .all()
    )


def category_counts(db: Session) -> dict[str, int]:
    from sqlalchemy import func

    rows = (
        db.query(NewsItem.category, func.count(NewsItem.id))
        .group_by(NewsItem.category)
        .all()
    )
    return {c: n for c, n in rows}


def item_to_dict(item: NewsItem) -> dict:
    return {
        "id": item.id,
        "title": item.title,
        "url": item.url,
        "image_url": getattr(item, "image_url", "") or "",
        "source": item.source,
        "source_url": item.source_url,
        "summary": item.summary,
        "category": item.category,
        "tags": item.tags or [],
        "severity": getattr(item, "severity", "Info"),
        "author": item.author,
        "published_at": item.published_at.isoformat() if item.published_at else None,
        "created_at": item.created_at.isoformat() if item.created_at else None,
    }