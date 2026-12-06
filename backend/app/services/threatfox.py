"""ThreatFox live IOC feed integration.

ThreatFox (threatfox-api.abuse.ch) is abuse.ch's IOC exchange — tracks
malware C2 servers, malicious URLs, and compromised hosts in real time.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any

import requests
from sqlalchemy.orm import Session

from ..config import settings
from ..models import IOC

logger = logging.getLogger("smahg.threatfox")


class ThreatFoxLive:
    """ThreatFox API client with caching and rate limiting."""

    def __init__(self) -> None:
        self.base_url = "https://threatfox-api.abuse.ch/api/v1/"
        self.api_key = settings.malwarebazaar_api_key
        self._cache: dict[str, dict] = {}
        self._cache_ttl = 300
        self._last_request = 0.0
        self._min_interval = 1.5

    def _throttle(self) -> None:
        elapsed = time.monotonic() - self._last_request
        if elapsed < self._min_interval:
            time.sleep(self._min_interval - elapsed)
        self._last_request = time.monotonic()

    def _post(self, data: dict, api_key: str | None = None) -> dict | None:
        self._throttle()
        key = api_key or self.api_key
        headers = {"Auth-Key": key} if key else {}
        try:
            resp = requests.post(self.base_url, json=data, headers=headers, timeout=30)
            resp.raise_for_status()
            result = resp.json()
            if result.get("query_status") == "ok":
                return result
            logger.warning("ThreatFox query returned: %s", result.get("query_status"))
            return None
        except Exception as exc:
            logger.error("ThreatFox API error: %s", exc)
            return None

    def get_iocs(self, days: int = 1, limit: int | None = 100, api_key: str | None = None) -> list[dict]:
        """Fetch recent IOCs from the last N days (full list cached for paging)."""
        cache_key = f"iocs_{days}"
        if cache_key in self._cache:
            cached = self._cache[cache_key]
            if time.monotonic() - cached["_ts"] < self._cache_ttl:
                data = cached["data"]
                return data[:limit] if limit else data
        result = self._post({"query": "get_iocs", "days": days}, api_key=api_key)
        if result and result.get("data"):
            iocs = result["data"]
            self._cache[cache_key] = {"data": iocs, "_ts": time.monotonic()}
            return iocs[:limit] if limit else iocs
        return []

    def search_ioc(self, ioc_value: str, api_key: str | None = None) -> list[dict]:
        """Search for a specific IOC value."""
        result = self._post({"query": "search_ioc", "search_term": ioc_value}, api_key=api_key)
        if result and result.get("data"):
            return result["data"]
        return []

    def search_malware(self, malware_family: str, limit: int = 50, api_key: str | None = None) -> list[dict]:
        """Search IOCs by malware family."""
        result = self._post({"query": "search_malware", "malware": malware_family}, api_key=api_key)
        if result and result.get("data"):
            return result["data"][:limit]
        return []

    def get_malware_list(self, api_key: str | None = None) -> dict:
        """Get list of known malware families."""
        result = self._post({"query": "malware_list"}, api_key=api_key)
        if result and result.get("data"):
            return result["data"]
        return {}

    def enrich_network_event(self, ioc_value: str, api_key: str | None = None) -> dict | None:
        """Enrich a network event with ThreatFox intelligence."""
        matches = self.search_ioc(ioc_value, api_key=api_key)
        if matches:
            return {
                "found": True,
                "threatfox": [{
                    "ioc": m.get("ioc", ""),
                    "threat_type": m.get("threat_type", ""),
                    "malware": m.get("malware", ""),
                    "malware_printable": m.get("malware_printable", ""),
                    "first_seen": m.get("first_seen", ""),
                    "confidence": m.get("confidence_level", 0),
                    "tags": m.get("tags", []),
                    "reference": m.get("reference", ""),
                } for m in matches[:5]]
            }
        return None

    def ingest_iocs(self, db: Session, days: int = 1, api_key: str | None = None) -> dict:
        """Ingest ThreatFox IOCs into the platform's IOC table."""
        stats = {"fetched": 0, "new": 0, "updated": 0, "errors": 0}
        try:
            iocs = self.get_iocs(days=days, limit=1000, api_key=api_key)
        except Exception as exc:
            logger.error("Failed to fetch ThreatFox IOCs: %s", exc)
            stats["errors"] += 1
            return stats

        for item in iocs:
            stats["fetched"] += 1
            try:
                ioc_value = item.get("ioc", "")
                if not ioc_value:
                    continue
                ioc_type = "unknown"
                if ":" in ioc_value or "." in ioc_value.replace(".", "").isdigit():
                    ioc_type = "ip" if ioc_value.replace(".", "").isdigit() else "domain"
                elif ioc_value.startswith("http"):
                    ioc_type = "url"
                elif "/" in ioc_value:
                    ioc_type = "url"

                existing = db.query(IOC).filter(IOC.value == ioc_value).first()
                if existing:
                    existing.confidence = max(existing.confidence, item.get("confidence_level", 50) / 100)
                    stats["updated"] += 1
                else:
                    ioc = IOC(
                        type=ioc_type,
                        value=ioc_value,
                        source="threatfox",
                        confidence=item.get("confidence_level", 50) / 100,
                        first_seen=datetime.now(timezone.utc),
                    )
                    db.add(ioc)
                    stats["new"] += 1
            except Exception as exc:
                logger.error("Error ingesting IOC %s: %s", item.get("ioc", "?"), exc)
                stats["errors"] += 1

        db.commit()
        logger.info("ThreatFox ingest: %s", stats)
        return stats


threatfox = ThreatFoxLive()
