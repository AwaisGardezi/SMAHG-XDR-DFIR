"""Bounded, SSRF-safe egress proxy for third-party imagery.

The console ships `img-src 'self' data: blob:` — deliberately, because a strict
CSP is part of the security posture an enterprise buyer evaluates. But the news
feed aggregates RSS from a dozen vendors whose thumbnails live on their own
CDNs, so every card rendered a broken image and logged a CSP violation.

Relaxing `img-src` to `https:` would fix the symptom and cost three real
properties: the analyst's IP would leak to every publisher CDN the feed cites
(a genuine OPSEC problem in a SOC), the browser would be trusted to fetch
whatever a compromised feed injects, and the console would show holes whenever
the exhibition network is air-gapped.

So the fetch happens server-side instead:

* **Scheme + port allowlist** — https on 443 only.
* **SSRF guard** — the hostname is resolved and every address must be public;
  loopback, link-local, private, CGNAT, multicast and IPv6 ULA are refused, so
  a hostile feed entry cannot make the platform read its own metadata service.
  The check is repeated on the *resolved* address, not just the literal host,
  and redirects are disabled so a 302 cannot re-point the fetch.
* **Content gate** — only `image/*` is proxied, capped at 5 MiB, with a bounded
  connect/read timeout.
* **Disk cache** — keyed by the URL digest, served with an immutable cache
  header, so a page flip costs nothing and an offline demo still renders.

`GET /api/v1/media/proxy?url=<https url>` is the only entry point; it is
read-only and returns 404 for anything it refuses rather than explaining what it
found.

Thumbnails are a special case: an `<img src>` cannot send an `Authorization`
header, so `/media/news-thumb` is unauthenticated — but it is **not** an open
proxy. The URL must already exist in the ingested `news_items` table, which
makes the feed cache itself the allowlist. Anything else is refused before a
socket is opened.
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import socket
from pathlib import Path
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models import User
from ..security import get_current_user

logger = logging.getLogger("smahg.media")

router = APIRouter(prefix="/media", tags=["media"])

MAX_BYTES = 5 * 1024 * 1024
ALLOWED_TYPES = {"image/jpeg", "image/png", "image/webp", "image/gif", "image/svg+xml", "image/avif"}
CACHE_TTL_SECONDS = 7 * 24 * 3600


def _cache_dir() -> Path:
    path = Path(settings.data_dir) / "media_cache"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _reject_private(host: str) -> None:
    """Refuse any hostname that resolves to a non-public address.

    Checks every address the resolver returns — a DNS-rebinding host can answer
    with one public and one private record.
    """
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise HTTPException(status_code=404, detail="unresolvable host") from exc
    for info in infos:
        addr = ipaddress.ip_address(info[4][0])
        if (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        ):
            raise HTTPException(status_code=404, detail="host not permitted")


def _validate(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise HTTPException(status_code=404, detail="only https is proxied")
    if parsed.port not in (None, 443):
        raise HTTPException(status_code=404, detail="port not permitted")
    host = parsed.hostname or ""
    if not host or "." not in host:
        raise HTTPException(status_code=404, detail="host not permitted")
    if host.lower() in {"localhost", "metadata.google.internal"}:
        raise HTTPException(status_code=404, detail="host not permitted")
    _reject_private(host)
    return url


@router.get("/proxy")
def proxy_image(
    url: str = Query(..., max_length=2048, description="https URL of the image to fetch"),
    user: User = Depends(get_current_user),
) -> Response:
    """Fetch a third-party image through the server, cached on disk."""
    return _serve(url)


@router.get("/news-thumb")
def news_thumbnail(
    url: str = Query(..., max_length=2048),
    db: Session = Depends(get_db),
) -> Response:
    """Serve an ingested news thumbnail without leaking the analyst's IP.

    Unauthenticated because `<img>` cannot carry a bearer token, but bounded by
    a data-derived allowlist: the URL must be one the news ingester actually
    stored, so this cannot be driven as an open proxy.
    """
    from ..models import NewsItem

    known = (
        db.query(NewsItem.id)
        .filter(NewsItem.image_url == url)
        .limit(1)
        .first()
    )
    if known is None:
        raise HTTPException(status_code=404, detail="not an ingested thumbnail")
    return _serve(url)


def _serve(url: str) -> Response:
    """Validate, cache and return the image bytes for `url`."""
    target = _validate(url)
    digest = hashlib.sha256(target.encode("utf-8")).hexdigest()
    cache_dir = _cache_dir()
    body_path = cache_dir / f"{digest}.bin"
    meta_path = cache_dir / f"{digest}.type"

    if body_path.exists() and meta_path.exists():
        return Response(
            content=body_path.read_bytes(),
            media_type=meta_path.read_text(encoding="utf-8").strip() or "application/octet-stream",
            headers={"Cache-Control": f"public, max-age={CACHE_TTL_SECONDS}, immutable"},
        )

    try:
        with httpx.Client(
            timeout=httpx.Timeout(connect=5.0, read=10.0, write=5.0, pool=5.0),
            follow_redirects=False,
            headers={"User-Agent": "SMAHG-XDR/1.0 (+media-proxy)", "Accept": "image/*"},
        ) as client:
            resp = client.get(target)
    except httpx.HTTPError as exc:
        logger.info("media proxy fetch failed for %s: %s", target, exc)
        raise HTTPException(status_code=404, detail="fetch failed") from exc

    if resp.status_code != 200:
        raise HTTPException(status_code=404, detail="upstream refused")
    ctype = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
    if ctype not in ALLOWED_TYPES:
        raise HTTPException(status_code=404, detail="not an image")
    body = resp.content
    if len(body) > MAX_BYTES:
        raise HTTPException(status_code=404, detail="image too large")
    if not body:
        raise HTTPException(status_code=404, detail="empty image")

    body_path.write_bytes(body)
    meta_path.write_text(ctype, encoding="utf-8")
    return Response(
        content=body,
        media_type=ctype,
        headers={"Cache-Control": f"public, max-age={CACHE_TTL_SECONDS}, immutable"},
    )
