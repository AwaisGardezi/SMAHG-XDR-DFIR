"""Resolve the active organization for each request.

Enforcement lives in `tenancy.py` (a session hook filters every read); this
middleware decides *which* organization to filter to. Doing it here rather than
in each router's dependency list is the property that matters: a route added
tomorrow is scoped without its author knowing this module exists.

Three outcomes, and the difference between the last two is the whole point:

* credentials present, user has an organization  -> that organization
* credentials present, user has none             -> `NO_ORG` (sees nothing)
* no credentials                                 -> no tenant, no filtering

The credentials are the pair the API already accepts: a JWT bearer token, or an
organization API key (`X-API-Key`). The tenant can be pinned per request with
`X-Org-Id`; that is validated against membership, so the header selects among
organizations the caller already belongs to and cannot grant a new one.

**Pure ASGI, deliberately not `BaseHTTPMiddleware`.** The active organization is
carried in a `ContextVar`, and `BaseHTTPMiddleware` runs the rest of the stack in
a task it spawns inside `call_next`. A contextvar set in `dispatch` before that
call is therefore *not* the one the endpoint reads, and the filter silently
applies to nothing — isolation that looks implemented and enforces nothing. A
pure ASGI middleware is invoked in the same task as the endpoint, so the value
set here is the value the session hook sees. This was caught by
`tests/test_tenancy.py::test_cases_do_not_cross_organizations` failing while the
same filter passed at the session level.
"""
from __future__ import annotations

import hashlib
import logging

from starlette.requests import Request

from ..database import SessionLocal
from ..tenancy import NO_ORG, as_tenant, resolve_organization_id

logger = logging.getLogger("smahg.tenancy.middleware")

#: Paths served before any tenant can be known: the login handshake, identity
#: provider callbacks, docs and liveness. Scoping them to `NO_ORG` would make
#: login impossible, so they run unscoped.
_UNSCOPED_PREFIXES = (
    "/health",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/api/v1/auth/login",
    "/api/v1/auth/register",
    "/api/v1/auth/forgot-password",
    "/api/v1/auth/reset-password",
    "/api/v1/auth/oauth",
    "/api/v1/auth/sso",
    "/api/v1/auth/google",
)


def _credentials(request: Request) -> tuple[str, str]:
    auth = request.headers.get("authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    return token, request.headers.get("x-api-key", "").strip()


def resolve_request_tenant(request: Request) -> int | None:
    """Best-effort tenant resolution: an org id, or `NO_ORG` to deny.

    Never raises. A bad or expired token is the auth layer's business to report
    with a proper 401; here it only means no tenant could be established.
    """
    from ..models import User
    from ..models_saas import APIKey
    from ..security import decode_token

    token, api_key = _credentials(request)
    if not token and not api_key:
        return None

    db = SessionLocal()
    try:
        if api_key and not token:
            record = (
                db.query(APIKey)
                .filter(
                    APIKey.key_hash == hashlib.sha256(api_key.encode()).hexdigest(),
                    APIKey.is_active.is_(True),
                )
                .first()
            )
            return record.organization_id if record else None

        try:
            payload = decode_token(token)
            user = db.get(User, int(payload.get("sub", 0) or 0))
        except Exception:  # noqa: BLE001 - invalid/expired: let auth answer
            return None
        if user is None or not user.is_active:
            return None

        raw_org = request.headers.get("x-org-id", "").strip()
        requested = int(raw_org) if raw_org.isdigit() else None
        try:
            org_id = resolve_organization_id(db, user, requested)
        except PermissionError:
            # Explicitly asked for a tenant they do not belong to.
            logger.warning(
                "user %s requested organization %s without membership",
                user.username,
                requested,
            )
            return NO_ORG
        # Valid credentials, but the user belongs to no organization. Returning
        # `None` here would be indistinguishable from "no credentials" and the
        # request would run *unfiltered* — the one outcome that must never
        # happen for an authenticated caller. Deny explicitly instead.
        return NO_ORG if org_id is None else org_id
    finally:
        db.close()


class TenantMiddleware:
    """ASGI middleware that pins the database session to one organization."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http" or scope.get("path", "").startswith(_UNSCOPED_PREFIXES):
            await self.app(scope, receive, send)
            return

        resolved = resolve_request_tenant(Request(scope))
        # `None` means no tenant could be established. Leave the context empty so
        # the auth dependency answers with a real 401 rather than a silent empty
        # 200 — "not authenticated" and "belongs to nothing" are different.
        if resolved is None:
            await self.app(scope, receive, send)
            return

        with as_tenant(resolved):
            await self.app(scope, receive, send)
