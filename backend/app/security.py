"""Authentication & authorization.

- PBKDF2-SHA256 password hashing (stdlib only — no bcrypt version drift).
- JWT bearer tokens (PyJWT, HS256).
- Role-based access control enforced via `require_roles(...)`.
- SSO users (Keycloak / Google OAuth 2.0) are provisioned by the OAuth
  callback handler in `main.py`; they carry `is_sso=True` and can only
  sign in through their identity provider, never with a local password.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, Query, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from .config import settings
from .database import get_db
from .models import Role, User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl=f"{settings.api_prefix}/auth/login")
# Same scheme, but tolerant of a missing header so `get_media_user` can fall
# back to a query token for browser-initiated media loads (<img>/<video>).
oauth2_scheme_optional = OAuth2PasswordBearer(
    tokenUrl=f"{settings.api_prefix}/auth/login", auto_error=False
)

_PBKDF2_ITERATIONS = 200_000


def validate_password_strength(password: str) -> str | None:
    """Validate password meets complexity requirements. Returns error message or None if valid."""
    if len(password) < 10:
        return "Password must be at least 10 characters long"
    if not any(c.isupper() for c in password):
        return "Password must contain at least one uppercase letter"
    if not any(c.islower() for c in password):
        return "Password must contain at least one lowercase letter"
    if not any(c.isdigit() for c in password):
        return "Password must contain at least one digit"
    if not any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password):
        return "Password must contain at least one special character (!@#$%^&*()_+-=[]{}|;:,.<>?)"
    weak_passwords = {
        "password123", "admin12345", "welcome123", "letmein123",
        "changeme123", "summer2024", "winter2024", "spring2024",
    }
    if password.lower() in weak_passwords:
        return "Password is too common — choose a stronger one"
    return None


# --- API Key Encryption -----------------------------------------------------
def _get_fernet():
    """Derive a Fernet key from the JWT secret for API key encryption."""
    from cryptography.fernet import Fernet
    import base64
    key = hashlib.sha256(settings.jwt_secret.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def encrypt_api_key(key: str) -> str:
    """Encrypt an API key for storage."""
    return _get_fernet().encrypt(key.encode()).decode()


def decrypt_api_key(encrypted: str) -> str:
    """Decrypt a stored API key."""
    return _get_fernet().decrypt(encrypted.encode()).decode()


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), _PBKDF2_ITERATIONS
    ).hex()
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, iterations, salt, expected = stored.split("$")
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iterations)
        ).hex()
        return hmac.compare_digest(digest, expected)
    except (ValueError, TypeError):
        return False


def create_access_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "iat": now,
        "exp": now + timedelta(minutes=settings.jwt_expire_minutes),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired"
        )
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token"
        )


def get_current_user(
    token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)
) -> User:
    payload = decode_token(token)
    user_id = int(payload["sub"])
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found"
        )
    return user


def get_media_user(
    request: Request,
    header_token: str | None = Depends(oauth2_scheme_optional),
    token: str | None = Query(
        None, description="JWT, for browser media loads that cannot set headers"
    ),
    db: Session = Depends(get_db),
) -> User:
    """Authenticate a media request from the header **or** a `?token=` query param.

    `<img src>` and `<video src>` cannot attach an `Authorization` header, so a
    screenshot/video endpoint guarded by plain `get_current_user` is unreachable
    from the browser — it always 401s. This dependency keeps the endpoints
    authenticated while allowing the browser to pass the JWT in the URL.
    """
    raw = header_token or token or ""
    if not raw:
        # Also accept a cookie, so a same-site session works without a token.
        raw = request.cookies.get("smahg_token", "")
    if not raw:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    payload = decode_token(raw)
    user = db.get(User, int(payload["sub"]))
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found"
        )
    return user


def require_roles(*roles: str):
    """Dependency factory. SUPER_ADMIN always passes."""

    def dependency(user: User = Depends(get_current_user)) -> User:
        if user.role == Role.SUPER_ADMIN:
            return user
        if user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role {user.role} is not allowed to perform this action",
            )
        return user

    return dependency


#: Roles allowed to bulk-export platform intel (STIX, ATT&CK Navigator, ...).
#: Handing every indicator and technique on the platform to a third party is a
#: disclosure, not a read, so VIEWER is deliberately excluded.
#:
#: Defined once on purpose: two export surfaces each carrying their own copy is
#: how a role quietly gains or loses access to one of them.
EXPORT_ROLES = (
    Role.THREAT_INTEL_ANALYST,
    Role.SOC_MANAGER,
    Role.MALWARE_ANALYST,
    Role.DFIR_ANALYST,
)

#: Roles allowed to run a retro-hunt. A hunt reads the whole corpus and can be
#: expensive (it re-scans every stored sample and may reach the network during an
#: intel re-check), so this is an operator action — VIEWER is excluded for the
#: same reason it is excluded from re-derivation, not because the output is
#: secret like an export.
HUNT_ROLES = (
    Role.MALWARE_ANALYST,
    Role.SOC_MANAGER,
    Role.DFIR_ANALYST,
    Role.THREAT_INTEL_ANALYST,
)


def sso_role_from_claims(claims: dict) -> str:
    """Map IdP realm roles to SMAHG RBAC roles (VIEWER fallback)."""
    roles = set(claims.get("realm_access", {}).get("roles", []))
    for candidate in Role.ALL:
        if candidate in roles:
            return candidate
    return Role.VIEWER