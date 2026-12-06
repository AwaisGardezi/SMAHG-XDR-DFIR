"""User settings routes — API key management.

Each user manages their own API keys for external intelligence providers.
Keys are encrypted at rest using the platform's JWT secret.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import User, UserAPIKey
from ..security import decrypt_api_key, encrypt_api_key, get_current_user
from ..services.audit import audit

router = APIRouter(prefix="/settings", tags=["settings"])

# Provider metadata
PROVIDERS = [
    {"id": "malwarebazaar", "name": "MalwareBazaar", "description": "abuse.ch — malware sample feed & lookups"},
    {"id": "abusech", "name": "abuse.ch (URLhaus/ThreatFox)", "description": "abuse.ch — malicious URL & IOC feed"},
    {"id": "virustotal", "name": "VirusTotal", "description": "VirusTotal — file hash analysis & verdicts"},
]


class APIKeyUpsertRequest(BaseModel):
    provider: str = Field(pattern=r"^(malwarebazaar|abusech|virustotal)$")
    api_key: str = Field(min_length=8, max_length=512)


class APIKeyOut(BaseModel):
    provider: str
    configured: bool
    key_preview: str
    created_at: str | None


def _mask_key(encrypted: str) -> str:
    """Show last 4 chars of decrypted key, mask the rest."""
    try:
        raw = decrypt_api_key(encrypted)
        if len(raw) <= 4:
            return "****"
        return "*" * (len(raw) - 4) + raw[-4:]
    except Exception:
        return "****"


@router.get("/api-keys/status", response_model=list[APIKeyOut])
def get_api_key_status(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Get status of all API key providers for the current user."""
    records = db.query(UserAPIKey).filter(UserAPIKey.user_id == user.id).all()
    by_provider = {r.provider: r for r in records}
    return [
        APIKeyOut(
            provider=p["id"],
            configured=p["id"] in by_provider,
            key_preview=_mask_key(by_provider[p["id"]].api_key_encrypted) if p["id"] in by_provider else "",
            created_at=by_provider[p["id"]].created_at.isoformat() if p["id"] in by_provider else None,
        )
        for p in PROVIDERS
    ]


@router.put("/api-keys")
def upsert_api_key(
    body: APIKeyUpsertRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Add or update an API key for a provider."""
    existing = (
        db.query(UserAPIKey)
        .filter(UserAPIKey.user_id == user.id, UserAPIKey.provider == body.provider)
        .first()
    )
    if existing:
        existing.api_key_encrypted = encrypt_api_key(body.api_key)
    else:
        db.add(UserAPIKey(
            user_id=user.id,
            provider=body.provider,
            api_key_encrypted=encrypt_api_key(body.api_key),
        ))
    db.commit()
    audit(db, user, "api_key_upsert", "settings", body.provider, {})
    return {"status": "ok", "provider": body.provider}


@router.delete("/api-keys/{provider}")
def delete_api_key(
    provider: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Remove an API key for a provider."""
    record = (
        db.query(UserAPIKey)
        .filter(UserAPIKey.user_id == user.id, UserAPIKey.provider == provider)
        .first()
    )
    if not record:
        raise HTTPException(status_code=404, detail="API key not found for this provider")
    db.delete(record)
    db.commit()
    audit(db, user, "api_key_delete", "settings", provider, {})
    return {"status": "ok", "provider": provider}
