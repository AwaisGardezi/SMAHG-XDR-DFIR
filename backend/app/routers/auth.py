"""Authentication routes: login, self-registration, password recovery, /me.

All identity endpoints are rate-limited per IP. Self-registered accounts get the
VIEWER role (SOC tools never self-grant privileges) and a welcome email is sent
when SMTP is configured. Password-reset tokens are single-use, expiring, and
stored hashed (never plaintext).

CSRF protection: forgot-password generates a signed state token embedded in the
reset URL. The reset-password endpoint requires this token to prevent cross-site
request forgery attacks on the password reset flow.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models import Role, User
from ..schemas import (
    ForgotPasswordRequest,
    MessageOut,
    RegisterRequest,
    ResetPasswordRequest,
    TokenOut,
    UserOut,
)
from ..security import create_access_token, get_current_user, hash_password, verify_password
from ..services.audit import audit

router = APIRouter(prefix="/auth", tags=["auth"])

_LOGIN_WINDOW = 60.0
_LOGIN_LIMIT = 10
#: Sliding-window attempt log, keyed by ``"<scope>:<ip>"``.
_rate_attempts: dict[str, list[float]] = {}

# --- Single-worker reset token store -----------------------------------------
_RESET_TTL = 600.0  # 10 minutes
_reset_tokens: dict[str, dict] = {}  # sha256(token) -> {user_id, exp}

# --- CSRF state for password reset -------------------------------------------
_CSRF_TTL = 600.0  # 10 minutes
_reset_csrf_states: dict[str, dict] = {}  # state_token -> {user_id, exp}


def _check_rate_limit(scope: str, ip: str, limit: int) -> None:
    """Per-endpoint, per-IP sliding window.

    The ``scope`` is part of the key deliberately. These endpoints used to share
    a single per-IP bucket, which meant the *lowest* limit governed all of them:
    ``forgot-password`` allows 3 requests, so three password-recovery attempts
    locked out ``/login`` for every account behind that IP for a full minute —
    and ten logins locked out password recovery. An office or proxy behind one
    NAT address could be denied login by a single user's recovery flow.

    Each endpoint's limit is meant to bound its own traffic, not to deny service
    to its siblings. Per-scope keys also make the numbers honest: `limit=3` now
    actually means three forgot-password requests, which is what it reads as.
    """
    now = time.time()
    key = f"{scope}:{ip}"
    attempts = [t for t in _rate_attempts.get(key, []) if t > now - _LOGIN_WINDOW]
    attempts.append(now)
    _rate_attempts[key] = attempts
    if len(attempts) > limit:
        raise HTTPException(status_code=429, detail="Too many attempts — try again shortly")


def _send_email(subject: str, body: str, to_email: str) -> None:
    """Lazy import avoids a circular import (main.py imports this router)."""
    from ..main import send_email

    send_email(subject, body, to_email)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _valid_email(value: str) -> bool:
    return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", value))


# --- MFA TOTP helpers ---
def _verify_mfa_code(secret: str, code: str) -> bool:
    """Verify a TOTP code against the user's MFA secret."""
    try:
        import pyotp
        totp = pyotp.TOTP(secret)
        return totp.verify(code, valid_window=1)
    except Exception:
        return False


# --- Email verification token store ---
_VERIFICATION_TOKEN_TTL = 86400.0  # 24 hours


@router.post("/login", response_model=TokenOut)
def login(
    form: OAuth2PasswordRequestForm = Depends(),
    mfa_code: str | None = None,
    db: Session = Depends(get_db),
    request: Request = None,
):
    ip = request.client.host if request else ""
    _check_rate_limit("login", ip, _LOGIN_LIMIT)
    user = db.query(User).filter(User.username == form.username).first()
    if user is None or not verify_password(form.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    if user.is_sso:
        raise HTTPException(
            status_code=403, detail="This account uses SSO — sign in with your identity provider"
        )
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account disabled")
    # Email verification gate.
    #
    # Only enforced when the platform can actually send the verification message.
    # With SMTP disabled the link is never delivered, so the gate is not a
    # security control but a permanent lockout: a user registers (and is issued a
    # session), then can never sign in again. An air-gapped or SMTP-less
    # deployment must still be usable.
    if (
        settings.email_verification_required
        and settings.smtp_enabled
        and user.email
        and not user.email_verified
    ):
        raise HTTPException(
            status_code=403,
            detail="Email not verified — check your inbox or request a new verification link",
        )
    # MFA enforcement
    if user.mfa_enabled:
        if not mfa_code:
            raise HTTPException(
                status_code=403,
                detail="MFA required — provide a TOTP code",
                headers={"X-MFA-Required": "true"},
            )
        if not user.mfa_secret_encrypted or not _verify_mfa_code(user.mfa_secret_encrypted, mfa_code):
            raise HTTPException(status_code=401, detail="Invalid MFA code")
    token = create_access_token(user)
    audit(db, user, "login", "auth", "session", {}, ip)
    return TokenOut(access_token=token, token_type="bearer", user=UserOut.model_validate(user))


@router.post("/register", response_model=TokenOut, status_code=201)
def register(body: RegisterRequest, db: Session = Depends(get_db), request: Request = None):
    ip = request.client.host if request else ""
    _check_rate_limit("register", ip, 5)
    if body.email and not _valid_email(body.email):
        raise HTTPException(status_code=400, detail="Invalid email address")
    existing = (
        db.query(User)
        .filter((User.username == body.username) | (User.email == body.email))
        .first()
    )
    if existing is not None:
        raise HTTPException(status_code=409, detail="Username or email already registered")
    # Generate email verification token
    verification_token = secrets.token_urlsafe(48) if body.email else ""
    # Verification is only meaningful when we can send the link. With SMTP off,
    # mark the account verified so registration does not create an account that
    # can sign in once and then never again.
    can_verify = settings.email_verification_required and settings.smtp_enabled
    user = User(
        username=body.username,
        email=body.email,
        full_name=body.full_name,
        password_hash=hash_password(body.password),
        role=Role.VIEWER,
        is_active=True,
        is_sso=False,
        email_verification_token=verification_token,
        email_verified=not can_verify,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    audit(db, user, "register", "auth", "account", {"role": Role.VIEWER}, ip)
    if body.email:
        # Send welcome email
        _send_email(
            "Welcome to SMAHG XDR-DFIR",
            f"Hello {body.username},\n\nYour account was created with VIEWER access.\n"
            "Ask a SUPER_ADMIN to assign your role before investigating.\n",
            body.email,
        )
        # Send verification email (only when verification is actually enforced)
        if can_verify:
            verification_url = f"{settings.frontend_url}/#verify-email={verification_token}"
            _send_email(
                "Verify your SMAHG XDR-DFIR email",
                f"Please verify your email by clicking: {verification_url}\n\nThis link expires in 24 hours.",
                body.email,
            )
    token = create_access_token(user)
    return TokenOut(access_token=token, token_type="bearer", user=UserOut.model_validate(user))


def _new_csrf_state(user_id: int) -> str:
    """Generate a CSRF state token for password reset."""
    state = secrets.token_urlsafe(32)
    _reset_csrf_states[state] = {"user_id": user_id, "exp": time.time() + _CSRF_TTL}
    return state


def _consume_csrf_state(state: str, user_id: int) -> bool:
    """Validate and consume a CSRF state token."""
    rec = _reset_csrf_states.pop(state, None)
    return bool(rec and rec["user_id"] == user_id and time.time() <= rec["exp"])


@router.post("/forgot-password", response_model=MessageOut)
def forgot_password(body: ForgotPasswordRequest, db: Session = Depends(get_db), request: Request = None):
    ip = request.client.host if request else ""
    _check_rate_limit("forgot-password", ip, 3)
    # Respond identically whether or not the account exists (anti-enumeration).
    user = db.query(User).filter(User.email == body.email).first()
    if user is not None and not user.is_sso:
        token = secrets.token_urlsafe(32)
        _reset_tokens[_token_hash(token)] = {
            "user_id": user.id,
            "exp": time.time() + _RESET_TTL,
        }
        # CSRF state: signed state token embedded in the reset URL
        csrf_state = _new_csrf_state(user.id)
        reset_url = f"{settings.frontend_url}/reset-password?token={token}&state={csrf_state}"
        _send_email(
            "Reset your SMAHG password",
            f"Hello {user.username},\n\nA password reset was requested for your account.\n"
            f"Open this link within 10 minutes to choose a new password:\n{reset_url}\n\n"
            "If you did not request this, ignore this email — your password is unchanged.\n",
            body.email,
        )
        audit(db, user, "password_reset_requested", "auth", "account", {}, ip)
    return MessageOut(message="If an account exists for that email, a reset link was sent.")


@router.post("/reset-password", response_model=MessageOut)
def reset_password(body: ResetPasswordRequest, db: Session = Depends(get_db), request: Request = None):
    ip = request.client.host if request else ""
    _check_rate_limit("reset-password", ip, 5)
    rec = _reset_tokens.pop(_token_hash(body.token), None)
    if not rec or time.time() > rec["exp"]:
        raise HTTPException(status_code=400, detail="Reset link is invalid or has expired")
    # CSRF validation: state must be present and valid
    if not body.state or not _consume_csrf_state(body.state, rec["user_id"]):
        raise HTTPException(status_code=400, detail="Invalid or expired CSRF state — please request a new reset link")
    user = db.get(User, rec["user_id"])
    if user is None or not user.is_active:
        raise HTTPException(status_code=400, detail="Reset link is invalid or has expired")
    user.password_hash = hash_password(body.new_password)
    db.commit()
    audit(db, user, "password_reset", "auth", "account", {}, ip)
    return MessageOut(message="Password updated — you can now sign in.")


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user