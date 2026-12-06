"""Ed25519 attestations for model manifests and verdicts.

What this proves — and what it does not
---------------------------------------
The platform holds one long-lived Ed25519 key pair on the host. It signs:

* the **model manifest** (which binds the model file's SHA-256, feature
  version, training metrics and calibration), and
* every **verdict payload** (which binds the sample SHA-256, model digest,
  probability, feature digest and fusion evidence).

Anyone with the public key can therefore prove that *this installation* produced
that exact verdict from that exact sample and model, and that neither the stored
row nor the exported JSON was changed afterwards. It says nothing about whether
the model is *correct*, and it is not a claim that Elastic signed the EMBER
bytes: the manifest records the upstream source and digest, and the signature
only attests to the import. Reports and the UI state that distinction.

The private key is a file, not an HSM. It never leaves ``ml_key_dir`` and is
created with owner-only permissions; an attacker who can already read that
directory owns the installation anyway. Rotating it invalidates old
attestations, which is the intended trade-off for a local deployment.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.exceptions import InvalidSignature

from ...config import settings

ATTESTATION_SCHEMA = "smahg.sentinel.attestation/v1"
MANIFEST_SCHEMA = "smahg.sentinel.model-manifest/v1"

_PRIVATE_FILENAME = "ed25519_private.pem"
_PUBLIC_FILENAME = "ed25519_public.pem"
_lock = threading.RLock()


def canonical_bytes(value: Any) -> bytes:
    """Deterministic JSON encoding used for every signature."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    ).encode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _key_dir() -> Path:
    path = Path(settings.ml_key_dir)
    path.mkdir(parents=True, exist_ok=True)
    return path


def _load_or_create_private() -> Ed25519PrivateKey:
    private_path = _key_dir() / _PRIVATE_FILENAME
    with _lock:
        if private_path.exists():
            data = private_path.read_bytes()
            return serialization.load_pem_private_key(data, password=None)  # type: ignore[return-value]
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        # Write through a temporary file so a crash cannot leave a truncated key
        # that parses as a different — or no — identity.
        tmp = private_path.with_suffix(".tmp")
        tmp.write_bytes(pem)
        try:
            os.chmod(tmp, 0o600)
        except OSError:  # pragma: no cover - Windows ACL semantics
            pass
        tmp.replace(private_path)
        public_pem = key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        (private_path.parent / _PUBLIC_FILENAME).write_bytes(public_pem)
        return key


def _public_der(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def public_key_pem() -> str:
    """The installation's current public key (creates the pair on first call)."""
    private = _load_or_create_private()
    return private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def public_key() -> Ed25519PublicKey:
    return _load_or_create_private().public_key()


def key_id() -> str:
    """Stable short identifier for the signing key (SHA-256 of its public DER)."""
    return hashlib.sha256(_public_der(public_key())).hexdigest()[:16]


def sign_bytes(data: bytes) -> str:
    return base64.b64encode(_load_or_create_private().sign(data)).decode("ascii")


def verify_bytes(
    data: bytes,
    signature_b64: str,
    *,
    public_key_pem_value: str | None = None,
) -> bool:
    try:
        if public_key_pem_value:
            verifier = serialization.load_pem_public_key(public_key_pem_value.encode("ascii"))
            if not isinstance(verifier, Ed25519PublicKey):
                return False
        else:
            verifier = public_key()
        verifier.verify(base64.b64decode(signature_b64), data)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def sign_document(payload: dict, *, schema: str = ATTESTATION_SCHEMA) -> dict:
    """Return an envelope binding ``payload`` to this installation's key."""
    encoded = canonical_bytes(payload)
    return {
        "schema": schema,
        "algorithm": "Ed25519",
        "key_id": key_id(),
        "public_key": public_key_pem(),
        "payload_sha256": sha256_hex(encoded),
        "signature": sign_bytes(encoded),
        "signed_at": datetime.now(timezone.utc).isoformat(),
    }


def verify_document(
    payload: dict,
    envelope: dict,
    *,
    trusted_public_key: str | None = None,
    require_trusted_key: bool = True,
) -> dict:
    """Verify payload hash + signature; never raise for malformed input."""
    checks: list[dict] = []
    encoded = canonical_bytes(payload)
    digest = sha256_hex(encoded)

    declared = envelope.get("payload_sha256") if isinstance(envelope, dict) else None
    checks.append({
        "name": "payload_sha256",
        "ok": bool(declared) and declared == digest,
        "detail": f"declared {declared or 'missing'}, computed {digest}",
    })

    trusted = trusted_public_key if trusted_public_key is not None else public_key_pem()
    trusted_id = hashlib.sha256(
        _public_der(serialization.load_pem_public_key(trusted.encode("ascii")))  # type: ignore[arg-type]
    ).hexdigest()[:16]
    envelope_key = envelope.get("public_key", "") if isinstance(envelope, dict) else ""
    key_matches = bool(envelope.get("key_id")) and envelope.get("key_id") == trusted_id
    checks.append({
        "name": "key_id",
        "ok": key_matches or not require_trusted_key,
        "detail": f"envelope {envelope.get('key_id') or 'missing'}, platform {trusted_id}",
    })

    signature_ok = False
    if isinstance(envelope, dict) and envelope.get("signature"):
        # Prefer the platform's own key. A caller may explicitly trust an
        # embedded key for an exported bundle, but the default refuses it —
        # otherwise a tamperer could re-sign a modified payload with their own
        # key and the envelope would validate against itself.
        candidate = trusted if (require_trusted_key or not envelope_key) else envelope_key
        signature_ok = verify_bytes(
            encoded, str(envelope["signature"]), public_key_pem_value=candidate
        )
    checks.append({
        "name": "signature",
        "ok": signature_ok,
        "detail": "Ed25519 signature over canonical payload",
    })

    return {
        "valid": all(check["ok"] for check in checks),
        "checks": checks,
        "payload_sha256": digest,
        "key_id": trusted_id,
    }
