"""X.509 and APK signing-block analysis.

Android uses two unrelated signature containers and both matter:

* **v1 (JAR signing)** - ``META-INF/*.RSA|DSA|EC`` PKCS#7 blobs, verified per
  file. It does not cover the ZIP structure itself.
* **v2/v3 (APK Signing Block)** - a block immediately before the central
  directory carrying length-prefixed signers and certificates. v2 covers the
  whole file; v3 adds key rotation and SDK ranges.

A repackaged APK frequently keeps the original v1 certificate while its v2
block fails or is replaced, and a mismatch between the two is direct, checkable
evidence of re-signing. The reader therefore extracts certificates from both
and the caller compares them.
"""
from __future__ import annotations

import hashlib
import struct
from datetime import datetime, timezone

MAGIC = b"APK Sig Block 42"
SCHEME_IDS = {
    0x7109871A: "v2",
    0xF05368C0: "v3",
    0x1B93AD61: "v3.1",
    0x42726577: "verity-padding",
}
V1_SUFFIXES = (".rsa", ".dsa", ".ec")


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def _lp(data: bytes, offset: int) -> tuple[bytes, int]:
    """Read a uint32-length-prefixed slice."""
    if offset + 4 > len(data):
        raise ValueError("truncated length prefix")
    length = _u32(data, offset)
    start = offset + 4
    end = start + length
    if end > len(data):
        raise ValueError("length prefix exceeds buffer")
    return data[start:end], end


def _load_cert(blob: bytes):
    from cryptography import x509

    try:
        return x509.load_der_x509_certificate(blob)
    except Exception:  # noqa: BLE001 - malformed certs are evidence, not crashes
        return None


def _certificates_in_signers(value: bytes, *, sdk_range: bool) -> tuple[list, list[str]]:
    """Extract signer certificates from a v2/v3 ID-value payload."""
    certs: list = []
    warnings: list[str] = []
    try:
        signers_blob, _ = _lp(value, 0)
    except ValueError as exc:
        return certs, [f"signer sequence: {exc}"]

    offset = 0
    while offset + 4 <= len(signers_blob) and len(certs) < 32:
        try:
            signer, offset = _lp(signers_blob, offset)
        except ValueError as exc:
            warnings.append(f"signer {len(certs)}: {exc}")
            break
        try:
            signed_data, _ = _lp(signer, 0)
            cursor = 0
            _digests, cursor = _lp(signed_data, cursor)
            certs_blob, cursor = _lp(signed_data, cursor)
        except ValueError as exc:
            warnings.append(f"signed data: {exc}")
            continue
        inner = 0
        while inner + 4 <= len(certs_blob) and len(certs) < 32:
            try:
                blob, inner = _lp(certs_blob, inner)
            except ValueError:
                break
            cert = _load_cert(blob)
            if cert is not None:
                certs.append(cert)
            else:
                warnings.append("a signer certificate did not parse as DER")
    return certs, warnings


def _scan_for_certificates(value: bytes) -> list:
    """Best-effort fallback for a signing block whose framing is unusual.

    Only DER ``SEQUENCE`` headers with plausible lengths are tried; the bytes
    still have to parse as an X.509 certificate, so a false positive is
    unlikely and harmless (it simply yields no certificate).
    """
    from cryptography import x509

    out = []
    for index in range(0, max(0, len(value) - 4)):
        if value[index] != 0x30 or value[index + 1] != 0x82:
            continue
        length = (value[index + 2] << 8) | value[index + 3]
        end = index + 4 + length
        if end > len(value) or length < 256:
            continue
        try:
            out.append(x509.load_der_x509_certificate(value[index:end]))
        except Exception:  # noqa: BLE001
            continue
        if len(out) >= 16:
            break
    return out


def parse_signing_block(data: bytes) -> dict:
    """Locate and parse the APK Signing Block.

    Returns ``{present, schemes, certificates, warnings, block_size}``.
    ``certificates`` are tuples of ``(scheme, x509.Certificate)``.
    """
    result = {
        "present": False,
        "schemes": [],
        "certificates": [],
        "warnings": [],
        "block_size": 0,
    }
    eocd = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if eocd < 0 or eocd + 22 > len(data):
        result["warnings"].append("no ZIP end-of-central-directory record")
        return result
    cd_offset = _u32(data, eocd + 16)
    if cd_offset < 32 or cd_offset > len(data) or data[cd_offset - 16 : cd_offset] != MAGIC:
        return result

    result["present"] = True
    try:
        block_size = _u64(data, cd_offset - 24)
    except struct.error:
        result["warnings"].append("truncated signing-block footer")
        return result
    result["block_size"] = block_size
    start = cd_offset - block_size - 8
    if start < 0 or start > cd_offset - 24:
        result["warnings"].append("signing-block size does not fit the file")
        return result

    offset = start + 8
    end = cd_offset - 24
    pairs = 0
    while offset + 12 <= end:
        try:
            pair_len = _u64(data, offset)
            pair_id = _u32(data, offset + 8)
        except struct.error:
            result["warnings"].append("truncated ID-value pair header")
            break
        if pair_len < 4 or offset + 8 + pair_len > end:
            result["warnings"].append(f"ID-value pair {pairs} has an invalid length")
            break
        value = data[offset + 12 : offset + 8 + pair_len]
        name = SCHEME_IDS.get(pair_id)
        if name:
            result["schemes"].append(name)
            if name in ("v2", "v3", "v3.1"):
                certs, warnings = _certificates_in_signers(value, sdk_range=name != "v2")
                if not certs:
                    certs = _scan_for_certificates(value)
                    if certs:
                        warnings.append("certificates recovered by DER scan, not signer framing")
                result["warnings"].extend(warnings)
                for cert in certs:
                    result["certificates"].append((name, cert))
        offset += 8 + pair_len
        pairs += 1
    if not result["schemes"]:
        result["warnings"].append("signing block present but no v2/v3 scheme found")
    return result


# --------------------------------------------------------------------------- #
# certificate presentation
# --------------------------------------------------------------------------- #
def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def describe(cert) -> dict:
    """JSON-safe summary of an X.509 certificate."""
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
    from cryptography.hazmat.primitives.serialization import Encoding

    not_before = _utc(getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before)
    not_after = _utc(getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after)
    now = datetime.now(timezone.utc)
    der = cert.public_bytes(encoding=Encoding.DER)
    public_key = cert.public_key()
    key_size = getattr(public_key, "key_size", None)
    if isinstance(public_key, rsa.RSAPublicKey):
        key_type = "RSA"
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        key_type = f"EC ({public_key.curve.name})"
    elif isinstance(public_key, dsa.DSAPublicKey):
        key_type = "DSA"
    else:
        key_type = type(public_key).__name__

    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    signature_algorithm = cert.signature_algorithm_oid._name or cert.signature_algorithm_oid.dotted_string
    return {
        "subject": subject,
        "issuer": issuer,
        "serial": format(cert.serial_number, "X"),
        "sha256": hashlib.sha256(der).hexdigest(),
        "sha1": hashlib.sha1(der).hexdigest(),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "expired": not_after < now,
        "not_yet_valid": not_before > now,
        "self_issued": subject == issuer,
        "signature_algorithm": signature_algorithm,
        "public_key": key_type,
        "key_size": key_size,
        "is_debug": "android debug" in subject.lower() or "android debug" in issuer.lower(),
    }


def parse_pkcs7(data: bytes) -> list:
    """Return the certificates in a v1 ``META-INF`` signature block."""
    from cryptography.hazmat.primitives.serialization import pkcs7

    try:
        return list(pkcs7.load_der_pkcs7_certificates(data))
    except Exception:  # noqa: BLE001
        return []


def analyze_certificates(detailed: list[dict], findings: list[dict], *, apk: bool) -> dict:
    """Emit provenance findings from the union of v1 and v2/v3 certificates."""
    if not detailed:
        if apk:
            from .common import add_finding

            add_finding(
                findings,
                fid="cert.unsigned",
                title="APK is not signed",
                severity="HIGH",
                description="No v1 or v2/v3 signature was found. Android will refuse a normal install; a sideloaded copy has no integrity protection at all.",
                evidence=["no META-INF signature", "no APK Signing Block"],
                confidence=0.95,
                category="provenance",
                attack=["T1632"],
            )
        return {"present": False, "certificates": [], "findings": []}

    from .common import add_finding

    debug = [c for c in detailed if c.get("is_debug")]
    if debug:
        add_finding(
            findings,
            fid="cert.debug_key",
            title="Signed with the Android debug key",
            severity="HIGH",
            description="The debug certificate is public and shared by every development build; it provides no provenance.",
            evidence=[c["subject"] for c in debug[:2]],
            confidence=0.82,
            category="provenance",
            attack=["T1632"],
        )

    expired = [c for c in detailed if c.get("expired")]
    if expired:
        add_finding(
            findings,
            fid="cert.expired",
            title="Signing certificate has expired",
            severity="MEDIUM",
            description="Expiry does not invalidate already-installed apps, but a stale certificate is unusual for a maintained release.",
            evidence=[f"{c['subject']} expired {c['not_after'][:10]}" for c in expired[:2]],
            confidence=0.9,
            category="provenance",
            attack=[],
        )

    weak = [
        c
        for c in detailed
        if any(token in (c.get("signature_algorithm") or "").lower() for token in ("md5", "sha1"))
    ]
    if weak:
        add_finding(
            findings,
            fid="cert.weak_signature",
            title="Signing certificate uses a weak digest",
            severity="MEDIUM",
            description="MD5/SHA-1 certificate signatures are collision-prone and rejected by modern policy.",
            evidence=[f"{c['subject']}: {c['signature_algorithm']}" for c in weak[:3]],
            confidence=0.9,
            category="provenance",
            attack=[],
        )

    small_keys = [
        c for c in detailed if c.get("key_size") and c["public_key"].startswith("RSA") and c["key_size"] < 2048
    ]
    if small_keys:
        add_finding(
            findings,
            fid="cert.small_key",
            title="Signing key is below 2048 bits",
            severity="HIGH",
            description="A short RSA key is feasible to factor, which would allow an attacker to sign updates.",
            evidence=[f"{c['subject']}: RSA {c['key_size']} bits" for c in small_keys[:2]],
            confidence=0.95,
            category="provenance",
            attack=[],
        )

    unique = {c["sha256"]: c for c in detailed}
    return {
        "present": True,
        "certificates": list(unique.values()),
        "count": len(unique),
        "debug": bool(debug),
        "weak": bool(weak or small_keys),
        "expired": bool(expired),
    }
