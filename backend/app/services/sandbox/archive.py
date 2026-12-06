"""Archive unpacking for sandbox detonation.

**Why this module exists.** Real-world malware almost never arrives as a bare
executable — it arrives inside a container, and that container is nearly always
password protected. MalwareBazaar, VirusTotal and Any.run all distribute
samples as ``sample.zip`` with the password ``infected``; the ZIP is written
with **AES-256** (``compress_type=99``), which Python's stdlib ``zipfile``
cannot read at all — it raises ``RuntimeError: ... is encrypted, password
required``.

That single limitation is what made an uploaded ``malware.zip`` fall through to
"the ZIP itself is the sample": extraction yielded nothing, so the driver
pushed the ``.zip`` into the VM, ``Start-Process`` could not execute it, and the
detonation produced no behavior. This module fixes that properly:

  * ``pyzipper`` handles AES + legacy ZipCrypto + plain zips uniformly
    (stdlib ``zipfile`` is the fallback when ``pyzipper`` is absent)
  * ``py7zr`` handles ``.7z``; ``rarfile`` handles ``.rar`` when ``unrar`` is
    present; ``tarfile`` handles tar/gz/bz2/xz
  * a password *candidate list* is tried in order (``infected`` first)
  * failures are **reported**, never silently swallowed

Public surface::

    is_archive(path) -> bool
    extract(path, out_dir) -> ExtractResult
"""
from __future__ import annotations

import bz2
import gzip
import hashlib
import logging
import lzma
import re
import shutil
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from ...config import settings

logger = logging.getLogger("smahg.sandbox.archive")

ARCHIVE_SUFFIXES = (
    ".zip", ".7z", ".rar",
    ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz",
    ".gz", ".bz2", ".xz",
)

# Magic numbers for containers that have no reliable file extension (the stored
# blob is named after its SHA256, so the extension is usually *gone*).
_MAGIC = {
    b"PK\x03\x04": "zip",
    b"PK\x05\x06": "zip",  # empty zip
    b"7z\xbc\xaf\x27\x1c": "7z",
    b"Rar!\x1a\x07": "rar",
}

_WINDOWS_RESERVED = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}

_UNSAFE_CHARS = re.compile(r'[<>:"|?*\x00-\x1f]')


# --------------------------------------------------------------------------- #
# Public types
# --------------------------------------------------------------------------- #
@dataclass
class Unit:
    """One detonatable artifact recovered from a container."""

    path: Path
    rel: str          # unique, guest-safe basename
    source: str       # original member path inside the container
    size: int
    sha256: str
    # The extracted bytes, kept in memory (when small enough) so the artifact
    # can be streamed to the guest without ever being read back from disk. On a
    # Windows host with real-time antivirus the file on disk is often
    # quarantined within a second of being written, which makes a disk-based
    # transfer fail even though extraction succeeded. See `_write_unit`.
    data: bytes | None = None

    def as_dict(self) -> dict:
        return {
            "path": self.path,
            "rel": self.rel,
            "source": self.source,
            "size": self.size,
            "sha256": self.sha256,
        }


@dataclass
class ExtractResult:
    """Outcome of unpacking a container — including *why* it failed."""

    units: list[Unit] = field(default_factory=list)
    container: str = ""
    encrypted: bool = False
    password: str | None = None
    error: str = ""
    notes: list[str] = field(default_factory=list)
    entries_seen: int = 0
    entries_skipped: int = 0

    @property
    def ok(self) -> bool:
        return bool(self.units)


# --------------------------------------------------------------------------- #
# Detection
# --------------------------------------------------------------------------- #
def _sniff_container(path: Path) -> str:
    """Best-effort container detection that does not trust the file name."""
    name = path.name.lower()
    if name.endswith((".tar.gz", ".tgz")):
        return "tar"
    if name.endswith((".tar.bz2", ".tbz2")):
        return "tar"
    if name.endswith((".tar.xz", ".txz")):
        return "tar"
    if name.endswith(".tar"):
        return "tar"
    for suffix in ARCHIVE_SUFFIXES:
        if name.endswith(suffix):
            # fall through to magic sniffing for a definitive answer
            break
    try:
        with path.open("rb") as fh:
            head = fh.read(8)
    except OSError:
        return ""
    for magic, kind in _MAGIC.items():
        if head.startswith(magic):
            return kind
    if head.startswith(b"\x1f\x8b"):
        return "gz"
    if head.startswith(b"BZh"):
        return "bz2"
    if head.startswith(b"\xfd7zXZ"):
        return "xz"
    try:
        if zipfile.is_zipfile(path):
            return "zip"
    except OSError:
        pass
    try:
        if tarfile.is_tarfile(path):
            return "tar"
    except OSError:
        pass
    if name.endswith((".gz", ".bz2", ".xz")):
        return name.rsplit(".", 1)[1]
    return ""


def is_archive(path: Path) -> bool:
    """True when `path` looks like a container we can unpack."""
    if not path.exists():
        return False
    if path.name.lower().endswith(ARCHIVE_SUFFIXES):
        return True
    return bool(_sniff_container(path))


# --------------------------------------------------------------------------- #
# Password candidates
# --------------------------------------------------------------------------- #
def password_candidates() -> list[bytes]:
    """Passwords to try, in order. `infected` first — it is the de-facto standard."""
    raw = settings.sandbox_archive_password or ""
    seen: list[str] = []
    for part in raw.split(","):
        part = part.strip()
        if part and part not in seen:
            seen.append(part)
    for default in ("infected", "malware", "virus", "password"):
        if default not in seen:
            seen.append(default)
    return [p.encode("utf-8") for p in seen]


# --------------------------------------------------------------------------- #
# Naming / hashing helpers
# --------------------------------------------------------------------------- #
def _safe_name(member: str) -> str:
    """Flatten a member path to a safe, guest-legal basename (zip-slip proof)."""
    name = member.replace("\\", "/")
    name = name.split("/")[-1]          # flatten: no traversal, no nesting
    name = name.strip().strip(".")
    name = _UNSAFE_CHARS.sub("_", name)
    if not name:
        return ""
    stem = name.split(".")[0].lower()
    if stem in _WINDOWS_RESERVED:
        name = f"_{name}"
    return name[:180]


def _unique(name: str, used: set[str]) -> str:
    """Guarantee distinct guest filenames when two members share a basename."""
    if name not in used:
        used.add(name)
        return name
    stem, dot, ext = name.rpartition(".")
    i = 1
    while True:
        cand = f"{stem}_{i}{dot}{ext}" if dot else f"{name}_{i}"
        if cand not in used:
            used.add(cand)
            return cand
        i += 1


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class _Limits:
    def __init__(self) -> None:
        self.max_entries = max(1, settings.sandbox_vm_max_archive_entries)
        self.max_file = max(1, settings.sandbox_vm_max_artifact_mb) * 1024 * 1024
        self.max_total = max(1, settings.sandbox_archive_max_total_mb) * 1024 * 1024
        # Budget for retaining extracted bytes in memory. Malware is small, so a
        # modest cap covers essentially every real sample while keeping a
        # pathological archive from ballooning the worker's RSS.
        self.max_inmemory = max(0, settings.sandbox_archive_inmemory_max_mb) * 1024 * 1024
        self.inmemory_used = 0


def _write_unit(
    out_dir: Path, name: str, data: bytes, source: str, used: set[str], limits: _Limits
) -> Unit | None:
    if not name or not data:
        return None
    unique = _unique(name, used)
    dest = out_dir / unique
    dest.write_bytes(data)
    # Retain a copy in memory when the budget allows. The file on disk is still
    # written (it is the audit trail, and it survives when the host antivirus is
    # configured correctly), but the transfer path prefers these bytes so it
    # never has to re-open a file the antivirus may already have removed.
    keep: bytes | None = None
    if limits.max_inmemory and limits.inmemory_used + len(data) <= limits.max_inmemory:
        keep = data
        limits.inmemory_used += len(data)
    return Unit(
        path=dest,
        rel=unique,
        source=source,
        size=len(data),
        sha256=_sha256_bytes(data),
        data=keep,
    )


# --------------------------------------------------------------------------- #
# Per-container extractors
# --------------------------------------------------------------------------- #
def _open_zip(path: Path):
    """Prefer pyzipper (AES capable); degrade to stdlib zipfile."""
    try:
        import pyzipper  # type: ignore

        return pyzipper.AESZipFile(path), "pyzipper"
    except Exception:  # noqa: BLE001 - pyzipper absent or rejected the file
        return zipfile.ZipFile(path), "zipfile"


def _extract_zip(path: Path, out_dir: Path, result: ExtractResult, limits: _Limits) -> None:
    zf, engine = _open_zip(path)
    try:
        infos = [i for i in zf.infolist() if not i.is_dir()][: limits.max_entries]
        result.entries_seen = len(infos)
        encrypted = any(bool(i.flag_bits & 0x1) for i in infos)
        result.encrypted = encrypted
        if engine == "zipfile" and encrypted:
            result.notes.append(
                "pyzipper unavailable — AES-encrypted entries cannot be read"
            )

        passwords: list[bytes | None] = [None]
        if encrypted:
            passwords += password_candidates()
        resolved: bytes | None = None
        have_pwd = False

        used: set[str] = set()
        total = 0
        for zi in infos:
            name = _safe_name(zi.filename)
            if not name:
                result.entries_skipped += 1
                continue
            if zi.file_size > limits.max_file:
                result.entries_skipped += 1
                result.notes.append(f"skipped {name}: exceeds per-file limit")
                continue
            if total + zi.file_size > limits.max_total:
                result.notes.append("stopped early: archive exceeds total size budget")
                break

            attempts = [resolved] if have_pwd else passwords
            data: bytes | None = None
            last_err: Exception | None = None
            for pw in attempts:
                try:
                    with zf.open(zi, pwd=pw) as src:
                        data = src.read()
                    if pw is not None:
                        resolved, have_pwd = pw, True
                    break
                except Exception as exc:  # noqa: BLE001 - wrong password / corrupt
                    last_err = exc
            if data is None:
                result.entries_skipped += 1
                msg = str(last_err or "unknown error")
                if encrypted and not have_pwd:
                    result.error = (
                        f"archive is password protected and none of the "
                        f"{len(passwords) - 1} candidate passwords worked "
                        f"(set SANDBOX_ARCHIVE_PASSWORD)"
                    )
                else:
                    result.error = result.error or f"could not read {zi.filename}: {msg}"
                continue

            total += len(data)
            unit = _write_unit(out_dir, name, data, zi.filename, used, limits)
            if unit is not None:
                result.units.append(unit)
    finally:
        zf.close()

    if result.encrypted and result.units:
        result.password = (resolved or b"").decode("utf-8", "ignore") or None


def _extract_tar(path: Path, out_dir: Path, result: ExtractResult, limits: _Limits) -> None:
    mode = "r:*"
    with tarfile.open(path, mode) as tf:
        members = [m for m in tf.getmembers() if m.isfile()][: limits.max_entries]
        result.entries_seen = len(members)
        used: set[str] = set()
        total = 0
        for m in members:
            name = _safe_name(m.name)
            if not name:
                result.entries_skipped += 1
                continue
            if m.size > limits.max_file:
                result.entries_skipped += 1
                continue
            if total + m.size > limits.max_total:
                result.notes.append("stopped early: archive exceeds total size budget")
                break
            src = tf.extractfile(m)
            if src is None:
                result.entries_skipped += 1
                continue
            data = src.read()
            total += len(data)
            unit = _write_unit(out_dir, name, data, m.name, used, limits)
            if unit is not None:
                result.units.append(unit)


def _extract_7z(path: Path, out_dir: Path, result: ExtractResult, limits: _Limits) -> None:
    try:
        import py7zr  # type: ignore
    except Exception:  # noqa: BLE001
        result.error = "7z archive detected but py7zr is not installed"
        return
    try:
        with py7zr.SevenZipFile(path, mode="r") as zf:
            result.encrypted = bool(zf.needs_password())
            names = [n for n in zf.getnames() if not n.endswith("/")][: limits.max_entries]
            result.entries_seen = len(names)
            passwords: list[str | None] = [None] if not result.encrypted else [
                p.decode("utf-8", "ignore") for p in password_candidates()
            ]
            for pw in passwords:
                try:
                    if pw is not None:
                        zf.password = pw
                    payload = zf.read(targets=names)
                    break
                except Exception:  # noqa: BLE001
                    payload = None
            else:
                payload = None
            if not payload:
                result.error = (
                    "7z archive could not be read (password protected or corrupt)"
                )
                return
            result.password = pw if pw else None
            used: set[str] = set()
            total = 0
            for member, bio in payload.items():
                name = _safe_name(member)
                if not name:
                    result.entries_skipped += 1
                    continue
                data = bio.read()
                if len(data) > limits.max_file or total + len(data) > limits.max_total:
                    result.entries_skipped += 1
                    continue
                total += len(data)
                unit = _write_unit(out_dir, name, data, member, used, limits)
                if unit is not None:
                    result.units.append(unit)
    except Exception as exc:  # noqa: BLE001
        result.error = f"7z extraction failed: {exc}"


def _extract_rar(path: Path, out_dir: Path, result: ExtractResult, limits: _Limits) -> None:
    try:
        import rarfile  # type: ignore
    except Exception:  # noqa: BLE001
        result.error = "RAR archive detected but rarfile is not installed"
        return
    try:
        with rarfile.RarFile(path) as rf:
            result.encrypted = bool(rf.needs_password())
            members = [m for m in rf.infolist() if not m.isdir()][: limits.max_entries]
            result.entries_seen = len(members)
            passwords: list[str | None] = [None] if not result.encrypted else [
                p.decode("utf-8", "ignore") for p in password_candidates()
            ]
            used: set[str] = set()
            total = 0
            for m in members:
                name = _safe_name(m.filename)
                if not name:
                    result.entries_skipped += 1
                    continue
                if m.file_size > limits.max_file or total + m.file_size > limits.max_total:
                    result.entries_skipped += 1
                    continue
                data = None
                for pw in passwords:
                    try:
                        data = rf.read(m, pwd=pw)
                        if pw:
                            result.password = pw
                        break
                    except Exception:  # noqa: BLE001
                        data = None
                if data is None:
                    result.error = result.error or f"could not read {m.filename}"
                    result.entries_skipped += 1
                    continue
                total += len(data)
                unit = _write_unit(out_dir, name, data, m.filename, used, limits)
                if unit is not None:
                    result.units.append(unit)
    except Exception as exc:  # noqa: BLE001
        result.error = f"RAR extraction failed: {exc}"


def _extract_single_stream(
    path: Path, out_dir: Path, result: ExtractResult, kind: str, limits: _Limits
) -> None:
    """A bare `.gz`/`.bz2`/`.xz` that is not a tar — one decompressed artifact."""
    opener = {"gz": gzip.open, "bz2": bz2.open, "xz": lzma.open}.get(kind)
    if opener is None:
        return
    inner = path.name
    for suffix in (".gz", ".bz2", ".xz"):
        if inner.lower().endswith(suffix):
            inner = inner[: -len(suffix)]
            break
    else:
        inner = f"{path.name}.out"
    name = _safe_name(inner) or "decompressed.bin"
    result.entries_seen = 1
    try:
        with opener(path, "rb") as src:
            data = src.read(limits.max_total + 1)
    except Exception as exc:  # noqa: BLE001
        result.error = f"decompression failed: {exc}"
        return
    if len(data) > limits.max_total:
        result.error = "decompressed stream exceeds total size budget"
        return
    unit = _write_unit(out_dir, name, data, path.name, set(), limits)
    if unit is not None:
        result.units.append(unit)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def extract(path: Path, out_dir: Path) -> ExtractResult:
    """Unpack `path` into `out_dir`, returning every detonatable artifact.

    Never raises: an unreadable container comes back with `error` populated so
    the caller can surface it instead of pretending the run succeeded.
    """
    result = ExtractResult()
    if not path.exists():
        result.error = f"archive not found: {path}"
        return result

    kind = _sniff_container(path)
    result.container = kind
    if not kind:
        result.error = "not a recognised archive container"
        return result

    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        result.error = f"could not create extraction directory: {exc}"
        return result

    limits = _Limits()
    try:
        if kind == "zip":
            _extract_zip(path, out_dir, result, limits)
        elif kind == "tar":
            _extract_tar(path, out_dir, result, limits)
        elif kind == "7z":
            _extract_7z(path, out_dir, result, limits)
        elif kind == "rar":
            _extract_rar(path, out_dir, result, limits)
        elif kind in ("gz", "bz2", "xz"):
            _extract_single_stream(path, out_dir, result, kind, limits)
        else:
            result.error = f"unsupported container type: {kind}"
    except Exception as exc:  # noqa: BLE001 - surface, never swallow
        logger.warning("archive extraction failed for %s: %s", path, exc)
        result.error = f"{type(exc).__name__}: {exc}"

    if not result.units and not result.error:
        result.error = (
            "archive contained no detonatable files "
            f"(entries seen: {result.entries_seen}, skipped: {result.entries_skipped})"
        )
    return result


__all__ = ["Unit", "ExtractResult", "extract", "is_archive", "password_candidates"]
