"""Dalvik executable (DEX) reader.

A DEX is a database, not a program listing. Its header points at string, type,
proto, field, method and class tables; the code itself lives in ``code_item``
structures reached through ``class_data_item``. A useful static report needs the
*references* (which platform APIs the app can call) and the *inventory* (which
classes exist), because that is where capability evidence lives.

This reader is deliberately tolerant: Android malware is routinely malformed to
break tooling, so every table is bounds-checked and a damaged table produces a
warning instead of an exception. It also verifies the header's own integrity:

* ``checksum`` is Adler-32 over bytes 12..end;
* ``signature`` is SHA-1 over bytes 32..end.

A mismatch is strong, checkable evidence that the file was edited after
compilation - the normal state of a repackaged or injected APK - and it is
reported, never silently ignored.
"""
from __future__ import annotations

import hashlib
import struct
import zlib

from .common import entropy

MAX_STRINGS = 400_000
MAX_METHODS = 80_000
MAX_CLASSES = 20_000

#: Class prefixes whose methods are worth keeping individually. A full method
#: table can hold 65k rows; the report only needs the platform surface that
#: carries capability meaning, not every getter of every generated class.
INTERESTING_PREFIXES = (
    "Landroid/",
    "Landroidx/",
    "Ldalvik/",
    "Ljavax/crypto/",
    "Ljavax/net/",
    "Ljava/io/",
    "Ljava/lang/Runtime",
    "Ljava/lang/ProcessBuilder",
    "Ljava/lang/System",
    "Ljava/lang/reflect/",
    "Ljava/net/",
    "Ljava/security/",
    "Ljava/util/zip/",
    "Lokhttp3/",
    "Lokhttp3/internal/",
    "Lretrofit2/",
    "Lorg/apache/http/",
    "Lorg/json/",
    "Lkotlin/",
    "Lcom/google/android/",
    "Lcom/facebook/",
    "Lio/reactivex/",
)


def is_dex(data: bytes) -> bool:
    return len(data) >= 8 and data[:4] == b"dex\n" and data[7] == 0


def _uleb128(data: bytes, offset: int, limit: int) -> tuple[int, int]:
    result = 0
    shift = 0
    for _ in range(5):
        if offset >= limit:
            raise ValueError("truncated uleb128")
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, offset
        shift += 7
    raise ValueError("uleb128 longer than 5 bytes")


def _mutf8(data: bytes, offset: int, limit: int) -> str:
    """Decode a MUTF-8 string (NUL-terminated) at *offset*."""
    end = data.find(b"\x00", offset, limit)
    if end < 0:
        end = limit
    return data[offset:end].decode("utf-8", "replace")


def _descriptor(strings: list[str], index: int) -> str:
    if 0 <= index < len(strings):
        return strings[index]
    return ""


def _access_flags(value: int) -> list[str]:
    names: list[str] = []
    for bit, label in (
        (0x1, "public"),
        (0x2, "private"),
        (0x4, "protected"),
        (0x8, "static"),
        (0x10, "final"),
        (0x20, "synchronized"),
        (0x40, "volatile"),
        (0x100, "native"),
        (0x200, "interface"),
        (0x400, "abstract"),
        (0x1000, "synthetic"),
        (0x2000, "annotation"),
        (0x4000, "enum"),
        (0x10000, "constructor"),
        (0x20000, "declared_synchronized"),
    ):
        if value & bit:
            names.append(label)
    return names


def parse(
    data: bytes,
    *,
    collect_strings: bool = True,
    string_limit: int = MAX_STRINGS,
    api_limit: int = 4000,
) -> dict:
    """Parse *data* as a DEX and return an evidence-shaped inventory.

    Internal keys (``_strings``, ``_method_refs``) are consumed by the caller
    and are never persisted; everything else is JSON-safe.
    """
    if len(data) < 0x70:
        raise ValueError("DEX shorter than its 112-byte header")
    magic = data[:8]
    version = magic[4:7].decode("ascii", "replace")

    def u32(offset: int) -> int:
        return struct.unpack_from("<I", data, offset)[0]

    file_size = u32(32)
    header_size = u32(36)
    string_ids_size = u32(56)
    string_ids_off = u32(60)
    type_ids_size = u32(64)
    type_ids_off = u32(68)
    proto_ids_size = u32(72)
    proto_ids_off = u32(76)
    field_ids_size = u32(80)
    field_ids_off = u32(84)
    method_ids_size = u32(88)
    method_ids_off = u32(92)
    class_defs_size = u32(96)
    class_defs_off = u32(100)

    warnings: list[str] = []
    if header_size < 0x70:
        warnings.append(f"implausible header size {header_size}")
    if file_size and file_size != len(data):
        warnings.append(f"header declares {file_size} bytes, file has {len(data)}")
    if string_ids_size > MAX_STRINGS:
        warnings.append(f"string table capped: {string_ids_size} entries")
    if method_ids_size > MAX_METHODS:
        warnings.append(f"method table capped: {method_ids_size} entries")
    if class_defs_size > MAX_CLASSES:
        warnings.append(f"class table capped: {class_defs_size} entries")

    # --- integrity ------------------------------------------------------- #
    expected_checksum = u32(8)
    actual_checksum = zlib.adler32(data[12:]) & 0xFFFFFFFF
    expected_signature = data[12:32]
    actual_signature = hashlib.sha1(data[32:]).digest()
    checksum_ok = expected_checksum == actual_checksum
    signature_ok = expected_signature == actual_signature
    if not checksum_ok:
        warnings.append("Adler-32 checksum does not match (file modified after build)")
    if not signature_ok:
        warnings.append("SHA-1 signature does not match (file modified after build)")

    # --- string table ---------------------------------------------------- #
    strings: list[str] = []
    string_count = 0
    if not string_ids_off or string_ids_off + min(string_ids_size, 4) * 4 > len(data):
        warnings.append("string id table out of bounds")
    else:
        string_count = min(string_ids_size, string_limit)
        for index in range(string_count):
            offset = u32(string_ids_off + index * 4)
            if offset >= len(data):
                strings.append("")
                continue
            try:
                _utf16_len, cursor = _uleb128(data, offset, len(data))
                strings.append(_mutf8(data, cursor, len(data)))
            except ValueError:
                strings.append("")
        if string_ids_size > string_count:
            warnings.append(f"only first {string_count} strings decoded")

    # --- type table ------------------------------------------------------ #
    types: list[str] = []
    if type_ids_off and type_ids_off + min(type_ids_size, 4) * 4 <= len(data):
        for index in range(min(type_ids_size, len(strings))):
            types.append(_descriptor(strings, u32(type_ids_off + index * 4)))
    elif type_ids_size:
        warnings.append("type id table out of bounds")

    # --- method table ---------------------------------------------------- #
    method_refs: list[str] = []
    interesting: list[str] = []
    method_count = 0
    if method_ids_off and method_ids_off + min(method_ids_size, 4) * 8 <= len(data):
        method_count = method_ids_size
        limit = min(method_ids_size, MAX_METHODS)
        for index in range(limit):
            base = method_ids_off + index * 8
            class_idx, proto_idx, name_idx = struct.unpack_from("<HHI", data, base)
            if class_idx >= len(types) or name_idx >= len(strings):
                continue
            descriptor = types[class_idx]
            name = strings[name_idx]
            if not name or name.startswith("<"):
                # <init>/<clinit> carry no capability meaning.
                if not descriptor.startswith(INTERESTING_PREFIXES):
                    continue
                name = name or "?"
            ref = f"{descriptor}->{name}"
            if descriptor.startswith(INTERESTING_PREFIXES) and len(interesting) < api_limit:
                interesting.append(ref)
                method_refs.append(ref)
        if method_ids_size > limit:
            warnings.append(f"method table capped at {limit} entries")
    elif method_ids_size:
        warnings.append("method id table out of bounds")

    # --- class table ----------------------------------------------------- #
    classes: list[dict] = []
    class_count = 0
    if class_defs_off and class_defs_off + min(class_defs_size, 2) * 32 <= len(data):
        class_count = class_defs_size
        for index in range(min(class_defs_size, MAX_CLASSES)):
            base = class_defs_off + index * 32
            (
                class_idx,
                access,
                super_idx,
                _interfaces,
                source_idx,
                _annotations,
                _class_data,
                _static_values,
            ) = struct.unpack_from("<IIIIIIII", data, base)
            if class_idx >= len(types):
                continue
            classes.append(
                {
                    "name": types[class_idx],
                    "super": _descriptor(types, super_idx) if super_idx != 0xFFFFFFFF else "",
                    "source": _descriptor(strings, source_idx) if source_idx != 0xFFFFFFFF else "",
                    "access": _access_flags(access),
                }
            )
        if class_defs_size > MAX_CLASSES:
            warnings.append(f"class table capped at {MAX_CLASSES} entries")
    elif class_defs_size:
        warnings.append("class def table out of bounds")

    # A native or multi-dex app can have a DEX with no class defs at all; that
    # is a legitimate state, but worth stating.
    if not classes and not warnings:
        warnings.append("DEX declares no classes (empty or loader stub)")

    return {
        "version": version,
        "checksum_ok": checksum_ok,
        "signature_ok": signature_ok,
        "expected_checksum": f"{expected_checksum:08x}",
        "actual_checksum": f"{actual_checksum:08x}",
        "file_size": file_size,
        "actual_size": len(data),
        "string_count": string_ids_size,
        "type_count": type_ids_size,
        "proto_count": proto_ids_size,
        "field_count": field_ids_size,
        "method_count": method_count,
        "class_count": class_count,
        "classes": classes[:1500],
        "interesting_methods": interesting[:api_limit],
        "warnings": warnings,
        "entropy": entropy(data),
        "_strings": strings if collect_strings else [],
        "_method_refs": method_refs,
    }


def strings_of(parsed: dict) -> list[str]:
    return list(parsed.get("_strings") or [])
