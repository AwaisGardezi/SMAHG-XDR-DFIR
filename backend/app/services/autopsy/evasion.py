"""Deterministic adversarial mutation engine — weaponise a sample against its own detector.

Why this module exists
----------------------
A verdict on one file answers "what is this *now*". It does not answer the
question an adversary asks: "what does the detector do when I change one field?"
Real malware families ship polymorphic builders precisely because a single
static artefact is a single static detection. This engine produces the second
half of the evidence: the same sample, mutated in the ways real evasive malware
mutates itself, re-submitted to the full autopsy pipeline.

Two rules make the result trustworthy rather than theatrical:

**Reproducibility.** Every mutator is driven by a 64-bit xorshift generator
seeded from the caller's seed plus the mutator id. The same sample and seed
always produce byte-identical mutants, so a reviewer can re-run the arena and
get the same table. No ``random`` module, no time, no OS entropy.

**Honesty about damage.** A mutation can fail in two different ways: the
detector can miss the sample (evasion) or the file can stop being a valid file
(corruption). Those are recorded separately. Every mutator declares a ``risk``
class — ``safe`` (container/metadata level, format still parses), ``structural``
(headers or bytecode touched, the loader may reject it) and ``semantic``
(behaviour may genuinely change) — and the arena never silently scores a
corrupted mutant as a detection failure. Mutation never runs the sample and
never writes to disk; it is pure bytes in, bytes out.
"""
from __future__ import annotations

import base64
import io
import re
import struct
import zipfile
from dataclasses import dataclass, field

# --------------------------------------------------------------------------- #
# deterministic pseudo-randomness
# --------------------------------------------------------------------------- #
_MASK64 = 0xFFFFFFFFFFFFFFFF


class Prng:
    """xorshift64* — small, fast, and identical on every interpreter.

    ``random.Random`` would work too, but its higher-level helpers (``shuffle``,
    ``sample``) have changed implementation between Python releases. An arena
    run that a judge cannot reproduce is a story, not evidence, so the generator
    is spelled out here.
    """

    __slots__ = ("state",)

    def __init__(self, seed: int) -> None:
        state = int(seed) & _MASK64
        # Zero is a fixed point of xorshift; substitute the golden-ratio constant.
        self.state = state or 0x9E3779B97F4A7C15

    def next_u64(self) -> int:
        x = self.state
        x ^= (x << 13) & _MASK64
        x ^= x >> 7
        x ^= (x << 17) & _MASK64
        self.state = x & _MASK64
        return (self.state * 0x2545F4914F6CDD1D) & _MASK64

    def below(self, bound: int) -> int:
        if bound <= 0:
            return 0
        return self.next_u64() % bound

    def byte(self) -> int:
        return self.next_u64() & 0xFF

    def between(self, low: int, high: int) -> int:
        if high <= low:
            return low
        return low + self.below(high - low + 1)

    def randbytes(self, count: int) -> bytes:
        out = bytearray(count)
        for index in range(count):
            out[index] = self.byte()
        return bytes(out)

    def choice(self, items):
        return items[self.below(len(items))] if items else None


def _seed_for(seed: int, key: str) -> int:
    """Mix the run seed with a mutator id so each mutant draws a distinct stream."""
    value = 0xCBF29CE484222325
    for char in key.encode("utf-8"):
        value ^= char
        value = (value * 0x100000001B3) & _MASK64
    return (value ^ (int(seed) & _MASK64)) & _MASK64


# --------------------------------------------------------------------------- #
# mutator catalogue
# --------------------------------------------------------------------------- #
#: Mutation families group the table in the UI and in the metrics. They are
#: descriptive, not a severity scale: "metadata" mutations are the cheapest
#: evasion an actor can buy, "obfuscation" ones cost the most effort.
FAMILIES: dict[str, str] = {
    "metadata": "Metadata / header",
    "container": "Container / packaging",
    "bytecode": "Byte-level polymorphism",
    "obfuscation": "Code obfuscation",
    "delivery": "Delivery wrapper",
}

#: ``safe``     — the format still parses; the change is legal in that format.
#: ``structural`` — headers/bytecode touched; the loader may reject the file.
#: ``semantic`` — behaviour may change; a verdict shift is not proof of evasion.
RISK_CLASSES: dict[str, str] = {
    "safe": "Format-legal change; parse integrity expected to hold",
    "structural": "Structure touched; a parse failure is damage, not evasion",
    "semantic": "Behaviour may change; treat a verdict shift as a hypothesis",
}


@dataclass(frozen=True)
class Mutator:
    id: str
    name: str
    family: str
    risk: str
    description: str
    formats: tuple[str, ...] = ("*",)
    cost: str = "cheap"

    def applicable(self, fmt: str) -> bool:
        return self.formats == ("*",) or fmt in self.formats


MUTATORS: tuple[Mutator, ...] = (
    # ── metadata / header ────────────────────────────────────────────────
    Mutator(
        "pe_timestamp_stomp",
        "Timestamp stomp",
        "metadata",
        "safe",
        "Zeroes the COFF TimeDateStamp — the single cheapest way to break build-date "
        "correlation and many family signatures.",
        ("pe", "dotnet"),
    ),
    Mutator(
        "pe_section_rename",
        "Section rename",
        "metadata",
        "safe",
        "Replaces every section name with random printable text. The Windows loader "
        "ignores names, so the file still runs while name-based heuristics go blind.",
        ("pe", "dotnet"),
    ),
    Mutator(
        "pe_checksum_zero",
        "Checksum wipe",
        "metadata",
        "safe",
        "Zeroes OptionalHeader.CheckSum, a field packers routinely leave stale.",
        ("pe", "dotnet"),
    ),
    Mutator(
        "pe_debug_strip",
        "Debug directory strip",
        "metadata",
        "safe",
        "Clears the debug data directory so the embedded PDB path disappears — the "
        "cheapest attribution signal an actor can remove.",
        ("pe", "dotnet"),
    ),
    Mutator(
        "pe_rich_strip",
        "Rich header strip",
        "metadata",
        "safe",
        "Erases the Rich/DanS compiler fingerprint between the DOS stub and the PE "
        "header, defeating toolchain attribution.",
        ("pe", "dotnet"),
    ),
    Mutator(
        "pe_cert_strip",
        "Authenticode strip",
        "metadata",
        "safe",
        "Clears the certificate table directory. The file loads unsigned, and "
        "provenance analysis loses its strongest anchor.",
        ("pe", "dotnet"),
    ),
    Mutator(
        "pe_import_shuffle",
        "Import table shuffle",
        "metadata",
        "structural",
        "Reverses the order of import descriptors. Semantics are unchanged but the "
        "imphash — a core family fingerprint — becomes a different value.",
        ("pe", "dotnet"),
    ),
    # ── container / packaging ────────────────────────────────────────────
    Mutator(
        "overlay_append",
        "Entropy overlay",
        "container",
        "safe",
        "Appends 4–16 KB of seeded high-entropy bytes after the last section, the "
        "shape of a dropper stub appended to a signed binary.",
    ),
    Mutator(
        "tail_pad",
        "Alignment padding",
        "container",
        "safe",
        "Pads the file to a 4 KB boundary plus 512 bytes of zeros. Content is "
        "untouched; size-class and fuzzy-hash signatures shift.",
    ),
    Mutator(
        "zip_recompress",
        "Archive recompression",
        "container",
        "safe",
        "Rebuilds a ZIP/APK/JAR with a different deflate level. Every byte offset "
        "and the whole-file hash change while the extracted content is identical — "
        "the standard first step of APK repackaging.",
        ("apk", "aab", "jar", "zip", "ooxml", "docx", "xlsx", "pptx"),
        "rebuild",
    ),
    Mutator(
        "zip_comment",
        "Archive comment inject",
        "container",
        "safe",
        "Writes a 64-byte archive comment. Valid ZIP, new SHA-256, zero content "
        "change.",
        ("apk", "aab", "jar", "zip", "ooxml", "docx", "xlsx", "pptx"),
        "rebuild",
    ),
    Mutator(
        "zip_extra_pad",
        "Per-entry extra field",
        "container",
        "safe",
        "Adds a 40-byte extra field to every entry, the padding trick used to "
        "re-align a repackaged APK without touching code.",
        ("apk", "aab", "jar", "zip", "ooxml", "docx", "xlsx", "pptx"),
        "rebuild",
    ),
    Mutator(
        "dex_checksum_wipe",
        "DEX checksum wipe",
        "container",
        "safe",
        "Zeroes the Adler-32 checksum and SHA-1 signature of every classes*.dex. "
        "Android recomputes both at load time, so the code runs while "
        "checksum-anchored detections stop matching.",
        ("apk", "aab", "dex"),
        "rebuild",
    ),
    Mutator(
        "apk_asset_inject",
        "Asset injection",
        "container",
        "safe",
        "Adds one inert asset entry — the shape of a bundled stage-two payload, and "
        "a change no whole-file hash survives.",
        ("apk", "aab", "jar"),
        "rebuild",
    ),
    # ── byte-level polymorphism ──────────────────────────────────────────
    Mutator(
        "byte_flip_sparse",
        "Sparse bit flips",
        "bytecode",
        "structural",
        "Flips one bit in a handful of pseudo-random positions past the first 4 KB — "
        "a polymorphic engine's minimal viable change.",
        ("pe", "dotnet", "elf", "macho", "dex", "class", "script", "text", "generic", "document", "pdf", "ole", "rtf"),
    ),
    Mutator(
        "byte_flip_dense",
        "Dense bit flips",
        "bytecode",
        "structural",
        "Flips one bit roughly every 512 bytes past the first 4 KB, forcing every "
        "whole-file hash and fuzzy hash to a new value.",
        ("pe", "dotnet", "elf", "macho", "dex", "class", "script", "text", "generic", "document", "pdf", "ole", "rtf"),
    ),
    Mutator(
        "nop_fill",
        "NOP sled injection",
        "bytecode",
        "structural",
        "Overwrites a 256-byte run in the body with 0x90. Classic sled padding that "
        "also destroys inline signatures.",
        ("pe", "dotnet", "elf", "macho", "dex", "class", "script", "text", "generic"),
    ),
    Mutator(
        "entropy_bomb",
        "High-entropy payload",
        "bytecode",
        "safe",
        "Appends 64 KB of random bytes, mimicking an encrypted second stage and "
        "pushing file entropy toward the packed-file band.",
    ),
    # ── obfuscation ──────────────────────────────────────────────────────
    Mutator(
        "string_xor",
        "String XOR obfuscation",
        "obfuscation",
        "semantic",
        "XOR-encodes up to 300 printable string runs with a per-run key. Plaintext "
        "YARA strings and indicator extraction go dark; the file may still run.",
        ("pe", "dotnet", "elf", "macho", "dex", "class", "script", "text", "generic", "document"),
    ),
    Mutator(
        "script_wrap_base64",
        "Base64 execution wrapper",
        "obfuscation",
        "semantic",
        "Wraps a script in a base64 decode-and-execute stub, the most common "
        "one-line dropper transformation.",
        ("script", "text"),
    ),
    Mutator(
        "comment_inject",
        "Comment injection",
        "obfuscation",
        "safe",
        "Prepends inert comment lines, shifting every line number and breaking "
        "line-anchored signatures.",
        ("script", "text"),
    ),
    # ── delivery ─────────────────────────────────────────────────────────
    Mutator(
        "mz_prepend",
        "MZ stub prepend",
        "delivery",
        "semantic",
        "Prepends a minimal MZ header so a non-PE payload claims to be an executable "
        "— a classic extension-confusion delivery trick.",
        ("script", "text", "document", "generic"),
    ),
)

MUTATOR_BY_ID: dict[str, Mutator] = {mutator.id: mutator for mutator in MUTATORS}


# --------------------------------------------------------------------------- #
# PE structure reader (bounded, never trusts a length)
# --------------------------------------------------------------------------- #
@dataclass
class PeLayout:
    e_lfanew: int
    coff: int
    opt: int
    opt_size: int
    magic: int
    sections: list[dict] = field(default_factory=list)

    @property
    def is_64(self) -> bool:
        return self.magic == 0x20B

    @property
    def data_dir(self) -> int:
        return self.opt + (112 if self.is_64 else 96)

    @property
    def dir_count(self) -> int:
        return 16


def _pe_layout(data: bytes) -> PeLayout | None:
    """Read the PE header chain with every offset bounds-checked.

    A malformed header returns ``None`` rather than raising: the mutator simply
    reports "not applicable", which is more useful than aborting a stress run.
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    except struct.error:
        return None
    if e_lfanew <= 0 or e_lfanew + 24 > len(data):
        return None
    if data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
        return None
    coff = e_lfanew + 4
    try:
        num_sections, = struct.unpack_from("<H", data, coff + 2)
        opt_size, = struct.unpack_from("<H", data, coff + 16)
    except struct.error:
        return None
    opt = coff + 20
    if opt + 2 > len(data):
        return None
    try:
        magic, = struct.unpack_from("<H", data, opt)
    except struct.error:
        return None
    if magic not in (0x10B, 0x20B):
        return None
    table = opt + opt_size
    sections: list[dict] = []
    for index in range(min(num_sections, 96)):
        base = table + index * 40
        if base + 40 > len(data):
            break
        name = data[base : base + 8]
        try:
            virtual_size, virtual_address, raw_size, raw_ptr = struct.unpack_from(
                "<IIII", data, base + 8
            )
        except struct.error:
            break
        sections.append(
            {
                "index": index,
                "name_offset": base,
                "virtual_size": virtual_size,
                "virtual_address": virtual_address,
                "raw_size": raw_size,
                "raw_ptr": raw_ptr,
            }
        )
    return PeLayout(e_lfanew, coff, opt, opt_size, magic, sections)


def _rva_to_offset(layout: PeLayout, rva: int) -> int | None:
    for section in layout.sections:
        start = section["virtual_address"]
        span = max(section["virtual_size"], section["raw_size"])
        if start <= rva < start + span:
            delta = rva - start
            if delta >= section["raw_size"]:
                return None
            return section["raw_ptr"] + delta
    return None


def _data_dir_entry(layout: PeLayout, index: int) -> tuple[int, int] | None:
    offset = layout.data_dir + index * 8
    return offset


# --------------------------------------------------------------------------- #
# mutation implementations
# --------------------------------------------------------------------------- #
MutationResult = tuple[bytes | None, dict]


def _noop(note: str) -> MutationResult:
    return None, {"applied": False, "note": note}


def _m_pe_timestamp(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    layout = _pe_layout(data)
    if layout is None:
        return _noop("not a parseable PE")
    out = bytearray(data)
    struct.pack_into("<I", out, layout.coff + 4, 0)
    return bytes(out), {"applied": True, "note": "TimeDateStamp zeroed", "fields": 1}


def _m_pe_section_rename(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    layout = _pe_layout(data)
    if layout is None or not layout.sections:
        return _noop("no section table")
    alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789"
    out = bytearray(data)
    for section in layout.sections:
        start = section["name_offset"]
        if start + 8 > len(out):
            continue
        for index in range(8):
            out[start + index] = alphabet[rng.below(len(alphabet))]
    return bytes(out), {
        "applied": True,
        "note": f"{len(layout.sections)} section name(s) randomised",
        "fields": len(layout.sections),
    }


def _m_pe_checksum_zero(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    layout = _pe_layout(data)
    if layout is None:
        return _noop("not a parseable PE")
    target = layout.opt + 64
    if target + 4 > len(data):
        return _noop("optional header truncated")
    out = bytearray(data)
    struct.pack_into("<I", out, target, 0)
    return bytes(out), {"applied": True, "note": "CheckSum zeroed", "fields": 1}


def _m_pe_debug_strip(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    layout = _pe_layout(data)
    if layout is None:
        return _noop("not a parseable PE")
    target = _data_dir_entry(layout, 6)
    if target is None or target + 8 > len(data):
        return _noop("no data directory")
    out = bytearray(data)
    out[target : target + 8] = b"\x00" * 8
    return bytes(out), {"applied": True, "note": "debug directory cleared", "fields": 1}


def _m_pe_rich_strip(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    layout = _pe_layout(data)
    if layout is None:
        return _noop("not a parseable PE")
    window_start = min(0x40, layout.e_lfanew)
    window = data[window_start : layout.e_lfanew]
    rich = window.find(b"Rich")
    if rich < 0:
        return _noop("no Rich header")
    dans = window.rfind(b"DanS", 0, rich)
    if dans < 0:
        return _noop("Rich header found without DanS")
    start = window_start + dans
    end = min(window_start + rich + 8, len(data))
    out = bytearray(data)
    out[start:end] = b"\x00" * (end - start)
    return bytes(out), {
        "applied": True,
        "note": f"{end - start} Rich header byte(s) zeroed",
        "fields": 1,
    }


def _m_pe_cert_strip(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    layout = _pe_layout(data)
    if layout is None:
        return _noop("not a parseable PE")
    target = _data_dir_entry(layout, 4)
    if target is None or target + 8 > len(data):
        return _noop("no data directory")
    out = bytearray(data)
    out[target : target + 8] = b"\x00" * 8
    return bytes(out), {"applied": True, "note": "certificate table detached", "fields": 1}


def _m_pe_import_shuffle(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    layout = _pe_layout(data)
    if layout is None:
        return _noop("not a parseable PE")
    entry = _data_dir_entry(layout, 1)
    if entry is None or entry + 8 > len(data):
        return _noop("no import directory")
    rva, size = struct.unpack_from("<II", data, entry)
    if rva == 0:
        return _noop("no imports")
    offset = _rva_to_offset(layout, rva)
    if offset is None or offset + 20 > len(data):
        return _noop("import directory not file-mapped")
    limit = min(len(data), offset + max(size, 20) + 20)
    descriptors: list[bytes] = []
    cursor = offset
    while cursor + 20 <= limit:
        chunk = data[cursor : cursor + 20]
        if chunk == b"\x00" * 20:
            break
        descriptors.append(chunk)
        cursor += 20
        if len(descriptors) >= 256:
            break
    if len(descriptors) < 2:
        return _noop("fewer than two import descriptors")
    out = bytearray(data)
    reversed_rows = list(reversed(descriptors))
    for index, chunk in enumerate(reversed_rows):
        out[offset + index * 20 : offset + index * 20 + 20] = chunk
    return bytes(out), {
        "applied": True,
        "note": f"{len(descriptors)} import descriptors reordered",
        "fields": len(descriptors),
    }


def _m_overlay_append(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    size = rng.between(4096, 16384)
    blob = rng.randbytes(size)
    return data + blob, {
        "applied": True,
        "note": f"{size} byte(s) of high-entropy overlay appended",
        "fields": 0,
        "added": size,
    }


def _m_tail_pad(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    size = len(data)
    target = ((size + 4095) // 4096) * 4096 + 512
    pad = target - size
    if pad <= 0:
        pad = 512
    return data + b"\x00" * pad, {
        "applied": True,
        "note": f"{pad} zero byte(s) appended for alignment",
        "fields": 0,
        "added": pad,
    }


def _rebuild_zip(data: bytes, transform, payload_transform=None) -> MutationResult:
    """Rewrite a ZIP-family container, optionally transforming entries.

    ``transform(new_info, old_info)`` may mutate metadata; ``payload_transform``
    receives ``(name, payload)`` and returns replacement bytes, which is how the
    DEX mutators reach inside an APK without unpacking it to disk.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as source:
            infos = source.infolist()
            if not infos:
                return _noop("empty archive")
            payloads: list[tuple[zipfile.ZipInfo, bytes]] = []
            for info in infos[:4000]:
                if info.flag_bits & 0x1:
                    return _noop("encrypted entry present")
                try:
                    payload = source.read(info.filename)
                except (RuntimeError, NotImplementedError, zipfile.BadZipFile):
                    return _noop("entry could not be decompressed")
                if payload_transform is not None and not info.is_dir():
                    payload = payload_transform(info.filename, payload)
                payloads.append((info, payload))
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as target:
            for info, payload in payloads:
                new = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                new.external_attr = info.external_attr
                new.internal_attr = info.internal_attr
                new.create_system = info.create_system
                new.compress_type = (
                    zipfile.ZIP_STORED if info.is_dir() else zipfile.ZIP_DEFLATED
                )
                transform(new, info)
                target.writestr(new, payload)
        return buffer.getvalue(), {"applied": True, "entries": len(payloads)}
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        return _noop(f"archive rewrite failed: {type(exc).__name__}")


def _m_zip_recompress(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    result, note = _rebuild_zip(data, lambda new, old: None)
    if result is None:
        return result, note
    note["note"] = f"{note['entries']} entr(ies) recompressed at deflate level 1"
    note["fields"] = 0
    return result, note


def _m_zip_comment(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    comment = ("AEGIS-" + base64.b16encode(rng.randbytes(24)).decode("ascii")).encode("ascii")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as source:
            infos = source.infolist()
            payloads = [(info, source.read(info.filename)) for info in infos[:4000]]
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as target:
            target.comment = comment
            for info, payload in payloads:
                new = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                new.external_attr = info.external_attr
                new.compress_type = zipfile.ZIP_STORED if info.is_dir() else zipfile.ZIP_DEFLATED
                target.writestr(new, payload)
        return buffer.getvalue(), {
            "applied": True,
            "note": f"{len(comment)} byte archive comment written",
            "fields": 0,
            "added": len(comment),
        }
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        return _noop(f"archive rewrite failed: {type(exc).__name__}")


def _m_zip_extra_pad(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    def add_extra(new: zipfile.ZipInfo, old: zipfile.ZipInfo) -> None:
        payload = rng.randbytes(36)
        new.extra = b"\xfe\xca" + struct.pack("<H", len(payload)) + payload

    result, note = _rebuild_zip(data, add_extra)
    if result is None:
        return result, note
    note["note"] = f"40 byte extra field added to {note['entries']} entr(ies)"
    note["fields"] = 0
    return result, note


_DEX_ENTRY = re.compile(r"^classes\d*\.dex$")


def _m_dex_checksum_wipe(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    """Zero the DEX Adler-32 checksum and SHA-1 signature.

    This is the standard first edit in a repackaging pipeline: Android's own
    loader recomputes both, so the code still runs, while naive integrity checks
    and checksum-anchored signatures no longer match.
    """
    touched = {"count": 0}

    def wipe(name: str, payload: bytes) -> bytes:
        if not _DEX_ENTRY.match(name.split("/")[-1] or "") or len(payload) < 0x70:
            return payload
        if payload[:4] != b"dex\n":
            return payload
        mutated = bytearray(payload)
        mutated[8:32] = b"\x00" * 24
        touched["count"] += 1
        return bytes(mutated)

    if fmt == "dex":
        if len(data) < 0x70 or data[:4] != b"dex\n":
            return _noop("not a DEX header")
        out = bytearray(data)
        out[8:32] = b"\x00" * 24
        return bytes(out), {"applied": True, "note": "DEX checksum and signature zeroed", "fields": 1}

    result, note = _rebuild_zip(data, lambda new, old: None, wipe)
    if result is None:
        return result, note
    if not touched["count"]:
        return _noop("no classes*.dex entry found")
    note["note"] = f"checksum and signature zeroed in {touched['count']} DEX file(s)"
    note["fields"] = touched["count"]
    return result, note


def _m_apk_asset_inject(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    """Add one inert asset entry — the shape of a bundled stage-two payload."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as source:
            infos = source.infolist()
            payloads = [(info, source.read(info.filename)) for info in infos[:4000]]
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as target:
            for info, payload in payloads:
                new = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                new.external_attr = info.external_attr
                new.compress_type = zipfile.ZIP_STORED if info.is_dir() else zipfile.ZIP_DEFLATED
                target.writestr(new, payload)
            probe = rng.randbytes(96)
            target.writestr("assets/aegis_probe.bin", b"AEGIS" + probe)
        return buffer.getvalue(), {
            "applied": True,
            "note": "inert 101-byte asset entry added",
            "fields": 1,
            "added": 101,
        }
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        return _noop(f"archive rewrite failed: {type(exc).__name__}")


def _flip_bits(data: bytes, rng: Prng, count: int, floor: int = 4096) -> MutationResult:
    if len(data) <= floor + 16:
        return _noop("file too small to mutate safely")
    out = bytearray(data)
    span = len(data) - floor
    positions = min(count, span)
    for _ in range(positions):
        index = floor + rng.below(span)
        bit = 1 << rng.below(8)
        out[index] ^= bit
    return bytes(out), {
        "applied": True,
        "note": f"{positions} bit(s) flipped past offset {floor}",
        "fields": positions,
    }


def _m_byte_flip_sparse(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    count = max(4, min(64, len(data) // 20_000))
    return _flip_bits(data, rng, count)


def _m_byte_flip_dense(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    count = max(16, min(4096, len(data) // 512))
    return _flip_bits(data, rng, count)


def _m_nop_fill(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    if len(data) < 2048:
        return _noop("file too small")
    start = rng.between(1024, max(1024, len(data) - 512))
    end = min(start + 256, len(data))
    out = bytearray(data)
    out[start:end] = b"\x90" * (end - start)
    return bytes(out), {
        "applied": True,
        "note": f"{end - start} byte(s) overwritten with NOP at offset {start}",
        "fields": end - start,
    }


def _m_entropy_bomb(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    blob = rng.randbytes(65536)
    return data + blob, {
        "applied": True,
        "note": "64 KB high-entropy blob appended",
        "fields": 0,
        "added": len(blob),
    }


_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{6,}")


def _m_string_xor(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    if len(data) < 1024:
        return _noop("file too small")
    floor = 1024
    out = bytearray(data)
    touched = 0
    for match in _PRINTABLE_RUN.finditer(data, floor):
        if touched >= 300:
            break
        key = rng.byte() | 0x01
        start, end = match.span()
        for index in range(start, end):
            out[index] = out[index] ^ key
        touched += 1
    if not touched:
        return _noop("no printable string runs found")
    return bytes(out), {
        "applied": True,
        "note": f"{touched} printable run(s) XOR-encoded",
        "fields": touched,
    }


def _m_script_wrap_base64(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    if not data.strip():
        return _noop("empty script")
    encoded = base64.b64encode(data).decode("ascii")
    stub = (
        "# AEGIS delivery wrapper\n"
        "import base64\n"
        f"exec(base64.b64decode('{encoded}'))\n"
    ).encode("utf-8")
    return stub, {
        "applied": True,
        "note": f"script wrapped in a base64 execution stub ({len(stub)} bytes)",
        "fields": 1,
    }


def _m_comment_inject(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    marker = rng.below(0xFFFF)
    header = (
        f"# aegis-mutation {marker:04x}\n" * 8
    ).encode("utf-8")
    return header + data, {
        "applied": True,
        "note": "8 inert comment lines prepended",
        "fields": 1,
        "added": len(header),
    }


def _m_mz_prepend(data: bytes, rng: Prng, fmt: str) -> MutationResult:
    if data[:2] == b"MZ":
        return _noop("payload already starts with MZ")
    stub = bytearray(b"MZ" + b"\x00" * 0x3A)
    stub += b"\x40\x00\x00\x00"  # e_lfanew points past the 64-byte stub
    stub += b"This program cannot be run in DOS mode.\r\n$"
    stub += b"\x00" * max(0, 0x80 - len(stub))
    return bytes(stub) + data, {
        "applied": True,
        "note": f"{len(stub)} byte DOS stub prepended",
        "fields": 1,
        "added": len(stub),
    }


_IMPL = {
    "pe_timestamp_stomp": _m_pe_timestamp,
    "pe_section_rename": _m_pe_section_rename,
    "pe_checksum_zero": _m_pe_checksum_zero,
    "pe_debug_strip": _m_pe_debug_strip,
    "pe_rich_strip": _m_pe_rich_strip,
    "pe_cert_strip": _m_pe_cert_strip,
    "pe_import_shuffle": _m_pe_import_shuffle,
    "overlay_append": _m_overlay_append,
    "tail_pad": _m_tail_pad,
    "zip_recompress": _m_zip_recompress,
    "zip_comment": _m_zip_comment,
    "zip_extra_pad": _m_zip_extra_pad,
    "dex_checksum_wipe": _m_dex_checksum_wipe,
    "apk_asset_inject": _m_apk_asset_inject,
    "byte_flip_sparse": _m_byte_flip_sparse,
    "byte_flip_dense": _m_byte_flip_dense,
    "nop_fill": _m_nop_fill,
    "entropy_bomb": _m_entropy_bomb,
    "string_xor": _m_string_xor,
    "script_wrap_base64": _m_script_wrap_base64,
    "comment_inject": _m_comment_inject,
    "mz_prepend": _m_mz_prepend,
}


# --------------------------------------------------------------------------- #
# planning
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Step:
    """One planned trial: a chain of mutations applied in order."""

    key: str
    generation: int
    chain: tuple[tuple[str, int], ...]

    @property
    def mutator_ids(self) -> tuple[str, ...]:
        return tuple(item[0] for item in self.chain)

    @property
    def label(self) -> str:
        return " + ".join(
            MUTATOR_BY_ID[mid].name for mid in self.mutator_ids if mid in MUTATOR_BY_ID
        )

    @property
    def family(self) -> str:
        first = self.mutator_ids[0] if self.mutator_ids else ""
        mutator = MUTATOR_BY_ID.get(first)
        return mutator.family if mutator else "metadata"

    @property
    def risk(self) -> str:
        """A chain is only as safe as its riskiest link."""
        order = {"safe": 0, "structural": 1, "semantic": 2}
        worst = "safe"
        for mid in self.mutator_ids:
            mutator = MUTATOR_BY_ID.get(mid)
            if mutator and order.get(mutator.risk, 0) > order.get(worst, 0):
                worst = mutator.risk
        return worst

    def as_dict(self) -> dict:
        return {
            "key": self.key,
            "generation": self.generation,
            "label": self.label,
            "family": self.family,
            "risk": self.risk,
            "mutators": [
                {
                    "id": mid,
                    "name": MUTATOR_BY_ID[mid].name if mid in MUTATOR_BY_ID else mid,
                    "seed": seed,
                }
                for mid, seed in self.chain
            ],
        }


#: Second-generation pairings. The point of stacking is that real builders do
#: not ship one trick: a repackaged APK is recompressed *and* padded, a packed
#: PE is timestamp-stomped *and* overlay-appended. These pairs are chosen to
#: cross families so the curve measures composition, not repetition.
_COMBOS: tuple[tuple[str, ...], ...] = (
    ("pe_timestamp_stomp", "pe_section_rename"),
    ("overlay_append", "string_xor"),
    ("zip_recompress", "zip_extra_pad"),
    ("byte_flip_sparse", "overlay_append"),
    ("pe_rich_strip", "pe_cert_strip"),
    ("comment_inject", "script_wrap_base64"),
)


def applicable_mutators(fmt: str) -> list[Mutator]:
    return [mutator for mutator in MUTATORS if mutator.applicable(fmt)]


def plan(
    fmt: str,
    *,
    seed: int = 1337,
    max_steps: int = 18,
    generations: int = 2,
) -> list[Step]:
    """Build the trial plan for *fmt*, deterministically and bounded.

    Generation 1 is drawn **round-robin across families**, not in catalogue
    order. Taking the first N entries would spend a short plan entirely on PE
    header fields, and a table of eight metadata mutations says far less about a
    detector than eight mutations that each attack a different layer. Order
    inside a family is preserved, and the family order is fixed, so the plan is
    still reproducible.
    """
    queues: list[list[str]] = []
    for family in FAMILIES:
        queue = [mutator.id for mutator in applicable_mutators(fmt) if mutator.family == family]
        if queue:
            queues.append(queue)

    picked: list[str] = []
    while len(picked) < max_steps and any(queues):
        for queue in queues:
            if not queue or len(picked) >= max_steps:
                continue
            picked.append(queue.pop(0))

    steps: list[Step] = []
    for index, mid in enumerate(picked):
        steps.append(
            Step(
                key=f"g1-{index:02d}-{mid}",
                generation=1,
                chain=((mid, _seed_for(seed, f"{mid}:{index}")),),
            )
        )
    if generations < 2:
        return steps
    available = {mutator.id for mutator in applicable_mutators(fmt)}
    for index, combo in enumerate(_COMBOS):
        if len(steps) >= max_steps:
            break
        if not all(mid in available for mid in combo):
            continue
        chain = tuple(
            (mid, _seed_for(seed, f"{mid}:g2:{index}:{position}"))
            for position, mid in enumerate(combo)
        )
        steps.append(
            Step(key=f"g2-{index:02d}-{'+'.join(combo)}", generation=2, chain=chain)
        )
    return steps


def build(data: bytes, step: Step) -> tuple[bytes | None, dict]:
    """Apply a step's chain. Returns ``(bytes, notes)``; ``None`` = inapplicable."""
    current = data
    notes: list[dict] = []
    total_added = 0
    total_fields = 0
    for mid, seed in step.chain:
        impl = _IMPL.get(mid)
        if impl is None:
            return None, {"applied": False, "note": f"unknown mutator {mid}", "steps": notes}
        mutated, note = impl(current, Prng(seed), "")
        notes.append({"mutator": mid, **note})
        if mutated is None:
            return None, {
                "applied": False,
                "note": note.get("note") or "not applicable",
                "steps": notes,
            }
        total_added += int(note.get("added") or 0)
        total_fields += int(note.get("fields") or 0)
        current = mutated
    return current, {
        "applied": True,
        "note": "; ".join(note.get("note", "") for note in notes),
        "steps": notes,
        "added": total_added,
        "fields": total_fields,
    }


def catalog() -> list[dict]:
    """Machine-readable mutator catalogue for the API and the UI."""
    return [
        {
            "id": mutator.id,
            "name": mutator.name,
            "family": mutator.family,
            "family_label": FAMILIES.get(mutator.family, mutator.family),
            "risk": mutator.risk,
            "risk_label": RISK_CLASSES.get(mutator.risk, mutator.risk),
            "description": mutator.description,
            "formats": list(mutator.formats),
            "cost": mutator.cost,
        }
        for mutator in MUTATORS
    ]
