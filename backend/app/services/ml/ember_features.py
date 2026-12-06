"""EMBER v2-compatible PE feature extraction (2 381 dimensions).

This is a vendored, dependency-reduced adaptation of Elastic's EMBER feature
extractor (``ember/features.py``, MIT licensed, © Elastic). The layout and the
semantics are kept **bit-for-bit compatible** with EMBER 2018 ``feature_version=2``
so a model trained on the published dataset can score files this platform
receives:

===============  ======  =====================================================
group            dims    content
===============  ======  =====================================================
histogram          256   normalised byte-value histogram
byteentropy        256   16×16 byte/entropy joint histogram
strings            104   printable-string statistics + 96-char histogram
general             10   size, vsize, imports/exports, flags, symbols
header              62   COFF/optional header, hashed enumerations
section            255   5 counts + 5×50 hashed section properties
imports           1280   256 hashed libraries + 1024 hashed ``lib:function``
exports            128   hashed export names
datadirectories     30   15 × (size, RVA)
===============  ======  =====================================================

Two deliberate changes from upstream:

* **No scikit-learn at runtime.** EMBER hashes tokens with
  ``FeatureHasher(n, alternate_sign=True)``. We reproduce its MurmurHash3 +
  signed-bucket scheme with NumPy (verified identical against scikit-learn),
  which keeps inference to NumPy + LightGBM + LIEF.
* **Traceability.** The hashed groups are otherwise opaque ("feature #812"), so
  the extractor records which tokens landed in which bucket. A prediction can
  therefore say *why* the model fired instead of showing an index.

LIEF is imported lazily and a parse failure is data, not an exception: the
service degrades to a SKIPPED stage rather than failing an analysis.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

import numpy as np

FEATURE_VERSION = 2
FEATURE_DIM = 2381

#: Ordered groups. Keep in the same order as the vector is assembled.
FEATURE_GROUPS: tuple[tuple[str, int, int], ...] = (
    ("byte_histogram", 0, 256),
    ("byte_entropy", 256, 512),
    ("strings", 512, 616),
    ("general", 616, 626),
    ("header", 626, 688),
    ("sections", 688, 943),
    ("imports", 943, 2223),
    ("exports", 2223, 2351),
    ("data_directories", 2351, 2381),
)

_GROUP_LABELS = {
    "byte_histogram": "Byte-value distribution",
    "byte_entropy": "Byte / local-entropy joint distribution",
    "strings": "Printable strings",
    "general": "General file facts",
    "header": "PE header",
    "sections": "PE sections",
    "imports": "Imported libraries and functions",
    "exports": "Exported functions",
    "data_directories": "PE data directories",
}

# Non-hashed positions that deserve a human label.
_STRING_LABELS = [
    "number of strings", "average string length", "printable characters",
    *[f"printable byte 0x{0x20 + i:02x} frequency" for i in range(96)],
    "string entropy", "C:\\ path count", "URL count", "HKEY_ count", "MZ count",
]
_GENERAL_LABELS = [
    "file size", "virtual size", "has debug", "export count", "import count",
    "has relocations", "has resources", "has Authenticode signature",
    "has TLS", "symbol count",
]
_HEADER_LABELS = [
    "COFF timestamp", "machine (hashed)", "COFF characteristics (hashed)",
    "subsystem (hashed)", "DLL characteristics (hashed)", "optional magic (hashed)",
    "major image version", "minor image version", "major linker version",
    "minor linker version", "major OS version", "minor OS version",
    "major subsystem version", "minor subsystem version", "size of code",
    "size of headers", "size of heap commit",
]
_SECTION_LABELS = [
    "section count", "zero-size sections", "unnamed sections",
    "read+execute sections", "writable sections",
    "section name:size (hashed)", "section name:entropy (hashed)",
    "section name:vsize (hashed)", "entry-point section name (hashed)",
    "entry-point section characteristics (hashed)",
]
_DATA_DIR_NAMES = [
    "export table", "import table", "resource table", "exception table",
    "certificate table", "base relocation table", "debug", "architecture",
    "global pointer", "TLS table", "load config table", "bound import", "IAT",
    "delay import descriptor", "CLR runtime header",
]

# --------------------------------------------------------------------------- #
# feature hashing (scikit-learn FeatureHasher-compatible)
# --------------------------------------------------------------------------- #
def _murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32-bit — the hash scikit-learn's FeatureHasher uses."""
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    h = seed
    n = len(data)
    nblocks = n // 4
    for i in range(nblocks):
        k = int.from_bytes(data[i * 4:i * 4 + 4], "little")
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[nblocks * 4:]
    k = 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if len(tail) >= 1:
        k ^= tail[0]
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= n
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h


def _signed(h: int) -> int:
    return h - 0x100000000 if h >= 0x80000000 else h


def _hasher(
    tokens: Iterable[str],
    n_features: int,
    values: Iterable[float] | None = None,
    trace: dict[int, list[str]] | None = None,
    label: str = "",
) -> np.ndarray:
    """Signed feature hashing, identical to ``FeatureHasher(n, alternate_sign=True)``."""
    tokens = list(tokens)
    out = np.zeros(n_features, dtype=np.float32)
    if not tokens:
        return out
    if values is None:
        values = [1.0] * len(tokens)
    else:
        values = list(values)
    for token, value in zip(tokens, values):
        h = _signed(_murmur3_32(str(token).encode("utf-8")))
        idx = abs(h) % n_features
        out[idx] += (1.0 if h >= 0 else -1.0) * float(value)
        if trace is not None:
            bucket = trace.setdefault(idx, [])
            if len(bucket) < 3:
                pretty = f"{label}: {token}" if label else str(token)
                if pretty not in bucket:
                    bucket.append(pretty)
    return out


# --------------------------------------------------------------------------- #
# raw feature groups
# --------------------------------------------------------------------------- #
class _ByteHistogram:
    dim = 256

    def process(self, bytez: bytes) -> np.ndarray:
        counts = np.bincount(np.frombuffer(bytez, dtype=np.uint8), minlength=256)
        total = counts.sum()
        return (counts / total).astype(np.float32) if total else np.zeros(256, np.float32)


class _ByteEntropyHistogram:
    dim = 256
    window = 2048
    step = 1024

    def _bin(self, block: np.ndarray) -> tuple[int, np.ndarray]:
        counts = np.bincount(block >> 4, minlength=16)
        p = counts.astype(np.float32) / self.window
        wh = np.where(counts)[0]
        entropy = float(np.sum(-p[wh] * np.log2(p[wh])) * 2) if len(wh) else 0.0
        bin_idx = int(entropy * 2)
        if bin_idx == 16:
            bin_idx = 15
        return bin_idx, counts

    def process(self, bytez: bytes) -> np.ndarray:
        output = np.zeros((16, 16), dtype=np.float64)
        a = np.frombuffer(bytez, dtype=np.uint8)
        if a.shape[0] < self.window:
            bin_idx, counts = self._bin(a)
            output[bin_idx, :] += counts
        else:
            shape = a.shape[:-1] + (a.shape[-1] - self.window + 1, self.window)
            strides = a.strides + (a.strides[-1],)
            blocks = np.lib.stride_tricks.as_strided(a, shape=shape, strides=strides)[::self.step, :]
            for block in blocks:
                bin_idx, counts = self._bin(block)
                output[bin_idx, :] += counts
        total = output.sum()
        flat = output.flatten()
        return (flat / total).astype(np.float32) if total else flat.astype(np.float32)


_ALLSTRINGS = re.compile(rb"[\x20-\x7f]{5,}")
_PATHS = re.compile(rb"c:\\", re.IGNORECASE)
_URLS = re.compile(rb"https?://", re.IGNORECASE)
_REGISTRY = re.compile(rb"HKEY_")
_MZ = re.compile(rb"MZ")


class _Strings:
    dim = 104

    def process(self, bytez: bytes) -> np.ndarray:
        found = _ALLSTRINGS.findall(bytez)
        if found:
            lengths = [len(s) for s in found]
            average = sum(lengths) / len(lengths)
            shifted = np.frombuffer(b"".join(found), dtype=np.uint8) - 0x20
            counts = np.bincount(shifted, minlength=96).astype(np.float32)
            total = float(counts.sum())
            probabilities = counts / total
            wh = np.where(counts)[0]
            entropy = float(np.sum(-probabilities[wh] * np.log2(probabilities[wh])))
        else:
            average = 0.0
            counts = np.zeros(96, dtype=np.float32)
            entropy = 0.0
            total = 0.0
        histogram = counts / (total if total > 0 else 1.0)
        return np.hstack([
            len(found), average, total, histogram, entropy,
            len(_PATHS.findall(bytez)), len(_URLS.findall(bytez)),
            len(_REGISTRY.findall(bytez)), len(_MZ.findall(bytez)),
        ]).astype(np.float32)


class _General:
    dim = 10

    def process(self, bytez: bytes, binary: Any) -> np.ndarray:
        if binary is None:
            values = [len(bytez), 0, 0, 0, 0, 0, 0, 0, 0, 0]
        else:
            values = [
                len(bytez),
                _safe_int(getattr(binary, "virtual_size", 0)),
                int(bool(getattr(binary, "has_debug", False))),
                len(getattr(binary, "exported_functions", []) or []),
                len(getattr(binary, "imported_functions", []) or []),
                int(bool(getattr(binary, "has_relocations", False))),
                int(bool(getattr(binary, "has_resources", False))),
                _has_authenticode(binary),
                int(bool(getattr(binary, "has_tls", False))),
                len(getattr(binary, "symbols", []) or []),
            ]
        return np.asarray(values, dtype=np.float32)


class _Header:
    dim = 62

    def process(self, binary: Any, trace: dict[int, list[str]]) -> np.ndarray:
        raw: dict[str, Any] = {
            "timestamp": 0, "machine": "", "characteristics": [],
            "subsystem": "", "dll_characteristics": [], "magic": "",
            "major_image_version": 0, "minor_image_version": 0,
            "major_linker_version": 0, "minor_linker_version": 0,
            "major_operating_system_version": 0, "minor_operating_system_version": 0,
            "major_subsystem_version": 0, "minor_subsystem_version": 0,
            "sizeof_code": 0, "sizeof_headers": 0, "sizeof_heap_commit": 0,
        }
        if binary is not None:
            header = getattr(binary, "header", None)
            optional = getattr(binary, "optional_header", None)
            if header is not None:
                raw["timestamp"] = _safe_int(getattr(header, "time_date_stamps", 0))
                raw["machine"] = _enum_tail(getattr(header, "machine", ""))
                characteristics = getattr(header, "characteristics_list", None)
                if characteristics is None:
                    characteristics = _bitfield_names(getattr(header, "characteristics", 0))
                raw["characteristics"] = [_enum_tail(c) for c in characteristics]
            if optional is not None:
                raw["subsystem"] = _enum_tail(getattr(optional, "subsystem", ""))
                dll_chars = getattr(optional, "dll_characteristics_lists", None)
                if dll_chars is None:
                    dll_chars = getattr(optional, "dll_characteristics_list", None)
                if dll_chars is None:
                    dll_chars = _bitfield_names(getattr(optional, "dll_characteristics", 0))
                raw["dll_characteristics"] = [_enum_tail(c) for c in dll_chars]
                raw["magic"] = _enum_tail(getattr(optional, "magic", ""))
                for field in (
                    "major_image_version", "minor_image_version",
                    "major_linker_version", "minor_linker_version",
                    "major_operating_system_version", "minor_operating_system_version",
                    "major_subsystem_version", "minor_subsystem_version",
                    "sizeof_code", "sizeof_headers", "sizeof_heap_commit",
                ):
                    raw[field] = _safe_int(getattr(optional, field, 0))

        parts = [
            np.asarray([raw["timestamp"]], dtype=np.float32),
            _hasher([raw["machine"]], 10, trace=trace, label="header.machine"),
            _hasher(raw["characteristics"], 10, trace=trace, label="header.characteristic"),
            _hasher([raw["subsystem"]], 10, trace=trace, label="header.subsystem"),
            _hasher(raw["dll_characteristics"], 10, trace=trace, label="header.dll_characteristic"),
            _hasher([raw["magic"]], 10, trace=trace, label="header.magic"),
            np.asarray([
                raw["major_image_version"], raw["minor_image_version"],
                raw["major_linker_version"], raw["minor_linker_version"],
                raw["major_operating_system_version"], raw["minor_operating_system_version"],
                raw["major_subsystem_version"], raw["minor_subsystem_version"],
                raw["sizeof_code"], raw["sizeof_headers"], raw["sizeof_heap_commit"],
            ], dtype=np.float32),
        ]
        return np.hstack(parts).astype(np.float32)


class _Sections:
    dim = 255

    def process(self, binary: Any, trace: dict[int, list[str]]) -> np.ndarray:
        if binary is None:
            general = [0, 0, 0, 0, 0]
            return np.hstack([
                general, np.zeros(50, np.float32), np.zeros(50, np.float32),
                np.zeros(50, np.float32), np.zeros(50, np.float32), np.zeros(50, np.float32),
            ]).astype(np.float32)

        sections = list(getattr(binary, "sections", []) or [])
        props = [_section_properties(s) for s in sections]
        entry = _entry_section(binary, sections)
        general = [
            len(sections),
            sum(1 for s in sections if _safe_int(getattr(s, "size", 0)) == 0),
            sum(1 for s in sections if not _section_name(s)),
            sum(1 for s, p in zip(sections, props) if "MEM_READ" in p and "MEM_EXECUTE" in p),
            sum(1 for p in props if "MEM_WRITE" in p),
        ]
        names = [_section_name(s) for s in sections]
        sizes = [_safe_int(getattr(s, "size", 0)) for s in sections]
        entropy = [_safe_float(getattr(s, "entropy", 0.0)) for s in sections]
        vsize = [_safe_int(getattr(s, "virtual_size", 0)) for s in sections]
        characteristics = [p for s, section_props in zip(sections, props) if _section_name(s) == entry for p in section_props]

        return np.hstack([
            general,
            _hasher(names, 50, sizes, trace, "section size"),
            _hasher(names, 50, entropy, trace, "section entropy"),
            _hasher(names, 50, vsize, trace, "section vsize"),
            _hasher([entry], 50, trace=trace, label="entry section"),
            _hasher(characteristics, 50, trace=trace, label="entry section property"),
        ]).astype(np.float32)


class _Imports:
    dim = 1280

    def process(self, binary: Any, trace: dict[int, list[str]]) -> np.ndarray:
        imports: dict[str, list[str]] = {}
        if binary is not None:
            for lib in getattr(binary, "imports", []) or []:
                name = str(getattr(lib, "name", ""))
                imports.setdefault(name, [])
                for entry in getattr(lib, "entries", []) or []:
                    if bool(getattr(entry, "is_ordinal", False)):
                        imports[name].append("ordinal" + str(getattr(entry, "ordinal", 0)))
                    else:
                        imports[name].append(str(getattr(entry, "name", ""))[:10000])

        libraries = list({library.lower() for library in imports})
        functions = [lib.lower() + ":" + entry for lib, entries in imports.items() for entry in entries]
        return np.hstack([
            _hasher(libraries, 256, trace=trace, label="library"),
            _hasher(functions, 1024, trace=trace, label="import"),
        ]).astype(np.float32)


class _Exports:
    dim = 128

    def process(self, binary: Any, trace: dict[int, list[str]]) -> np.ndarray:
        exports: list[str] = []
        if binary is not None:
            for export in getattr(binary, "exported_functions", []) or []:
                name = getattr(export, "name", export)
                exports.append(str(name)[:10000])
        return _hasher(exports, 128, trace=trace, label="export").astype(np.float32)


class _DataDirectories:
    dim = 30

    def process(self, binary: Any) -> np.ndarray:
        features = np.zeros(30, dtype=np.float32)
        if binary is None:
            return features
        directories = list(getattr(binary, "data_directories", []) or [])
        for i, directory in enumerate(directories[:15]):
            features[2 * i] = _safe_int(getattr(directory, "size", 0))
            features[2 * i + 1] = _safe_int(getattr(directory, "rva", 0))
        return features


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _safe_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _safe_float(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _enum_tail(value: Any) -> str:
    """``MACHINE_TYPES.AMD64`` → ``AMD64`` (as the EMBER extractor does)."""
    text = str(value)
    return text.split(".")[-1] if "." in text else text


def _bitfield_names(value: Any) -> list[str]:
    """Best-effort fallback for LIEF versions without a characteristics list."""
    mask = _safe_int(value)
    return [hex(1 << bit) for bit in range(16) if mask & (1 << bit)]


def _section_name(section: Any) -> str:
    name = getattr(section, "name", "")
    if isinstance(name, (bytes, bytearray)):
        return name.decode("utf-8", "replace")
    return str(name)


def _section_properties(section: Any) -> list[str]:
    characteristics = getattr(section, "characteristics_lists", None)
    if characteristics is None:
        characteristics = getattr(section, "characteristics_list", None)
    if characteristics is None:
        return []
    return [_enum_tail(c) for c in characteristics]


def _entry_section(binary: Any, sections: list[Any]) -> str:
    try:
        section = binary.section_from_rva(binary.entrypoint - binary.imagebase)
        if section is not None:
            return _section_name(section)
    except Exception:  # noqa: BLE001 — LIEF raises its own "not found" type
        pass
    for section in sections:
        if "MEM_EXECUTE" in _section_properties(section):
            return _section_name(section)
    return ""


def _has_authenticode(binary: Any) -> int:
    for attr in ("has_signatures", "has_signature"):
        if hasattr(binary, attr):
            try:
                return int(bool(getattr(binary, attr)))
            except Exception:  # noqa: BLE001
                continue
    return 0


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, np.uint8), minlength=256)
    total = counts.sum()
    if not total:
        return 0.0
    probabilities = counts[counts > 0] / total
    return float(-(probabilities * np.log2(probabilities)).sum())


def _coverage(bytez: bytes, binary: Any) -> dict[str, Any]:
    """Bytes the PE layout explains versus bytes hidden after it.

    ``mapped_bytes`` is the end of the last raw section (or the header table,
    whichever is larger). Anything beyond it is an overlay. This is a *coarse*
    but honest measure: it never claims to decompress or score the overlay, it
    only reports how much of the file the feature vector describes.
    """
    size = len(bytez)
    info: dict[str, Any] = {
        "file_size": size,
        "mapped_bytes": 0,
        "mapped_ratio": 0.0,
        "overlay_bytes": 0,
        "overlay_ratio": 0.0,
        "overlay_entropy": 0.0,
        "low_coverage": False,
    }
    if binary is None or size <= 0:
        info["low_coverage"] = True
        return info
    try:
        end = 0
        for section in binary.sections:
            offset = int(getattr(section, "offset", 0) or 0)
            length = int(getattr(section, "size", 0) or 0)
            end = max(end, offset + length)
        headers = int(getattr(binary.optional_header, "sizeof_headers", 0) or 0)
        mapped = max(end, headers)
    except Exception:  # noqa: BLE001 — a strange PE still gets a vector
        return info
    mapped = max(0, min(mapped, size))
    overlay = max(0, size - mapped)
    info.update(
        mapped_bytes=mapped,
        mapped_ratio=round(mapped / size, 4),
        overlay_bytes=overlay,
        overlay_ratio=round(overlay / size, 4),
        overlay_entropy=round(_shannon_entropy(bytez[mapped:]) if overlay else 0.0, 3),
        # Only meaningful when the layout parsed; an unparsed file already
        # fails the ``parsed`` gate upstream.
        low_coverage=bool(mapped) and mapped / size < 0.5,
    )
    return info


def _parse(bytez: bytes) -> tuple[Any | None, str]:
    try:
        import lief  # noqa: PLC0415 — optional, imported only when needed
    except Exception as exc:  # noqa: BLE001
        return None, f"LIEF unavailable: {exc}"
    try:
        # LIEF 1.x accepts bytes directly; older releases want a list of ints.
        try:
            binary = lief.PE.parse(bytez)
        except TypeError:
            binary = lief.PE.parse(list(bytez))
        return binary, ""
    except Exception as exc:  # noqa: BLE001 — malformed PE is a normal outcome
        return None, f"{type(exc).__name__}: {exc}"


# --------------------------------------------------------------------------- #
# public API
# --------------------------------------------------------------------------- #
@dataclass
class Extraction:
    """Feature vector plus the provenance needed to explain a prediction."""

    vector: np.ndarray
    parsed: bool
    parse_error: str = ""
    #: hashed bucket index -> example tokens that landed in it
    trace: dict[int, list[str]] = field(default_factory=dict)
    #: How much of the file the PE structures actually account for. EMBER v2
    #: features describe the headers, sections, imports and directories; bytes
    #: after the last section (an overlay — installers, droppers, packed
    #: payloads) are invisible to the model. A verdict on a 40 KB stub with a
    #: 6 MB overlay is a verdict about the stub only, and must say so.
    coverage: dict[str, Any] = field(default_factory=dict)

    def describe(self, index: int) -> str:
        group = group_for(index)
        if group == "byte_histogram":
            return f"byte 0x{index:02x} frequency"
        if group == "byte_entropy":
            local = index - 256
            entropy_bin, byte_bin = divmod(local, 16)
            return f"byte 0x{byte_bin:02x} in entropy bin {entropy_bin}/16"
        if group == "strings":
            pos = index - 512
            return _STRING_LABELS[pos] if 0 <= pos < len(_STRING_LABELS) else f"string feature {pos}"
        if group == "general":
            pos = index - 616
            return _GENERAL_LABELS[pos] if 0 <= pos < len(_GENERAL_LABELS) else f"general feature {pos}"
        if group == "header":
            pos = index - 626
            if 0 <= pos < len(_HEADER_LABELS):
                return _HEADER_LABELS[pos]
            return f"header feature {pos}"
        if group == "sections":
            pos = index - 688
            if pos < 5:
                return _SECTION_LABELS[pos]
            block, offset = divmod(pos - 5, 50)
            label = _SECTION_LABELS[5 + min(block, 4)]
            tokens = self.trace.get(index)
            return f"{label} bucket {offset}" + (f" [{', '.join(tokens)}]" if tokens else "")
        if group == "imports":
            pos = index - 943
            tokens = self.trace.get(index)
            detail = f" [{', '.join(tokens)}]" if tokens else ""
            if pos < 256:
                return f"imported library hash bucket {pos}{detail}"
            return f"imported function hash bucket {pos - 256}{detail}"
        if group == "exports":
            tokens = self.trace.get(index)
            detail = f" [{', '.join(tokens)}]" if tokens else ""
            return f"exported function hash bucket {index - 2223}{detail}"
        if group == "data_directories":
            pos = index - 2351
            name = _DATA_DIR_NAMES[pos // 2] if 0 <= pos // 2 < len(_DATA_DIR_NAMES) else "directory"
            return f"{name} {'size' if pos % 2 == 0 else 'virtual address'}"
        return f"feature {index}"


def group_for(index: int) -> str:
    for name, start, end in FEATURE_GROUPS:
        if start <= index < end:
            return name
    return "unknown"


def group_label(name: str) -> str:
    return _GROUP_LABELS.get(name, name.replace("_", " ").title())


class EMBERFeatureExtractor:
    """Extract EMBER v2 vectors from PE bytes.

    ``extract`` never raises for malformed input: ``parsed`` is False and the
    vector is the zero-heavy representation EMBER itself produces for a file
    LIEF could not parse.
    """

    dim = FEATURE_DIM

    def __init__(self) -> None:
        self._histogram = _ByteHistogram()
        self._byte_entropy = _ByteEntropyHistogram()
        self._strings = _Strings()
        self._general = _General()
        self._header = _Header()
        self._sections = _Sections()
        self._imports = _Imports()
        self._exports = _Exports()
        self._data_directories = _DataDirectories()

    def extract(self, bytez: bytes) -> Extraction:
        binary, error = _parse(bytez)
        trace: dict[int, list[str]] = {}
        parts = [
            self._histogram.process(bytez),
            self._byte_entropy.process(bytez),
            self._strings.process(bytez),
            self._general.process(bytez, binary),
            self._header.process(binary, trace),
            self._sections.process(binary, trace),
            self._imports.process(binary, trace),
            self._exports.process(binary, trace),
            self._data_directories.process(binary),
        ]
        vector = np.hstack(parts).astype(np.float32)
        if vector.shape[0] != FEATURE_DIM:  # pragma: no cover - layout guard
            raise RuntimeError(f"EMBER feature layout drifted: {vector.shape[0]} != {FEATURE_DIM}")
        return Extraction(
            vector=vector,
            parsed=binary is not None,
            parse_error=error,
            trace=trace,
            coverage=_coverage(bytez, binary),
        )

    def feature_vector(self, bytez: bytes) -> np.ndarray:
        return self.extract(bytez).vector

    def raw_features(self, bytez: bytes) -> dict[str, Any]:
        """JSON-able raw view, for debugging and dataset parity checks."""
        binary, error = _parse(bytez)
        trace: dict[int, list[str]] = {}
        raw = {
            "sha256": hashlib.sha256(bytez).hexdigest(),
            "parsed": binary is not None,
            "parse_error": error,
            "histogram": np.bincount(np.frombuffer(bytez, np.uint8), minlength=256).tolist(),
            "byteentropy": self._byte_entropy.process(bytez).tolist(),
            "strings": self._strings.process(bytez).tolist(),
            "general": self._general.process(bytez, binary).tolist(),
            "header": self._header.process(binary, trace).tolist(),
            "section": self._sections.process(binary, trace).tolist(),
            "imports": self._imports.process(binary, trace).tolist(),
            "exports": self._exports.process(binary, trace).tolist(),
            "datadirectories": self._data_directories.process(binary).tolist(),
        }
        return raw


def feature_sha256(vector: np.ndarray) -> str:
    """Stable digest of a feature vector (used in attestations)."""
    return hashlib.sha256(np.asarray(vector, dtype=np.float32).tobytes()).hexdigest()


def vectorize_raw(raw: dict) -> np.ndarray:
    """Vectorise EMBER's published *raw feature* JSON (no PE file required).

    This mirrors ``PEFeatureExtractor.process_raw_features`` exactly so the
    training script can learn from the dataset's JSONL files and the runtime
    extractor can score live bytes — both produce the same 2 381-dim vector.
    """
    parts: list[np.ndarray] = []

    counts = np.asarray(raw.get("histogram") or [0] * 256, dtype=np.float64)
    total = counts.sum()
    parts.append((counts / total if total else counts).astype(np.float32))

    entropy_counts = np.asarray(raw.get("byteentropy") or [0] * 256, dtype=np.float64)
    total = entropy_counts.sum()
    parts.append((entropy_counts / total if total else entropy_counts).astype(np.float32))

    strings = raw.get("strings") or {}
    printable = np.asarray(strings.get("printabledist") or [0] * 96, dtype=np.float32)
    divisor = float(strings.get("printables") or 0) or 1.0
    parts.append(np.hstack([
        strings.get("numstrings", 0), strings.get("avlength", 0),
        strings.get("printables", 0), printable / divisor,
        strings.get("entropy", 0), strings.get("paths", 0), strings.get("urls", 0),
        strings.get("registry", 0), strings.get("MZ", 0),
    ]).astype(np.float32))

    general = raw.get("general") or {}
    parts.append(np.asarray([
        general.get("size", 0), general.get("vsize", 0), general.get("has_debug", 0),
        general.get("exports", 0), general.get("imports", 0),
        general.get("has_relocations", 0), general.get("has_resources", 0),
        general.get("has_signature", 0), general.get("has_tls", 0), general.get("symbols", 0),
    ], dtype=np.float32))

    header = raw.get("header") or {}
    coff = header.get("coff") or {}
    optional = header.get("optional") or {}
    trace: dict[int, list[str]] = {}
    parts.append(np.hstack([
        np.asarray([coff.get("timestamp", 0)], dtype=np.float32),
        _hasher([coff.get("machine", "")], 10, trace=trace, label="header.machine"),
        _hasher(coff.get("characteristics") or [], 10, trace=trace, label="header.characteristic"),
        _hasher([optional.get("subsystem", "")], 10, trace=trace, label="header.subsystem"),
        _hasher(optional.get("dll_characteristics") or [], 10, trace=trace, label="header.dll_characteristic"),
        _hasher([optional.get("magic", "")], 10, trace=trace, label="header.magic"),
        np.asarray([
            optional.get("major_image_version", 0), optional.get("minor_image_version", 0),
            optional.get("major_linker_version", 0), optional.get("minor_linker_version", 0),
            optional.get("major_operating_system_version", 0),
            optional.get("minor_operating_system_version", 0),
            optional.get("major_subsystem_version", 0), optional.get("minor_subsystem_version", 0),
            optional.get("sizeof_code", 0), optional.get("sizeof_headers", 0),
            optional.get("sizeof_heap_commit", 0),
        ], dtype=np.float32),
    ]).astype(np.float32))

    section = raw.get("section") or {}
    sections = section.get("sections") or []
    entry = section.get("entry", "")
    names = [s.get("name", "") for s in sections]
    props = [s.get("props") or [] for s in sections]
    parts.append(np.hstack([
        [
            len(sections),
            sum(1 for s in sections if s.get("size", 0) == 0),
            sum(1 for s in sections if s.get("name", "") == ""),
            sum(1 for p in props if "MEM_READ" in p and "MEM_EXECUTE" in p),
            sum(1 for p in props if "MEM_WRITE" in p),
        ],
        _hasher(names, 50, [s.get("size", 0) for s in sections], trace, "section size"),
        _hasher(names, 50, [s.get("entropy", 0) for s in sections], trace, "section entropy"),
        _hasher(names, 50, [s.get("vsize", 0) for s in sections], trace, "section vsize"),
        _hasher([entry], 50, trace=trace, label="entry section"),
        _hasher(
            [p for s, sp in zip(sections, props) if s.get("name", "") == entry for p in sp],
            50, trace=trace, label="entry section property",
        ),
    ]).astype(np.float32))

    imports = raw.get("imports") or {}
    libraries = list({str(lib).lower() for lib in imports})
    functions = [
        str(lib).lower() + ":" + str(entry)
        for lib, entries in imports.items() for entry in entries
    ]
    parts.append(np.hstack([
        _hasher(libraries, 256, trace=trace, label="library"),
        _hasher(functions, 1024, trace=trace, label="import"),
    ]).astype(np.float32))

    parts.append(_hasher(raw.get("exports") or [], 128, trace=trace, label="export").astype(np.float32))

    directories = raw.get("datadirectories") or []
    directory_features = np.zeros(30, dtype=np.float32)
    for i, directory in enumerate(directories[:15]):
        directory_features[2 * i] = directory.get("size", 0)
        directory_features[2 * i + 1] = directory.get("virtual_address", 0)
    parts.append(directory_features)

    vector = np.hstack(parts).astype(np.float32)
    if vector.shape[0] != FEATURE_DIM:  # pragma: no cover - layout guard
        raise RuntimeError(f"raw vector layout drifted: {vector.shape[0]} != {FEATURE_DIM}")
    return vector


def finite(vector: np.ndarray) -> bool:
    return bool(np.all(np.isfinite(vector)))


__all__ = [
    "EMBERFeatureExtractor",
    "Extraction",
    "FEATURE_DIM",
    "FEATURE_GROUPS",
    "FEATURE_VERSION",
    "feature_sha256",
    "finite",
    "group_for",
    "group_label",
    "vectorize_raw",
]
