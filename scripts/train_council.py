#!/usr/bin/env python3
"""Build a labelled PE corpus and train the CONSILIUM council.

Two corpora are supported, and the difference between them is stated in the
manifest so nobody can mistake one for the other.

``--corpus synthetic`` (default)
    The platform generates its own corpus. Every file is a real, LIEF-parseable
    PE32 with a genuine import directory, sections and strings, and its label is
    **true by construction** — we built it as benign or malicious, so the label
    is not an annotation, an AV verdict or a guess. What that buys: a corpus with
    no label noise, which is the only way to tell whether an ensemble is learning
    or memorising. What it does not buy: any statement about malware prevalence.
    The manifest records ``label_source: "by construction"`` and the report says
    the same thing in words.

``--npz PATH``
    A pre-extracted matrix (``X`` float32, ``y`` int) — the production path, for
    an EMBER-derived corpus. Same engine, same report.

Why a generated corpus is not a trick
-------------------------------------
A synthetic corpus is worthless if it is separable by one giveaway column: the
model then scores 0.99 and has learned nothing. Two countermeasures are built in
rather than promised:

* **Deliberate overlap.** Benign files are given high-entropy sections, embedded
  URLs and registry writes; malicious files are given low-entropy stubs, sparse
  imports and missing strings. Neither class owns a cue.
* **A shortcut audit.** Every run computes the best single-feature AUC and
  prints it next to the ensemble metrics. If one column already separates the
  corpus, the report says so instead of celebrating the number.

Usage::

    .venv\\Scripts\\python.exe scripts/train_council.py --samples 1200 --install
    .venv\\Scripts\\python.exe scripts/train_council.py --npz data/corpus/ember.npz --install
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import struct
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "backend"))

import numpy as np  # noqa: E402

FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000
IMAGE_BASE = 0x400000

# --------------------------------------------------------------------------- #
# PE construction
# --------------------------------------------------------------------------- #
def _build_imports(dlls: dict[str, list[str]], base_rva: int) -> bytes:
    """Serialise an import directory: descriptors, ILTs, IATs, hint/names.

    Every RVA is computed in one pass over a cursor that starts after the
    descriptor array, so the layout and the values can never drift apart.
    """
    cursor = 20 * (len(dlls) + 1)
    layout: dict[str, tuple[int, int, int, list[tuple[int, bytes]]]] = {}
    for dll, funcs in dlls.items():
        ilt = cursor
        cursor += 4 * (len(funcs) + 1)
        iat = cursor
        cursor += 4 * (len(funcs) + 1)
        name = cursor
        cursor += len(dll) + 1
        if cursor % 2:
            cursor += 1
        hints: list[tuple[int, bytes]] = []
        for func in funcs:
            offset = cursor
            blob = b"\x00\x00" + func.encode("ascii") + b"\x00"
            if len(blob) % 2:
                blob += b"\x00"
            hints.append((offset, blob))
            cursor += len(blob)
        layout[dll] = (ilt, iat, name, hints)

    buffer = bytearray(cursor)
    for index, (dll, (ilt, iat, name, hints)) in enumerate(layout.items()):
        struct.pack_into(
            "<IIIII",
            buffer,
            20 * index,
            base_rva + ilt,
            0,
            0,
            base_rva + name,
            base_rva + iat,
        )
        buffer[name : name + len(dll)] = dll.encode("ascii")
        for position, (offset, blob) in enumerate(hints):
            struct.pack_into("<I", buffer, ilt + 4 * position, base_rva + offset)
            struct.pack_into("<I", buffer, iat + 4 * position, base_rva + offset)
            buffer[offset : offset + len(blob)] = blob
    return bytes(buffer)


def _section_header(name: str, vsize: int, rva: int, raw_size: int, raw_ptr: int, characteristics: int) -> bytes:
    return struct.pack(
        "<8sIIIIIIHHI",
        name.encode("ascii")[:8].ljust(8, b"\x00"),
        vsize,
        rva,
        raw_size,
        raw_ptr,
        0,
        0,
        0,
        0,
        characteristics,
    )


def make_pe(
    *,
    imports: dict[str, list[str]],
    text: bytes,
    rdata_extra: bytes = b"",
    data: bytes = b"",
    subsystem: int = 2,
    dll_characteristics: int = 0x8140,
    characteristics: int = 0x0102,
    linker: tuple[int, int] = (14, 0),
    timestamp: int = 0x5F000000,
) -> bytes:
    """Assemble a PE32 image. The result must be parseable by LIEF, not just by us."""
    rdata = _build_imports(imports, 0x2000) + rdata_extra
    import_size = len(_build_imports(imports, 0x2000))

    text = text or b"\x90" * 16
    data = data or b"\x00" * 16

    text_raw = max(FILE_ALIGN, ((len(text) + FILE_ALIGN - 1) // FILE_ALIGN) * FILE_ALIGN)
    rdata_raw = max(FILE_ALIGN, ((len(rdata) + FILE_ALIGN - 1) // FILE_ALIGN) * FILE_ALIGN)
    data_raw = max(FILE_ALIGN, ((len(data) + FILE_ALIGN - 1) // FILE_ALIGN) * FILE_ALIGN)

    text_ptr = FILE_ALIGN
    rdata_ptr = text_ptr + text_raw
    data_ptr = rdata_ptr + rdata_raw

    size_of_image = 0x3000 + ((len(data) + SECT_ALIGN - 1) // SECT_ALIGN) * SECT_ALIGN
    size_of_image = max(size_of_image, 0x4000)

    dos = b"MZ" + b"\x00" * (0x3C - 2) + struct.pack("<I", 0x40)
    coff = struct.pack(
        "<HHIIIHH",
        0x14C,          # i386
        3,              # NumberOfSections
        timestamp,
        0,              # PointerToSymbolTable
        0,              # NumberOfSymbols
        0xE0,           # SizeOfOptionalHeader
        characteristics,
    )

    directories = bytearray(16 * 8)
    struct.pack_into("<II", directories, 8, 0x2000, import_size)  # import table

    optional = struct.pack(
        "<HBB" + "I" * 9 + "H" * 6 + "I" * 4 + "HH" + "I" * 4 + "II",
        0x10B,
        linker[0],
        linker[1],
        text_raw,             # SizeOfCode
        rdata_raw + data_raw, # SizeOfInitializedData
        0,                    # SizeOfUninitializedData
        0x1000,               # AddressOfEntryPoint
        0x1000,               # BaseOfCode
        0x2000,               # BaseOfData
        IMAGE_BASE,
        SECT_ALIGN,
        FILE_ALIGN,
        6, 0,                 # OS version
        0, 0,                 # image version
        6, 0,                 # subsystem version
        0,                    # Win32VersionValue
        size_of_image,
        FILE_ALIGN,           # SizeOfHeaders
        0,                    # CheckSum
        subsystem,
        dll_characteristics,
        0x100000, 0x1000,     # stack reserve / commit
        0x100000, 0x1000,     # heap reserve / commit
        0,                    # LoaderFlags
        16,                   # NumberOfRvaAndSizes
    ) + bytes(directories)
    assert len(optional) == 0xE0, len(optional)

    headers = dos + b"PE\x00\x00" + coff + optional
    headers += _section_header(".text", len(text), 0x1000, text_raw, text_ptr, 0x60000020)
    headers += _section_header(".rdata", len(rdata), 0x2000, rdata_raw, rdata_ptr, 0x40000040)
    headers += _section_header(".data", len(data), 0x3000, data_raw, data_ptr, 0xC0000040)
    headers = headers.ljust(FILE_ALIGN, b"\x00")

    image = bytearray(headers)
    image += text.ljust(text_raw, b"\x00")
    image += rdata.ljust(rdata_raw, b"\x00")
    image += data.ljust(data_raw, b"\x00")
    return bytes(image)


# --------------------------------------------------------------------------- #
# personas
# --------------------------------------------------------------------------- #
#: Imports a normal desktop or service binary carries. Nothing here is a
#: capability on its own.
BENIGN_IMPORTS: dict[str, list[list[str]]] = {
    "ui": [
        ["MessageBoxA", "CreateWindowExW", "DispatchMessageW", "GetMessageW", "ShowWindow"],
        ["RegisterClassExW", "DefWindowProcW", "SetWindowTextW", "UpdateWindow"],
        ["CreateSolidBrush", "BitBlt", "StretchBlt", "TextOutW"],
    ],
    "service": [
        ["OpenSCManagerW", "CreateServiceW", "StartServiceW", "CloseServiceHandle"],
        ["RegOpenKeyExW", "RegQueryValueExW", "RegCloseKey", "RegEnumKeyExW"],
        ["GetComputerNameW", "GetSystemTimeAsFileTime", "SystemTimeToFileTime"],
    ],
    "file": [
        ["CreateFileW", "ReadFile", "WriteFile", "SetFilePointer", "CloseHandle"],
        ["FindFirstFileW", "FindNextFileW", "FindClose", "GetFileSizeEx"],
        ["CopyFileW", "MoveFileExW", "DeleteFileW", "GetTempPathW"],
    ],
    "net": [
        ["InternetOpenA", "InternetOpenUrlA", "InternetReadFile", "InternetCloseHandle"],
        ["WSAStartup", "socket", "connect", "send", "recv", "closesocket"],
    ],
    "crypto": [
        ["CryptAcquireContextW", "CryptCreateHash", "CryptHashData", "CryptDeriveKey"],
        ["BCryptOpenAlgorithmProvider", "BCryptEncrypt", "BCryptDecrypt"],
    ],
}

#: Imports that describe an offensive capability. A file carrying these is not
#: automatically malware, which is exactly why the corpus also contains benign
#: binaries built with them.
OFFENSIVE_IMPORTS: dict[str, list[list[str]]] = {
    "injection": [
        ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
        ["NtOpenProcess", "NtAllocateVirtualMemory", "NtWriteVirtualMemory", "NtCreateThreadEx"],
        ["QueueUserAPC", "SetThreadContext", "ResumeThread", "Wow64SetThreadContext"],
    ],
    "download": [
        ["URLDownloadToFileA", "ShellExecuteA", "WinExec"],
        ["InternetOpenA", "InternetOpenUrlA", "InternetReadFile", "CreateFileW"],
    ],
    "persistence": [
        ["RegCreateKeyExW", "RegSetValueExW", "RegCloseKey"],
        ["CreateProcessW", "GetEnvironmentVariableW", "ExpandEnvironmentStringsW"],
    ],
    "collection": [
        ["SetWindowsHookExA", "GetAsyncKeyState", "GetForegroundWindow", "GetKeyState"],
        ["GetClipboardData", "OpenClipboard", "EnumWindows"],
    ],
    "impact": [
        ["FindFirstFileW", "FindNextFileW", "DeleteFileW", "MoveFileExW"],
        ["CryptGenKey", "CryptEncrypt", "CryptExportKey"],
    ],
}

PACKER_STUB = bytes.fromhex(
    "60e8000000005d81ed" + "00" * 6 + "8b8500000000" + "ffe0" + "90" * 12
)


#: Latent-intent model for the synthetic corpus.
#:
#: A corpus where ``malicious`` simply means "carries offensive imports" is
#: separable by one column and teaches an ensemble nothing. Real files are not
#: like that either: a debugger carries ``WriteProcessMemory``, a backup tool
#: carries ``DeleteFileW``, and a corporate updater carries a URL. What
#: separates them is the *combination*.
#:
#: So the generator samples a latent intent ``z ~ N(0, 1)``, labels the file by
#: the sign of ``z``, and lets each capability appear with probability
#: ``sigmoid(slope · z + intercept)``. Every individual cue is therefore weak
#: (roughly 0.65 AUC), and only their conjunction carries the label — which is
#: the only setting in which measuring an ensemble means anything.
LATENT_CUES: dict[str, tuple[float, float]] = {
    # family: (slope, intercept) — positive slope = more likely when malicious
    "injection": (1.30, 0.00),
    "download": (1.22, 0.05),
    "persistence": (1.15, 0.10),
    "collection": (1.18, -0.05),
    "impact": (1.26, -0.02),
    "ui": (-0.72, 0.55),
    "service": (-0.48, 0.45),
    "file": (-0.35, 0.70),
    "net": (0.30, 0.05),
    "crypto": (0.48, -0.10),
}

FAMILY_DLL = {
    "ui": "USER32.dll",
    "service": "ADVAPI32.dll",
    "file": "KERNEL32.dll",
    "net": "WININET.dll",
    "crypto": "ADVAPI32.dll",
    "injection": "KERNEL32.dll",
    "download": "URLMON.dll",
    "persistence": "ADVAPI32.dll",
    "collection": "USER32.dll",
    "impact": "KERNEL32.dll",
}

#: Strings follow the same rule: each one is a weak cue on its own, and every
#: one of them appears in both classes.
STRING_CUES: tuple[tuple[bytes, float], ...] = (
    (b"Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00", 1.20),
    (b"cmd.exe /c powershell -nop -w hidden -enc SQBFAFgA\x00", 1.25),
    (b"http://185.220.101.44/gate.php\x00", 1.20),
    (b"schtasks /create /sc minute /mo 5 /tn Updater\x00", 1.10),
    (b"C:\\Users\\Public\\Documents\\svchost.exe\x00", 1.05),
    (b"vssadmin delete shadows /all /quiet\x00", 1.30),
    (b"https://cdn.example.com/assets/app.css\x00", -0.75),
    (b"Copyright (C) Microsoft Corporation. All rights reserved.\x00", -0.95),
    (b"update.microsoft.com\x00", -0.70),
    (b"C:\\Program Files\\Common Files\\microsoft shared\\\x00", -0.60),
)


def _sigmoid(value: float) -> float:
    return 1.0 / (1.0 + pow(2.718281828459045, -value))


def _pad(rng: random.Random, size: int, *, entropy: str) -> bytes:
    """Fill bytes at a chosen entropy, so neither class owns 'looks packed'."""
    if entropy == "high":
        return bytes(rng.getrandbits(8) for _ in range(size))
    if entropy == "low":
        return (b"\x90\x90\xcc\xc3" * (size // 4 + 1))[:size]
    if entropy == "text":
        words = [b"init", b"loop", b"done", b"error", b"ret", b"call"]
        out = bytearray()
        while len(out) < size:
            out += rng.choice(words)
        return bytes(out[:size])
    return bytes(size)


def _sample(rng: random.Random, intent: float) -> tuple[bytes, dict]:
    """One file from a latent intent score. Label is ``intent > 0``."""
    malicious = intent > 0
    imports: dict[str, list[str]] = {
        "KERNEL32.dll": ["GetModuleHandleA", "ExitProcess", "LoadLibraryA"]
    }
    present: list[str] = []
    for family, (slope, intercept) in LATENT_CUES.items():
        if rng.random() >= _sigmoid(slope * intent + intercept):
            continue
        present.append(family)
        pool = OFFENSIVE_IMPORTS.get(family) or BENIGN_IMPORTS.get(family)
        if not pool:
            continue
        imports.setdefault(FAMILY_DLL[family], []).extend(rng.choice(pool))

    strings = bytearray()
    for text, slope in STRING_CUES:
        if rng.random() < _sigmoid(slope * intent - 0.15):
            strings += text
    if rng.random() < 0.45:
        strings += bytes(rng.getrandbits(8) for _ in range(rng.randint(16, 96)))

    # Entropy is only weakly tied to intent. A corpus where "packed" means
    # "malicious" would teach a shortcut that fails on every real installer.
    entropy = "high" if rng.random() < _sigmoid(0.35 * intent - 0.2) else rng.choice(["low", "medium"])
    text = PACKER_STUB if entropy == "high" and rng.random() < 0.4 else b""
    text += _pad(rng, rng.randint(0x200, 0x1200), entropy=entropy)
    data = _pad(
        rng,
        rng.randint(0x200, 0x1000),
        entropy="high" if rng.random() < 0.3 else "medium",
    )

    image = make_pe(
        imports={dll: funcs for dll, funcs in imports.items() if funcs},
        text=text,
        rdata_extra=bytes(strings),
        data=data,
        subsystem=rng.choice([2, 3]),
        dll_characteristics=rng.choice([0x8140, 0x8100, 0x0140]),
        characteristics=rng.choice([0x0102, 0x0103, 0x0022]),
        timestamp=rng.randint(0x4A000000, 0x65000000),
    )
    meta = {
        "label": "MALICIOUS" if malicious else "BENIGN",
        "intent": round(intent, 3),
        "families": present,
        "entropy": entropy,
        "size": len(image),
    }
    return image, meta


def build_corpus(samples: int, *, seed: int = 1337) -> tuple[list[bytes], list[int], list[dict]]:
    """Sample latent intents, then build one file per intent.

    Intents are drawn in pairs (one negative, one positive) so the corpus is
    balanced by construction rather than by hoping the sampling cooperates.
    """
    rng = random.Random(seed)
    files: list[bytes] = []
    labels: list[int] = []
    meta: list[dict] = []
    for _ in range((samples + 1) // 2):
        for sign in (-1.0, 1.0):
            if len(files) >= samples:
                break
            intent = sign * abs(rng.gauss(0.0, 1.0))
            intent = max(-2.5, min(2.5, intent))
            image, info = _sample(rng, intent)
            files.append(image)
            labels.append(1 if intent > 0 else 0)
            meta.append(info)
    return files, labels, meta


def vectorise(files: list[bytes], *, progress: bool = True) -> tuple[np.ndarray, int]:
    from app.services.ml.ember_features import EMBERFeatureExtractor

    extractor = EMBERFeatureExtractor()
    rows = []
    failed = 0
    started = time.perf_counter()
    for index, data in enumerate(files):
        extraction = extractor.extract(data)
        if not extraction.parsed:
            failed += 1
        rows.append(extraction.vector)
        if progress and (index + 1) % 200 == 0:
            rate = (index + 1) / max(1e-9, time.perf_counter() - started)
            print(f"  vectorised {index + 1}/{len(files)}  ({rate:.0f}/s)", flush=True)
    return np.vstack(rows).astype(np.float32), failed


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def main() -> int:
    parser = argparse.ArgumentParser(description="Train the CONSILIUM council.")
    parser.add_argument("--corpus", choices=["synthetic", "npz"], default="synthetic")
    parser.add_argument("--npz", type=Path, help="X/y matrix for --corpus npz")
    parser.add_argument("--samples", type=int, default=1200)
    parser.add_argument("--folds", type=int, default=4)
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--install", action="store_true", help="write the artefact into the model directory")
    parser.add_argument("--out", type=Path, help="write the full report JSON here")
    args = parser.parse_args()

    from app.services.ml import council

    started = time.perf_counter()
    provenance: dict = {}

    if args.corpus == "npz":
        if not args.npz or not args.npz.exists():
            print("error: --npz is required for --corpus npz", file=sys.stderr)
            return 2
        blob = np.load(args.npz)
        X = np.asarray(blob["X"], dtype=np.float64)
        y = np.asarray(blob["y"], dtype=np.int64)
        provenance = {
            "kind": "matrix",
            "path": str(args.npz),
            "label_source": "supplied with the matrix",
        }
    else:
        print(f"building {args.samples} synthetic PE files (seed {args.seed}) …", flush=True)
        files, labels, meta = build_corpus(args.samples, seed=args.seed)
        print("extracting EMBER v2 features …", flush=True)
        X, failed = vectorise(files)
        y = np.asarray(labels, dtype=np.int64)
        sizes = [row["size"] for row in meta]
        provenance = {
            "kind": "synthetic-pe",
            "generator": "scripts/train_council.py",
            "seed": args.seed,
            "samples": len(files),
            "parse_failures": failed,
            "mean_size": int(sum(sizes) / max(1, len(sizes))),
            "label_source": "by construction — each file was built as benign or malicious",
            "claim": (
                "This corpus measures whether the council learns the feature space and how "
                "well it is calibrated. It is not a malware prevalence estimate and must not "
                "be quoted as detection accuracy against real-world samples."
            ),
        }

    print(f"matrix {X.shape[0]}×{X.shape[1]}, fitting council ({args.folds} folds) …", flush=True)
    result = council.fit(
        X,
        y,
        folds=args.folds,
        seed=args.seed,
        on_progress=lambda line: print(f"  {line}", flush=True),
    )
    report = result["report"]
    report["provenance"] = provenance
    report["digest"] = council._digest(report)

    print()
    print(f"{'learner':<14}{'family':<10}{'auc':>8}{'f1':>8}{'brier':>9}{'ece':>8}{'sec':>8}")
    for row in report["learners"]:
        metrics = row["metrics"]
        print(
            f"{row['id']:<14}{row['family']:<10}{metrics['roc_auc']:>8.4f}"
            f"{metrics['f1']:>8.4f}{metrics['brier']:>9.4f}{metrics['ece']:>8.4f}"
            f"{row['fit_seconds']:>8.1f}"
        )
    ensemble = report["ensemble"]
    print(
        f"{'ENSEMBLE':<14}{'stack':<10}{ensemble['roc_auc']:>8.4f}"
        f"{ensemble['f1']:>8.4f}{ensemble['brier']:>9.4f}{ensemble['ece']:>8.4f}"
    )
    print()
    print("weights:", report["weights"])
    print("stack  :", report["stack"]["weights"])
    print("lift   :", report["lift"]["claim"])
    shortcut = report["corpus"]["shortcut"]
    print("shortcut:", f"max single-feature AUC {shortcut['max_auc']}")
    if shortcut["warn"]:
        print("  WARNING:", shortcut["warn"])
    print("conformal q:", report["conformal"]["quantiles"])

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        print("report →", args.out)

    if args.install:
        installed = council.save(
            {
                "manifest": report,
                "models": result["models"],
                "meta": result["meta"],
                "calibrator": result.get("calibrator"),
                "combiner": result.get("combiner"),
            }
        )
        print("installed →", installed["directory"])
        print("model sha256:", installed["model_sha256"])

    print(f"done in {time.perf_counter() - started:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
