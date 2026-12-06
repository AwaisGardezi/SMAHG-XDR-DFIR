"""STRATA planner — route a real artefact to a playbook, then pre-fill it.

The doctrine is a map; the planner is the compass. Given bytes, it decides which
artefact class they belong to, why, and which phases the platform can execute
right now versus which need an external tool.

Three products
--------------
``route``
    Ranked target classes with the evidence behind each rank: detected format,
    extension, magic markers. A wrong route is visible as a weak score, not a
    confident guess.

``plan``
    The playbook for the winning class, with the fingerprint phase already
    populated from a live autopsy of the submitted bytes. The analyst does not
    start at phase zero; they start at the first unanswered question.

``coverage``
    What this platform can actually do per class. Phases marked ``external``
    need a debugger, a device or hardware — the matrix says so instead of
    implying a button exists.
"""
from __future__ import annotations

from ..autopsy import analyze
from ..autopsy.formats import detect
from . import doctrine

#: Byte markers that separate classes the format detector cannot distinguish
#: (an Electron app and a plain PE both report ``pe``). Kept here, not in the
#: doctrine, because the doctrine is written for humans and these are for code.
MARKERS: dict[str, tuple[bytes, ...]] = {
    "android_apk": (b"AndroidManifest.xml", b"dex\n035", b"classes.dex"),
    "ios_ipa": (b"Payload/", b"Info.plist", b"LC_ENCRYPTION_INFO"),
    "native_pe": (b"PE\x00\x00",),
    "dotnet": (b"BSJB", b"mscoree.dll", b"_CorExeMain"),
    "electron": (b"app.asar", b"Electron Framework", b"electron.asar", b"chrome_100_percent.pak"),
    "linux_elf": (b"\x7fELF",),
    "macho": (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xce\xfa\xed\xfe"),
    "firmware": (b"hsqs", b"UBI#", b"cramfs", b"\x27\x05\x19\x56", b"CHK"),
    "driver": (b"\\Device\\", b"IRP_MJ_DEVICE_CONTROL", b"ntoskrnl.exe", b"WDM"),
    "document": (b"%PDF-", b"\xd0\xcf\x11\xe0", b"word/vbaProject.bin", b"\\rtf1"),
    "script": (b"Invoke-Expression", b"FromBase64String", b"eval(", b"#!/bin/", b"WScript.Shell"),
    "protocol": (),
    "web_app": (b"__NEXT_DATA__", b"webpackJsonp", b"sourceMappingURL", b"ReactDOM"),
    "container_image": (b"manifest.json", b"docker", b"oci-layout", b"LayerSource"),
    "ml_model": (b"\x80\x04\x95", b"ONNX", b"TFL3", b"safetensors", b"PyTorch"),
    "game_engine": (b"UnityPlayer", b"global-metadata.dat", b"il2cpp", b"UnrealEngine", b".pck"),
}

#: Format ids from ``formats.detect`` that map onto a class directly.
FORMAT_HINTS: dict[str, tuple[str, ...]] = {
    "apk": ("android_apk",),
    "aab": ("android_apk",),
    "dex": ("android_apk",),
    "pe": ("native_pe", "driver", "electron", "dotnet", "game_engine"),
    "dotnet": ("dotnet",),
    "elf": ("linux_elf", "driver"),
    "macho": ("macho", "ios_ipa"),
    "pdf": ("document",),
    "ole": ("document",),
    "ooxml": ("document",),
    "rtf": ("document",),
    "script": ("script", "web_app"),
    "text": ("script", "web_app", "protocol"),
    "archive": ("container_image", "firmware", "game_engine", "electron"),
    "java": ("native_pe",),
    "pcap": ("protocol",),
}

#: Weights are deliberately coarse: a format match is strong evidence, an
#: extension is a claim, and a marker is proof.
W_FORMAT = 4.0
W_EXTENSION = 2.0
W_MARKER = 5.0
W_FILENAME = 1.5

_SCAN_BYTES = 4 * 1024 * 1024


def _markers_hit(data: bytes, target_id: str) -> list[str]:
    markers = MARKERS.get(target_id) or ()
    if not markers:
        return []
    head = data[:_SCAN_BYTES]
    tail = data[-_SCAN_BYTES:] if len(data) > _SCAN_BYTES else b""
    hits: list[str] = []
    for marker in markers:
        if marker in head or (tail and marker in tail):
            hits.append(marker.decode("latin-1", "replace"))
    return hits


def route(data: bytes, filename: str = "") -> list[dict]:
    """Rank target classes for these bytes, with the evidence behind each rank."""
    if not data:
        raise ValueError("empty sample")
    detected = detect(data, filename)
    fmt = str(detected.get("format") or "unknown")
    lower_name = (filename or "").lower()
    suffix = ""
    if "." in lower_name:
        suffix = "." + lower_name.rsplit(".", 1)[-1]

    candidates: dict[str, dict] = {}
    for target in doctrine.TARGETS:
        score = 0.0
        reasons: list[str] = []
        if fmt in (target.get("formats") or ()):
            score += W_FORMAT
            reasons.append(f"detected format is {fmt}")
        if fmt in FORMAT_HINTS and target["id"] in FORMAT_HINTS[fmt]:
            score += W_FORMAT
            reasons.append(f"format family {fmt} maps to this class")
        if suffix and suffix in (target.get("extensions") or ()):
            score += W_EXTENSION
            reasons.append(f"extension {suffix}")
        hits = _markers_hit(data, target["id"])
        if hits:
            score += W_MARKER * min(2, len(hits))
            reasons.append("markers: " + ", ".join(hits[:3]))
        for alias in target.get("aliases") or ():
            if alias and alias in lower_name:
                score += W_FILENAME
                reasons.append(f"filename mentions {alias}")
                break
        if score > 0:
            candidates[target["id"]] = {"score": score, "reasons": reasons}

    if not candidates:
        # No signal at all: offer the generic tracks rather than inventing a match.
        for fallback in ("native_pe", "script", "document"):
            candidates[fallback] = {
                "score": 0.5,
                "reasons": ["no identifying signal — this is a fallback track, verify before use"],
            }

    ranked = sorted(candidates.items(), key=lambda item: item[1]["score"], reverse=True)[:4]
    top = ranked[0][1]["score"] or 1.0
    # A tie is not a confident answer. ``.bin`` is claimed by three classes, so a
    # raw score/top ratio would print 1.00 for all three and let an analyst read
    # the first row as certain. Dividing by the tie size says what is true: three
    # equally supported hypotheses.
    ties = sum(1 for _, row in ranked if abs(row["score"] - top) < 1e-9)
    out: list[dict] = []
    for target_id, row in ranked:
        target = doctrine.TARGET_BY_ID[target_id]
        confidence = min(1.0, row["score"] / top) / ties
        out.append(
            {
                "id": target_id,
                "label": target["label"],
                "subtitle": target["subtitle"],
                "family": target["family"],
                "family_label": doctrine.FAMILIES.get(target["family"], target["family"]),
                "confidence": round(confidence, 3),
                "score": round(row["score"], 2),
                "tied": ties > 1 and abs(row["score"] - top) < 1e-9,
                "reasons": row["reasons"],
            }
        )
    return out


def _merge_phase(phase_meta: dict, content: dict) -> dict:
    module_id = content.get("module")
    module = doctrine.MODULES.get(module_id) if module_id else None
    return {
        "id": phase_meta["id"],
        "label": phase_meta["label"],
        "question": phase_meta["question"],
        "why": phase_meta["why"],
        "glyph": phase_meta["glyph"],
        "tools": content.get("tools") or [],
        "commands": content.get("commands") or [],
        "look_for": content.get("look_for") or [],
        "checkpoint": content.get("checkpoint") or "",
        "evidence": content.get("evidence") or "",
        "module": module,
        "external": bool(content.get("external")),
        "note": content.get("note") or "",
        "observed": [],
        "satisfied": False,
    }


def playbook(target_id: str, *, observed: dict[str, list[str]] | None = None) -> dict:
    """Return one class's playbook, optionally with live evidence folded in."""
    target = doctrine.TARGET_BY_ID.get(target_id)
    if target is None:
        raise KeyError(target_id)
    phases = []
    for meta in doctrine.PHASES:
        content = (target.get("phases") or {}).get(meta["id"]) or {}
        phase = _merge_phase(meta, content)
        if observed and meta["id"] in observed:
            phase["observed"] = observed[meta["id"]]
            phase["satisfied"] = bool(phase["observed"])
        phases.append(phase)

    executable = sum(1 for phase in phases if phase["module"])
    external = [phase["id"] for phase in phases if phase["external"]]
    return {
        "id": target["id"],
        "label": target["label"],
        "subtitle": target["subtitle"],
        "family": target["family"],
        "family_label": doctrine.FAMILIES.get(target["family"], target["family"]),
        "why": target["why"],
        "phases": phases,
        "pitfalls": list(target.get("pitfalls") or ()),
        "deliverable": target["deliverable"],
        "signatures": list(target.get("signatures") or ()),
        "coverage": {
            "phases": len(phases),
            "platform_executable": executable,
            "external": external,
            "ratio": round(executable / len(phases), 3) if phases else 0.0,
        },
    }


def _observed_from_report(report: dict) -> dict[str, list[str]]:
    """Turn a live autopsy into lines the fingerprint phase can display."""
    lines: list[str] = []
    fmt = report.get("format") or {}
    lines.append(
        f"format: {fmt.get('label') or fmt.get('format')} "
        f"(confidence {float(fmt.get('confidence') or 0):.2f}, from magic bytes)"
    )
    sample = report.get("sample") or {}
    lines.append(f"size: {sample.get('size')} bytes · sha256 {str(sample.get('sha256'))[:24]}…")
    consensus = report.get("consensus") or {}
    if consensus.get("verdict"):
        lines.append(
            f"consensus: {consensus['verdict']} {consensus.get('score')}/100 "
            f"(agreement {consensus.get('agreement')}, coverage {consensus.get('coverage')})"
        )
    findings = report.get("findings") or []
    for finding in findings[:6]:
        lines.append(f"[{finding.get('severity')}] {finding.get('title')}")
    strings = report.get("strings") or {}
    counts = strings.get("counts") or {}
    if counts:
        lines.append(
            "strings: "
            + ", ".join(f"{key} {value}" for key, value in list(counts.items())[:6])
        )
    problems = report.get("problems") or []
    if problems:
        lines.append(f"{len(problems)} analyser problem(s) recorded — see the autopsy report")
    return {"fingerprint": lines} if lines else {}


def plan(data: bytes, filename: str = "", *, target_id: str | None = None) -> dict:
    """Route the bytes, then return the playbook with live evidence pre-filled."""
    ranked = route(data, filename)
    chosen = target_id or ranked[0]["id"]
    if chosen not in doctrine.TARGET_BY_ID:
        raise KeyError(chosen)

    observed: dict[str, list[str]] = {}
    live: dict | None = None
    try:
        report = analyze(
            data,
            filename,
            budget_seconds=8.0,
            include_yara=False,
            include_ml=False,
        )
        observed = _observed_from_report(report)
        live = {
            "format": (report.get("format") or {}).get("format"),
            "label": (report.get("format") or {}).get("label"),
            "verdict": report.get("verdict"),
            "score": report.get("score"),
            "findings": len(report.get("findings") or []),
            "duration_ms": report.get("duration_ms"),
        }
    except Exception:  # noqa: BLE001 - a plan without live evidence is still useful
        live = None

    book = playbook(chosen, observed=observed)
    chosen_row = next((row for row in ranked if row["id"] == chosen), None)
    book["routing"] = {
        "chosen": chosen,
        "confidence": (chosen_row or {}).get("confidence", 0.0),
        "ambiguous": bool((chosen_row or {}).get("tied")),
        "candidates": ranked,
        "note": (
            "Routing is evidence-weighted: detected format, extension, byte markers "
            "and filename hints. A low confidence means verify the class manually."
        ),
    }
    book["live"] = live
    book["sample"] = {
        "filename": filename or "sample.bin",
        "size": len(data),
    }
    return book


def catalog() -> dict:
    """The class catalogue plus what the platform can execute per class."""
    rows = []
    for target in doctrine.TARGETS:
        phases = target.get("phases") or {}
        executable = sum(
            1 for phase in phases.values() if phase.get("module")
        )
        external = [pid for pid, phase in phases.items() if phase.get("external")]
        rows.append(
            {
                "id": target["id"],
                "label": target["label"],
                "subtitle": target["subtitle"],
                "family": target["family"],
                "family_label": doctrine.FAMILIES.get(target["family"], target["family"]),
                "aliases": list(target.get("aliases") or ()),
                "why": target["why"],
                "phases": len(phases),
                "platform_executable": executable,
                "external": external,
                "coverage": round(executable / len(phases), 3) if phases else 0.0,
            }
        )
    return {
        "engine": "smahg.strata/v1",
        "phases": [
            {"id": phase["id"], "label": phase["label"], "question": phase["question"]}
            for phase in doctrine.PHASES
        ],
        "families": doctrine.FAMILIES,
        "modules": doctrine.MODULES,
        "targets": rows,
        "note": (
            "Six phases per class, ordered by cost. A phase marked external needs a "
            "debugger, a device or hardware; the platform does not pretend to run it."
        ),
    }


def coverage() -> dict:
    """Coverage matrix: platform-executable versus external phases per class."""
    matrix = []
    totals = {"phases": 0, "executable": 0, "external": 0}
    for target in doctrine.TARGETS:
        phases = target.get("phases") or {}
        executable = [pid for pid, phase in phases.items() if phase.get("module")]
        external = [pid for pid, phase in phases.items() if phase.get("external")]
        totals["phases"] += len(phases)
        totals["executable"] += len(executable)
        totals["external"] += len(external)
        matrix.append(
            {
                "id": target["id"],
                "label": target["label"],
                "family": target["family"],
                "executable": executable,
                "external": external,
                "manual": [
                    pid for pid in phases if pid not in executable and pid not in external
                ],
            }
        )
    ratio = totals["executable"] / totals["phases"] if totals["phases"] else 0.0
    return {
        "engine": "smahg.strata/v1",
        "totals": totals,
        "platform_ratio": round(ratio, 3),
        "matrix": matrix,
        "note": (
            "Executable means this platform performs the phase. Manual means a "
            "decompiler or capture tool does. External means a device, debugger or "
            "hardware is required."
        ),
    }


def audit_doctrine() -> list[str]:
    """Structural self-check. Returns a list of defects; empty means clean."""
    defects: list[str] = []
    seen: set[str] = set()
    for target in doctrine.TARGETS:
        tid = target["id"]
        if tid in seen:
            defects.append(f"{tid}: duplicate id")
        seen.add(tid)
        phases = target.get("phases") or {}
        for phase_id in doctrine.PHASE_IDS:
            if phase_id not in phases:
                defects.append(f"{tid}: missing phase {phase_id}")
                continue
            phase = phases[phase_id]
            if not phase.get("checkpoint"):
                defects.append(f"{tid}.{phase_id}: no decision checkpoint")
            if phase_id == "prove":
                # Proof is a human judgement, not a tool invocation: what the
                # audit can require is that the class says what evidence closes
                # the case. A prove phase with no evidence spec is a stub.
                if not phase.get("evidence"):
                    defects.append(f"{tid}.prove: no evidence specification")
                continue
            if not phase.get("tools") and not phase.get("external") and not phase.get("module"):
                defects.append(f"{tid}.{phase_id}: no tool, no module and not marked external")
        if not target.get("deliverable"):
            defects.append(f"{tid}: no deliverable")
        if not target.get("pitfalls"):
            defects.append(f"{tid}: no pitfalls")
        for module_id in {
            phase.get("module") for phase in phases.values() if phase.get("module")
        }:
            if module_id not in doctrine.MODULES:
                defects.append(f"{tid}: unknown module {module_id}")
    return defects
