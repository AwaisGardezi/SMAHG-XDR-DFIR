"""Static PE analysis engine (own engine — works offline, no external API).

Extracts DOS/PE headers, machine/subsystem, compile timestamp, sections with
per-section entropy, imports/exports, resources, digital-signature presence,
overlay, imphash and packer heuristics. If `pefile` is unavailable or the
input is not a PE, it degrades gracefully instead of failing the pipeline.
"""
from __future__ import annotations

import datetime as _dt

try:
    import pefile
except Exception:  # pragma: no cover - environment dependent
    pefile = None

from . import entropy as _entropy

SUSPICIOUS_IMPORTS = {
    "CreateRemoteThread",
    "VirtualAllocEx",
    "WriteProcessMemory",
    "SetWindowsHookExA",
    "SetWindowsHookExW",
    "GetAsyncKeyState",
    "CryptEncrypt",
    "URLDownloadToFileA",
    "URLDownloadToFileW",
    "WinExec",
    "ShellExecuteA",
    "ShellExecuteW",
    "RegSetValueExA",
    "RegSetValueExW",
    "CreateProcessA",
    "CreateProcessW",
    "NtUnmapViewOfSection",
    "AdjustTokenPrivileges",
    "LookupPrivilegeValueA",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "VirtualProtect",
    "VirtualAlloc",
    "HttpSendRequestA",
    "InternetOpenA",
    "InternetOpenUrlA",
}

_PACKED_SECTION_NAMES = {"upx0", "upx1", "upx2", "aspack", ".packed", ".nsp0", "petite"}


def _machine_name(pe) -> str:
    try:
        return pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, "unknown")
    except Exception:
        return "unknown"


def _subsystem_name(pe) -> str:
    try:
        return pefile.SUBSYSTEM_TYPE.get(
            pe.OPTIONAL_HEADER.Subsystem, "unknown"
        )
    except Exception:
        return "unknown"


def _sections(pe, data: bytes) -> list[dict]:
    out = []
    for s in pe.sections:
        try:
            sec_data = s.get_data()
            ent = round(_entropy.shannon_entropy(sec_data), 3) if sec_data else 0.0
        except Exception:
            ent = None
        # pefile >= 2024.8.26 renamed VirtualSize -> Misc_VirtualSize.
        virtual_size = getattr(s, "Misc_VirtualSize", getattr(s, "VirtualSize", 0))
        out.append(
            {
                "name": s.Name.rstrip(b"\x00").decode("latin-1", "ignore"),
                "virtual_address": s.VirtualAddress,
                "virtual_size": virtual_size,
                "raw_size": s.SizeOfRawData,
                "entropy": ent,
                "characteristics": s.Characteristics,
                # SECTION_CHARACTERISTICS is bidirectional ({value: name} and
                # {name: value}); only the string-keyed entries are useful.
                "flags": [
                    flag_name
                    for flag_name, flag_value in pefile.SECTION_CHARACTERISTICS.items()
                    if isinstance(flag_name, str) and s.Characteristics & flag_value
                ][:8],
            }
        )
    return out


def _imports(pe) -> list[dict]:
    out = []
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return out
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("latin-1", "ignore")
        funcs = []
        for imp in entry.imports[:500]:
            if imp.name:
                funcs.append(imp.name.decode("latin-1", "ignore"))
            else:
                funcs.append(f"ordinal_{imp.ordinal}")
        out.append({"dll": dll, "functions": funcs})
    return out


def _exports(pe) -> list[str]:
    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        return []
    names = []
    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols[:500]:
        if exp.name:
            names.append(exp.name.decode("latin-1", "ignore"))
    return names


def _resources(pe) -> list[dict]:
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return []
    out = []
    try:
        entries = pe.DIRECTORY_ENTRY_RESOURCE.entries
    except Exception:
        return out
    for entry in entries:
        type_name = pefile.RESOURCE_TYPE.get(entry.id, str(entry.id))
        count = 0
        try:
            if entry.directory:
                for sub in entry.directory.entries:
                    if sub.directory:
                        count += len(sub.directory.entries)
                    else:
                        count += 1
        except Exception:
            pass
        out.append({"type_id": entry.id, "type_name": type_name, "entries": count})
    return out


def _security_dir(pe) -> dict:
    try:
        idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[idx]
        present = sec.VirtualAddress != 0 and sec.Size > 0
        return {"certificates_present": present, "size": int(sec.Size)}
    except Exception:
        return {"certificates_present": False, "size": 0}


def _overlay(data: bytes, pe) -> dict:
    try:
        offset = pe.get_overlay_data_start_offset()
    except Exception:
        offset = None
    if offset is None or offset >= len(data):
        return {"present": False, "offset": None, "size": 0}
    return {"present": True, "offset": int(offset), "size": len(data) - int(offset)}


def _packer_indicators(pe, sections: list[dict], file_entropy: float, overlay: dict) -> dict:
    reasons: list[str] = []
    upx = False
    names = {s["name"].lower() for s in sections}
    if names & _PACKED_SECTION_NAMES:
        upx = True
        reasons.append(f"known packer section: {sorted(names & _PACKED_SECTION_NAMES)}")
    high_entropy_sections = [s for s in sections if (s.get("entropy") or 0) > 7.5]
    if high_entropy_sections:
        reasons.append(
            f"{len(high_entropy_sections)} section(s) with entropy > 7.5"
        )
    import_count = sum(len(i["functions"]) for i in _imports(pe))
    if high_entropy_sections and import_count < 15:
        reasons.append("high-entropy sections with very few imports")
    if overlay["present"] and overlay["size"] > 1024:
        reasons.append(f"suspicious overlay ({overlay['size']} bytes)")
    if file_entropy > 7.6:
        reasons.append("overall file entropy very high")
    return {
        "possible": bool(reasons),
        "upx": upx,
        "reasons": reasons,
    }


def analyze(data: bytes) -> dict:
    result: dict = {
        "format": "not_pe",
        "error": None,
        "entropy": round(_entropy.shannon_entropy(data), 3),
        "size": len(data),
    }
    if len(data) < 2 or data[:2] != b"MZ":
        return result

    result["format"] = "pe"
    if pefile is None:
        result["engine_available"] = False
        result["error"] = "pefile unavailable"
        return result
    result["engine_available"] = True

    try:
        pe = pefile.PE(data=data)
    except Exception as exc:  # malformed PE
        result["parse_error"] = str(exc)
        return result

    try:
        machine = int(pe.FILE_HEADER.Machine)
        result["dos_header"] = {"magic": "MZ", "e_lfanew": int(pe.DOS_HEADER.e_lfanew)}
        result["pe_header"] = {
            "machine": machine,
            "machine_name": _machine_name(pe),
            "number_of_sections": int(pe.FILE_HEADER.NumberOfSections),
            "timestamp": int(pe.FILE_HEADER.TimeDateStamp),
            "compile_time": _dt.datetime.fromtimestamp(
                pe.FILE_HEADER.TimeDateStamp, tz=_dt.timezone.utc
            ).isoformat(),
            "characteristics": int(pe.FILE_HEADER.Characteristics),
            "entry_point": int(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "image_base": int(pe.OPTIONAL_HEADER.ImageBase),
            "subsystem": int(pe.OPTIONAL_HEADER.Subsystem),
            "subsystem_name": _subsystem_name(pe),
            "linker_version": (
                f"{pe.OPTIONAL_HEADER.MajorLinkerVersion}."
                f"{pe.OPTIONAL_HEADER.MinorLinkerVersion}"
            ),
            "dll_characteristics": int(pe.OPTIONAL_HEADER.DllCharacteristics),
        }
        arch = "x64" if machine == 0x8664 else ("x86" if machine == 0x14C else _machine_name(pe))
        result["architecture"] = arch
        sections = _sections(pe, data)
        result["sections"] = sections
        imports = _imports(pe)
        result["imports"] = imports
        result["export_count"] = len(_exports(pe))
        result["exports"] = _exports(pe)[:200]
        result["resources"] = _resources(pe)
        result["security"] = _security_dir(pe)
        overlay = _overlay(data, pe)
        result["overlay"] = overlay
        try:
            result["imphash"] = pe.get_imphash()
        except Exception:
            result["imphash"] = None
        suspicious = sorted(
            {
                fn
                for imp in imports
                for fn in imp["functions"]
                if fn in SUSPICIOUS_IMPORTS
            }
        )
        result["suspicious_imports"] = suspicious
        result["packer"] = _packer_indicators(
            pe, sections, result["entropy"], overlay
        )
    except Exception as exc:  # pragma: no cover - defensive
        result["parse_error"] = str(exc)
    return result