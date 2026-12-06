"""ELF and Mach-O static analysis.

Neither format gets a full disassembler here. What an analyst (or a judge)
needs first is structure and hardening: what kind of binary is this, which
libraries does it demand, which symbols does it import, is the stack executable,
was it stripped, is it packed, is the macOS binary encrypted or unsigned.

Everything is bounded and defensive: a malformed header produces warnings and a
partial report, never a traceback.
"""
from __future__ import annotations

import struct

from .common import add_finding, entropy

ELF_MACHINES = {
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    40: "ARM",
    42: "SuperH",
    50: "IA-64",
    62: "x86-64",
    183: "AArch64",
    243: "RISC-V",
    258: "LoongArch",
}
ELF_TYPES = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
ELF_OSABI = {
    0: "System V",
    1: "HP-UX",
    2: "NetBSD",
    3: "Linux",
    6: "Solaris",
    9: "FreeBSD",
    12: "OpenBSD",
}

MACHO_CPUS = {
    7: "x86",
    0x01000007: "x86-64",
    12: "ARM",
    0x0100000C: "ARM64",
    18: "PowerPC",
    0x01000012: "PowerPC64",
}
MACHO_FILETYPES = {
    1: "object",
    2: "execute",
    6: "dylib",
    8: "bundle",
    10: "dSYM",
    11: "kext",
}
MACHO_PLATFORMS = {
    1: "macOS",
    2: "iOS",
    3: "tvOS",
    4: "watchOS",
    6: "macCatalyst",
    7: "iOS simulator",
    8: "tvOS simulator",
    9: "watchOS simulator",
}

_DANGEROUS_IMPORTS = {
    "ptrace": ("Traces or debugs another process", "HIGH", ["T1622"], 0.8),
    "execve": ("Executes a program", "HIGH", ["T1059.004"], 0.75),
    "system": ("Runs a shell command", "HIGH", ["T1059.004"], 0.8),
    "popen": ("Runs a shell command", "HIGH", ["T1059.004"], 0.8),
    "posix_spawn": ("Spawns a process", "MEDIUM", ["T1059.004"], 0.6),
    "setuid": ("Changes process identity", "MEDIUM", [], 0.7),
    "setgid": ("Changes process group", "MEDIUM", [], 0.7),
    "seteuid": ("Changes effective identity", "MEDIUM", [], 0.7),
    "memfd_create": ("Creates an anonymous executable file", "HIGH", ["T1620"], 0.85),
    "fexecve": ("Executes from a file descriptor", "HIGH", ["T1620"], 0.85),
    "getspnam": ("Reads shadow password entries", "HIGH", ["T1003"], 0.8),
    "dlopen": ("Loads a shared library at runtime", "LOW", [], 0.7),
    "dlsym": ("Resolves a symbol at runtime", "LOW", [], 0.7),
    "socket": ("Opens a network socket", "INFO", [], 0.5),
    "connect": ("Connects to a network endpoint", "INFO", [], 0.5),
}


def _entropy_at(data: bytes, offset: int, size: int, cap: int = 2_000_000) -> float:
    if offset < 0 or size <= 0 or offset >= len(data):
        return 0.0
    return entropy(data[offset : offset + min(size, cap)])


def _cstr(data: bytes, offset: int, limit: int = 512) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("utf-8", "replace")


# --------------------------------------------------------------------------- #
# ELF
# --------------------------------------------------------------------------- #
def _elf_sections(data: bytes, is64: bool, endian: str, shoff: int, shnum: int, shstrndx: int) -> tuple[list[dict], list[dict]]:
    sections: list[dict] = []
    if not shoff or not shnum:
        return sections, []
    fmt = endian + ("IIQQQQIIQQ" if is64 else "IIIIIIIIII")
    size = struct.calcsize(fmt)
    if shoff + size * shnum > len(data):
        raise ValueError("section header table out of bounds")
    raw = [struct.unpack_from(fmt, data, shoff + index * size) for index in range(shnum)]
    names_blob = b""
    if 0 <= shstrndx < len(raw):
        name_off, _, _, _, offset, size_, _, _, _, _ = raw[shstrndx]
        names_blob = data[offset : offset + size_]

    def name_at(offset: int) -> str:
        if not names_blob or offset >= len(names_blob):
            return ""
        end = names_blob.find(b"\x00", offset)
        return names_blob[offset : end if end >= 0 else len(names_blob)].decode("utf-8", "replace")

    for entry in raw:
        name_off, sh_type, flags, addr, offset, size_, link, _, _, entsize = entry
        executable = bool(flags & 0x4)
        writable = bool(flags & 0x1)
        sections.append(
            {
                "name": name_at(name_off),
                "type": sh_type,
                "flags": flags,
                "address": addr,
                "offset": offset,
                "size": size_,
                "link": link,
                "entsize": entsize,
                "executable": executable,
                "writable": writable,
                "entropy": _entropy_at(data, offset, size_),
            }
        )
    return sections, raw


def _elf_program_headers(data: bytes, is64: bool, endian: str, phoff: int, phnum: int) -> list[dict]:
    if not phoff or not phnum:
        return []
    fmt = endian + ("IIQQQQQQ" if is64 else "IIIIIIII")
    size = struct.calcsize(fmt)
    if phoff + size * phnum > len(data):
        raise ValueError("program header table out of bounds")
    rows = []
    names = {1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE", 6: "PHDR", 7: "TLS", 0x6474E551: "GNU_STACK", 0x6474E552: "GNU_RELRO"}
    for index in range(phnum):
        values = struct.unpack_from(fmt, data, phoff + index * size)
        if is64:
            p_type, flags, offset, vaddr, paddr, filesz, memsz, align = values
        else:
            p_type, offset, vaddr, paddr, filesz, memsz, flags, align = values
        rows.append(
            {
                "type": names.get(p_type, f"0x{p_type:x}"),
                "flags": flags,
                "offset": offset,
                "vaddr": vaddr,
                "filesz": filesz,
                "memsz": memsz,
                "align": align,
                "executable": bool(flags & 0x1),
                "writable": bool(flags & 0x2),
            }
        )
    return rows


def _elf_dynamic(data: bytes, sections: list[dict], is64: bool, endian: str) -> dict:
    dyn = next((s for s in sections if s["type"] == 6), None)
    if dyn is None or dyn["link"] >= len(sections):
        return {"needed": [], "soname": "", "rpath": [], "runpath": [], "bind_now": False, "flags": []}
    strtab = sections[dyn["link"]]
    if dyn["offset"] >= len(data):
        return {"needed": [], "soname": "", "rpath": [], "runpath": [], "bind_now": False, "flags": []}
    fmt = endian + ("qQ" if is64 else "iI")
    size = struct.calcsize(fmt)
    count = min(dyn["size"] // size, 4096)
    blob = data[dyn["offset"] : dyn["offset"] + dyn["size"]]
    strings = data[strtab["offset"] : strtab["offset"] + strtab["size"]]
    result = {"needed": [], "soname": "", "rpath": [], "runpath": [], "bind_now": False, "flags": []}
    tags = {1: "needed", 14: "soname", 15: "rpath", 29: "runpath", 30: "flags", 0x6FFFFFFB: "flags_1"}
    for index in range(count):
        try:
            tag, value = struct.unpack_from(fmt, blob, index * size)
        except struct.error:
            break
        if tag == 0:
            break
        name = tags.get(tag)
        if name in ("needed", "soname", "rpath", "runpath"):
            text = _cstr(strings, value)
            if name == "needed" and text:
                result["needed"].append(text)
            elif name == "soname":
                result["soname"] = text
            elif text:
                result[name].append(text)
        elif tag in (30, 0x6FFFFFFB):
            result["flags"].append(hex(value))
            if tag == 30 and value & 0x8:
                result["bind_now"] = True
            if tag == 0x6FFFFFFB and value & 0x1:
                result["bind_now"] = True
    return result


def _elf_symbols(data: bytes, sections: list[dict], is64: bool, endian: str, limit: int = 400) -> tuple[list[str], list[str]]:
    imports: list[str] = []
    exports: list[str] = []
    for section in sections:
        if section["type"] != 11:  # SHT_DYNSYM
            continue
        if section["link"] >= len(sections):
            continue
        strtab = sections[section["link"]]
        strings = data[strtab["offset"] : strtab["offset"] + strtab["size"]]
        fmt = endian + ("IBBHQQ" if is64 else "IIIBBH")
        size = struct.calcsize(fmt)
        if not size or section["offset"] >= len(data):
            continue
        count = min(section["size"] // size, 60_000)
        for index in range(count):
            try:
                values = struct.unpack_from(fmt, data, section["offset"] + index * size)
            except struct.error:
                break
            if is64:
                st_name, st_info, _, st_shndx, _ = values
            else:
                st_name, _, _, st_info, st_shndx = values
            name = _cstr(strings, st_name)
            if not name:
                continue
            binding = st_info >> 4
            if st_shndx == 0 and binding in (1, 2):
                if name not in imports:
                    imports.append(name)
            elif st_shndx != 0 and binding in (1, 2) and st_info & 0xF in (1, 2):
                if name not in exports:
                    exports.append(name)
            if len(imports) >= limit and len(exports) >= limit:
                break
        break
    return imports[:limit], exports[:limit]


def _elf_build_id(data: bytes, segments: list[dict]) -> str:
    for segment in segments:
        if segment["type"] != "NOTE":
            continue
        cursor = segment["offset"]
        end = min(len(data), cursor + segment["filesz"])
        while cursor + 12 <= end:
            try:
                namesz, descsz, note_type = struct.unpack_from("<III", data, cursor)
            except struct.error:
                break
            name = data[cursor + 12 : cursor + 12 + namesz].rstrip(b"\x00")
            desc_start = cursor + 12 + ((namesz + 3) & ~3)
            desc = data[desc_start : desc_start + descsz]
            if note_type == 3 and name == b"GNU" and desc:
                return desc.hex()
            cursor = desc_start + ((descsz + 3) & ~3)
    return ""


def analyze_elf(data: bytes, findings: list[dict]) -> dict:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    ei_class, ei_data = data[4], data[5]
    is64 = ei_class == 2
    endian = "<" if ei_data == 1 else ">"
    header_fmt = endian + ("HHIQQQIHHHHHH" if is64 else "HHIIIIIHHHHHH")
    if len(data) < struct.calcsize(header_fmt):
        raise ValueError("truncated ELF header")
    (
        e_type,
        e_machine,
        _e_version,
        e_entry,
        e_phoff,
        e_shoff,
        e_flags,
        _ehsize,
        _phentsize,
        e_phnum,
        _shentsize,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack_from(header_fmt, data, 16)
    endian_name = "little" if ei_data == 1 else "big"
    osabi = ELF_OSABI.get(data[7], f"ABI {data[7]}")
    warnings: list[str] = []

    sections: list[dict] = []
    segment_rows: list[dict] = []
    try:
        sections, _ = _elf_sections(data, is64, endian, e_shoff, e_shnum, e_shstrndx)
    except (ValueError, struct.error) as exc:
        warnings.append(f"sections: {exc}")
    try:
        segment_rows = _elf_program_headers(data, is64, endian, e_phoff, e_phnum)
    except (ValueError, struct.error) as exc:
        warnings.append(f"segments: {exc}")

    dynamic = _elf_dynamic(data, sections, is64, endian)
    imports, exports = _elf_symbols(data, sections, is64, endian)
    interpreter = next((seg for seg in segment_rows if seg["type"] == "INTERP"), None)
    interpreter_path = ""
    if interpreter:
        interpreter_path = _cstr(data, interpreter["offset"], interpreter["filesz"] or 256)

    gnu_stack = next((seg for seg in segment_rows if seg["type"] == "GNU_STACK"), None)
    relro_seg = any(seg["type"] == "GNU_RELRO" for seg in segment_rows)
    nx = gnu_stack is not None and not gnu_stack["executable"]
    pie = e_type == 3
    canary = any("__stack_chk_fail" in name or "__stack_chk_guard" in name for name in imports)
    fortify = any(name.endswith("_chk") for name in imports)
    relro = "off"
    if relro_seg:
        relro = "full" if dynamic["bind_now"] else "partial"
    static = not interpreter_path and not dynamic["needed"]

    upx_sections = [s for s in sections if "upx" in (s["name"] or "").lower()]
    high_entropy = [s for s in sections if s["executable"] and s["size"] > 4096 and (s["entropy"] or 0) > 7.4]
    packing_reasons = []
    if upx_sections:
        packing_reasons.append(f"UPX section(s): {', '.join(s['name'] for s in upx_sections[:4])}")
    if high_entropy:
        packing_reasons.append(f"{len(high_entropy)} executable section(s) with entropy > 7.4")
    if high_entropy and len(imports) < 12:
        packing_reasons.append("high-entropy executable sections with very few imports")
    if packing_reasons:
        add_finding(
            findings,
            fid="elf.packed",
            title="ELF looks packed or encrypted",
            severity="HIGH",
            description="Packed sections hide the real import table and code from static review.",
            evidence=packing_reasons,
            confidence=0.8,
            category="packing",
            attack=["T1027.002"],
        )

    if gnu_stack is not None and gnu_stack["executable"]:
        add_finding(
            findings,
            fid="elf.exec_stack",
            title="ELF requests an executable stack",
            severity="HIGH",
            description="PT_GNU_STACK is marked executable, allowing injected data to run as code.",
            evidence=["PT_GNU_STACK flags=execute"],
            confidence=0.9,
            category="structure",
            attack=[],
        )
    if not pie and e_type == 2:
        add_finding(
            findings,
            fid="elf.no_pie",
            title="ELF is not position-independent",
            severity="MEDIUM",
            description="A fixed load address weakens ASLR and makes exploitation easier.",
            evidence=[f"e_type={ELF_TYPES.get(e_type, e_type)}"],
            confidence=0.85,
            category="structure",
            attack=[],
        )
    if relro != "full" and not static:
        add_finding(
            findings,
            fid="elf.relro",
            title="ELF has no full RELRO",
            severity="LOW",
            description="Partial or absent RELRO leaves the GOT writable.",
            evidence=[f"RELRO={relro}"],
            confidence=0.8,
            category="structure",
            attack=[],
        )
    relative_paths = [p for p in dynamic["rpath"] + dynamic["runpath"] if "ORIGIN" in p or p.startswith(".")]
    if relative_paths:
        add_finding(
            findings,
            fid="elf.relative_rpath",
            title="ELF resolves libraries from a relative path",
            severity="MEDIUM",
            description="A relative RPATH/RUNPATH lets a planted library in that directory be loaded instead of the intended one.",
            evidence=relative_paths[:4],
            confidence=0.9,
            category="structure",
            attack=["T1574.006"],
        )

    for symbol in imports:
        base = symbol.split("@", 1)[0]
        rule = _DANGEROUS_IMPORTS.get(base)
        if not rule:
            continue
        description, severity, attack, confidence = rule
        add_finding(
            findings,
            fid=f"elf.import.{base}",
            title=f"ELF imports {base}",
            severity=severity,
            description=description + ".",
            evidence=[symbol],
            confidence=confidence,
            category="capability",
            attack=attack,
        )

    if {"memfd_create", "fexecve"} & {s.split("@", 1)[0] for s in imports}:
        add_finding(
            findings,
            fid="elf.fileless_exec",
            title="Fileless execution primitives",
            severity="CRITICAL",
            description="memfd_create plus fexecve executes code from anonymous memory without writing a file to disk.",
            evidence=[s for s in imports if s.split("@", 1)[0] in ("memfd_create", "fexecve")],
            confidence=0.85,
            category="capability",
            attack=["T1620"],
        )

    section_names = {s["name"] for s in sections}
    runtime = ""
    if ".gopclntab" in section_names or ".go.buildinfo" in section_names:
        runtime = "Go"
    elif ".rustc" in section_names or any(name.startswith("_ZN") for name in exports[:200]):
        runtime = "Rust"

    return {
        "kind": "elf",
        "bits": 64 if is64 else 32,
        "endian": endian_name,
        "osabi": osabi,
        "type": ELF_TYPES.get(e_type, str(e_type)),
        "machine": ELF_MACHINES.get(e_machine, f"machine {e_machine}"),
        "entrypoint": f"0x{e_entry:x}",
        "interpreter": interpreter_path,
        "soname": dynamic["soname"],
        "needed": dynamic["needed"],
        "rpath": dynamic["rpath"],
        "runpath": dynamic["runpath"],
        "hardening": {
            "pie": pie,
            "nx": nx,
            "relro": relro,
            "canary": canary,
            "fortify": fortify,
            "static": static,
            "stripped": not any(s["type"] == 2 for s in sections),
        },
        "sections": [
            {
                "name": s["name"],
                "size": s["size"],
                "entropy": s["entropy"],
                "executable": s["executable"],
                "writable": s["writable"],
            }
            for s in sections[:80]
        ],
        "segments": segment_rows[:40],
        "imports": imports,
        "exports": exports[:120],
        "build_id": _elf_build_id(data, segment_rows),
        "runtime": runtime,
        "packing": {"possible": bool(packing_reasons), "reasons": packing_reasons},
        "warnings": warnings,
    }


# --------------------------------------------------------------------------- #
# Mach-O
# --------------------------------------------------------------------------- #
def _macho_thin(data: bytes, findings: list[dict], label: str = "") -> dict:
    if len(data) < 28:
        raise ValueError("truncated Mach-O header")
    magic_le = struct.unpack_from("<I", data, 0)[0]
    if magic_le in (0xFEEDFACE, 0xFEEDFACF):
        endian = "<"
    else:
        endian = ">"
    magic = struct.unpack_from(endian + "I", data, 0)[0]
    is64 = magic in (0xFEEDFACF, 0xCFFAEDFE)
    if magic not in (0xFEEDFACE, 0xFEEDFACF):
        raise ValueError(f"unsupported Mach-O magic 0x{magic:08x}")
    header_fmt = endian + ("IiiIIIII" if is64 else "IiiIIII")
    if len(data) < struct.calcsize(header_fmt):
        raise ValueError("truncated Mach-O header")
    _magic, cputype, _subtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(header_fmt, data, 0)[:7]
    offset = struct.calcsize(header_fmt)
    end_commands = min(len(data), offset + sizeofcmds)
    warnings: list[str] = []

    segments: list[dict] = []
    sections: list[dict] = []
    dylibs: list[str] = []
    rpaths: list[str] = []
    entryoff = None
    encrypted = False
    cryptid = 0
    code_signature = False
    platform = ""
    minos = ""
    symtab = None

    for _ in range(min(ncmds, 4096)):
        if offset + 8 > end_commands:
            warnings.append("load command table ends early")
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", data, offset)
        if cmdsize < 8 or offset + cmdsize > end_commands:
            warnings.append(f"invalid load command size {cmdsize}")
            break
        try:
            if cmd in (0x1, 0x19) and cmdsize >= (72 if cmd == 0x19 else 56):
                if cmd == 0x19:
                    _c, _s, segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = struct.unpack_from(
                        endian + "II16sQQQQiiII", data, offset
                    )
                    cursor = offset + 72
                    sect_fmt = endian + "16s16sQQIIIIIIII"
                else:
                    _c, _s, segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = struct.unpack_from(
                        endian + "II16sIIIIiiII", data, offset
                    )
                    cursor = offset + 56
                    sect_fmt = endian + "16s16sIIIIIIIII"
                segments.append(
                    {
                        "name": segname.rstrip(b"\x00").decode("utf-8", "replace"),
                        "vmaddr": vmaddr,
                        "vmsize": vmsize,
                        "fileoff": fileoff,
                        "filesize": filesize,
                        "initprot": initprot,
                        "executable": bool(initprot & 0x4),
                        "writable": bool(initprot & 0x2),
                    }
                )
                sect_size = struct.calcsize(sect_fmt)
                for _ in range(min(nsects, 200)):
                    if cursor + sect_size > offset + cmdsize:
                        break
                    values = struct.unpack_from(sect_fmt, data, cursor)
                    sectname, segname2 = values[0], values[1]
                    addr, size_, file_offset = values[2], values[3], values[4]
                    sect_flags = values[8] if cmd == 0x19 else values[7]
                    if file_offset + size_ > len(data):
                        file_offset = min(file_offset, len(data))
                    sections.append(
                        {
                            "name": sectname.rstrip(b"\x00").decode("utf-8", "replace"),
                            "segment": segname2.rstrip(b"\x00").decode("utf-8", "replace"),
                            "size": size_,
                            "offset": file_offset,
                            "flags": sect_flags,
                            "entropy": _entropy_at(data, file_offset, size_),
                        }
                    )
                    cursor += sect_size
            elif cmd in (0xC, 0x18, 0x1F, 0x8000001F):
                name_off = struct.unpack_from(endian + "I", data, offset + 8)[0]
                name = _cstr(data, offset + name_off, cmdsize - name_off)
                if name and name not in dylibs:
                    dylibs.append(name)
            elif cmd == 0x8000001C:
                name_off = struct.unpack_from(endian + "I", data, offset + 8)[0]
                name = _cstr(data, offset + name_off, cmdsize - name_off)
                if name and name not in rpaths:
                    rpaths.append(name)
            elif cmd == 0x80000028:
                entryoff, _stack = struct.unpack_from(endian + "QQ", data, offset + 8)
            elif cmd in (0x21, 0x2C):
                if cmd == 0x2C:
                    _cryptoff, _cryptsize, cryptid = struct.unpack_from(endian + "III", data, offset + 8)
                else:
                    _cryptoff, _cryptsize, cryptid = struct.unpack_from(endian + "III", data, offset + 8)
                encrypted = cryptid != 0
            elif cmd == 0x1D:
                code_signature = True
            elif cmd == 0x32:
                plat, min_version, _sdk, _ntools = struct.unpack_from(endian + "IIII", data, offset + 8)
                platform = MACHO_PLATFORMS.get(plat, f"platform {plat}")
                minos = f"{min_version >> 16}.{(min_version >> 8) & 0xFF}.{min_version & 0xFF}"
            elif cmd == 0x24:
                platform = platform or "macOS"
                min_version = struct.unpack_from(endian + "I", data, offset + 8)[0]
                minos = f"{min_version >> 16}.{(min_version >> 8) & 0xFF}.{min_version & 0xFF}"
            elif cmd == 0x25:
                platform = platform or "iOS"
                min_version = struct.unpack_from(endian + "I", data, offset + 8)[0]
                minos = f"{min_version >> 16}.{(min_version >> 8) & 0xFF}.{min_version & 0xFF}"
            elif cmd == 0x2:
                # LC_SYMTAB
                symtab = struct.unpack_from(endian + "IIII", data, offset + 8)
        except (struct.error, IndexError) as exc:
            warnings.append(f"load command 0x{cmd:x}: {exc}")
        offset += cmdsize

    imports: list[str] = []
    exports: list[str] = []
    if symtab:
        symoff, nsyms, stroff, strsize = symtab
        strings = data[stroff : stroff + strsize]
        nlist_fmt = endian + ("IBBHQ" if is64 else "IBBHI")
        nlist_size = struct.calcsize(nlist_fmt)
        count = min(nsyms, 80_000)
        if symoff + count * nlist_size <= len(data):
            for index in range(count):
                values = struct.unpack_from(nlist_fmt, data, symoff + index * nlist_size)
                strx, n_type, _sect, _desc, _value = values
                name = _cstr(strings, strx)
                if not name:
                    continue
                base = name[1:] if name.startswith("_") else name
                if n_type & 0x0E == 0 and n_type & 0x01:
                    if base not in imports:
                        imports.append(base)
                elif n_type & 0x01 and n_type & 0x0E in (0x0E, 0x02):
                    if base not in exports:
                        exports.append(base)
                if len(imports) > 500 and len(exports) > 500:
                    break
        else:
            warnings.append("symbol table out of bounds")

    pie = bool(flags & 0x200000)
    canary = any("stack_chk_fail" in name or "stack_chk_guard" in name for name in imports)
    arc = any("objc_release" in name or "objc_retain" in name for name in imports)
    high_entropy = [s for s in sections if (s["entropy"] or 0) > 7.5 and s["size"] > 4096]
    packing_reasons = []
    if high_entropy:
        packing_reasons.append(f"{len(high_entropy)} high-entropy section(s)")
    if high_entropy and len(dylibs) <= 2:
        packing_reasons.append("high-entropy sections with very few dylibs")
    if encrypted:
        packing_reasons.append("LC_ENCRYPTION_INFO cryptid is set")

    if encrypted:
        add_finding(
            findings,
            fid="macho.encrypted",
            title="Mach-O binary is encrypted",
            severity="MEDIUM",
            description="The binary is FairPlay-encrypted as distributed by the App Store; static strings and imports are not the real code.",
            evidence=[f"cryptid={cryptid}"],
            confidence=0.9,
            category="packing",
            attack=["T1027.002"],
        )
    if not code_signature:
        add_finding(
            findings,
            fid="macho.unsigned",
            title="Mach-O binary has no code signature command",
            severity="MEDIUM",
            description="No LC_CODE_SIGNATURE, so macOS Gatekeeper cannot establish the signer.",
            evidence=["LC_CODE_SIGNATURE absent"],
            confidence=0.85,
            category="provenance",
            attack=["T1553.002"],
        )
    if not pie:
        add_finding(
            findings,
            fid="macho.no_pie",
            title="Mach-O binary is not position-independent",
            severity="MEDIUM",
            description="Without MH_PIE the image loads at a fixed address, weakening ASLR.",
            evidence=["MH_PIE absent"],
            confidence=0.85,
            category="structure",
            attack=[],
        )
    suspicious_dylibs = [
        name
        for name in dylibs
        if any(token in name.lower() for token in ("frida", "substrate", "cycript", "libhooker", "objection"))
    ]
    if suspicious_dylibs:
        add_finding(
            findings,
            fid="macho.instrumentation",
            title="Binary loads instrumentation libraries",
            severity="HIGH",
            description="Frida/Substrate/Cycript libraries are dynamic-instrumentation frameworks used for hooking.",
            evidence=suspicious_dylibs[:4],
            confidence=0.9,
            category="capability",
            attack=["T1622", "T1055"],
        )

    for symbol in imports:
        rule = _DANGEROUS_IMPORTS.get(symbol)
        if not rule:
            continue
        description, severity, attack, confidence = rule
        add_finding(
            findings,
            fid=f"macho.import.{symbol}",
            title=f"Mach-O imports {symbol}",
            severity=severity,
            description=description + ".",
            evidence=[symbol],
            confidence=confidence,
            category="capability",
            attack=attack,
        )

    filetype_name = MACHO_FILETYPES.get(filetype, str(filetype))
    return {
        "kind": "macho",
        "label": label,
        "bits": 64 if is64 else 32,
        "endian": "little" if endian == "<" else "big",
        "cpu": MACHO_CPUS.get(cputype, f"cpu {cputype}"),
        "filetype": filetype_name,
        "flags": flags,
        "entryoff": entryoff,
        "platform": platform,
        "minos": minos,
        "dylibs": dylibs,
        "rpaths": rpaths,
        "hardening": {
            "pie": pie,
            "canary": canary,
            "arc": arc,
            "code_signature": code_signature,
            "encrypted": encrypted,
            "restricted": any(s["name"] == "__RESTRICT" for s in segments),
        },
        "segments": segments[:30],
        "sections": [
            {
                "name": s["name"],
                "segment": s["segment"],
                "size": s["size"],
                "entropy": s["entropy"],
            }
            for s in sections[:80]
        ],
        "imports": imports[:400],
        "exports": exports[:150],
        "packing": {"possible": bool(packing_reasons), "reasons": packing_reasons},
        "warnings": warnings,
    }


def analyze_macho(data: bytes, findings: list[dict]) -> dict:
    if len(data) < 4:
        raise ValueError("not a Mach-O file")
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic in (0xCAFEBABE, 0xCAFEBABF):
        is64_fat = magic == 0xCAFEBABF
        count = struct.unpack_from(">I", data, 4)[0]
        if count > 64:
            raise ValueError("implausible universal-binary architecture count")
        architectures = []
        fmt = ">iiIII" if not is64_fat else ">iiQQII"
        cursor = 8
        for _ in range(count):
            if cursor + struct.calcsize(fmt) > len(data):
                break
            cputype, _sub, off, size, align = struct.unpack_from(fmt, data, cursor)[:5]
            architectures.append(
                {
                    "cpu": MACHO_CPUS.get(cputype, f"cpu {cputype}"),
                    "offset": off,
                    "size": size,
                    "align": align,
                }
            )
            cursor += struct.calcsize(fmt)
        add_finding(
            findings,
            fid="macho.universal",
            title="Universal (multi-architecture) Mach-O binary",
            severity="INFO",
            description="The file contains several architecture slices, so each slice must be analysed separately.",
            evidence=[f"{row['cpu']} slice at {row['offset']} ({row['size']} bytes)" for row in architectures[:6]],
            confidence=1.0,
            category="structure",
            attack=[],
        )
        chosen = max(
            (row for row in architectures if 0 <= row["offset"] <= len(data)),
            key=lambda row: row["size"],
            default=None,
        )
        report = {
            "kind": "macho",
            "universal": True,
            "architectures": architectures,
        }
        if chosen and 0 < chosen["size"] <= 128 * 1024 * 1024:
            slice_data = data[chosen["offset"] : chosen["offset"] + chosen["size"]]
            try:
                report.update(_macho_thin(slice_data, findings, label=chosen["cpu"]))
                report["universal"] = True
                report["architectures"] = architectures
            except ValueError as exc:
                report["warnings"] = [f"chosen slice: {exc}"]
        return report
    return _macho_thin(data, findings)
