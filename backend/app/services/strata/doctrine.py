"""STRATA — the reverse-engineering method engine.

The premise
-----------
Reverse engineering fails for a boring reason far more often than a clever one:
the analyst opens the wrong layer. You cannot read a packed binary's strings,
you cannot audit an Android app's Kotlin source before the DEX is decoded, and
you cannot diff a firmware's web server before the squashfs image is carved out
of the vendor blob. Every artefact class has an order of operations, and getting
that order wrong burns hours.

STRATA encodes that order. For sixteen artefact classes it answers, phase by
phase: what question am I answering, which tool answers it, what does the
evidence look like, what do I do when the answer is "it is packed", and what do
I have to record so the finding survives review.

Design rules
------------
**A method, not a catalogue.** The value is the sequence and the checkpoints,
not a list of tool names. Every phase ends in a decision: if the evidence looks
like X, take branch Y. A playbook that only lists tools is a bookmark folder.

**Platform-native where possible.** Each phase can name a module of this
platform that executes it — the binary autopsy engine, the evasion arena, the
detonation sandbox, the evidence graph — so the playbook is a work queue, not a
reading list. Phases that need an external tool say so plainly.

**Honest about coverage.** Some phases cannot be automated here (kernel
debugging, UART, chip-off). They are marked ``external`` and the coverage matrix
reports them as such. A method engine that pretends everything is one click away
is worse than no method at all.

**Legal gate first.** Every playbook opens with the scope question, because the
first wrong decision in reverse engineering is usually a legal one, not a
technical one.
"""
from __future__ import annotations

# --------------------------------------------------------------------------- #
# phases
# --------------------------------------------------------------------------- #
#: The six phases are the same for every target; what changes is the content.
#: They are ordered by cost: each phase is more expensive than the last, so an
#: analyst who stops early has still produced something usable.
PHASES: tuple[dict, ...] = (
    {
        "id": "frame",
        "label": "Frame",
        "question": "What am I allowed to do, and what question am I answering?",
        "why": (
            "Scope decides the method. An owned artefact, a customer's sample under "
            "contract and a third-party binary are three different jobs with three "
            "different evidence standards."
        ),
        "glyph": "◎",
    },
    {
        "id": "fingerprint",
        "label": "Fingerprint",
        "question": "What is this really, and what will fight me?",
        "why": (
            "Identity comes from the bytes. The second question — packer, obfuscator, "
            "runtime, protector — decides whether the next phase is even possible."
        ),
        "glyph": "◇",
    },
    {
        "id": "map",
        "label": "Map",
        "question": "Where are the seams?",
        "why": (
            "You do not read a binary from byte zero. You find the entry points, the "
            "dispatch tables, the strings that name the feature, and you start there."
        ),
        "glyph": "▦",
    },
    {
        "id": "decompile",
        "label": "Decompile",
        "question": "What does the code actually do?",
        "why": (
            "Decompiler output is a hypothesis, not a fact. Read it against the "
            "disassembly and the data it touches before you believe a line of it."
        ),
        "glyph": "⌘",
    },
    {
        "id": "observe",
        "label": "Observe",
        "question": "What does it do when it runs?",
        "why": (
            "Static reading tells you what could happen. A hook, a debugger or a "
            "detonation tells you what did. The gap between them is where bugs and "
            "lies live."
        ),
        "glyph": "◉",
    },
    {
        "id": "prove",
        "label": "Prove",
        "question": "What is the evidence, and can someone else reproduce it?",
        "why": (
            "An unreproducible finding is an opinion. Record the hash, the offset, the "
            "command, the output. If a reviewer cannot repeat it, it did not happen."
        ),
        "glyph": "✓",
    },
)

PHASE_IDS: tuple[str, ...] = tuple(phase["id"] for phase in PHASES)

#: Where a phase can be executed by this platform itself.
MODULES: dict[str, dict] = {
    "autopsy": {
        "label": "Binary Autopsy",
        "path": "/autopsy",
        "detail": "magic-first identification, deep per-format parsing, indicators, YARA",
    },
    "arena": {
        "label": "Evasion Arena",
        "path": "/arena",
        "detail": "mutation stress against the verdict, per-classifier survival",
    },
    "sandbox": {
        "label": "Live Sandbox",
        "path": "/sandbox/live",
        "detail": "disposable detonation with process, file and network telemetry",
    },
    "nexus": {
        "label": "Nexus Graph",
        "path": "/nexus",
        "detail": "evidence correlation across samples, indicators and techniques",
    },
    "yara": {
        "label": "Detection Rules",
        "path": "/yara",
        "detail": "author and test the signature that captures the finding",
    },
    "samples": {
        "label": "Samples",
        "path": "/samples",
        "detail": "custody, hashing and case linkage for the artefact",
    },
}

FAMILIES: dict[str, str] = {
    "mobile": "Mobile",
    "windows": "Windows",
    "unix": "Linux / Unix",
    "apple": "Apple",
    "embedded": "Embedded & firmware",
    "web": "Web & script",
    "data": "Data & models",
    "game": "Game engines",
}


def _phase(
    *,
    tools: tuple[str, ...] = (),
    commands: tuple[str, ...] = (),
    look_for: tuple[str, ...] = (),
    checkpoint: str = "",
    evidence: str = "",
    module: str | None = None,
    external: bool = False,
    note: str = "",
) -> dict:
    return {
        "tools": list(tools),
        "commands": list(commands),
        "look_for": list(look_for),
        "checkpoint": checkpoint,
        "evidence": evidence,
        "module": module,
        "external": external,
        "note": note,
    }


# --------------------------------------------------------------------------- #
# target classes
# --------------------------------------------------------------------------- #
TARGETS: tuple[dict, ...] = (
    # ── Android ─────────────────────────────────────────────────────────────
    {
        "id": "android_apk",
        "label": "Android app",
        "subtitle": "APK / AAB / XAPK / split bundles",
        "family": "mobile",
        "aliases": ["apk", "aab", "xapk", "apks", "dex", "smali", "android"],
        "formats": ["apk", "aab", "dex"],
        "extensions": [".apk", ".aab", ".xapk", ".apks"],
        "signatures": ["ZIP with AndroidManifest.xml", "dex\\n035 at offset 0"],
        "why": (
            "A packaged runtime: ZIP container, binary XML manifest, Dalvik bytecode, "
            "optional native libraries. Four layers, four different tools."
        ),
        "phases": {
            "frame": _phase(
                tools=("adb", "apkeep"),
                commands=(
                    "adb shell pm path com.example.app",
                    "adb pull /data/app/~~<hash>/com.example.app-<id>/base.apk",
                    "sha256sum base.apk",
                ),
                look_for=(
                    "split APKs (base + config.*) that must be merged before analysis",
                    "whether the artefact is yours, a client's under contract, or third-party",
                ),
                checkpoint="Split bundle? Merge the splits first, or the manifest you read is incomplete.",
                evidence="package id, version code, signer certificate digest, file hash",
                module="samples",
            ),
            "fingerprint": _phase(
                tools=("aapt2", "apktool", "APKiD", "Detect It Easy"),
                commands=(
                    "aapt2 dump badging base.apk",
                    "apktool d -f base.apk -o apk_out",
                    "unzip -l base.apk | grep -E 'lib/|assets/'",
                ),
                look_for=(
                    "packer stub classes (com.stub.StubApp, com.tencent.StubShell, libjiagu)",
                    "libflutter.so → Flutter, assets/index.android.bundle → React Native",
                    "libil2cpp.so + assets/bin/Data → Unity IL2CPP",
                    "minSdk / targetSdk and the ABI split",
                ),
                checkpoint="Packed or hardened? Stop static reading and dump the DEX at runtime first.",
                evidence="packer verdict, runtime framework, ABI list, target SDK",
                module="autopsy",
            ),
            "map": _phase(
                tools=("jadx-gui", "apktool", "androguard"),
                commands=(
                    "jadx -d jadx_out --deobf base.apk",
                    "grep -RIn 'exported=\"true\"' apk_out/AndroidManifest.xml",
                ),
                look_for=(
                    "exported activities, services, receivers and providers",
                    "deep links and intent filters that reach privileged code",
                    "dangerous permission pairs (SMS + accessibility + overlay)",
                    "assets, raw resources and embedded second stages",
                ),
                checkpoint="Exported component with a deeplink? That is your entry point — start there.",
                evidence="component table with exported flags and permission guards",
                module="autopsy",
            ),
            "decompile": _phase(
                tools=("jadx", "baksmali", "Ghidra", "IDA"),
                commands=(
                    "jadx --single-class com.example.Feature -d one_class base.apk",
                    "baksmali d classes.dex -o smali_out",
                ),
                look_for=(
                    "reflection and dynamic class loading that hides the real flow",
                    "JNI boundaries — the Java side is a stub for the .so",
                    "string decryption helpers called on every constant",
                ),
                checkpoint="Logic lives in .so? Switch to the native track and load the ABI-matched library.",
                evidence="class/method references for every claim, with line numbers",
                module=None,
            ),
            "observe": _phase(
                tools=("frida", "objection", "mitmproxy", "adb logcat"),
                commands=(
                    "frida -U -f com.example.app -l hook.js --no-pause",
                    "objection -g com.example.app explore",
                    "adb logcat -s ActivityManager:* | grep com.example.app",
                ),
                look_for=(
                    "certificate pinning that must be bypassed before traffic is readable",
                    "root/emulator checks and what they gate",
                    "runtime-built strings that never appear in the static dump",
                ),
                checkpoint="Behaviour contradicts the static read? Trust the observation and re-read the code.",
                evidence="hook script, captured arguments, timestamped logcat excerpt",
                module="sandbox",
            ),
            "prove": _phase(
                tools=("yara", "MobSF"),
                commands=("yara -r rules/ apk_out/",),
                look_for=("the smallest rule that captures the behaviour without the sample hash",),
                checkpoint="Rule fires on a benign look-alike? Tighten it before shipping.",
                evidence="YARA rule + true/false-positive test set, or a step-by-step manual reproduction",
                module="yara",
            ),
        },
        "pitfalls": (
            "Reading the manifest before merging splits — you will miss components.",
            "Trusting jadx output on obfuscated code without checking the smali.",
            "Forgetting that a signature check may live in native code, not Java.",
        ),
        "deliverable": "Component and permission map, data-flow narrative, IOCs, and a rule or hook that proves it.",
    },
    # ── iOS ─────────────────────────────────────────────────────────────────
    {
        "id": "ios_ipa",
        "label": "iOS app",
        "subtitle": "IPA / Mach-O app bundle",
        "family": "mobile",
        "aliases": ["ipa", "ios", "mach-o", "swift", "objc"],
        "formats": ["macho", "ipa"],
        "extensions": [".ipa", ".app"],
        "signatures": ["ZIP with Payload/*.app/Info.plist", "Mach-O 64-bit arm64"],
        "why": (
            "Encrypted App Store binaries must be decrypted on a device before any "
            "static tool can read them. That single fact reorders the whole method."
        ),
        "phases": {
            "frame": _phase(
                tools=(),
                commands=("unzip -l app.ipa | head -30",),
                look_for=("whether the binary is FairPlay-encrypted (cryptid = 1)",),
                checkpoint="Encrypted? You need a decryption step on a device you control before decompiling.",
                evidence="bundle id, team id, provisioning profile, binary hash",
                module="samples",
            ),
            "fingerprint": _phase(
                tools=("otool", "lipo", "jtool2", "class-dump"),
                commands=(
                    "otool -l Payload/App.app/App | grep -A4 LC_ENCRYPTION_INFO",
                    "lipo -info Payload/App.app/App",
                    "otool -L Payload/App.app/App",
                ),
                look_for=(
                    "cryptid 1 → encrypted, static analysis is blocked",
                    "Swift vs Objective-C (Swift metadata sections, _objc_classlist)",
                    "linked frameworks that reveal the SDK vendor",
                ),
                checkpoint="Swift-heavy binary? Plan for Swift demangling and metadata, not class-dump alone.",
                evidence="architectures, encryption state, language mix, framework list",
                module="autopsy",
            ),
            "map": _phase(
                tools=("plutil", "codesign", "strings"),
                commands=(
                    "plutil -p Payload/App.app/Info.plist",
                    "codesign -d --entitlements :- Payload/App.app",
                    "strings -a Payload/App.app/App | grep -i 'https\\?://' | sort -u",
                ),
                look_for=(
                    "URL schemes and associated domains",
                    "entitlements that grant keychain groups or push",
                    "embedded frameworks and their versions",
                ),
                checkpoint="Entitlement grants more than the feature needs? That is the finding, not the code.",
                evidence="entitlement plist, scheme list, endpoint list",
                module="autopsy",
            ),
            "decompile": _phase(
                tools=("Ghidra", "Hopper", "IDA", "swift-demangle"),
                commands=(
                    "ghidraRun  # load the decrypted thin binary, arm64",
                    "nm -nm Payload/App.app/App | swift-demangle | grep -i feature",
                ),
                look_for=(
                    "Objective-C method lists and their cross-references",
                    "Swift protocol witnesses that hide the concrete implementation",
                    "C++ name mangling from shared SDK cores",
                ),
                checkpoint="Function has no xrefs? It may be reached only through a selector string — search strings first.",
                evidence="function addresses, renamed symbols, call graph for the feature",
                module=None,
            ),
            "observe": _phase(
                tools=("frida", "objection", "lldb"),
                commands=(
                    "frida -U -f com.example.app -l hook.js",
                    "objection -g com.example.app ios sslpinning disable",
                ),
                look_for=("jailbreak detection gates", "keychain access groups actually used",),
                checkpoint="Hook fires but the value is empty? You are in the wrong process — check extensions.",
                evidence="hook output with the decrypted arguments",
                module=None,
                external=True,
                note="Needs a device you control; the platform sandbox is Windows-only.",
            ),
            "prove": _phase(
                tools=("frida", "mitmproxy"),
                commands=(),
                look_for=("a reproduction that does not depend on your specific device state",),
                checkpoint="Reproduction needs a jailbroken device? Say so in the finding.",
                evidence="annotated call trace plus captured traffic",
                module=None,
            ),
        },
        "pitfalls": (
            "Trying to decompile an undecrypted App Store binary and concluding it is packed.",
            "Treating Objective-C class-dump output as the full picture on a Swift app.",
        ),
        "deliverable": "Decryption path, entitlement review, feature call trace, captured protocol.",
    },
    # ── Windows native ──────────────────────────────────────────────────────
    {
        "id": "native_pe",
        "label": "Windows executable",
        "subtitle": "PE32 / PE32+ · EXE, DLL, service",
        "family": "windows",
        "aliases": ["pe", "exe", "dll", "windows", "win32", "win64"],
        "formats": ["pe"],
        "extensions": [".exe", ".dll", ".sys", ".scr", ".cpl"],
        "signatures": ["MZ at 0, PE\\0\\0 at e_lfanew"],
        "why": (
            "The most-documented format and the most-obfuscated one. The method is "
            "mostly a packer triage loop: identify, unpack, re-identify."
        ),
        "phases": {
            "frame": _phase(
                tools=(),
                commands=("sha256sum sample.exe",),
                look_for=("whether execution is authorised at all — assume no until proven",),
                checkpoint="Unknown sample? It is detonated in the disposable VM, never on this host.",
                evidence="hash, custody record, analysis question in one sentence",
                module="samples",
            ),
            "fingerprint": _phase(
                tools=("Detect It Easy", "pestudio", "PE-bear", "capa"),
                commands=(
                    "diec sample.exe",
                    "capa -v sample.exe",
                    "python -c \"import pefile;print(pefile.PE('sample.exe').dump_dict())\"",
                ),
                look_for=(
                    "packer/protector signature: UPX, Themida, VMProtect, Enigma",
                    "section entropy above 7.2 with a tiny .text → packed stub",
                    "Rich header for toolchain and build environment",
                    "TLS callbacks and delay-load imports that run before main",
                ),
                checkpoint="Packed? Unpack first — every later phase is wasted on a stub.",
                evidence="compiler, packer verdict, section table with entropy, import count",
                module="autopsy",
            ),
            "map": _phase(
                tools=("pefile", "rabin2", "Ghidra"),
                commands=(
                    "rabin2 -zz sample.exe | head -200",
                    "rabin2 -i sample.exe",
                    "python scripts/imphash.py sample.exe",
                ),
                look_for=(
                    "imports that name the capability (crypto, injection, persistence)",
                    "resources carrying a dropped payload",
                    "PDB path or build strings left in by mistake",
                ),
                checkpoint="Imports look like a loader? The real payload is a resource or an overlay — carve it.",
                evidence="import table grouped by capability, carved payload hashes",
                module="autopsy",
            ),
            "decompile": _phase(
                tools=("Ghidra", "IDA", "Binary Ninja", "rizin"),
                commands=(
                    "ghidraRun  # auto-analyse, then apply library signatures",
                    "rz-bin -zz sample.exe > strings.txt",
                ),
                look_for=(
                    "string-decryption loops called from many sites",
                    "API hashing instead of an import table",
                    "control flow flattening around the real dispatcher",
                ),
                checkpoint="Decompiler output contradicts the disassembly? The disassembly wins.",
                evidence="annotated functions, renamed symbols, exported analysis database",
                module=None,
            ),
            "observe": _phase(
                tools=("x64dbg", "WinDbg", "API Monitor", "Procmon"),
                commands=(
                    "x64dbg sample.exe",
                    "procmon /Quiet /Minimized /BackingFile trace.pml",
                ),
                look_for=(
                    "unpacked image in memory (dump at OEP, rebuild imports)",
                    "child processes and injected threads",
                    "registry and file writes that survive reboot",
                ),
                checkpoint="Memory image differs from disk image? That difference is the payload — dump and re-analyse it.",
                evidence="OEP address, dumped image hash, process tree, persistence keys",
                module="sandbox",
            ),
            "prove": _phase(
                tools=("yara", "capa"),
                commands=("capa -j dumped.exe > capabilities.json",),
                look_for=("capability statements that survive repacking",),
                checkpoint="Rule matches only the packer stub? It will not survive the next build.",
                evidence="capability report plus a rule tested against packed and unpacked forms",
                module="arena",
            ),
        },
        "pitfalls": (
            "Analysing the stub instead of the unpacked image.",
            "Trusting a decompiler's variable names on optimised code.",
            "Running the sample on the analysis host 'just to see'.",
        ),
        "deliverable": "Unpacked image, capability map, persistence and C2 evidence, tested rule.",
    },
    # ── .NET ────────────────────────────────────────────────────────────────
    {
        "id": "dotnet",
        "label": ".NET assembly",
        "subtitle": "C# / VB.NET · managed PE",
        "family": "windows",
        "aliases": ["dotnet", "csharp", "cil", "managed", "il"],
        "formats": ["dotnet"],
        "extensions": [".exe", ".dll"],
        "signatures": ["PE with a CLI header in the data directory"],
        "why": (
            "Managed code decompiles to something close to source. The work moves "
            "from 'what does this do' to 'what did the obfuscator hide'."
        ),
        "phases": {
            "frame": _phase(
                tools=(),
                commands=("file sample.exe",),
                look_for=("whether this is a launcher for a bundled payload",),
                checkpoint="Single-file bundle? Extract it before opening a decompiler.",
                evidence="hash, target framework, entry assembly name",
                module="samples",
            ),
            "fingerprint": _phase(
                tools=("dnSpy", "Detect It Easy", "de4dot"),
                commands=(
                    "diec sample.exe",
                    "de4dot sample.exe -o cleaned.exe",
                ),
                look_for=(
                    "obfuscator markers: ConfuserEx, .NET Reactor, SmartAssembly, Eazfuscator",
                    "single-file bundle (Microsoft.NET.HostModel) or Costura resources",
                    "mixed-mode C++/CLI that hides logic in native code",
                ),
                checkpoint="Obfuscated? Run de4dot and compare symbol counts before and after.",
                evidence="obfuscator verdict, cleaned assembly hash, symbol delta",
                module="autopsy",
            ),
            "map": _phase(
                tools=("dnSpy", "ILSpy"),
                commands=(
                    "ilspycmd sample.exe -o decompiled",
                    "ilspycmd -il sample.exe > sample.il",
                ),
                look_for=(
                    "assembly references that reveal the SDK",
                    "embedded resources with compressed or encrypted blobs",
                    "P/Invoke declarations — the boundary to native code",
                ),
                checkpoint="Logic is all P/Invoke? Switch to the native track for those DLLs.",
                evidence="assembly reference graph, resource inventory",
                module="autopsy",
            ),
            "decompile": _phase(
                tools=("dnSpy", "ILSpy"),
                commands=(),
                look_for=(
                    "state machines around async/await that hide the real order",
                    "reflection-based invocation with string-built type names",
                    "custom attribute-driven dispatch",
                ),
                checkpoint="Method body is a single call into an array of delegates? Rebuild the dispatch table first.",
                evidence="decompiled project with renamed symbols and comments",
                module=None,
            ),
            "observe": _phase(
                tools=("dnSpy", "Harmony"),
                commands=(),
                look_for=("runtime-assembled code (Assembly.Load from a byte array)",),
                checkpoint="Assembly loads from memory? Break on Assembly.Load and dump the buffer.",
                evidence="loaded assembly dump plus the call site",
                module="sandbox",
            ),
            "prove": _phase(
                tools=("yara",),
                commands=(),
                look_for=("a rule keyed to the behaviour, not the obfuscator output",),
                checkpoint="Rule breaks on rebuild? It keyed on compiler noise — rewrite it.",
                evidence="rule with a rebuild test",
                module="yara",
            ),
        },
        "pitfalls": (
            "Believing decompiled C# is the original source — it is a reconstruction.",
            "Missing a second assembly loaded from resources.",
        ),
        "deliverable": "Cleaned project, behaviour narrative, native boundary map.",
    },
    # ── Electron ────────────────────────────────────────────────────────────
    {
        "id": "electron",
        "label": "Electron / CEF desktop app",
        "subtitle": "asar bundle, Node integration, IPC bridge",
        "family": "web",
        "aliases": ["electron", "asar", "nwjs", "cef", "chromium app"],
        "formats": ["archive", "pe", "macho", "elf"],
        "extensions": [".asar", ".exe", ".app", ".AppImage"],
        "signatures": ["resources/app.asar", "Electron Framework in the bundle"],
        "why": (
            "The application logic is JavaScript inside an archive, and the security "
            "story is the IPC bridge between renderer and main process."
        ),
        "phases": {
            "frame": _phase(
                tools=(),
                commands=("find . -name 'app.asar' -o -name 'resources.pak'",),
                look_for=("whether the shipped bundle is signed and whether that matters here",),
                checkpoint="Installed app? Copy the resources directory out before touching anything.",
                evidence="app version, installer hash, bundle path",
                module="samples",
            ),
            "fingerprint": _phase(
                tools=("asar", "strings"),
                commands=(
                    "npx asar list resources/app.asar | head -40",
                    "npx asar extract resources/app.asar app_out",
                    "cat app_out/package.json",
                ),
                look_for=(
                    "Electron version (CVE surface), nodeIntegration / contextIsolation flags",
                    "main vs renderer entry points",
                    "native .node addons that carry the real logic",
                ),
                checkpoint="contextIsolation disabled? The renderer can reach Node — that is the finding.",
                evidence="Electron version, security flags, main entry file",
                module="autopsy",
            ),
            "map": _phase(
                tools=("ripgrep", "prettier"),
                commands=(
                    "rg -n 'ipcMain|ipcRenderer|contextBridge|invoke\\(' app_out",
                    "npx prettier --write 'app_out/**/*.js'",
                ),
                look_for=(
                    "IPC channel names and their handlers",
                    "preload scripts that expose privileged APIs",
                    "remote URLs the renderer loads at runtime",
                ),
                checkpoint="Channel reaches the filesystem or shell? That is the privilege boundary to document.",
                evidence="IPC channel table: name, direction, capability",
                module=None,
            ),
            "decompile": _phase(
                tools=("prettier", "Ghidra"),
                commands=(),
                look_for=("minified but not obfuscated code — formatting recovers most of it",),
                checkpoint="Names are mangled beyond formatting? Look for the source map before you read assembly.",
                evidence="formatted sources, source-map recovery if present",
                module=None,
            ),
            "observe": _phase(
                tools=("Chrome DevTools", "mitmproxy"),
                commands=(
                    "app.exe --inspect=9229",
                    "ELECTRON_ENABLE_LOGGING=1 app.exe",
                ),
                look_for=("runtime IPC traffic", "renderer-to-remote endpoints and tokens",),
                checkpoint="Traffic is pinned or proxied? Attach to the main process, not the renderer.",
                evidence="IPC trace and captured HTTP with headers",
                module=None,
            ),
            "prove": _phase(
                tools=(),
                commands=(),
                look_for=("a channel-by-channel description of what the app can do to the host",),
                checkpoint="Finding depends on a modified bundle? State that explicitly.",
                evidence="annotated IPC map plus a minimal reproduction",
                module=None,
            ),
        },
        "pitfalls": (
            "Reading the renderer and missing that the main process holds the privilege.",
            "Assuming asar is encryption — it is packaging.",
        ),
        "deliverable": "IPC privilege map, endpoint inventory, native addon list.",
    },
    # ── Linux ELF ───────────────────────────────────────────────────────────
    {
        "id": "linux_elf",
        "label": "Linux binary",
        "subtitle": "ELF executable / shared object / service",
        "family": "unix",
        "aliases": ["elf", "linux", "so", "binary"],
        "formats": ["elf"],
        "extensions": [".elf", ".so", ".bin", ""],
        "signatures": ["\\x7fELF at offset 0"],
        "why": (
            "Static, stripped and Go/Rust binaries each need a different recovery "
            "strategy. Identify the build before choosing the tool."
        ),
        "phases": {
            "frame": _phase(
                tools=(),
                commands=("file sample; sha256sum sample",),
                look_for=("service unit files or container entrypoints that invoke it",),
                checkpoint="It is a service? Capture the unit file — the arguments are half the behaviour.",
                evidence="hash, arch, linked libc, invocation context",
                module="samples",
            ),
            "fingerprint": _phase(
                tools=("readelf", "Detect It Easy", "checksec"),
                commands=(
                    "readelf -hld sample",
                    "checksec --file=sample",
                    "strings -a sample | grep -E 'Go build|rustc|GCC:' | head",
                ),
                look_for=(
                    "Go (.gopclntab, .go.buildinfo) or Rust (panic strings, mangled names)",
                    "stripped vs symbol table present",
                    "hardening: PIE, NX, RELRO, canary",
                ),
                checkpoint="Go binary? Use a Go-aware tool — generic decompilers lose the runtime.",
                evidence="build toolchain, strip state, hardening flags",
                module="autopsy",
            ),
            "map": _phase(
                tools=("nm", "objdump", "rabin2"),
                commands=(
                    "nm -D sample | head -50",
                    "rabin2 -zz sample | grep -i 'config\\|token\\|http' | head -40",
                ),
                look_for=(
                    "DT_NEEDED libraries that reveal the SDK",
                    "config paths and environment variable names",
                    "embedded default credentials or API keys",
                ),
                checkpoint="Config is read from a path you have not seen? Trace the path string's xrefs.",
                evidence="dependency list, config surface, secret findings",
                module="autopsy",
            ),
            "decompile": _phase(
                tools=("Ghidra", "rizin", "radare2", "redress"),
                commands=(
                    "r2 -A sample",
                    "redress -src sample  # Go-specific recovery",
                ),
                look_for=("interface dispatch tables", "goroutine-heavy code where the flow is a channel",),
                checkpoint="Symbols stripped? Recover them from the Go/Rust metadata before decompiling.",
                evidence="recovered symbol map plus annotated functions",
                module=None,
            ),
            "observe": _phase(
                tools=("gdb", "strace", "ltrace", "bpftrace"),
                commands=(
                    "strace -f -s 200 -o trace.txt ./sample",
                    "bpftrace -e 'tracepoint:syscalls:sys_enter_execve { printf(\"%s\\n\", str(args->filename)); }'",
                ),
                look_for=("files opened before any config is parsed", "privilege drops and setuid paths",),
                checkpoint="Behaviour needs root? Run it in a disposable container, not on the host.",
                evidence="syscall trace with annotated decision points",
                module=None,
            ),
            "prove": _phase(
                tools=(),
                commands=(),
                look_for=("a test that fails on the old build and passes on the reconstructed one",),
                checkpoint="No test? Write the smallest input/output pair that proves the claim.",
                evidence="reproduction script and expected output",
                module=None,
            ),
        },
        "pitfalls": (
            "Running an unknown ELF on the analysis host.",
            "Decompiling a Go binary without recovering its symbols first.",
        ),
        "deliverable": "Symbol recovery, syscall-level behaviour, reconstructed logic with a test.",
    },
    # ── macOS ───────────────────────────────────────────────────────────────
    {
        "id": "macho",
        "label": "macOS binary",
        "subtitle": "Mach-O · dylib, app bundle, universal",
        "family": "apple",
        "aliases": ["macho", "macos", "osx", "dylib"],
        "formats": ["macho"],
        "extensions": [".dylib", ".app", ""],
        "signatures": ["\\xcf\\xfa\\xed\\xfe (64-bit LE)", "\\xca\\xfe\\xba\\xbe (fat)"],
        "why": (
            "Universal binaries hide two or three architectures in one file, and "
            "hardened runtime changes what dynamic instrumentation can do."
        ),
        "phases": {
            "frame": _phase(
                tools=(),
                commands=("file sample; codesign -dv --verbose=4 sample",),
                look_for=("notarisation and hardened-runtime flags",),
                checkpoint="Hardened runtime with library validation? Unsigned injection will fail — plan accordingly.",
                evidence="bundle id, signing identity, notarisation state",
                module="samples",
            ),
            "fingerprint": _phase(
                tools=("lipo", "otool", "jtool2"),
                commands=(
                    "lipo -info sample",
                    "otool -l sample | grep -A3 LC_BUILD_VERSION",
                    "otool -L sample",
                ),
                look_for=("arch slices", "minimum macOS version", "linked frameworks and weak links",),
                checkpoint="Universal binary? Extract the slice that matters and analyse only it.",
                evidence="slice list, build version, framework graph",
                module="autopsy",
            ),
            "map": _phase(
                tools=("nm", "strings", "class-dump"),
                commands=(
                    "nm -m sample | head -60",
                    "strings -a sample | grep -iE 'https?://|token' | sort -u | head -40",
                ),
                look_for=("Objective-C class list", "Swift metadata", "embedded entitlements",),
                checkpoint="Everything is in Swift? class-dump will disappoint you — use metadata-aware tooling.",
                evidence="class/protocol inventory, endpoint list",
                module="autopsy",
            ),
            "decompile": _phase(
                tools=("Hopper", "Ghidra", "IDA"),
                commands=("ghidraRun",),
                look_for=("objc_msgSend call sites that reveal the real selector",),
                checkpoint="Selector is built at runtime? Hook objc_msgSend and log it.",
                evidence="call graph with demangled symbols",
                module=None,
            ),
            "observe": _phase(
                tools=("lldb", "frida"),
                commands=("lldb -- ./sample",),
                look_for=("dynamic library injection attempts", "keychain access",),
                checkpoint="Process is protected? Check the entitlement before blaming the hook.",
                evidence="lldb transcript with breakpoint hits",
                module=None,
                external=True,
            ),
            "prove": _phase(
                tools=(),
                commands=(),
                look_for=("a reproduction that states the OS version and hardware",),
                checkpoint="Only reproduces on one macOS build? Record the build number.",
                evidence="annotated trace plus environment record",
                module=None,
            ),
        },
        "pitfalls": ("Analysing the fat header instead of a slice.", "Ignoring hardened runtime when planning hooks."),
        "deliverable": "Slice analysis, selector map, behaviour trace.",
    },
    # ── Firmware ────────────────────────────────────────────────────────────
    {
        "id": "firmware",
        "label": "Firmware image",
        "subtitle": "Router, camera, IoT, appliance",
        "family": "embedded",
        "aliases": ["firmware", "squashfs", "ubi", "binwalk", "iot", "router"],
        "formats": ["archive", "generic"],
        "extensions": [".bin", ".img", ".fw", ".trx", ".chk"],
        "signatures": ["vendor header, then squashfs / JFFS2 / UBI / cramfs"],
        "why": (
            "A firmware image is a stack of containers with no documentation. Carving "
            "is the whole method, and every carve changes what you can ask next."
        ),
        "phases": {
            "frame": _phase(
                tools=(),
                commands=("sha256sum firmware.bin",),
                look_for=("device ownership, warranty and the risk of bricking a live unit",),
                checkpoint="Live device? Extract the image through the vendor updater, never by flashing a modified one.",
                evidence="model, firmware version, image hash, extraction route",
                module="samples",
            ),
            "fingerprint": _phase(
                tools=("binwalk", "unblob", "entropy analysis"),
                commands=(
                    "binwalk firmware.bin",
                    "unblob -d out firmware.bin",
                    "binwalk -E firmware.bin",
                ),
                look_for=(
                    "squashfs / JFFS2 / UBIFS / cramfs signatures",
                    "compressed kernels (uImage, zImage) and DTBs",
                    "encrypted regions with flat entropy and no recognisable header",
                ),
                checkpoint="Fully encrypted blob? Carving is over — you need the key from the device or the bootloader.",
                evidence="container map with offsets and sizes",
                module="autopsy",
            ),
            "map": _phase(
                tools=("unsquashfs", "jefferson", "ubi_reader"),
                commands=(
                    "unsquashfs -d rootfs rootfs.squashfs",
                    "find rootfs -type f -perm -4000",
                    "cat rootfs/etc/init.d/* | head -80",
                ),
                look_for=(
                    "init scripts and the services they start",
                    "web server document root and CGI binaries",
                    "hardcoded credentials and private keys",
                    "setuid binaries and world-writable paths",
                ),
                checkpoint="Web admin panel present? That is usually the fastest path to impact.",
                evidence="file tree, service list, credential findings",
                module="autopsy",
            ),
            "decompile": _phase(
                tools=("Ghidra", "rizin"),
                commands=("file rootfs/usr/sbin/httpd",),
                look_for=("MIPS/ARM binaries that need the right processor module in the decompiler",),
                checkpoint="Architecture mismatch? Set the processor before analysis or every offset is wrong.",
                evidence="binary inventory with arch and linkage",
                module=None,
            ),
            "observe": _phase(
                tools=("qemu-user", "qemu-system", "FirmAE", "UART"),
                commands=(
                    "qemu-mipsel -L rootfs ./rootfs/usr/sbin/httpd",
                    "sudo chroot rootfs /bin/sh",
                ),
                look_for=("services that start under emulation", "NVRAM dependencies that need faking",),
                checkpoint="Service will not start without hardware? Stub the NVRAM and document the stub.",
                evidence="emulation recipe plus captured service behaviour",
                module=None,
                external=True,
            ),
            "prove": _phase(
                tools=(),
                commands=(),
                look_for=("a reproducible request/response against the emulated service",),
                checkpoint="Only reproducible on hardware? Say which model and firmware build.",
                evidence="emulation script, request, response, impact statement",
                module=None,
            ),
        },
        "pitfalls": (
            "Flashing a modified image to a device you cannot recover.",
            "Declaring a blob encrypted when it is only compressed.",
        ),
        "deliverable": "Container map, extracted rootfs, service and credential inventory, emulation recipe.",
    },
    # ── Kernel driver ───────────────────────────────────────────────────────
    {
        "id": "driver",
        "label": "Kernel driver",
        "subtitle": "Windows .sys · Linux .ko",
        "family": "windows",
        "aliases": ["driver", "sys", "ko", "kernel", "rootkit"],
        "formats": ["pe", "elf"],
        "extensions": [".sys", ".ko", ".drv"],
        "signatures": ["PE subsystem NATIVE", "ELF with .modinfo"],
        "why": (
            "Drivers are the highest-privilege code on the machine and the hardest to "
            "observe safely. The method is IOCTL-first: enumerate the interface, then "
            "read the handler."
        ),
        "phases": {
            "frame": _phase(
                tools=(),
                commands=("sha256sum driver.sys",),
                look_for=("whether you have a disposable VM with kernel debugging enabled",),
                checkpoint="No VM snapshot? Stop. A driver bug is a host crash, not an exception.",
                evidence="hash, target OS build, test-signing state",
                module="samples",
            ),
            "fingerprint": _phase(
                tools=("dumpbin", "Detect It Easy", "modinfo"),
                commands=(
                    "dumpbin /headers driver.sys | findstr subsystem",
                    "modinfo driver.ko",
                ),
                look_for=("WDM vs KMDF vs WFP", "signature state and signer", "imported kernel APIs",),
                checkpoint="Imports ntoskrnl only? Expect manual API resolution — look for the resolver.",
                evidence="driver model, signer, imported API set",
                module="autopsy",
            ),
            "map": _phase(
                tools=("Ghidra", "IDA", "WinObj"),
                commands=(
                    "strings -el driver.sys | grep -i '\\\\Device\\\\'",
                    "ghidraRun  # apply ntddk types before reading",
                ),
                look_for=(
                    "device name and symbolic link creation",
                    "IRP_MJ_DEVICE_CONTROL dispatch entry",
                    "IOCTL constants (CTL_CODE) and their buffers",
                ),
                checkpoint="IOCTL handler found? That is the attack surface — enumerate every code path.",
                evidence="device names, IOCTL table, dispatch offsets",
                module=None,
            ),
            "decompile": _phase(
                tools=("Ghidra", "IDA"),
                commands=(),
                look_for=(
                    "user-controlled length or pointer copied without ProbeForRead",
                    "method neither buffered nor direct, mismatched with the copy routine",
                    "arbitrary process termination or memory mapping primitives",
                ),
                checkpoint="Length comes from the input buffer? Check the probe and the bounds before calling it a bug.",
                evidence="annotated handler with the validation path highlighted",
                module=None,
            ),
            "observe": _phase(
                tools=("WinDbg", "Driver Verifier", "OSR DeviceTree"),
                commands=(
                    "windbg -k net:port=50000,key=<key>",
                    "verifier /standard /driver driver.sys",
                ),
                look_for=("verifier stops that confirm the static read", "IRP values at dispatch time",),
                checkpoint="Verifier crashes on load? That is a finding — capture the bugcheck before rebooting.",
                evidence="bugcheck dump, IOCTL call trace, verifier log",
                module=None,
                external=True,
            ),
            "prove": _phase(
                tools=(),
                commands=(),
                look_for=("a minimal caller that triggers the path and a note on impact",),
                checkpoint="Trigger requires admin? Say so — it changes the severity entirely.",
                evidence="caller source, output, privilege requirement",
                module=None,
            ),
        },
        "pitfalls": (
            "Loading an unknown driver on a production machine.",
            "Assuming an IOCTL is exploitable without checking the probe and the caller's privilege.",
        ),
        "deliverable": "Device and IOCTL map, validated handler analysis, privilege requirement, reproducer.",
    },
    # ── Documents ───────────────────────────────────────────────────────────
    {
        "id": "document",
        "label": "Document",
        "subtitle": "PDF · OOXML · OLE · RTF",
        "family": "data",
        "aliases": ["pdf", "doc", "docx", "xls", "macro", "rtf", "ole"],
        "formats": ["pdf", "ole", "ooxml", "rtf"],
        "extensions": [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".rtf", ".pptm"],
        "signatures": ["%PDF-", "D0 CF 11 E0 (OLE)", "PK with [Content_Types].xml"],
        "why": (
            "Documents are containers with an execution surface: JavaScript, macros, "
            "embedded objects and external references. Find the trigger, then the payload."
        ),
        "phases": {
            "frame": _phase(
                tools=(),
                commands=("sha256sum invoice.pdf",),
                look_for=("delivery context — who received it and what were they told",),
                checkpoint="Opened already? Isolate the host before analysis; the payload may be resident.",
                evidence="hash, delivery path, recipient context",
                module="samples",
            ),
            "fingerprint": _phase(
                tools=("file", "oletools", "pdfid"),
                commands=(
                    "file invoice.pdf",
                    "pdfid.py invoice.pdf",
                    "olevba --decode invoice.doc",
                ),
                look_for=(
                    "/OpenAction, /AA, /Launch, /JavaScript, /EmbeddedFile",
                    "macro streams with auto-exec triggers",
                    "external template injection (remote DOTM)",
                ),
                checkpoint="Auto-exec trigger present? Extract the payload before opening anything.",
                evidence="trigger inventory with object references",
                module="autopsy",
            ),
            "map": _phase(
                tools=("pdf-parser", "oledump", "ooxml unzip"),
                commands=(
                    "pdf-parser.py --object 12 --raw invoice.pdf > obj12.bin",
                    "oledump.py -s 7 -d invoice.doc > macro.bin",
                ),
                look_for=("embedded executables", "encoded streams with high entropy", "external URLs",),
                checkpoint="Stream is compressed and then encoded? Peel one layer at a time and hash each layer.",
                evidence="extracted objects with per-layer hashes",
                module="autopsy",
            ),
            "decompile": _phase(
                tools=("olevba", "pcodedmp", "pdf-parser"),
                commands=("pcodedmp invoice.doc > pcode.txt",),
                look_for=("VBA stomping — source and p-code disagree",),
                checkpoint="Source looks harmless but p-code does not? The p-code is what executes.",
                evidence="deobfuscated script with the execution path marked",
                module=None,
            ),
            "observe": _phase(
                tools=("sandbox",),
                commands=(),
                look_for=("child process spawned by the reader", "outbound connection after open",),
                checkpoint="No behaviour observed? The trigger may need a specific reader version — record it.",
                evidence="detonation timeline with process and network events",
                module="sandbox",
            ),
            "prove": _phase(
                tools=("yara",),
                commands=(),
                look_for=("a rule that matches the trigger structure, not the document text",),
                checkpoint="Rule matches every PDF? It is matching boilerplate.",
                evidence="rule plus a benign control document",
                module="yara",
            ),
        },
        "pitfalls": ("Opening the document on the analysis host.", "Reading VBA source while ignoring p-code."),
        "deliverable": "Trigger map, extracted payload chain, detonation timeline, rule.",
    },
    # ── Scripts ─────────────────────────────────────────────────────────────
    {
        "id": "script",
        "label": "Script / loader",
        "subtitle": "JavaScript, PowerShell, VBS, shell, HTA",
        "family": "web",
        "aliases": ["js", "powershell", "vbs", "bash", "hta", "loader"],
        "formats": ["script", "text"],
        "extensions": [".js", ".ps1", ".vbs", ".sh", ".hta", ".bat"],
        "signatures": ["printable text with interpreter markers"],
        "why": (
            "Obfuscation is the entire game. The method is mechanical de-layering: "
            "decode, deobfuscate, then read the last layer, which is usually boring."
        ),
        "phases": {
            "frame": _phase(
                tools=(),
                commands=("file loader.js; wc -c loader.js",),
                look_for=("how it was delivered — email attachment, macro, or web download",),
                checkpoint="It is a stage two? The interesting part is what it fetches, not the stub.",
                evidence="hash, delivery route, interpreter and version",
                module="samples",
            ),
            "fingerprint": _phase(
                tools=("Detect It Easy", "grep"),
                commands=(
                    "grep -oE 'eval|exec|FromBase64String|Invoke-Expression|atob' loader.js | sort | uniq -c",
                    "head -c 400 loader.ps1",
                ),
                look_for=(
                    "encoding layers: base64, gzip, char-code arrays",
                    "string-array indexing obfuscation",
                    "download cradles and LOLBins",
                ),
                checkpoint="Encoded blob larger than the readable code? Decode it first — the stub is a wrapper.",
                evidence="layer count and encoding types",
                module="autopsy",
            ),
            "map": _phase(
                tools=("node", "pwsh", "CyberChef"),
                commands=(
                    "node -e \"console.log(Buffer.from(process.argv[1],'base64').toString())\" '<blob>'",
                    "pwsh -c \"[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<blob>'))\"",
                ),
                look_for=("the first decoded layer's structure", "URLs and keys revealed after decoding",),
                checkpoint="Decoded layer is still code? Loop: decode again before reading.",
                evidence="each layer saved with its hash and decode command",
                module=None,
            ),
            "decompile": _phase(
                tools=("prettier", "js-beautify", "de4js"),
                commands=("npx prettier --parser babel decoded.js > pretty.js",),
                look_for=("the final payload: download, persistence, or in-memory execution",),
                checkpoint="Still unreadable after formatting? Rename variables by data flow, do not guess.",
                evidence="deobfuscated script with the execution path annotated",
                module=None,
            ),
            "observe": _phase(
                tools=("sandbox", "Sysmon"),
                commands=(),
                look_for=("process ancestry", "script block logging", "network egress",),
                checkpoint="Nothing ran? The script may check the environment — look for the guard.",
                evidence="detonation timeline plus captured script blocks",
                module="sandbox",
            ),
            "prove": _phase(
                tools=("yara",),
                commands=(),
                look_for=("a rule on the decoded behaviour, not the obfuscation",),
                checkpoint="Rule fires on the encoder? It will die on the next build.",
                evidence="rule tested against the decoded payload",
                module="yara",
            ),
        },
        "pitfalls": ("Reading the obfuscated layer and calling it malware logic.", "Running the script on the host to 'see what happens'."),
        "deliverable": "Layer chain with hashes, final payload, IOCs, rule.",
    },
    # ── Protocols ───────────────────────────────────────────────────────────
    {
        "id": "protocol",
        "label": "Network protocol",
        "subtitle": "TCP/UDP, TLS, USB, BLE",
        "family": "embedded",
        "aliases": ["protocol", "pcap", "usb", "ble", "network", "wire"],
        "formats": ["pcap", "generic"],
        "extensions": [".pcap", ".pcapng", ".bin"],
        "signatures": ["pcap magic", "captured traffic with repeating structure"],
        "why": (
            "A protocol is a grammar you recover from examples. Capture, segment, "
            "hypothesise fields, then prove the grammar by re-implementing a client."
        ),
        "phases": {
            "frame": _phase(
                tools=(),
                commands=(),
                look_for=("whether you can generate traffic yourself or only observe it",),
                checkpoint="Cannot generate traffic? Passive-only analysis caps what you can prove.",
                evidence="capture method, participants, time window",
                module="samples",
            ),
            "fingerprint": _phase(
                tools=("Wireshark", "tshark"),
                commands=(
                    "tshark -r capture.pcap -q -z io,phs",
                    "tshark -r capture.pcap -T fields -e tcp.payload | head -20",
                ),
                look_for=(
                    "transport and ports", "TLS or plaintext", "length-prefixed or delimiter-framed messages",
                ),
                checkpoint="TLS? You need the key or an endpoint you control before anything else.",
                evidence="protocol hierarchy, framing hypothesis",
                module="autopsy",
            ),
            "map": _phase(
                tools=("Wireshark", "hexdump", "custom scripts"),
                commands=(
                    "tshark -r capture.pcap -Y 'tcp.len>0' -T fields -e tcp.payload | xxd -r -p > stream.bin",
                ),
                look_for=("constant magic bytes", "monotonic counters", "length fields that match message size",),
                checkpoint="Field aligns across every message? You have a candidate — test it against the outliers.",
                evidence="annotated hexdump of three messages plus the field table",
                module=None,
            ),
            "decompile": _phase(
                tools=("Ghidra", "IDA"),
                commands=(),
                look_for=("the client's serializer and its struct definitions",),
                checkpoint="Client is obfuscated? The wire format is still the ground truth — keep going from captures.",
                evidence="struct layout recovered from the client, cross-checked with captures",
                module=None,
            ),
            "observe": _phase(
                tools=("mitmproxy", "scapy", "boofuzz"),
                commands=(
                    "scapy  # craft and replay a single message",
                    "boofuzz  # fuzz one field at a time",
                ),
                look_for=("server responses to malformed fields", "state machine transitions",),
                checkpoint="Server ignores the field? It may be validated elsewhere — vary two fields together.",
                evidence="replay script, response matrix, state diagram",
                module=None,
            ),
            "prove": _phase(
                tools=(),
                commands=(),
                look_for=("a minimal client that completes the handshake and one operation",),
                checkpoint="Client works against the real server? That is the strongest possible evidence.",
                evidence="working client plus the message schema",
                module=None,
            ),
        },
        "pitfalls": ("Hypothesising fields from one message.", "Treating a checksum as encryption."),
        "deliverable": "Message schema, state diagram, working client or replay set.",
    },
    # ── Web apps ────────────────────────────────────────────────────────────
    {
        "id": "web_app",
        "label": "Web application",
        "subtitle": "SPA bundle, API surface, auth flow",
        "family": "web",
        "aliases": ["web", "spa", "javascript", "api", "frontend"],
        "formats": ["text", "script", "archive"],
        "extensions": [".js", ".map", ".html"],
        "signatures": ["bundled JavaScript with source maps or chunk manifests"],
        "why": (
            "The front end is shipped to the client, so it is readable by design. "
            "The real questions are the API contract and the authorisation model."
        ),
        "phases": {
            "frame": _phase(
                tools=(),
                commands=(),
                look_for=("authorisation to test the target and the scope boundary",),
                checkpoint="No written scope? Stop. Web testing without scope is not research.",
                evidence="scope document, target origin, test window",
                module="samples",
            ),
            "fingerprint": _phase(
                tools=("Chrome DevTools", "wappalyzer"),
                commands=(),
                look_for=("framework and bundler", "source maps published to production", "API base paths",),
                checkpoint="Source maps present? You have the original sources — read those, not the bundle.",
                evidence="framework stack, bundle list, source-map availability",
                module=None,
            ),
            "map": _phase(
                tools=("ripgrep", "prettier"),
                commands=(
                    "rg -o 'https?://[^ ]+' bundle.js | sort -u",
                    "rg -n 'Authorization|Bearer|refresh_token|/api/v[0-9]' bundle.js",
                ),
                look_for=("endpoint inventory", "auth header construction", "feature flags and hidden routes",),
                checkpoint="Endpoints found in the bundle are not authorisation bugs — verify each against the server.",
                evidence="endpoint table with method, auth requirement and observed response",
                module=None,
            ),
            "decompile": _phase(
                tools=("prettier", "source-map tools"),
                commands=("npx prettier --parser babel bundle.js > pretty.js",),
                look_for=("client-side authorisation checks that the server does not repeat",),
                checkpoint="Check exists only in the client? That is a hypothesis until the server confirms it.",
                evidence="formatted source with the check and its server counterpart",
                module=None,
            ),
            "observe": _phase(
                tools=("Burp Suite", "mitmproxy"),
                commands=(),
                look_for=("authorisation enforced per object", "rate limits", "token lifetime",),
                checkpoint="Same request with another tenant's id succeeds? Stop and report immediately.",
                evidence="request/response pairs with a control request",
                module=None,
                external=True,
            ),
            "prove": _phase(
                tools=(),
                commands=(),
                look_for=("the smallest reproducible request pair: allowed vs denied",),
                checkpoint="Cannot show the denied control? You have not shown a boundary.",
                evidence="two-request proof plus impact statement",
                module=None,
            ),
        },
        "pitfalls": ("Reporting a client-side check as a vulnerability.", "Testing outside the agreed scope."),
        "deliverable": "Endpoint map, auth model, minimal proof pair.",
    },
    # ── Containers ──────────────────────────────────────────────────────────
    {
        "id": "container_image",
        "label": "Container image",
        "subtitle": "Docker / OCI · layers, entrypoint, SBOM",
        "family": "unix",
        "aliases": ["docker", "oci", "container", "image", "kubernetes"],
        "formats": ["archive"],
        "extensions": [".tar", ".tar.gz"],
        "signatures": ["OCI manifest.json + layer blobs"],
        "why": (
            "An image is a stack of diffs plus a config. The method is layer-first: "
            "find which layer introduced the binary, then analyse only that layer."
        ),
        "phases": {
            "frame": _phase(
                tools=(),
                commands=("docker save app:latest -o app.tar",),
                look_for=("registry provenance and whether the tag is mutable",),
                checkpoint="Tag, not digest? Pin the digest before you analyse anything.",
                evidence="image digest, registry, pull time",
                module="samples",
            ),
            "fingerprint": _phase(
                tools=("skopeo", "dive", "trivy"),
                commands=(
                    "skopeo inspect docker://registry/app:latest",
                    "dive app:latest --ci",
                    "trivy image --scanners vuln,secret app:latest",
                ),
                look_for=("base image and its age", "layer count", "secrets in layer history",),
                checkpoint="Secret baked into a layer? Deleting it in a later layer does not remove it.",
                evidence="base image, layer table, secret findings with layer ids",
                module="autopsy",
            ),
            "map": _phase(
                tools=("tar", "jq"),
                commands=(
                    "mkdir img && tar -xf app.tar -C img",
                    "jq . img/manifest.json",
                    "jq '.history' img/<config>.json",
                ),
                look_for=("entrypoint and command", "environment variables with credentials", "mounted volumes",),
                checkpoint="Entrypoint is a shell wrapper? The wrapper is where the real setup lives.",
                evidence="config, entrypoint chain, env inventory",
                module=None,
            ),
            "decompile": _phase(
                tools=("Ghidra", "readelf"),
                commands=(),
                look_for=("statically linked Go binaries inside the image",),
                checkpoint="Binary is stripped and static? Switch to the Linux ELF track.",
                evidence="binary inventory with hashes",
                module=None,
            ),
            "observe": _phase(
                tools=("docker", "strace"),
                commands=(
                    "docker run --rm --network none --cap-drop ALL -it app:latest sh",
                    "docker run --rm --entrypoint strace app:latest -f /app/entry",
                ),
                look_for=("network calls at startup", "writes outside the declared volume",),
                checkpoint="Container needs privileges to start? That requirement is itself the finding.",
                evidence="startup trace with capability requirements",
                module=None,
            ),
            "prove": _phase(
                tools=(),
                commands=(),
                look_for=("an SBOM plus the exact layer that introduced each risky component",),
                checkpoint="SBOM generated from the filesystem, not the manifest? Say which.",
                evidence="SBOM, layer attribution, config diff",
                module=None,
            ),
        },
        "pitfalls": ("Analysing the flattened filesystem and losing layer attribution.", "Trusting a mutable tag."),
        "deliverable": "Layer map, config review, SBOM, startup behaviour.",
    },
    # ── ML models ───────────────────────────────────────────────────────────
    {
        "id": "ml_model",
        "label": "ML model file",
        "subtitle": "ONNX · pickle · TFLite · safetensors",
        "family": "data",
        "aliases": ["onnx", "pickle", "tflite", "model", "safetensors", "pth"],
        "formats": ["generic", "archive"],
        "extensions": [".onnx", ".pkl", ".pt", ".pth", ".tflite", ".safetensors", ".h5"],
        "signatures": ["ONNX protobuf", "pickle opcodes (\\x80\\x04)", "TFLite flatbuffer"],
        "why": (
            "A model file is executable data. Pickle can run code on load, and a "
            "graph can leak training data. Treat the loader as the attack surface."
        ),
        "phases": {
            "frame": _phase(
                tools=(),
                commands=("sha256sum model.onnx",),
                look_for=("where the model came from and whether you will load it at all",),
                checkpoint="Pickle-based format? Never unpickle on the analysis host — disassemble it first.",
                evidence="hash, source, format family",
                module="samples",
            ),
            "fingerprint": _phase(
                tools=("file", "netron"),
                commands=(
                    "file model.pkl",
                    "python -m pickletools model.pkl | head -40",
                ),
                look_for=(
                    "pickle GLOBAL opcodes that reference os/subprocess",
                    "framework and opset version",
                    "custom operators that hide logic in a shared library",
                ),
                checkpoint="GLOBAL opcode resolves to a shell call? That is a malicious model — stop loading it.",
                evidence="format, framework, op inventory, dangerous opcodes",
                module="autopsy",
            ),
            "map": _phase(
                tools=("netron", "onnx"),
                commands=(
                    "python -c \"import onnx;m=onnx.load('model.onnx');print(len(m.graph.node))\"",
                    "python -c \"import onnx;print([n.op_type for n in onnx.load('model.onnx').graph.node][:40])\"",
                ),
                look_for=("input/output shapes", "custom domains", "embedded tokenizers or vocab files",),
                checkpoint="Graph has a custom domain? The real logic is in the plugin library — pivot there.",
                evidence="graph summary with shapes and op histogram",
                module=None,
            ),
            "decompile": _phase(
                tools=("netron", "onnx2code"),
                commands=(),
                look_for=("preprocessing baked into the graph that reveals the data schema",),
                checkpoint="Preprocessing normalises with dataset statistics? Those constants leak the training set.",
                evidence="annotated graph of the interesting subgraph",
                module=None,
            ),
            "observe": _phase(
                tools=("python", "onnxruntime"),
                commands=(
                    "python -c \"import onnxruntime as ort;print(ort.InferenceSession('model.onnx').get_inputs())\"",
                ),
                look_for=("output differences across inputs that reveal decision boundaries",),
                checkpoint="Model behaves differently from its documented purpose? That is the finding.",
                evidence="inference transcript with inputs and outputs",
                module=None,
            ),
            "prove": _phase(
                tools=(),
                commands=(),
                look_for=("a description of what the model does, evidenced by input/output pairs",),
                checkpoint="Only one input tested? Test the boundary cases before claiming behaviour.",
                evidence="test vectors plus expected outputs",
                module=None,
            ),
        },
        "pitfalls": ("Unpickling an untrusted model.", "Confusing a graph's stated purpose with its actual behaviour."),
        "deliverable": "Safe load path, graph summary, behaviour evidence.",
    },
    # ── Game engines ────────────────────────────────────────────────────────
    {
        "id": "game_engine",
        "label": "Game build",
        "subtitle": "Unity · Unreal · Godot",
        "family": "game",
        "aliases": ["unity", "unreal", "godot", "il2cpp", "pak", "game"],
        "formats": ["pe", "elf", "macho", "archive"],
        "extensions": [".pak", ".assets", ".pck", ".bundle", ".exe"],
        "signatures": ["UnityPlayer.dll / global-metadata.dat", "Unreal .pak", "Godot .pck"],
        "why": (
            "Engines ship a runtime plus assets. The method is to identify the engine, "
            "extract the asset container, then recover the game logic from metadata."
        ),
        "phases": {
            "frame": _phase(
                tools=(),
                commands=(),
                look_for=("that you own a legitimate copy and will not redistribute assets",),
                checkpoint="No licence for the build? Analyse for interoperability only, and record that scope.",
                evidence="build id, store, version, ownership basis",
                module="samples",
            ),
            "fingerprint": _phase(
                tools=("Detect It Easy", "strings"),
                commands=(
                    "strings -a game.exe | grep -iE 'UnityPlayer|il2cpp|UnrealEngine|Godot' | head",
                    "ls Game_Data/ 2>/dev/null; ls Game/Content/Paks 2>/dev/null",
                ),
                look_for=("Unity Mono vs IL2CPP", "Unreal engine version and pak encryption", "Godot pck",),
                checkpoint="IL2CPP? You need global-metadata.dat and the binary together — one without the other is useless.",
                evidence="engine, version, scripting backend, container format",
                module="autopsy",
            ),
            "map": _phase(
                tools=("AssetRipper", "FModel", "gdsdecomp"),
                commands=(
                    "AssetRipper  # point at the Game_Data folder",
                    "FModel  # open the .pak and the AES key if the build uses one",
                ),
                look_for=("asset bundles, scenes, prefabs", "encryption keys shipped in the binary",),
                checkpoint="Pak is encrypted? The key is usually a string in the shipping binary — find it there.",
                evidence="asset inventory and extracted bundle list",
                module=None,
            ),
            "decompile": _phase(
                tools=("Il2CppDumper", "Ghidra", "dnSpy"),
                commands=(
                    "Il2CppDumper GameAssembly.dll global-metadata.dat out/",
                    "ghidraRun  # import the dumped script.json for symbol names",
                ),
                look_for=("method names that survive IL2CPP stripping", "the feature's manager class",),
                checkpoint="Symbols recovered? Re-import into the decompiler before reading anything.",
                evidence="recovered type/method map",
                module=None,
            ),
            "observe": _phase(
                tools=("x64dbg", "frida"),
                commands=(),
                look_for=("the runtime path from input to state change",),
                checkpoint="Anti-debug present? Break on the check and patch the branch in memory only.",
                evidence="breakpoint log around the feature",
                module=None,
            ),
            "prove": _phase(
                tools=(),
                commands=(),
                look_for=("a description of the mechanic with the code path that implements it",),
                checkpoint="Claim rests on one function? Check its callers before generalising.",
                evidence="annotated path plus a recorded demonstration",
                module=None,
            ),
        },
        "pitfalls": ("Redistributing extracted assets.", "Analysing IL2CPP output without symbol recovery."),
        "deliverable": "Engine profile, asset inventory, recovered symbols, mechanic description.",
    },
)

TARGET_BY_ID: dict[str, dict] = {target["id"]: target for target in TARGETS}
