"""Behavioral telemetry normalization.

Converts raw trace output from any sandbox backend (strace for the container
driver; the VM agent protocol emits the same normalized shape) into the unified
event schema:

    event_type, process, pid, parent_pid, command_line, target, detail,
    severity, confidence, timestamp

The correlation/risk/ATT&CK engines only ever see these normalized dicts, so
they are source-agnostic by design.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

EVENT_TYPES = {
    "process_created",
    "process_attempt",
    "file_opened",
    "file_written",
    "file_deleted",
    "file_renamed",
    "dir_created",
    "network_socket",
    "network_connect",
    "network_send",
    "network_recv",
    "network_dns",
    "registry_write",
    # Sandbox lifecycle / container events (emitted by the VM drivers).
    "archive_extract",
    "archive_extract_failed",
    "sample_staged",
    "sample_missing",
    "screen_frame",
    "sandbox_error",
}

# Processes that are commonly abused by malware for execution/transfer.
_SUSPICIOUS_BIN = re.compile(
    r"^(sh|bash|dash|zsh|python3?|perl|ruby|php|curl|wget|nc|ncat|socat|"
    r"powershell|pwsh|cmd|rundll32|regsvr32|mshta|wscript|cscript)$",
    re.IGNORECASE,
)

# Paths where writes are more likely persistence/impact than benign scratch.
_HIGH_PATH = re.compile(r"^(/etc|/usr|/root|/home|/var|/boot|/opt)", re.IGNORECASE)

# Library/runtime paths every process legitimately READS — never suspicious.
_BENIGN_READ = re.compile(
    r"^(/etc/ld\.so\.cache|/etc/ld\.so\.conf|/usr/lib|/usr/share|/usr/locale|"
    r"/lib/|/lib64/|/usr/bin|/bin/|/usr/include|/etc/alternatives|/usr/sbin)",
    re.IGNORECASE,
)

# Registry hive prefixes (Windows-guest events; harmless if absent on Linux).
_REG_HIVE = re.compile(r"^(HKLM|HKCU|HKCR|HKU|HKEY_)", re.IGNORECASE)

# host:port / ip:port (and bracketed IPv6). Windows file paths also contain a
# ':' (the drive letter), so a bare ":" check would misread them as endpoints.
_ENDPOINT_RE = re.compile(
    r"^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:]+\]|[A-Za-z0-9][A-Za-z0-9.\-]*):\d{1,5}$"
)

_DNS_RE = re.compile(r"resolv|gethostbyname|getaddrinfo", re.IGNORECASE)
_ADDR_RE = re.compile(
    r'(inet_addr\("([^"]+)"\)|inet_pton\([^,]+,\s*"([^"]+)"\)|"\d{1,3}(?:\.\d{1,3}){3}")'
)
_PORT_RE = re.compile(r"htons\((\d+)\)")
_DOMAIN_RE = re.compile(r'domain\("([^"]+)"\)')

# Leading timestamp + pid. strace can print either `HH:MM:SS.usec PID syscall`
# or `PID HH:MM:SS.usec syscall` depending on version/flags, so accept both.
_TS_RE = re.compile(
    r"^(?:"
    r"(\d{1,2}):(\d{2}):(\d{2}(?:\.\d+)?)\s+(\d+)"  # time pid syscall
    r"|(\d+)\s+(\d{1,2}):(\d{2}):(\d{2}(?:\.\d+)?))"  # pid time syscall
    r"\s+"
)

_PROBE = ("/usr/bin/time", "time", "/bin/time")


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_cstr(arg: str) -> str:
    """Decode a C-string literal captured in the strace log (best effort)."""
    if not arg:
        return ""
    out = arg.encode("utf-8", "ignore").decode("unicode_escape", "ignore")
    # unicode_escape also mangles non-ascii; accept the lossy result for telemetry
    return out


# ---------------------------------------------------------------------------
# strace parsing
# ---------------------------------------------------------------------------
def _parse_sockaddr(arg: str) -> str | None:
    m = _ADDR_RE.search(arg)
    ip = None
    if m:
        # groups: (full alternative, inet_addr inner, inet_pton inner) — use the inners.
        for g in m.groups()[1:]:
            if g:
                ip = g.strip('"')
                break
    if not ip:
        return None
    port = ""
    pm = _PORT_RE.search(arg)
    if pm:
        port = pm.group(1)
    return f"{ip}:{port}" if port else ip


def parse_strace(log: str) -> list[dict]:
    """Parse `strace -f -tt -yy -qq` output into raw telemetry events.

    Handles fork/clone parent tracking and unfinished/resumed continuations
    tolerantly — a malformed line degrades to a skipped line, never a crash.
    """
    raw: list[dict] = []
    parents: dict[int, int] = {}
    lines = log.splitlines()
    for line in lines:
        line = line.strip()
        if not line or line.startswith(("---", "strace:")):
            continue
        m = _TS_RE.match(line)
        if not m:
            continue
        if m.group(1):
            ts = m.group(1) + m.group(2) + m.group(3)
            pid = int(m.group(4))
        else:
            ts = m.group(6) + m.group(7) + m.group(8)
            pid = int(m.group(5))
        rest = line[m.end():]

        # Handle "<unfinished ...>" / "<... resuming ...>" continuations.
        if rest.startswith("<unfinished"):
            raw.append({"event_type": "continue", "pid": pid, "syscall": None, "ts": ts})
            continue
        resumed = re.match(r"<\.\.\.\s+(\w+)\s+resumed>\)\s*(.*)", rest)
        if resumed:
            syscall, args = resumed.group(1), resumed.group(2)
            # Interrupted execve lines already carry the full path+argv; the
            # resumed line is a duplicate with no args — drop it.
            if syscall == "execve":
                continue
        else:
            syscall, args = _split_call(rest)
            if syscall is None:
                continue
        args = _strip_result(args)

        # Trailing syscall result, read from the raw line (`= -1`, `= 1235`, ...).
        call_result: int | None = None
        m_res = re.search(r"=\s*(-?\d+)\s*$", line)
        if m_res:
            call_result = int(m_res.group(1))

        ev = {"event_type": None, "pid": pid, "syscall": syscall, "args": args, "ts": ts}
        ev["parent_pid"] = parents.get(pid)

        # Child tracking via fork/clone/vfork
        if syscall in ("fork", "vfork", "clone", "clone3"):
            if call_result is not None and call_result > 0:
                parents[call_result] = pid

        # Process creation
        if syscall == "execve":
            path, argv = _parse_execve(args)
            # Resumed lines (`<... execve resumed>) = 0`) carry no path — skip.
            if not path and not argv:
                continue
            name = path.split("/")[-1] or "?"
            attempt = call_result is not None and call_result < 0 or "ENOEXEC" in line
            ev["event_type"] = "process_attempt" if attempt else "process_created"
            ev["process"] = name
            ev["command_line"] = argv or path
            ev["target"] = path
            raw.append(ev)
            continue

        # Files
        if syscall in ("open", "openat", "creat", "openat2"):
            path = _first_cstr(args)
            ev["event_type"] = "file_opened"
            ev["process"] = ""
            ev["target"] = path
            ev["write"] = _is_write(args)
            raw.append(ev)
            continue
        if syscall in ("unlink", "unlinkat"):
            ev["event_type"] = "file_deleted"
            ev["target"] = _first_cstr(args)
            raw.append(ev)
            continue
        if syscall in ("rename", "renameat", "renameat2"):
            paths = _cstrs(args)
            ev["event_type"] = "file_renamed"
            ev["target"] = " -> ".join(paths[:2])
            raw.append(ev)
            continue
        if syscall == "mkdir":
            ev["event_type"] = "dir_created"
            ev["target"] = _first_cstr(args)
            raw.append(ev)
            continue

        # Network
        if syscall == "socket":
            ev["event_type"] = "network_socket"
            raw.append(ev)
            continue
        if syscall == "connect":
            ev["event_type"] = "network_connect"
            ev["target"] = _parse_sockaddr(args) or _first_cstr(args)
            raw.append(ev)
            continue
        if syscall in ("sendto", "sendmsg"):
            ev["event_type"] = "network_send"
            ev["target"] = _parse_sockaddr(args) or ""
            raw.append(ev)
            continue
        if syscall in ("recvfrom", "recvmsg"):
            ev["event_type"] = "network_recv"
            ev["target"] = _parse_sockaddr(args) or ""
            raw.append(ev)
            continue
        if syscall in ("getaddrinfo", "gethostbyname", "gethostbyname2"):
            ev["event_type"] = "network_dns"
            ev["target"] = _first_cstr(args)
            raw.append(ev)
            continue

        # Windows-style registry writes (agent schema; passthrough)
        if syscall in ("reg_create_key", "reg_set_value"):
            ev["event_type"] = "registry_write"
            ev["target"] = _first_cstr(args)
            raw.append(ev)
            continue
    return [r for r in raw if r.get("event_type") and r.get("event_type") != "continue"]


def _split_call(rest: str) -> tuple[str | None, str]:
    # syscall name then parenthesized args: `execve("x", [...], ...) = 0`
    idx = rest.find("(")
    if idx <= 0:
        return None, ""
    return rest[:idx].strip(), rest[idx + 1:]


def _strip_result(args: str) -> str:
    # Drop the trailing `) = NNN` (and any comment) — keep only the argument list.
    depth = 0
    for i, ch in enumerate(args):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return args[:i]
    return args


def _int_result(args: str) -> int | None:
    m = re.search(r"=\s*(\d+)\s*$", args)
    return int(m.group(1)) if m else None


def _parse_execve(args: str) -> tuple[str, str]:
    pieces = args.split(",", 2)
    path = ""
    if pieces:
        path = _parse_cstr(pieces[0].strip().strip('"'))
    argv = ""
    m = re.search(r'\[\s*((?:[^][]|\\.)*)\]', args)
    if m:
        inner = m.group(1)
        argv = " ".join(_parse_cstr(p).strip('"') for p in re.findall(r'"((?:\\.|[^"])*)"', inner))
    if not argv and path:
        argv = path
    return path, argv


def _first_cstr(args: str) -> str:
    m = re.search(r'"((?:\\.|[^"])*)"', args)
    return _parse_cstr(m.group(1)) if m else ""


def _cstrs(args: str) -> list[str]:
    return [_parse_cstr(p) for p in re.findall(r'"((?:\\.|[^"])*)"', args)]


def _is_write(args: str) -> bool:
    flags = args
    for flag in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_APPEND"):
        if flag in flags:
            return True
    return False


# ---------------------------------------------------------------------------
# Normalization / scoring
# ---------------------------------------------------------------------------
def _severity_for(ev: dict) -> str:
    et = ev.get("event_type")
    proc = (ev.get("process") or "").lower()
    target = (ev.get("target") or "").lower()
    if et == "registry_write":
        return "HIGH" if _REG_HIVE.match(target) else "MEDIUM"
    if et in ("file_written", "file_renamed", "file_deleted"):
        return "HIGH" if _HIGH_PATH.match(target) else "LOW"
    if et == "file_opened":
        # Reads of runtime/library paths are normal; only sensitive opens are high.
        if _HIGH_PATH.match(target) and not _BENIGN_READ.match(target):
            return "HIGH"
        return "INFO"
    if et == "process_created":
        return "MEDIUM" if _SUSPICIOUS_BIN.match(proc) else "INFO"
    if et == "process_attempt":
        return "LOW"
    if et in ("network_connect", "network_send", "network_dns"):
        return "MEDIUM"
    # Container / lifecycle events carry their own severity from the driver, so
    # only fall back when the driver did not set one.
    return ev.get("severity") or "INFO"


def _ts_to_epoch(ts_str: str) -> float:
    """Convert a strace HH:MM:SS.usec timestamp to seconds (float).

    Anchored to 0 at the first event — returns relative seconds. If the
    timestamp can't be parsed, returns 0.0 (patterns degrade gracefully).
    """
    if not ts_str:
        return 0.0
    m = re.match(r"^(\d{1,2}):(\d{2}):(\d{2}(?:\.\d+)?)$", ts_str.strip())
    if not m:
        return 0.0
    h, mi, s = int(m.group(1)), int(m.group(2)), float(m.group(3))
    return h * 3600 + mi * 60 + s


def normalize_events(raw: list[dict]) -> list[dict]:
    """Attach source/severity/confidence/timestamp to raw telemetry events.

    Also injects `ts_epoch` (float seconds since sandbox start, relative)
    so that behavioral-pattern scorers can detect temporal patterns like
    C2 beaconing and rapid process bursts.
    """
    out = []
    # First pass: find the first valid timestamp to anchor relative epochs
    first_ts: float | None = None
    for ev in raw:
        ts_str = ev.get("ts", "")
        ts_epoch = _ts_to_epoch(ts_str)
        if first_ts is None and ts_str:
            first_ts = ts_epoch
    # Second pass: normalize each event
    for ev in raw:
        et = ev.get("event_type")
        write = ev.pop("write", None) if et in ("file_opened",) else None
        if et in ("file_opened",) and write:
            et = "file_written"
        ts_str = ev.get("ts", "")
        ts_epoch = _ts_to_epoch(ts_str)
        if first_ts is not None and ts_str:
            ts_epoch = max(0.0, ts_epoch - first_ts)
        out.append(
            {
                "event_type": et,
                "source": "sandbox",
                "process": ev.get("process", ""),
                "pid": ev.get("pid"),
                "parent_pid": ev.get("parent_pid"),
                "command_line": ev.get("command_line", ""),
                "target": ev.get("target", ""),
                "severity": _severity_for({**ev, "event_type": et}),
                "confidence": 0.8 if et != "process_attempt" else 0.5,
                "detail": {"syscall": ev.get("syscall"), "args": (ev.get("args") or "")[:256]},
                "timestamp": ts_str or _iso_now(),
                "ts_epoch": ts_epoch,
            }
        )
    return out


def summarize(events: list[dict]) -> dict:
    counts: dict[str, int] = {}
    sev_counts: dict[str, int] = {}
    procs: list[str] = []
    targets: list[str] = []
    for ev in events:
        et = ev.get("event_type", "other")
        counts[et] = counts.get(et, 0) + 1
        sev_counts[ev.get("severity", "INFO")] = sev_counts.get(ev.get("severity", "INFO"), 0) + 1
        if ev.get("process") and ev["process"] not in procs:
            procs.append(ev["process"])
        if ev.get("target") and ev["target"] not in targets:
            targets.append(ev["target"])
    return {
        "event_count": len(events),
        "by_type": counts,
        "by_severity": sev_counts,
        "processes": procs[:25],
        "targets": targets[:40],
        "network_endpoints": [t for t in targets if _ENDPOINT_RE.match(t)],
    }


def extract_iocs(events: list[dict]) -> list[dict]:
    """Pull network/file indicators from behavior into the IOC schema."""
    iocs: list[dict] = []
    seen: set[str] = set()
    for ev in events:
        et = ev.get("event_type")
        target = (ev.get("target") or "").strip()
        if not target:
            continue
        if et in ("network_connect", "network_send"):
            if _ENDPOINT_RE.match(target):
                iocs.append({"type": "network_endpoint", "value": target, "source": "behavior", "confidence": 0.8})
            else:
                iocs.append({"type": "ip", "value": target, "source": "behavior", "confidence": 0.7})
        elif et == "network_dns":
            iocs.append({"type": "domain", "value": target, "source": "behavior", "confidence": 0.7})
        elif et in ("file_written", "file_renamed", "file_deleted"):
            if _HIGH_PATH.match(target):
                iocs.append({"type": "file_path", "value": target, "source": "behavior", "confidence": 0.6})
        elif et == "registry_write":
            iocs.append({"type": "registry_path", "value": target, "source": "behavior", "confidence": 0.8})
    dedup: list[dict] = []
    for ioc in iocs:
        key = (ioc["type"], ioc["value"])
        if key in seen:
            continue
        seen.add(key)
        dedup.append(ioc)
    return dedup