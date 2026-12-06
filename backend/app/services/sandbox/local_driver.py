"""Local disposable-container sandbox driver (Docker).

Detonates a sample inside a network-isolated, read-only-root, resource-limited
container and captures behavioral telemetry with `strace -f` (process tree,
file access/writes, network connect/send attempts).

Archives (zip / tar / gz / bz2 / xz) are extracted *inside the disposable
container* and every executable artifact is detonated under its own strace
trace. Each artifact gets a per-file verdict (MALICIOUS / SUSPICIOUS / BENIGN /
UNKNOWN) computed from its own behavior + a host-side SHA256, so an uploaded
`malware.zip` is broken apart, executed, and answered per file — visibly, in
the live console.

This is the runnable fallback backend on hosts with Docker but no hypervisor;
the VM drivers (qemu / vbox / vbox-win10) provide the enterprise upgrade path
and take over automatically when provisioned.
"""
from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path

from ...config import settings
from . import archive as archive_service
from .driver import SandboxDriver
from . import telemetry

_MONITOR = """#!/bin/sh
set -u
cd /work
S=${SAMPLE}
chmod +x "$S" 2>/dev/null
FT=$(file -b "$S")
IS_ARCHIVE=0
case "$FT" in
  *Zip\\ archive*) IS_ARCHIVE=1 ;;
  *gzip\\ compressed*) IS_ARCHIVE=1 ;;
  *tar\\ archive*) IS_ARCHIVE=1 ;;
  *bzip2\\ compressed*) IS_ARCHIVE=1 ;;
  *XZ\\ compressed*) IS_ARCHIVE=1 ;;
esac

run_trace() {
  # $1 = runner binary, $2 = arg (may be empty)
  if [ -n "$2" ]; then
    timeout --signal=KILL "${TIMEOUT}" strace -f -qq -tt -yy -o "$1" \\
      -e trace=process,file,network,desc "$3" "$2" >/dev/null 2>&1
  else
    timeout --signal=KILL "${TIMEOUT}" strace -f -qq -tt -yy -o "$1" \\
      -e trace=process,file,network,desc "$3" >/dev/null 2>&1
  fi
}

if [ "$IS_ARCHIVE" = "1" ]; then
  mkdir -p artifacts
  # Password-protected containers are the norm (MalwareBazaar/VT use
  # `infected`), so try each candidate before falling back to a bare unzip.
  ok=0
  for pw in $ARCHIVE_PASSWORDS; do
    if (cd artifacts && unzip -o -q -P "$pw" "../$S" 2>/dev/null); then ok=1; break; fi
  done
  if [ "$ok" = "0" ]; then
    (cd artifacts && unzip -o -q "../$S" 2>/dev/null) \
      || (cd artifacts && tar xf "../$S" 2>/dev/null) \
      || (cd artifacts && tar xzf "../$S" 2>/dev/null) \
      || (cd artifacts && tar xjf "../$S" 2>/dev/null) \
      || (cd artifacts && tar xJf "../$S" 2>/dev/null)
  fi
  if [ -z "$(ls -A artifacts 2>/dev/null)" ]; then
    echo "EXTRACT_FAILED|$S|could not unpack (password protected or unsupported)" >> /work/artifacts.jsonl
  fi
  : > /work/artifacts.jsonl
  n=0
  find artifacts -type f | sort | while IFS= read -r f; do
    rel=$(echo "$f" | sed 's|^artifacts/||')
    sz=$(stat -c %s "$f" 2>/dev/null || echo 0)
    ft=$(file -b "$f")
    echo "ARTIFACT|$rel|$sz|$ft" >> /work/artifacts.jsonl
    R=""; A=""
    case "$ft" in
      *shell\\ script*) R="/bin/sh"; A="$f" ;;
      *Python\\ script*) R="python3"; A="$f" ;;
      *ELF*) R="$f" ;;
      *) echo "SKIP|$rel|not executable on Linux (requires Windows VM backend)" >> /work/artifacts.jsonl; continue ;;
    esac
    n=$((n+1))
    run_trace "/work/trace_${n}.log" "$A" "$R"
    echo "DONE|$rel|$n" >> /work/artifacts.jsonl
  done
  cat /work/trace_*.log > /work/trace.log 2>/dev/null
else
  R=""; A=""
  case "$FT" in
    *shell\\ script*) R="/bin/sh"; A="$S" ;;
    *Python\\ script*) R="python3"; A="$S" ;;
    *) R="$S" ;;
  esac
  run_trace "/work/trace.log" "$A" "$R"
fi
echo "MONITOR_DONE"
"""

# event_type used for synthetic "archive entry discovered" telemetry
EXTRACT_EVENT_TYPE = "archive_extract"


class LocalDriver(SandboxDriver):
    name = "docker"
    description = "Disposable, network-isolated Linux container with strace telemetry"

    def available(self) -> tuple[bool, str]:
        if not shutil.which("docker"):
            return False, "docker CLI not found on this host"
        # Verify the daemon is reachable.
        try:
            subprocess.run(
                ["docker", "info", "--format", "{{.ServerVersion}}"],
                capture_output=True, timeout=10, check=True,
            )
        except Exception as exc:
            return False, f"docker daemon unreachable: {exc}"
        ok, reason = self._ensure_image()
        return ok, reason

    def _ensure_image(self) -> tuple[bool, str]:
        img = settings.sandbox_image
        try:
            subprocess.run(
                ["docker", "image", "inspect", img],
                capture_output=True, timeout=15, check=True,
            )
            return True, "image present"
        except subprocess.CalledProcessError:
            pass
        except Exception as exc:
            return False, f"could not inspect sandbox image: {exc}"
        # Build the image from infrastructure/sandbox/Dockerfile.
        df = Path(__file__).resolve().parents[4] / "infrastructure" / "sandbox" / "Dockerfile"
        try:
            subprocess.run(
                ["docker", "build", "-t", img, "-f", str(df), str(df.parent)],
                capture_output=True, timeout=600, check=True,
            )
            return True, "image built"
        except Exception as exc:
            return False, f"failed to build sandbox image ({img}): {exc}"

    def detonate(
        self,
        run_dir: Path,
        sample_path: Path,
        filename: str,
        mime_type: str,
        timeout: int,
        isolated: bool,
        on_event=None,
        on_phase=None,
    ) -> dict:
        run_dir.mkdir(parents=True, exist_ok=True)
        sample_name = f"sample_{sample_path.name}"
        # Copy the stored sample into the run workdir (kept, hash-named).
        dst = run_dir / sample_name
        dst.write_bytes(sample_path.read_bytes())
        # write_bytes (not write_text) so LF newlines survive on Windows — a
        # CRLF monitor.sh makes /bin/sh choke on `set`.
        (run_dir / "monitor.sh").write_bytes(_MONITOR.encode("utf-8"))

        cmd = [
            "docker", "run", "--rm",
            "--network", "none" if isolated else "default",
            "--cpus", "1", "--memory", "256m", "--pids-limit", "128",
            "--security-opt", "no-new-privileges",
            "--cap-drop", "ALL", "--cap-add", "SYS_PTRACE",
            "--read-only", "--tmpfs", "/tmp:rw,size=16m,mode=1777",
            "-v", f"{run_dir.as_posix()}:/work",
            "-w", "/work",
            "-e", f"SAMPLE={sample_name}",
            "-e", f"TIMEOUT={timeout}",
            settings.sandbox_image,
            "/bin/sh", "/work/monitor.sh",
        ]
        started = time.monotonic()
        try:
            res = subprocess.run(cmd, capture_output=True, timeout=max(timeout + 30, timeout * 5 + 90))
        except subprocess.TimeoutExpired:
            return {
                "exit_code": None,
                "duration_ms": int((time.monotonic() - started) * 1000),
                "vm_name": "docker:local",
                "raw_log": "",
                "events": [],
                "artifacts": [],
                "error": "container timed out and was killed",
            }
        duration_ms = int((time.monotonic() - started) * 1000)

        trace_path = run_dir / "trace.log"
        raw_log = trace_path.read_text(errors="ignore") if trace_path.exists() else ""

        artifacts = self._collect_artifacts(run_dir, raw_log, timeout)
        events: list[dict] = []
        for art in artifacts:
            events.extend(art["events"])
        # Synthetic extraction events so the live console shows the unpack step.
        if artifacts:
            for art in artifacts:
                events.insert(
                    0,
                    {
                        "event_type": EXTRACT_EVENT_TYPE,
                        "source": "sandbox",
                        "process": "extractor",
                        "pid": None,
                        "parent_pid": None,
                        "command_line": f"unpack {art['name']}",
                        "target": f"artifacts/{art['name']}",
                        "severity": "INFO",
                        "confidence": 1.0,
                        "detail": {"syscall": "unzip/tar", "artifact": art["name"]},
                        "timestamp": telemetry._iso_now(),
                    },
                )

        error = "" if res.returncode == 0 else (res.stderr or res.stdout or "").decode(errors="ignore")[:500]
        # A container that could not be unpacked must not look like a clean run
        # with zero behavior — surface the reason the same way the VM driver does.
        manifest = run_dir / "artifacts.jsonl"
        if not artifacts and manifest.exists():
            for line in manifest.read_text(errors="ignore").splitlines():
                if line.startswith("EXTRACT_FAILED|"):
                    error = error or f"archive extraction failed: {line.split('|', 2)[-1]}"
                    events.append(
                        {
                            "event_type": "archive_extract_failed",
                            "source": "sandbox",
                            "process": "extractor",
                            "pid": None,
                            "parent_pid": None,
                            "command_line": "",
                            "target": filename,
                            "severity": "HIGH",
                            "confidence": 1.0,
                            "detail": {"reason": line.split("|", 2)[-1]},
                            "timestamp": telemetry._iso_now(),
                        }
                    )
                    break

        return {
            "exit_code": res.returncode,
            "duration_ms": duration_ms,
            "vm_name": "docker:local",
            "raw_log": raw_log,
            "events": events,
            "artifacts": artifacts,
            "is_archive": bool(artifacts),
            "error": error,
        }

    # ------------------------------------------------------------------ #
    # Artifact extraction, detonation parsing and per-file verdicts       #
    # ------------------------------------------------------------------ #
    def _collect_artifacts(self, run_dir: Path, raw_log: str, timeout: int) -> list[dict]:
        """Parse the in-container artifact manifest and build per-file records."""
        manifest_path = run_dir / "artifacts.jsonl"
        if not manifest_path.exists():
            return []
        entries: dict[str, dict] = {}
        order: list[str] = []
        for line in manifest_path.read_text(errors="ignore").splitlines():
            parts = line.split("|", 3)
            if not parts:
                continue
            kind = parts[0]
            if kind == "ARTIFACT" and len(parts) >= 4:
                name, size, ftype = parts[1], parts[2], parts[3]
                entries[name] = {
                    "name": name,
                    "size": _to_int(size),
                    "file_type": ftype,
                    "executable": False,
                    "skipped": False,
                    "reason": "",
                    "trace_idx": None,
                }
                order.append(name)
            elif kind == "SKIP" and len(parts) >= 3 and parts[1] in entries:
                entries[parts[1]]["skipped"] = True
                entries[parts[1]]["reason"] = parts[2]
            elif kind == "DONE" and len(parts) >= 3 and parts[1] in entries:
                entries[parts[1]]["executable"] = True
                entries[parts[1]]["trace_idx"] = _to_int(parts[2])

        artifacts = []
        for name in order:
            meta = entries[name]
            art: dict = {
                "name": name,
                "size": meta["size"],
                "file_type": meta["file_type"],
                "executable": meta["executable"],
                "skipped": meta["skipped"],
                "reason": meta["reason"],
                "sha256": "",
                "events": [],
                "event_count": 0,
                "verdict": "UNKNOWN",
                "score": None,
                "evidence": [],
                "yara_matches": [],
            }
            path = run_dir / "artifacts" / name
            if path.exists():
                art["sha256"] = _sha256(path)
                art["yara_matches"] = self._scan_yara(path)
            if meta["trace_idx"]:
                trace = run_dir / f"trace_{meta['trace_idx']}.log"
                if trace.exists():
                    raw = telemetry.parse_strace(trace.read_text(errors="ignore"))
                    evs = telemetry.normalize_events(raw)
                    for ev in evs:
                        ev.setdefault("detail", {})["artifact"] = name
                        if not ev.get("process"):
                            ev["process"] = name
                    art["events"] = evs
                    art["event_count"] = len(evs)
            art["verdict"], art["score"], art["evidence"] = _artifact_verdict(
                art["events"], art["file_type"], art["reason"], art["yara_matches"]
            )
            artifacts.append(art)
        return artifacts

    def _scan_yara(self, path: Path) -> list[dict]:
        """Best-effort YARA scan of an extracted artifact (graceful if absent)."""
        try:
            from ..yara_engine import compile_all, engine_available, scan_file
            from ..yara_library import enabled_rules, rule_payloads
        except Exception:
            return []
        try:
            if not engine_available():
                return []
            from ...database import SessionLocal
            db = SessionLocal()
            try:
                # The shared loader, so this compiles the same set the analyzer
                # and the boot-time warm-up do and shares their compile cache.
                rules = enabled_rules(db)
                payloads = rule_payloads(rules)
            finally:
                db.close()
            if not payloads:
                return []
            compiled, _ = compile_all(payloads)
            matches = scan_file(path, compiled)
            # `family` and `severity` are properties of the *rule row*, not of the
            # match: `scan_file` returns `source_rule` (the DB name) and the
            # engine's own metadata, never the catalog fields. Reading them off
            # the match silently produced an empty family and a default severity
            # for every hit, so look the row up the way the analyzer does.
            rule_by_name = {r.name: r for r in rules}
            out = []
            for m in matches:
                rule = rule_by_name.get(m.get("source_rule") or m.get("rule_name"))
                out.append(
                    {
                        "rule_name": m.get("rule_name", ""),
                        "family": rule.family if rule else "",
                        "severity": rule.severity if rule else "MEDIUM",
                    }
                )
            return out
        except Exception:
            return []


# --------------------------------------------------------------------------- #
# helpers                                                                      #
# --------------------------------------------------------------------------- #
def _to_int(v) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _sha256(path: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def _artifact_verdict(events: list[dict], file_type: str, skipped_reason: str, yara: list[dict]) -> tuple[str, float | None, list[str]]:
    """Per-artifact verdict from its own behavior (+ optional YARA hits)."""
    evidence: list[str] = []
    for m in yara:
        evidence.append(f"YARA: {m.get('rule_name', '?')} ({m.get('severity', 'MEDIUM')})")

    if skipped_reason:
        evidence.insert(0, skipped_reason)
        return "UNKNOWN", None, evidence

    summary = telemetry.summarize(events)
    by_type = summary["by_type"]
    sev = summary["by_severity"]
    hi = sev.get("HIGH", 0)
    med = sev.get("MEDIUM", 0)
    net = sum(by_type.get(k, 0) for k in ("network_connect", "network_send", "network_dns", "network_recv"))
    procs = by_type.get("process_created", 0)
    attempts = by_type.get("process_attempt", 0)
    susp = sum(
        1 for p in summary["processes"]
        if telemetry._SUSPICIOUS_BIN.match(p)
    )

    if not events:
        return "UNKNOWN", None, ["no observable behavior in Linux detonation"]

    score = float(min(100, hi * 22 + med * 9 + net * 6 + procs * 3 + susp * 10 + attempts * 5))
    if yara:
        score = min(100.0, score + 20.0)
        evidence.append(f"behavior + YARA ({len(yara)} rule match)")

    if procs:
        evidence.append(f"spawned {procs} child process(es)")
    if susp:
        evidence.append(f"executed {susp} shell/script interpreter(s)")
    if net:
        eps = summary["network_endpoints"][:3]
        evidence.append(f"network activity to {', '.join(eps)}" if eps else f"{net} network event(s)")
    if hi:
        evidence.append(f"{hi} high-severity event(s)")
    for ev in events:
        if (
            ev.get("event_type") in ("file_written", "file_renamed", "file_deleted")
            and telemetry._HIGH_PATH.match(ev.get("target", ""))
        ):
            evidence.append(f"wrote/touched system path {ev['target']}")
            break

    if score >= 70:
        verdict = "MALICIOUS"
    elif score >= 40:
        verdict = "SUSPICIOUS"
    else:
        verdict = "BENIGN"
    return verdict, round(score, 1), evidence[:6]