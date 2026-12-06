import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api, sandboxStreamUrl } from "../api";
import { btnGhost, btnPrimary } from "../components";
import type {
  Sample,
  SandboxArtifact,
  SandboxRun,
  SandboxRunsResponse,
  SandboxSampleMeta,
  SandboxStatus,
} from "../types";

/* ── Event shape (post-normalized by the backend stream) ─────────────────── */
interface Ev {
  id: number;
  event_type: string;
  process: string;
  pid: number | null;
  parent_pid: number | null;
  command_line: string;
  target: string;
  severity: string;
  timestamp: string;
  detail?: Record<string, unknown>;
}

const SEV_BADGE: Record<string, string> = {
  HIGH: "bg-red-500/15 text-red border-red/40",
  MEDIUM: "bg-amber-500/15 text-amber border-amber/40",
  LOW: "bg-sky-500/15 text-blue border-blue/40",
  INFO: "bg-surface-3 text-ink-3 border-edge-2",
};

const TYPE_TONE: Record<string, string> = {
  process_created: "text-blue",
  process_attempt: "text-amber",
  file_written: "text-amber",
  file_opened: "text-slate-300",
  file_deleted: "text-red",
  file_renamed: "text-amber",
  dir_created: "text-slate-300",
  network_socket: "text-violet-300",
  network_connect: "text-violet-300",
  network_send: "text-violet-300",
  network_recv: "text-violet-300",
  network_dns: "text-indigo-300",
  registry_write: "text-amber",
  archive_extract: "text-green",
  archive_extract_failed: "text-red-400",
  sample_staged: "text-green",
  sample_missing: "text-red-400",
  sandbox_error: "text-red-400",
  screen_frame: "text-cyan-300",
};

const VERDICT_TONE: Record<string, string> = {
  MALICIOUS: "bg-red-500/15 text-red border-red/40",
  SUSPICIOUS: "bg-amber-500/15 text-amber border-amber/40",
  BENIGN: "bg-emerald-500/15 text-green border-green/40",
  UNKNOWN: "bg-slate-500/15 text-slate-300 border-slate-600/50",
};

const RUN_STATUS_TONE: Record<string, string> = {
  COMPLETED: "border-green/40 bg-green-muted text-green",
  FAILED: "border-red/40 bg-red-muted text-red",
  SKIPPED: "border-amber/40 bg-amber-500/10 text-amber",
  RUNNING: "border-accent/40 bg-accent/10 text-accent",
  QUEUED: "border-edge-2 bg-surface-3/60 text-ink-2",
};

/** How many detonations the history panel can manage at once. */
const RUN_HISTORY_LIMIT = 100;
/** Runs a worker still owns; the backend refuses to delete these. */
const ACTIVE_RUN_STATUSES = new Set(["RUNNING", "QUEUED"]);

function fmtWhen(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString();
}

function fmtBytes(n: number): string {
  if (!n) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

// Lifecycle phases pushed by the VM driver as the detonation progresses, so the
// pipeline strip reflects what the sandbox is actually doing right now.
const PHASES = [
  { key: "queued", label: "QUEUED" },
  { key: "cloning", label: "CLONE" },
  { key: "booting", label: "BOOT" },
  { key: "deploying", label: "DEPLOY" },
  { key: "executing", label: "DETONATE" },
  { key: "collecting", label: "COLLECT" },
  { key: "teardown", label: "TEARDOWN" },
  { key: "done", label: "REPORT" },
];

// Legacy coarse phases (process/files/network/registry) map onto the pipeline.
const PHASE_ALIAS: Record<string, string> = {
  process: "executing",
  files: "collecting",
  network: "executing",
  registry: "executing",
};

/** Friendly label for a captured screenshot / live frame filename. */
function screenshotLabel(name: string): string {
  const artifact = name.match(/_a(\d+)\.png$/i);
  const suffix = artifact ? ` · artifact ${artifact[1]}` : "";
  if (name.startsWith("frame_")) {
    return `▶ Live frame ${Number(name.replace(/\D/g, "")) || ""}`.trim() + suffix;
  }
  if (name.includes("before")) return `🖥️ Before execution${suffix}`;
  if (name.includes("after")) return `⚠️ After execution${suffix}`;
  return name;
}

function fmtTs(s: string | null | undefined): string {
  if (!s) return "00:00:00";
  const t = s.slice(11, 19);
  return t || "00:00:00";
}

function StatRow({ label, value, tone }: { label: string; value: number; tone: string }) {
  return (
    <div className="flex items-baseline justify-between py-0.5">
      <span className="text-xs text-ink-3">{label}</span>
      <span className={`hash-mono text-[16px] font-bold tabular-nums ${tone}`}>{value}</span>
    </div>
  );
}

interface TreeNode {
  ev: Ev;
  children: TreeNode[];
}

function buildProcessTree(events: Ev[]): TreeNode[] {
  const roots: TreeNode[] = [];
  const childrenOf = new Map<number, TreeNode[]>();
  const byPid = new Map<number, TreeNode>();
  for (const e of events) {
    if (typeof e.pid !== "number") continue;
    byPid.set(e.pid, { ev: e, children: childrenOf.get(e.pid) ?? [] });
    if (!childrenOf.has(e.pid)) childrenOf.set(e.pid, byPid.get(e.pid)!.children);
  }
  for (const node of byPid.values()) {
    const p = node.ev.parent_pid;
    const parent = typeof p === "number" ? byPid.get(p) : undefined;
    if (parent && parent !== node) {
      parent.children.push(node);
    } else if (parent !== node) {
      roots.push(node);
    }
  }
  return roots;
}

function TreeNodeLi({ node, depth }: { node: TreeNode; depth: number }) {
  const pad = (depth * 14).toString() + "px";
  return (
    <li>
      <div className="flex items-center gap-1.5 text-xs" style={{ paddingLeft: pad }}>
        <span className={`rounded px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider ${SEV_BADGE[node.ev.severity] ?? SEV_BADGE.INFO}`}>
          {node.ev.event_type}
        </span>
        <span className="hash-mono text-ink-0">{node.ev.process}</span>
        {typeof node.ev.pid === "number" && <span className="hash-mono text-ink-3">pid={node.ev.pid}</span>}
      </div>
      {node.children.length > 0 && (
        <ul className="space-y-1">
          {node.children.slice(0, 12).map((c) => <TreeNodeLi key={c.ev.id} node={c} depth={depth + 1} />)}
        </ul>
      )}
    </li>
  );
}

/** Baseline-subtraction status: how much OS noise was removed from the record. */
function BaselinePanel({ run }: { run: SandboxRun | null }) {
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const base = run?.baseline;
  if (!run || !base) return null;
  const learned = base.source === "learned";
  const suppressed = base.suppressed ?? base.live_suppressed ?? 0;
  return (
    <div className="mt-3 border-t border-emerald-500/20 pt-3">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px]">
        <span className="font-bold uppercase tracking-wider text-green">
          Baseline subtraction
        </span>
        <span className={`rounded border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${learned ? "border-green/40 text-green" : "border-amber/40 text-amber"}`}>
          {learned ? "learned profile" : "seed profile"}
        </span>
        {base.known_events != null && (
          <span className="text-ink-3">
            {base.known_events} background event{base.known_events === 1 ? "" : "s"} known
          </span>
        )}
        <span className="text-ink-3">
          suppressed <span className="hash-mono text-ink-0">{suppressed}</span>
        </span>
        {base.kept != null && (
          <span className="text-ink-3">
            sample-attributable <span className="hash-mono text-green">{base.kept}</span>
          </span>
        )}
        <button
          className="ml-auto rounded border border-green/40 px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider text-green transition hover:bg-green-muted disabled:opacity-50"
          disabled={busy}
          title="Learn this run's events as the machine-noise baseline for this VM scope"
          onClick={async () => {
            setBusy(true);
            setMsg("");
            try {
              const res = await api.promoteBaseline(run.run_id);
              setMsg(`Baseline learned — ${String(res.baseline?.signatures ?? 0)} signatures stored.`);
            } catch (err) {
              setMsg(err instanceof Error ? err.message : "Could not learn baseline.");
            } finally {
              setBusy(false);
            }
          }}
        >
          {busy ? "Learning…" : "Learn as baseline"}
        </button>
      </div>
      <p className="mt-1.5 text-[10.5px] leading-relaxed text-ink-3">
        {learned
          ? "Operating-system background events matching this learned profile were removed, so the trace above shows what the sample itself caused."
          : "No learned baseline for this VM scope yet — a conservative built-in profile removed obvious servicing noise. Run a clean detonation, then “Learn as baseline” to subtract this machine's real background."}
      </p>
      {msg && <p className="mt-1 text-[10.5px] text-ink-2">{msg}</p>}
    </div>
  );
}

/** Render a megabyte count as GB; `unknown` when the host could not be measured. */
const fmtMb = (mb?: number | null) =>
  typeof mb === "number" && Number.isFinite(mb) ? `${(mb / 1024).toFixed(1)} GB` : "unknown";

export default function LiveLab() {
  const [runs, setRuns] = useState<SandboxRunsResponse | null>(null);
  const [statusInfo, setStatusInfo] = useState<SandboxStatus | null>(null);
  const [runId, setRunId] = useState<string>(() => new URLSearchParams(window.location.search).get("run") ?? "");
  const [connKey, setConnKey] = useState(0);
  const [metaRun, setMetaRun] = useState<SandboxRun | null>(null);
  const [metaSample, setMetaSample] = useState<SandboxSampleMeta | null>(null);
  const [events, setEvents] = useState<Ev[]>([]);
  const [phase, setPhase] = useState<string>("");
  const [connected, setConnected] = useState(false);
  const [paused, setPaused] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [follow, setFollow] = useState(true);
  const [state, setState] = useState("idle");
  const [summary, setSummary] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState("");
  const [samples, setSamples] = useState<Sample[]>([]);
  const [pickSample, setPickSample] = useState("");
  const [detonating, setDetonating] = useState(false);
  const [detonateMsg, setDetonateMsg] = useState("");
  const [artifacts, setArtifacts] = useState<SandboxArtifact[] | null>(null);
  // Selective history retention: only ids the analyst ticks are ever deleted.
  const [selectedRuns, setSelectedRuns] = useState<Set<string>>(new Set());
  const [historyOpen, setHistoryOpen] = useState(true);
  const [confirmDelete, setConfirmDelete] = useState<string[] | null>(null);
  const [confirmError, setConfirmError] = useState("");
  const [deleting, setDeleting] = useState(false);
  const [historyMsg, setHistoryMsg] = useState("");
  const [historyErr, setHistoryErr] = useState("");
  /** Newest live framebuffer capture from the running VM. */
  const [liveFrame, setLiveFrame] = useState<string>("");
  const [heartbeat, setHeartbeat] = useState<string>("");
  const wsRef = useRef<WebSocket | null>(null);
  const logRef = useRef<HTMLDivElement | null>(null);
  // `onclose` fires after `done`; without a ref it reads a stale `state` and
  // flips the UI back to "CLOSED" right after the report is ready.
  const doneRef = useRef(false);

  useEffect(() => {
    api.sandboxRuns(RUN_HISTORY_LIMIT)
      .then((r) => {
        setRuns(r);
        // Fall back to the newest run when the URL names one that no longer
        // exists (for example after its history was deleted).
        if (r.runs.length > 0 && !r.runs.some((row) => row.run.run_id === runId)) {
          setRunId(r.runs[0].run.run_id);
          setConnKey((k) => k + 1);
        }
      })
      .catch(() => setError("Could not load sandbox runs."));
    api.sandboxStatus().then(setStatusInfo).catch(() => undefined);
    api.samples(50)
      .then((s) => {
        setSamples(s);
        if (s.length > 0) setPickSample(s[0].sample_id);
      })
      .catch(() => undefined);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
useEffect(() => {
    if (!runId) return;
    setEvents([]);
    setPhase("");
    setSummary(null);
    setError("");
    setState("connecting");
    setConnected(false);
    doneRef.current = false;
    setLiveFrame("");
    setHeartbeat("");
    let open = true;
    let ws: WebSocket;
    // Live stream while a detonation is actually running; replay once finished.
    const runRow = runs?.runs.find((r) => r.run.run_id === runId);
    const view: "replay" | "live" = runRow?.run.status === "RUNNING" ? "live" : "replay";
    try {
      ws = new WebSocket(sandboxStreamUrl(runId, { speed, view }));
    } catch {
      setError("WebSocket not supported.");
      setState("error");
      return () => undefined;
    }
    wsRef.current = ws;
    ws.onopen = () => {
      if (!open) return;
      setConnected(true);
      setState("streaming");
    };
    ws.onmessage = (raw) => {
      if (!open) return;
      let m: Record<string, unknown>;
      try {
        m = JSON.parse((raw as MessageEvent).data) as Record<string, unknown>;
      } catch {
        return;
      }
      if (!m || typeof m !== "object") return;
      const type = m.type as string;
      if (typeof m.event_type === "string" && type !== "meta" && type !== "phase" && type !== "done" && type !== "error") {
        const idx = typeof m.id === "number" ? m.id : 0;
        const evType = m.event_type as string;
        // A live framebuffer capture — refresh the live VM preview.
        if (evType === "screen_frame" && typeof m.target === "string") {
          setLiveFrame(m.target);
        }
        setEvents((prev) =>
          idx > 0 && prev.some((e) => e.id === idx)
            ? prev
            : [
                ...(prev.length >= 400 ? prev.slice(-399) : prev),
                {
                  id: idx,
                  event_type: evType,
                  process: (m.process as string) ?? "",
                  pid: typeof m.pid === "number" ? m.pid : null,
                  parent_pid: typeof m.parent_pid === "number" ? m.parent_pid : null,
                  command_line: (m.command_line as string) ?? "",
                  target: (m.target as string) ?? "",
                  severity: (m.severity as string) ?? "INFO",
                  timestamp: (m.timestamp as string) ?? "",
                  detail: (m.detail as Record<string, unknown>) ?? {},
                },
              ]);
        return;
      }
      switch (type) {
        case "meta":
          setMetaRun(m.run as SandboxRun);
          setMetaSample(m.sample as SandboxSampleMeta | null);
          if (Array.isArray((m.run as SandboxRun)?.artifacts)) {
            setArtifacts((m.run as SandboxRun).artifacts ?? []);
          }
          break;
        case "phase":
          setPhase((m.phase as string) ?? "");
          break;
        case "heartbeat":
          // Server keep-alive: proves the stream is still attached.
          setHeartbeat(typeof m.phase === "string" ? (m.phase as string) : "alive");
          break;
        case "done":
          doneRef.current = true;
          setSummary(m.summary as Record<string, unknown>);
          setState("done");
          setConnected(false);
          if (Array.isArray((m.run as SandboxRun)?.artifacts)) {
            setArtifacts((m.run as SandboxRun).artifacts ?? []);
          }
          // The run has finished — pull the final metadata (video, frames).
          if ((m.run as SandboxRun)?.run_id) {
            api.sandboxRunDetail((m.run as SandboxRun).run_id).then(setMetaRun).catch(() => undefined);
          }
          break;
        case "error":
          setError((m.detail as string) ?? "Stream error.");
          setState("error");
          setConnected(false);
          break;
        default:
          break;
      }
    };
    ws.onclose = () => {
      if (!open) return;
      setConnected(false);
      if (!doneRef.current) setState("closed");
    };
    ws.onerror = () => {
      if (open) setConnected(false);
    };
    return () => {
      open = false;
      try {
        ws.close();
      } catch {
        /* noop */
      }
      wsRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [runId, connKey]);
useEffect(() => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(paused ? "pause" : "resume");
    ws.send(`speed:${speed}`);
  }, [paused, speed]);

  useEffect(() => {
    if (!follow || !logRef.current) return;
    const el = logRef.current;
    el.scrollTop = el.scrollHeight;
  }, [events, follow, phase]);

  const counts = useMemo(() => {
    let proc = 0;
    let file = 0;
    let net = 0;
    let reg = 0;
    let hi = 0;
    let med = 0;
    const procs = new Set<string>();
    for (const e of events) {
      const t = e.event_type;
      if (t.startsWith("process")) proc += 1;
      else if (t.startsWith("file") || t.startsWith("dir")) file += 1;
      else if (t.startsWith("network")) net += 1;
      else if (t === "registry_write") reg += 1;
      if (e.process) procs.add(e.process);
      if (e.severity === "HIGH") hi += 1;
      if (e.severity === "MEDIUM") med += 1;
    }
    return {
      proc,
      file,
      net,
      reg,
      hi,
      med,
      uniqueProcs: procs.size,
      intensity: Math.min(100, hi * 24 + med * 8 + net * 5 + reg * 6),
    };
  }, [events]);

  const lines = useMemo(() => events.slice(-220).map((e) => ({ ev: e })), [events]);
  const currentBackend = statusInfo?.selected ?? metaRun?.backend ?? "—";
  const hostMemory = statusInfo?.host_memory;
  /** RAM is re-read on mount; let the operator re-check after closing apps. */
  const refreshStatus = () => {
    api.sandboxStatus().then(setStatusInfo).catch(() => undefined);
  };
  const statusLabel =
    state === "done" ? "REPORT READY"
      : state === "connecting" ? "CONNECTING"
        : state === "streaming" ? (connected ? "LIVE" : "BUFFERING")
          : state === "error" ? "ERROR"
            : state === "closed" ? "CLOSED"
              : "IDLE";
  const statusTone =
    state === "done" ? "text-green"
      : state === "streaming" ? "text-accent"
        : state === "error" ? "text-red"
          : "text-ink-2";
  // Progress through the lifecycle phases the driver actually emits
  // (queued → cloning → booting → deploying → executing → collecting →
  // teardown → done), falling back to the coarse event-type phases.
  const activePhase = PHASE_ALIAS[phase] ?? phase;
  const phaseIdx = useMemo(() => {
    if (state === "done") return PHASES.length - 1;
    const i = PHASES.findIndex((p) => p.key === activePhase);
    if (i >= 0) return i;
    if (state === "connecting") return 0;
    return -1;
  }, [activePhase, state]);
  const pickerName = (id: string): string => {
    const row = runs?.runs.find((r) => r.run.run_id === id);
    return row?.sample?.filename ?? id;
  };
  const mix = useMemo(() => {
    const acc: Record<string, number> = {};
    for (const e of events) acc[e.event_type] = (acc[e.event_type] ?? 0) + 1;
    return Object.entries(acc).sort((a, b) => b[1] - a[1]).slice(0, 10);
  }, [events]);

  // ── Selective history retention ─────────────────────────────────────────
  const finishedRuns = useMemo(
    () => (runs?.runs ?? []).filter((row) => !ACTIVE_RUN_STATUSES.has(row.run.status)),
    [runs],
  );
  const activeRunCount = (runs?.runs.length ?? 0) - finishedRuns.length;
  const allFinishedSelected =
    finishedRuns.length > 0 &&
    finishedRuns.every((row) => selectedRuns.has(row.run.run_id));

  const toggleRunSelection = (id: string) => {
    setSelectedRuns((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };
  const selectFinishedRuns = () =>
    setSelectedRuns(new Set(finishedRuns.map((row) => row.run.run_id)));
  const deselectFinishedRuns = () => {
    const finishedIds = new Set(finishedRuns.map((row) => row.run.run_id));
    setSelectedRuns((prev) => new Set([...prev].filter((id) => !finishedIds.has(id))));
  };
  const clearRunSelection = () => setSelectedRuns(new Set());
  const requestDelete = (ids: string[]) => {
    const known = new Set((runs?.runs ?? []).map((row) => row.run.run_id));
    const chosen = Array.from(new Set(ids)).filter((id) => known.has(id));
    if (chosen.length === 0) return;
    setConfirmError("");
    setConfirmDelete(chosen);
  };
  const confirmDeleteNames = (confirmDelete ?? []).map((id) => {
    const row = runs?.runs.find((r) => r.run.run_id === id);
    return row?.sample?.filename ?? id;
  });

  const performDelete = async () => {
    if (!confirmDelete || confirmDelete.length === 0) return;
    setDeleting(true);
    setConfirmError("");
    setHistoryMsg("");
    setHistoryErr("");
    try {
      const result = await api.deleteSandboxRuns(confirmDelete);
      let fresh: SandboxRunsResponse | null = null;
      try {
        fresh = await api.sandboxRuns(RUN_HISTORY_LIMIT);
        setRuns(fresh);
      } catch {
        // The delete succeeded; the list refresh is a convenience.
      }
      const remaining = fresh
        ? fresh.runs.map((row) => row.run.run_id)
        : (runs?.runs ?? [])
            .map((row) => row.run.run_id)
            .filter((id) => !result.deleted.includes(id));
      const remainingSet = new Set(remaining);
      setSelectedRuns((prev) => new Set([...prev].filter((id) => remainingSet.has(id))));

      const currentStillThere = remainingSet.has(runId);
      if (!currentStillThere) {
        const next = remaining[0] ?? "";
        setRunId(next);
        setConnKey((k) => k + 1);
        setMetaRun(null);
        setMetaSample(null);
        setEvents([]);
        setSummary(null);
        setPhase("");
        setArtifacts(null);
      }

      const mb = (result.freed_bytes / (1024 * 1024)).toFixed(1);
      setHistoryMsg(
        `Deleted ${result.deleted.length} run${result.deleted.length === 1 ? "" : "s"} — ` +
          `${result.deleted_events} stored event${result.deleted_events === 1 ? "" : "s"} removed, ` +
          `${mb} MB reclaimed. ${remaining.length} run${remaining.length === 1 ? "" : "s"} kept.`,
      );
      if (result.skipped.length > 0) {
        setHistoryErr(
          result.skipped.map((row) => `${row.run_id}: ${row.reason}`).join(" · "),
        );
      }
      setConfirmDelete(null);
    } catch (err) {
      setConfirmError(
        err instanceof Error ? err.message : "Could not delete the selected history.",
      );
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-6 p-5 sm:p-7 max-w-[1600px]">
      {/* Identity bar */}
      <section className="glass rounded-2xl px-5 py-4">
        <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
          <div>
            <div className="flex items-center gap-2 text-[10px] font-bold uppercase tracking-[0.28em] text-accent/90">
              <span className="h-1.5 w-1.5 rounded-full bg-accent glow-dot" />
              Live detonation lab
            </div>
            <h1 className="mt-0.5 text-[22px] font-extrabold tracking-tight text-white">
              <span className="text-accent">Watch it get checked.</span>
            </h1>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <span className={`inline-flex items-center gap-1.5 rounded-md border border-edge-2 bg-surface-1/70 px-2.5 py-1 text-[11px] font-bold uppercase tracking-wider ${statusTone}`}>
              <span className={`h-1.5 w-1.5 rounded-full ${connected ? "bg-green animate-pulse" : "bg-slate-500"}`} />
              {statusLabel}
            </span>
            {statusInfo && (
              <span className={`rounded-md border bg-surface-1/70 px-2.5 py-1 text-[11px] font-bold uppercase tracking-wider ${statusInfo.enabled ? (currentBackend === 'vbox-win10' ? 'border-violet-500/40 text-violet-300' : 'border-green/40 text-green') : 'border-amber/40 text-amber'}`}>
                <span className={`inline-block h-1.5 w-1.5 rounded-full mr-1.5 ${statusInfo.enabled ? (currentBackend === 'vbox-win10' ? 'bg-violet-400 animate-pulse' : 'bg-green animate-pulse') : 'bg-amber'}`} />
                {currentBackend === 'vbox-win10' ? 'WINDOWS VM' : currentBackend}
                {statusInfo.enabled ? '' : ' unavailable'}
              </span>
            )}
            {summary && (
              <span className="rounded-md border border-green/40 bg-green-muted px-2.5 py-1 text-[11px] font-bold uppercase tracking-wider text-green">
                {String(summary.status)}
              </span>
            )}
          </div>
        </div>

        {/* Run picker + sample identity */}
        <div className="mt-3 flex flex-wrap items-center gap-3 border-t border-edge-1 pt-2.5">
          <label className="text-[10px] font-bold uppercase tracking-wider text-ink-3">Run</label>
          <select
            className="rounded-lg border border-edge-2 bg-surface-1/80 px-2.5 py-1.5 text-xs text-ink-0 focus:border-accent"
            value={runId}
            onChange={(e) => {
              setRunId(e.target.value);
              setConnKey((k) => k + 1);
            }}
          >
            {runs?.runs.map((r) => (
              <option key={r.run.run_id} value={r.run.run_id}>
                {r.sample?.filename || r.run.run_id} · {r.run.status}
              </option>
            ))}
          </select>
          <span className="hash-mono rounded-md border border-edge-2 bg-surface-1/60 px-2 py-1 text-[10.5px] text-ink-0" title={metaSample?.sha256}>
            {metaSample ? metaSample.filename : metaRun ? metaRun.run_id : pickerName(runId)}
          </span>
          {metaSample && (
            <span className="rounded-md border border-edge-2 bg-surface-1/60 px-2 py-1 text-[10px] font-bold uppercase tracking-wider text-ink-2">
              {metaSample.verdict} · risk {metaSample.risk_score ?? "—"}
            </span>
          )}
        </div>
      </section>

      {/* Selective history retention */}
      <section className="rounded-xl border border-edge-1 bg-surface-1/60">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-edge-1 px-4 py-2.5">
          <span className="text-[11px] font-bold uppercase tracking-wider text-ink-2">
            Detonation history
          </span>
          <span className="text-[10.5px] text-ink-3">
            {runs?.runs.length ?? 0} loaded · {finishedRuns.length} finished · {activeRunCount} active
          </span>
          <div className="ml-auto flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => (allFinishedSelected ? deselectFinishedRuns() : selectFinishedRuns())}
              disabled={finishedRuns.length === 0 || deleting}
              className="rounded-md border border-edge-2 px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider text-ink-2 transition hover:border-accent/50 hover:text-accent disabled:cursor-not-allowed disabled:opacity-40"
            >
              {allFinishedSelected ? "Deselect finished" : "Select finished"}
            </button>
            <button
              type="button"
              onClick={clearRunSelection}
              disabled={selectedRuns.size === 0 || deleting}
              className="rounded-md border border-edge-2 px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider text-ink-2 transition hover:text-ink-0 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Clear
            </button>
            <button
              type="button"
              onClick={() => requestDelete([...selectedRuns])}
              disabled={selectedRuns.size === 0 || deleting}
              className="rounded-md border border-red-500/40 bg-red-500/10 px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider text-red transition hover:bg-red-500/20 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Delete selected{selectedRuns.size > 0 ? ` (${selectedRuns.size})` : ""}
            </button>
            <button
              type="button"
              onClick={() => setHistoryOpen((open) => !open)}
              className="rounded-md border border-edge-2 px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider text-ink-2 transition hover:text-ink-0"
            >
              {historyOpen ? "Hide" : "Show"}
            </button>
          </div>
        </div>

        <p className="px-4 pt-2 text-[10.5px] leading-relaxed text-ink-3">
          Nothing is removed automatically. Tick only the runs you want to delete — every
          unselected run, with its events, screenshots, video and artifacts, is kept. Active
          runs cannot be removed until their detonation finishes.
        </p>

        {historyOpen && (
          <div className="mt-2 max-h-[22rem] overflow-y-auto border-t border-edge-1">
            {(runs?.runs.length ?? 0) === 0 ? (
              <div className="px-4 py-6 text-center text-xs text-ink-3">
                No detonations recorded yet. Start one above and it will appear here.
              </div>
            ) : (
              runs?.runs.map(({ run, sample }) => {
                const active = ACTIVE_RUN_STATUSES.has(run.status);
                const selected = selectedRuns.has(run.run_id);
                const viewing = run.run_id === runId;
                const eventCount =
                  run.process_count + run.file_event_count + run.network_event_count;
                return (
                  <div
                    key={run.run_id}
                    className={`flex items-center gap-3 border-b border-edge-1/70 px-4 py-2 ${
                      viewing ? "bg-accent/5" : ""
                    } ${active ? "opacity-70" : ""}`}
                  >
                    <input
                      type="checkbox"
                      checked={selected}
                      disabled={active || deleting}
                      onChange={() => toggleRunSelection(run.run_id)}
                      aria-label={`Select ${sample?.filename ?? run.run_id} for deletion`}
                      title={
                        active
                          ? "This run is still active and cannot be deleted"
                          : "Select this run for deletion"
                      }
                      className="h-3.5 w-3.5 shrink-0 accent-red-500"
                    />
                    <button
                      type="button"
                      onClick={() => {
                        setRunId(run.run_id);
                        setConnKey((k) => k + 1);
                      }}
                      className="min-w-0 flex-1 text-left"
                      title="Open this run in the console"
                    >
                      <span className="block truncate text-xs font-semibold text-ink-0">
                        {sample?.filename ?? "Sample record no longer present"}
                      </span>
                      <span className="hash-mono block truncate text-[10px] text-ink-3">
                        {run.run_id} · {run.backend || "no backend"} · {eventCount} event
                        {eventCount === 1 ? "" : "s"} ·{" "}
                        {run.created_at ? fmtWhen(run.created_at) : fmtWhen(run.started_at)}
                      </span>
                    </button>
                    {viewing && (
                      <span className="shrink-0 rounded border border-accent/40 px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider text-accent">
                        viewing
                      </span>
                    )}
                    {run.has_evidence && (
                      <span
                        className="hidden shrink-0 rounded border border-violet-500/30 px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider text-violet-300 sm:inline"
                        title="Screenshots, recording or artifacts are stored for this run"
                      >
                        evidence
                      </span>
                    )}
                    <span
                      className={`shrink-0 rounded border px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider ${
                        RUN_STATUS_TONE[run.status] ?? RUN_STATUS_TONE.QUEUED
                      }`}
                      title={active ? "Wait for this run to finish before deleting it" : undefined}
                    >
                      {run.status}
                    </span>
                    <button
                      type="button"
                      onClick={() => requestDelete([run.run_id])}
                      disabled={active || deleting}
                      title={
                        active
                          ? "Active runs cannot be deleted"
                          : `Delete only ${run.run_id} and everything it stored`
                      }
                      aria-label={`Delete ${run.run_id}`}
                      className="shrink-0 rounded-md border border-edge-2 px-2 py-1 text-[11px] text-ink-3 transition hover:border-red-500/40 hover:text-red disabled:cursor-not-allowed disabled:opacity-30"
                    >
                      🗑
                    </button>
                  </div>
                );
              })
            )}
          </div>
        )}

        {(historyMsg || historyErr) && (
          <div className="space-y-1 border-t border-edge-1 px-4 py-2.5">
            {historyMsg && <p className="text-[11px] text-green">{historyMsg}</p>}
            {historyErr && <p className="text-[11px] leading-relaxed text-amber">{historyErr}</p>}
          </div>
        )}
      </section>

      {/* Phase pipeline */}
      <section className="flex flex-wrap items-center gap-2 rounded-xl border border-edge-1 bg-surface-1/60 px-4 py-3">
        <span className="h-1.5 w-1.5 rounded-full bg-accent" style={{ animation: "blinkCursor 1s step-end infinite" }} />
        {PHASES.map((p, i) => {
          const active = i === phaseIdx;
          const donePhase = phaseIdx >= 0 && i < phaseIdx;
          return (
            <span key={p.key} className="flex items-center gap-2">
              <span className={`rounded-md border px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider ${active ? "border-accent/50 bg-accent/10 text-accent" : donePhase ? "border-emerald-500/30 bg-green-muted text-green" : "border-edge-2 bg-surface-1/60 text-ink-3"}`}>
                {active ? `● ${p.label}` : donePhase ? `✓ ${p.label}` : `○ ${p.label}`}
              </span>
              {i < PHASES.length - 1 && <span className={`h-px w-5 ${donePhase ? "bg-accent/50" : "bg-soc-700"}`} />}
            </span>
          );
        })}
        <span className="ml-auto text-[10px] uppercase tracking-wider text-ink-3">
          {state === "streaming" ? `stream attached${heartbeat ? ` · ${heartbeat}` : ""}` : ""}
        </span>
      </section>

      {/* Controls */}
      <section className="flex flex-wrap items-center gap-2">
        <button className={btnGhost} onClick={() => setPaused(!paused)}>
          {paused ? "▶ Resume" : "⏸ Pause"}
        </button>
        {[0.5, 1, 2, 4].map((s) => (
          <button key={s} onClick={() => setSpeed(s)} className={`rounded-lg border px-2.5 py-1 text-[11px] font-bold ${speed === s ? "border-accent bg-accent/10 text-accent" : "border-edge-2 text-ink-2"}`}>
            {s}×
          </button>
        ))}
        <button className={btnGhost} onClick={() => setFollow(!follow)}>
          {follow ? "✓ follow" : "◉ free"}
        </button>
        <button className={btnGhost} onClick={() => setConnKey((k) => k + 1)}>
          ↻ Replay
        </button>
      </section>

      {/* Live VM screen + the recorded analysis video */}
      {(liveFrame || metaRun?.video || state === "streaming") && (
        <section className="rounded-xl border border-edge-1 bg-surface-1/60">
          <div className="flex flex-wrap items-center gap-2 border-b border-edge-1 px-4 py-2 text-[11px] font-bold uppercase tracking-wider text-ink-2">
            <span className={`h-1.5 w-1.5 rounded-full ${state === "streaming" ? "bg-red-500 animate-pulse" : "bg-soc-600"}`} />
            <span>VM Screen</span>
            <span className="text-ink-3">
              {state === "streaming"
                ? "· live framebuffer, refreshed every few seconds"
                : metaRun?.video
                  ? "· recorded during detonation"
                  : "· waiting for capture"}
            </span>
            <span className="ml-auto flex items-center gap-3">
              {metaRun?.video && (
                <a
                  href={api.sandboxVideoUrl(metaRun.run_id)}
                  download
                  className="text-[10px] font-bold text-accent hover:underline"
                >
                  ↓ Download video
                </a>
              )}
              {metaRun && (
                <a
                  href={api.sandboxEvidenceUrl(metaRun.run_id)}
                  className="text-[10px] font-bold text-accent hover:underline"
                  title="Screenshots, video, events, artifacts and manifest in one ZIP"
                >
                  ↓ Evidence bundle
                </a>
              )}
            </span>
          </div>
          <div className="p-4">
            {state === "streaming" && liveFrame && metaRun ? (
              <img
                src={api.sandboxScreenshotUrl(metaRun.run_id, liveFrame)}
                alt="Live VM screen"
                className="w-full rounded-lg border border-edge-2 bg-black"
              />
            ) : metaRun?.video ? (
              <video
                src={api.sandboxVideoUrl(metaRun.run_id)}
                controls
                preload="metadata"
                className="w-full rounded-lg border border-edge-2 bg-black"
              />
            ) : (
              <div className="rounded-lg border border-dashed border-edge-2 px-4 py-8 text-center text-xs text-ink-3">
                The VM framebuffer is captured while the sample runs. Start a detonation
                (“Detonate now” below) to watch it live.
              </div>
            )}
          </div>
        </section>
      )}

      {/* Detonate-now + backend matrix */}
      <section className="rounded-xl border border-edge-1 bg-surface-1/60 px-4 py-3">
        <div className="flex flex-wrap items-center gap-3">
          <label className="text-[10px] font-bold uppercase tracking-wider text-ink-3">Detonate now</label>
          <select
            className="min-w-52 flex-1 rounded-lg border border-edge-2 bg-surface-1/80 px-2.5 py-1.5 text-xs text-ink-0 focus:border-accent"
            value={pickSample}
            onChange={(e) => setPickSample(e.target.value)}
          >
            {samples.length === 0 && <option value="">No samples uploaded yet…</option>}
            {samples.map((s) => (
              <option key={s.sample_id} value={s.sample_id}>
                {s.filename} · {s.sample_id} · {s.verdict}
              </option>
            ))}
          </select>
          <button
            className={btnPrimary}
            disabled={!pickSample || detonating}
            onClick={async () => {
              setDetonating(true);
              setDetonateMsg("");
              setArtifacts(null);
              try {
                const res = await api.detonateSample(pickSample);
                api.sandboxRuns(RUN_HISTORY_LIMIT).then(setRuns).catch(() => undefined);
                setRunId(res.run.run_id);
                setConnKey((k) => k + 1);
                setArtifacts(res.artifacts);
                const backend = res.run.backend ?? "selected backend";
                setDetonateMsg(
                  res.artifacts && res.artifacts.length > 0
                    ? `Unpacked ${res.artifacts.length} artifact(s) — ${res.artifacts.filter((a) => a.verdict === "MALICIOUS" || a.verdict === "SUSPICIOUS").length} flagged. Watching live on ${backend}…`
                    : `Detonation started on ${backend} — watch live telemetry below.`,
                );
              } catch (err) {
                setDetonateMsg(err instanceof Error ? err.message : "Detonation failed.");
              } finally {
                setDetonating(false);
              }
            }}
          >
            {detonating ? "Detonating…" : "▶ Detonate now"}
          </button>
          {detonateMsg && <span className="text-xs text-ink-2">{detonateMsg}</span>}
        </div>

        {/* Host posture — a guest the host cannot back fails after the full boot
            timeout with an SSH error that never mentions RAM. Say so up front. */}
        {hostMemory?.sufficient === false && (
          <div className="mt-3 flex flex-wrap items-start gap-x-3 gap-y-1.5 rounded-lg border border-red-500/30 bg-red-muted px-3.5 py-2.5 text-[11px] leading-relaxed text-red-200/90">
            <span className="font-bold uppercase tracking-wider text-red">
              Not enough host RAM to boot the VM
            </span>
            <span className="min-w-0 flex-1">
              <span className="text-red-100">
                {fmtMb(hostMemory.free_mb)} free of {fmtMb(hostMemory.total_mb)}
              </span>
              {" — "}the guest is configured for {fmtMb(hostMemory.guest_mb)} and the driver wants{" "}
              {fmtMb(hostMemory.required_free_mb)} free before it will start. A detonation would burn its whole boot
              timeout and then fail with an SSH error that never mentions RAM. Close memory-hungry apps (browsers,
              Nessus), or move the sandbox to a host with more RAM, then recheck.
            </span>
            <button
              type="button"
              onClick={refreshStatus}
              className="shrink-0 rounded-md border border-red-400/40 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-red-200 hover:bg-red-500/15"
            >
              Recheck
            </button>
          </div>
        )}
        {hostMemory?.tight === true && (
          <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-lg border border-amber-500/25 bg-amber-500/5 px-3.5 py-2.5 text-[11px] leading-relaxed text-amber-200/90">
            <span className="font-bold uppercase tracking-wider text-amber">Host RAM is tight</span>
            <span className="min-w-0 flex-1">
              {fmtMb(hostMemory.free_mb)} free for a {fmtMb(hostMemory.guest_mb)} guest. It will start, but VirtualBox is
              overcommitting — the guest may thrash and the boot may run long.
            </span>
            <button
              type="button"
              onClick={refreshStatus}
              className="shrink-0 rounded-md border border-amber-400/40 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-amber-200 hover:bg-amber-500/15"
            >
              Recheck
            </button>
          </div>
        )}

        {/* Backend matrix */}
        <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-edge-1 pt-2.5">
          <span className="text-[10px] font-bold uppercase tracking-wider text-ink-3">Backends</span>
          {statusInfo?.backends.map((b) => (
            <span
              key={b.backend}
              title={b.reason}
              className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-[11px] font-bold uppercase tracking-wider ${
                b.available
                  ? "border-green/40 bg-green-muted text-green"
                  : "border-edge-2 bg-surface-1/70 text-ink-3"
              }`}
            >
              <span className={`h-1.5 w-1.5 rounded-full ${b.available ? "bg-green" : "bg-slate-500"}`} />
              {b.backend}
            </span>
          ))}
          {statusInfo && (
            <span className="text-[10.5px] text-ink-3">selected: {statusInfo.selected ?? "none"}</span>
          )}
        </div>
        {statusInfo?.backends.find((b) => b.backend === "vbox-win10" && b.available) && (
          <div className="mt-2.5 rounded-lg border border-violet-500/25 bg-violet-500/5 px-3.5 py-2.5 text-[11px] leading-relaxed text-violet-200/90">
            <span className="font-bold uppercase tracking-wider text-violet-300">Windows VM sandbox</span> —
            <span className="text-violet-100"> armed and operational.</span> Detonations run in disposable Windows 11 VMs
            (snapshot → boot → deploy agent → execute → collect ETW telemetry → registry diff → revert).
            Registry persistence, process creation, file writes, and network connections are captured in-guest via
            PowerShell telemetry agent over SSH.
          </div>
        )}
        {statusInfo?.backends.find((b) => b.backend === "vbox-win10" && !b.available && statusInfo?.selected !== 'vbox-win10') && (
          <div className="mt-2.5 rounded-lg border border-amber-500/25 bg-amber-500/5 px-3.5 py-2.5 text-[11px] leading-relaxed text-amber-200/90">
            <span className="font-bold uppercase tracking-wider text-amber">Windows 10 VM sandbox</span> — armed but needs
            provisioning on this host: install VirtualBox (<code className="hash-mono">VBoxManage</code>), set{" "}
            <code className="hash-mono">SANDBOX_VM_BASE_IMAGE</code> to a clean Windows 10 disk image, add an SSH agent + guest
            user in <code className="hash-mono">.env</code>. The moment those exist, detonations automatically upgrade to
            disposable Windows VMs (snapshot → boot → agent → execute → revert) with registry diffing.
          </div>
        )}
      </section>

      {/* Main grid */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1fr)_360px]">
        {/* Terminal feed */}
        <div className="overflow-hidden rounded-xl border border-edge-1 bg-surface-1/60">
          <div className="flex items-center gap-2 border-b border-edge-1 px-4 py-2 text-[11px] font-bold uppercase tracking-wider text-ink-2">
            <span>Detonation trace</span>
            <span className="text-ink-3">· {events.length} event{events.length === 1 ? "" : "s"}</span>
          </div>
          <div ref={logRef} className="hash-mono h-[24rem] overflow-y-auto bg-surface-0/90 px-4 py-3 text-[11.5px] leading-[1.55]">
            {lines.length === 0 ? (
              <div className="text-ink-3">
                <span className="text-accent">$ smahg-sandbox --detonate</span>
                {connected ? <span className="anim-cursor text-ink-3"> █</span> : <span> · awaiting telemetry…</span>}
              </div>
            ) : (
              lines.map(({ ev }) => (
                <div key={ev.id} className="flex gap-2">
                  <span className="shrink-0 text-ink-3">[{fmtTs(ev.timestamp)}]</span>
                  <span className={`shrink-0 font-bold ${TYPE_TONE[ev.event_type] ?? "text-ink-2"}`}>{ev.event_type}</span>
                  <span className="shrink-0 text-ink-0">{ev.process}</span>
                  {typeof ev.pid === "number" ? <span className="shrink-0 text-ink-3">pid={ev.pid}</span> : null}
                  {ev.target ? <span className="min-w-0 flex-1 truncate text-ink-2" title={ev.target}>{ev.target}</span> : null}
                </div>
              ))
            )}
            {state === "done" && events.length > 0 && (
              <div className="mt-1 text-green">✓ detonation complete — {events.length} events captured & normalized.</div>
            )}
            {state === "done" && events.length === 0 && (
              <div className="mt-1 text-amber">⚠ detonation finished — no behavioral events captured. The sample may not have executed, or the agent did not report telemetry.</div>
            )}
            {state === "done" && metaRun?.error && (
              <div className="mt-1 text-red">✕ detonation error: {metaRun.error}</div>
            )}
          </div>
        </div>

        {/* Telemetry side rail */}
        <div className="space-y-4">
          <div className="rounded-xl border border-edge-1 bg-surface-1/60">
            <div className="border-b border-edge-1 px-4 py-2 text-[11px] font-bold uppercase tracking-wider text-ink-2">Live telemetry</div>
            <div className="p-4 space-y-3">
              <StatRow label="Process spawns" value={counts.proc} tone="text-blue" />
              <StatRow label="File events" value={counts.file} tone="text-amber" />
              <StatRow label="Network events" value={counts.net} tone="text-violet-300" />
              <StatRow label="Registry writes" value={counts.reg} tone="text-amber" />
              <StatRow label="Unique processes" value={counts.uniqueProcs} tone="text-ink-0" />
              <div>
                <div className="flex items-baseline justify-between text-xs">
                  <span className="text-ink-3">Telemetry intensity</span>
                  <span className="hash-mono text-[13px] text-ink-0">{counts.intensity}<span className="text-ink-3 text-[10px]">/100</span></span>
                </div>
                <div className="relative h-2 mt-1.5 rounded-full bg-surface-3/80 overflow-hidden">
                  <div className="absolute inset-0 flex">
                    <span className="flex-1 bg-amber-muted" />
                    <span className="flex-1 bg-amber-muted" />
                    <span className="flex-1 bg-red-muted" />
                  </div>
                  <div className="relative h-full rounded-r bg-gradient-to-r from-accent via-orange-500 to-red-500 transition-all" style={{ width: `${counts.intensity}%` }} />
                </div>
              </div>
              {metaSample?.risk_score != null && <StatRow label="Verdict risk (platform)" value={metaSample.risk_score} tone="text-ink-0" />}
            </div>
          </div>

          {events.length > 0 && (
            <>
              <div className="rounded-xl border border-edge-1 bg-surface-1/60">
                <div className="border-b border-edge-1 px-4 py-2 text-[11px] font-bold uppercase tracking-wider text-ink-2">Process tree</div>
                <div className="max-h-56 p-3 overflow-y-auto">
                  {buildProcessTree(events).length === 0 ? (
                    <div className="text-xs text-ink-3">No parent/child links in this trace.</div>
                  ) : (
                    <ul className="space-y-1">
                      {buildProcessTree(events).slice(0, 40).map((n) => <TreeNodeLi key={n.ev.id} node={n} depth={0} />)}
                    </ul>
                  )}
                </div>
              </div>
              <div className="rounded-xl border border-edge-1 bg-surface-1/60">
                <div className="border-b border-edge-1 px-4 py-2 text-[11px] font-bold uppercase tracking-wider text-ink-2">Event mix</div>
                <div className="flex flex-wrap gap-1.5 p-3">
                  {mix.map(([t, n]) => (
                    <span key={t} className={`rounded-md border border-edge-2 bg-surface-3/50 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${TYPE_TONE[t] ?? "text-ink-2"}`}>
                      {t} ×{n}
                    </span>
                  ))}
                </div>
              </div>
            </>
          )}
        </div>
      </div>

      {artifacts && artifacts.length > 0 && (
        <section className="rounded-xl border border-edge-1 bg-surface-1/60">
          <div className="flex items-center gap-2 border-b border-edge-1 px-4 py-2 text-[11px] font-bold uppercase tracking-wider text-ink-2">
            <span>Unpacked artifacts</span>
            <span className="text-ink-3">· extracted inside the sandbox · {artifacts.length} file{artifacts.length === 1 ? "" : "s"}</span>
          </div>
          <div className="grid grid-cols-1 gap-3 p-4 md:grid-cols-2">
            {artifacts.map((a) => (
              <div key={a.name} className="rounded-lg border border-edge-2/80 bg-surface-1/70 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="hash-mono truncate text-[12.5px] font-semibold text-ink-0" title={a.name}>
                    {a.name}
                  </span>
                  <span className={`rounded border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${VERDICT_TONE[a.verdict] ?? VERDICT_TONE.UNKNOWN}`}>
                    {a.verdict}
                    {a.score !== null && a.score !== undefined ? ` · ${a.score}` : ""}
                  </span>
                </div>
                <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-1 text-[10.5px] text-ink-3">
                  <span className="truncate" title={a.file_type}>{a.file_type || "unknown type"}</span>
                  <span>{fmtBytes(a.size)}</span>
                  <span>events {a.event_count}</span>
                  {a.sha256 && <span className="hash-mono text-ink-3">{a.sha256.slice(0, 12)}…</span>}
                </div>
                {a.evidence.length > 0 && (
                  <ul className="mt-2 space-y-0.5">
                    {a.evidence.map((ev, i) => (
                      <li key={i} className="flex gap-1.5 text-[10.5px] text-ink-2">
                        <span className="text-accent">▸</span>
                        <span>{ev}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>
        </section>
      )}

      {metaRun?.screenshots && metaRun.screenshots.length > 0 && (
        <section className="rounded-xl border border-edge-1 bg-surface-1/60">
          <div className="flex flex-wrap items-center gap-2 border-b border-edge-1 px-4 py-2 text-[11px] font-bold uppercase tracking-wider text-ink-2">
            <span>Analysis Screenshots</span>
            <span className="text-ink-3">
              · {metaRun.screenshots.length} captured inside the VM during detonation
            </span>
            <span className="ml-auto flex items-center gap-3">
              <a
                href={api.sandboxEvidenceUrl(metaRun.run_id)}
                className="text-[10px] font-bold text-accent hover:underline"
              >
                ↓ Download all (.zip)
              </a>
            </span>
          </div>
          <div className="grid grid-cols-1 gap-4 p-4 md:grid-cols-2">
            {metaRun.screenshots.slice(0, 24).map((name) => (
              <div key={name} className="rounded-lg border border-edge-2/80 bg-surface-1/70 p-3">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-[11px] font-bold uppercase tracking-wider text-ink-2">
                    {screenshotLabel(name)}
                  </span>
                  <a
                    href={api.sandboxScreenshotUrl(metaRun.run_id, name)}
                    download
                    className="text-[10px] font-bold text-accent hover:underline"
                  >
                    ↓ Download
                  </a>
                </div>
                <img
                  src={api.sandboxScreenshotUrl(metaRun.run_id, name)}
                  alt={`Screenshot ${name}`}
                  className="w-full rounded border border-edge-2 bg-black"
                  loading="lazy"
                />
              </div>
            ))}
          </div>
          {metaRun.screenshots.length > 24 && (
            <p className="px-4 pb-3 text-[10px] text-ink-3">
              Showing the 24 most recent captures — download the evidence bundle for all{" "}
              {metaRun.screenshots.length}.
            </p>
          )}
        </section>
      )}

      {error && (
        <div className="rounded-lg border border-red-500/30 bg-red-muted px-3.5 py-2.5 text-xs text-red">{error}</div>
      )}

      {summary && (
        <section className="rounded-xl border border-emerald-500/25 bg-emerald-500/5 px-5 py-4">
          <div className="text-[10px] font-bold uppercase tracking-[0.24em] text-green">Detonation summary</div>
          <div className="mt-2 grid grid-cols-2 gap-x-6 gap-y-1 sm:grid-cols-4">
            <div>
              <div className="text-[10px] text-ink-3">Status</div>
              <div className="hash-mono text-sm text-ink-0">{String(summary.status)}</div>
            </div>
            <div>
              <div className="text-[10px] text-ink-3">Duration</div>
              <div className="hash-mono text-sm text-ink-0">{typeof summary.duration_ms === "number" ? `${(summary.duration_ms / 1000).toFixed(1)}s` : "—"}</div>
            </div>
            <div>
              <div className="text-[10px] text-ink-3">Exit code</div>
              <div className="hash-mono text-sm text-ink-0">{typeof summary.exit_code === "number" ? summary.exit_code : "—"}</div>
            </div>
            <div>
              <div className="text-[10px] text-ink-3">Backend</div>
              <div className="hash-mono text-sm text-ink-0">{String(summary.backend)}</div>
            </div>
          </div>
          <BaselinePanel run={metaRun} />
        </section>
      )}

      <p className="text-[11px] text-ink-3">
        No synthetic data — every line is a real normalized detonation event from the sandbox backend. Replay relives it in real time; catch a live run from Sample Detail's “Open live console”.{" "}
        <Link to="/sandbox/live" className="text-accent hover:underline">Reload</Link>
      </p>

      {confirmDelete && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="history-delete-title"
          onClick={() => {
            if (!deleting) setConfirmDelete(null);
          }}
        >
          <div
            className="w-full max-w-lg rounded-xl border border-red-500/30 bg-surface-1 p-5 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <h3
              id="history-delete-title"
              className="text-base font-bold text-white"
            >
              Delete detonation history?
            </h3>
            <p className="mt-2 text-xs leading-relaxed text-ink-2">
              You are about to permanently delete{" "}
              <span className="font-bold text-red">
                {confirmDelete.length} run{confirmDelete.length === 1 ? "" : "s"}
              </span>
              . Everything listed below is removed from the platform:
            </p>
            <ul className="mt-2 max-h-40 space-y-1 overflow-y-auto rounded-lg border border-edge-2 bg-surface-0/70 px-3 py-2">
              {confirmDeleteNames.slice(0, 12).map((name, i) => (
                <li key={`${confirmDelete[i]}-${i}`} className="flex gap-2 text-[11px] text-ink-1">
                  <span className="shrink-0 text-red">•</span>
                  <span className="min-w-0 truncate" title={name}>
                    {name}
                  </span>
                  <span className="hash-mono ml-auto shrink-0 text-[9.5px] text-ink-3">
                    {confirmDelete[i]}
                  </span>
                </li>
              ))}
              {confirmDeleteNames.length > 12 && (
                <li className="text-[10.5px] text-ink-3">
                  + {confirmDeleteNames.length - 12} more selected run(s)
                </li>
              )}
            </ul>
            <ul className="mt-2 space-y-1 text-[10.5px] leading-relaxed text-ink-3">
              <li>• Stored behaviour events, screenshots, recording and artifacts</li>
              <li>• The disposable sandbox VM clone, if it is still registered</li>
              <li>• This cannot be undone. Runs you did not select are kept untouched.</li>
            </ul>
            {confirmError && (
              <p className="mt-2 rounded-md border border-red-500/30 bg-red-muted px-2.5 py-1.5 text-[11px] text-red">
                {confirmError}
              </p>
            )}
            <div className="mt-4 flex items-center justify-end gap-2">
              <button
                type="button"
                className={btnGhost}
                disabled={deleting}
                onClick={() => setConfirmDelete(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={deleting}
                onClick={performDelete}
                className="rounded-lg border border-red-500/50 bg-red-500/15 px-3 py-1.5 text-xs font-bold uppercase tracking-wider text-red transition hover:bg-red-500/25 disabled:cursor-wait disabled:opacity-60"
              >
                {deleting
                  ? "Deleting…"
                  : `Delete permanently (${confirmDelete.length})`}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
