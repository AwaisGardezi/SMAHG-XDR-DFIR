import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { api, sandboxStreamUrl } from "./api";

/* ── Tonal maps ─────────────────────────────────────────────────────────── */
const DOT: Record<string, string> = {
  MALICIOUS: "bg-red-400",
  SUSPICIOUS: "bg-amber",
  BENIGN: "bg-green",
  PENDING: "bg-slate-400",
  CRITICAL: "bg-red-400",
  HIGH: "bg-orange-400",
  MEDIUM: "bg-amber",
  LOW: "bg-sky-400",
  INFO: "bg-slate-400",
  COMPLETED: "bg-green",
  RUNNING: "bg-sky-400 animate-pulse",
  SUBMITTED: "bg-sky-400",
  HASHING: "bg-sky-400 animate-pulse",
  FAILED: "bg-red-400",
  RETRY: "bg-amber",
  SKIPPED: "bg-slate-500",
  PENDING_STAGE: "bg-slate-600",
};

const BADGE: Record<string, string> = {
  MALICIOUS: "bg-red-muted text-red border-red-500/30",
  SUSPICIOUS: "bg-amber-muted text-amber border-amber-500/30",
  BENIGN: "bg-green-muted text-green border-emerald-500/30",
  PENDING: "bg-slate-500/10 text-slate-300 border-slate-500/30",
  CRITICAL: "bg-red-muted text-red border-red-500/30",
  HIGH: "bg-amber-muted text-amber border-orange-500/30",
  MEDIUM: "bg-amber-muted text-amber border-amber-500/30",
  LOW: "bg-blue-muted text-blue border-sky-500/30",
  INFO: "bg-slate-500/10 text-slate-300 border-slate-500/30",
  COMPLETED: "bg-green-muted text-green border-emerald-500/30",
  RUNNING: "bg-blue-muted text-blue border-blue/40",
  SUBMITTED: "bg-blue-muted text-blue border-sky-500/30",
  HASHING: "bg-blue-muted text-blue border-sky-500/30",
  FAILED: "bg-red-muted text-red border-red-500/30",
  RETRY: "bg-amber-muted text-amber border-amber-500/30",
  SKIPPED: "bg-slate-900/80 text-slate-500 border-slate-800",
  PENDING_STAGE: "bg-slate-900/80 text-slate-500 border-slate-800",
};

const RISK_TEXT: Record<string, string> = {
  Critical: "text-red",
  High: "text-amber",
  Medium: "text-amber",
  Low: "text-blue",
  Informational: "text-slate-400",
};

const RISK_BAR: Record<string, string> = {
  Critical: "bg-red-500",
  High: "bg-orange-500",
  Medium: "bg-amber-500",
  Low: "bg-sky-500",
  Informational: "bg-slate-500",
};

const RISK_DOT: Record<string, string> = {
  Critical: "bg-red-400",
  High: "bg-orange-400",
  Medium: "bg-amber",
  Low: "bg-sky-400",
  Informational: "bg-slate-400",
};

function tone(key: string, map: Record<string, string>, fallback: string): string {
  return map[key] ?? fallback;
}

/* ── Layout helpers / class recipes ─────────────────────────────────────── */
export const pageCls = "p-5 sm:p-8 space-y-7 max-w-[1500px]";

export const thCls =
  "px-4 py-2.5 text-left text-[10px] font-bold uppercase tracking-[0.16em] text-ink-2 whitespace-nowrap";
export const tdCls = "px-4 py-3 border-t border-edge-1 align-middle";
export const tableCls = "w-full text-sm border-separate border-spacing-0";
export const rowHover = "transition-colors hover:bg-surface-3/40";

export const btnPrimary =
  "inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-accent to-accent-hover px-4 py-2 text-sm font-semibold text-surface-0 transition hover:brightness-110 disabled:opacity-50";
export const btnGhost =
  "inline-flex items-center gap-2 rounded-lg border border-edge-2 px-4 py-2 text-sm font-medium text-ink-1 transition hover:border-accent/60 hover:text-ink-0 disabled:opacity-50";
export const btnDangerGhost =
  "inline-flex items-center gap-2 rounded-lg border border-red/40 px-4 py-2 text-sm font-medium text-red transition hover:bg-red-muted disabled:opacity-50";

export const inputCls =
  "w-full rounded-lg border border-edge-2 bg-surface-1/70 px-3 py-2 text-sm text-ink-0 placeholder:text-ink-3 transition focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20";
export const selectCls =
  "w-full rounded-lg border border-edge-2 bg-surface-1/70 px-3 py-2 text-sm text-ink-0 focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20";
export const textareaCls =
  "w-full rounded-lg border border-edge-2 bg-surface-1/70 px-3 py-2 text-sm text-ink-0 placeholder:text-ink-3 focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20";
export const labelCls = "block text-xs font-semibold text-ink-2";

/* ── Badges ─────────────────────────────────────────────────────────────── */
function Pill({ value, toneKey }: { value: string; toneKey: string }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[10.5px] font-bold tracking-wider ${tone(toneKey, BADGE, BADGE.INFO)}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${tone(toneKey, DOT, DOT.INFO)}`} />
      {value}
    </span>
  );
}

/* Providers disagree on casing — MalwareBazaar returns `malicious`, our own
   analyzer returns `MALICIOUS`. Normalising here means every caller gets the
   correct tone instead of silently falling back to grey. */
export function VerdictBadge({ value }: { value: string }) {
  const v = (value || "UNKNOWN").toUpperCase();
  return <Pill value={v} toneKey={v} />;
}

export function SeverityBadge({ value }: { value: string }) {
  return <Pill value={value.toUpperCase()} toneKey={value.toUpperCase()} />;
}

export function StatusBadge({ value }: { value: string }) {
  return <Pill value={value} toneKey={value === "PENDING" ? "PENDING_STAGE" : value} />;
}

/* ── Risk meter with tiered reference bands ─────────────────────────────── */
export function RiskMeter({
  score,
  level,
  showTicks = true,
}: {
  score: number | null;
  level: string;
  showTicks?: boolean;
}) {
  const s = score ?? 0;
  return (
    <div className="w-full max-w-xs">
      <div className="flex items-baseline justify-between mb-1.5">
        <span className={`flex items-center gap-1.5 text-xs font-bold ${tone(level, RISK_TEXT, "text-slate-300")}`}>
          <span className={`h-1.5 w-1.5 rounded-full ${tone(level, RISK_DOT, "bg-slate-400")}`} />
          {level}
        </span>
        <span className="hash-mono text-[13px] text-ink-0">
          {s.toFixed(1)}
          <span className="text-ink-3 text-[10px]">/100</span>
        </span>
      </div>
      <div className="relative h-2 rounded-full bg-surface-3/80 overflow-hidden">
        {/* tier bands: info/low/medium/high/critical visual references */}
        <div className="absolute inset-0 flex">
          <span className="flex-1 bg-slate-500/10" />
          <span className="flex-1 bg-blue-muted" />
          <span className="flex-1 bg-amber-muted" />
          <span className="flex-1 bg-amber-muted" />
          <span className="flex-1 bg-red-muted" />
        </div>
        <div
          className={`relative h-full rounded-r transition-all ${tone(level, RISK_BAR, "bg-slate-500")}`}
          style={{ width: `${Math.min(s, 100)}%` }}
        />
      </div>
      {showTicks && (
        <div className="relative mt-1 h-3 select-none" aria-hidden>
          {[30, 50, 70, 85].map((t) => (
            <span
              key={t}
              className="absolute top-0 text-[8px] text-ink-3 hash-mono"
              style={{ left: `${t}%`, transform: "translateX(-50%)" }}
            >
              {t}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

/* ── Panels / page furniture ────────────────────────────────────────────── */
export function Card({
  title,
  right,
  children,
  className = "",
  flush = false,
  pad = true,
}: {
  title?: string;
  right?: ReactNode;
  children: ReactNode;
  className?: string;
  flush?: boolean;
  pad?: boolean;
}) {
  return (
    <section className={`rounded-xl border border-edge-1 bg-surface-1/60 backdrop-blur-sm ${className}`}>
      {(title || right) && (
        <header className="flex items-center justify-between gap-3 border-b border-edge-1 px-5 py-3.5">
          <h3 className="flex items-center gap-2.5 text-[12px] font-bold uppercase tracking-[0.18em] text-ink-1">
            <span className="h-3.5 w-[3px] rounded-full bg-gradient-to-b from-accent to-accent-hover" />
            {title}
          </h3>
          {right && <div className="flex items-center gap-2">{right}</div>}
        </header>
      )}
      {pad ? <div className={`${flush ? "p-0" : "p-5"}`}>{children}</div> : children}
    </section>
  );
}

export function PageHeader({
  kicker,
  title,
  desc,
  actions,
  onBack,
}: {
  kicker?: string;
  title: string;
  desc?: string;
  actions?: ReactNode;
  onBack?: () => void;
}) {
  return (
    <header className="flex flex-wrap items-end justify-between gap-x-6 gap-y-4">
      <div className="min-w-0">
        {kicker && (
          <div className="mb-1.5 flex items-center gap-2 text-[10px] font-bold uppercase tracking-[0.28em] text-accent/90">
            <span className="h-1.5 w-1.5 rounded-full bg-accent glow-dot" />
            {kicker}
          </div>
        )}
        <h1 className="display text-[22px] font-bold tracking-tight text-white">{title}</h1>
        {desc && <p className="mt-1 max-w-2xl text-sm text-ink-2">{desc}</p>}
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-2.5">{actions}</div>}
      {onBack && (
        <button
          onClick={onBack}
          className={btnGhost}
          aria-label="Go back"
          title="Go back"
        >
          <svg
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.7"
            strokeLinecap="round"
            strokeLinejoin="round"
            className="h-4 w-4"
            aria-hidden
          >
            <path d="M15 18l-6-6 6-6" />
          </svg>
          <span className="sr-only">Go back</span>
        </button>
      )}
    </header>
  );
}

export function EmptyState({
  glyph = "◎",
  title,
  hint,
  action,
}: {
  glyph?: string;
  title: string;
  hint?: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-edge-2/80 px-6 py-12 text-center">
      <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-edge-2/70 bg-surface-3/40 text-xl text-accent">
        {glyph}
      </div>
      <div className="mt-4 text-sm font-semibold text-ink-0">{title}</div>
      {hint && <div className="mt-1 max-w-sm text-xs leading-relaxed text-ink-2">{hint}</div>}
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}

export function KV({
  k,
  v,
  mono = false,
  tone,
}: {
  k: string;
  v: ReactNode;
  mono?: boolean;
  tone?: string;
}) {
  return (
    <div className="flex items-start justify-between gap-4 py-1.5">
      <span className="text-xs text-ink-2">{k}</span>
      <span className={`text-right text-[13px] ${mono ? "hash-mono" : ""} ${tone ?? "text-ink-0"}`}>{v}</span>
    </div>
  );
}

export function CopyHash({ value, label }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    navigator.clipboard.writeText(value).catch(() => undefined);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1200);
  };
  return (
    <button
      onClick={copy}
      title="Copy to clipboard"
      className="group flex items-center gap-2 rounded-md border border-edge-1 bg-surface-1/70 px-2.5 py-1.5 text-left transition hover:border-accent/50"
    >
      {label && <span className="text-[10px] font-bold uppercase tracking-wider text-ink-3">{label}</span>}
      <code className="hash-mono max-w-full truncate text-xs text-ink-0">{value}</code>
      <span className={`text-[11px] ${copied ? "text-green" : "text-ink-3 group-hover:text-accent"}`}>
        {copied ? "✓" : "⧉"}
      </span>
    </button>
  );
}

/* ── Stat tile ──────────────────────────────────────────────────────────── */
export function StatCard({
  label,
  value,
  tone = "text-ink-0",
  accent = "bg-accent/70",
}: {
  label: string;
  value: number | string;
  tone?: string;
  accent?: string;
}) {
  return (
    <div className="group relative overflow-hidden rounded-xl border border-edge-1 bg-surface-1/60 p-4 transition hover:border-edge-2">
      <span className={`absolute inset-x-0 top-0 h-0.5 bg-gradient-to-r ${accent}`} />
      <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">{label}</div>
      <div className={`mt-2 text-[26px] font-extrabold leading-none tracking-tight ${tone} tabular-nums`}>
        {value}
      </div>
    </div>
  );
}

/* ── Hash rows & stage pipeline (back-compat) ───────────────────────────── */
export function HashRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center gap-3 py-1 text-xs">
      <span className="w-14 shrink-0 font-bold uppercase tracking-wider text-ink-3">{label}</span>
      <code className="hash-mono min-w-0 flex-1 truncate text-ink-0">{value}</code>
      <CopyHashButton value={value} />
    </div>
  );
}

function CopyHashButton({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      className="text-ink-3 transition hover:text-accent"
      onClick={() => {
        navigator.clipboard.writeText(value).catch(() => undefined);
        setCopied(true);
        window.setTimeout(() => setCopied(false), 1200);
      }}
    >
      {copied ? "✓" : "⧉"}
    </button>
  );
}

const STAGE_DOT: Record<string, string> = {
  COMPLETED: "bg-green",
  RUNNING: "bg-sky-400",
  PENDING: "bg-slate-600",
  SKIPPED: "bg-slate-600",
  FAILED: "bg-red-400",
};

export function StageProgress({
  stages,
}: {
  stages: Array<{ name: string; status: string; detail: Record<string, unknown> | null; error: string }>;
}) {
  return (
    <ol className="space-y-0.5">
      {stages.map((s, i) => {
        const detail = s.detail ? JSON.stringify(s.detail).slice(0, 110) : "";
        const isLast = i === stages.length - 1;
        return (
          <li key={s.name} className="relative flex items-center gap-3 text-xs">
            <div className="flex w-6 shrink-0 flex-col items-center self-stretch">
              <span
                className={`mt-1.5 h-2 w-2 rounded-full ${STAGE_DOT[s.status] ?? "bg-slate-600"} ${
                  s.status === "RUNNING" ? "animate-pulse ring-2 ring-sky-500/30" : ""
                }`}
              />
              {!isLast && <span className="w-px flex-1 bg-surface-3" />}
            </div>
            <span className="hash-mono w-44 shrink-0 text-[11px] text-ink-1">{s.name}</span>
            <span
              className={`rounded px-1.5 py-0.5 text-[9.5px] font-bold uppercase tracking-wider ${
                s.status === "COMPLETED"
                  ? "text-green"
                  : s.status === "RUNNING"
                    ? "text-blue"
                    : s.status === "FAILED"
                      ? "text-red"
                      : s.status === "SKIPPED"
                        ? "text-slate-500"
                        : "text-slate-400"
              }`}
            >
              {s.status}
            </span>
            <span className="min-w-0 flex-1 truncate text-ink-3">{s.error || detail || ""}</span>
          </li>
        );
      })}
    </ol>
  );
}

export function Spinner({ label = "Loading…" }: { label?: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 py-14 text-ink-2" role="status">
      <span
        className="h-6 w-6 animate-spin rounded-full border-2 border-edge-2 border-t-accent"
        aria-hidden
      />
      <span className="text-xs">{label}</span>
    </div>
  );
}

/* ── Skeleton surfaces ────────────────────────────────────────────────────
   A spinner says "wait". A skeleton says "here is the shape of what's
   coming" — the page does not reflow when data lands, and the analyst can
   start reading structure before the first byte resolves.                   */

export function TableSkeleton({
  rows = 8,
  cols = 5,
  label = "Loading records…",
}: {
  rows?: number;
  cols?: number;
  label?: string;
}) {
  return (
    <div className="overflow-hidden" aria-busy="true">
      <span className="sr-only" role="status">
        {label}
      </span>
      <div className="flex gap-4 border-b border-edge-1 px-4 py-3.5">
        {Array.from({ length: cols }).map((_, i) => (
          <div key={i} className="skeleton h-2.5 flex-1" />
        ))}
      </div>
      {Array.from({ length: rows }).map((_, r) => (
        <div key={r} className="flex items-center gap-4 border-b border-edge-0/60 px-4 py-3.5">
          {Array.from({ length: cols }).map((_, c) => (
            <div
              key={c}
              className={`skeleton h-3 ${c === 0 ? "w-24 shrink-0" : "flex-1"}`}
              style={{ opacity: 1 - r * 0.08 }}
            />
          ))}
        </div>
      ))}
    </div>
  );
}

export function ListSkeleton({ rows = 5, label = "Loading…" }: { rows?: number; label?: string }) {
  return (
    <div className="space-y-2.5" aria-busy="true">
      <span className="sr-only" role="status">
        {label}
      </span>
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="rounded-lg border border-edge-1 bg-surface-1/40 p-3.5">
          <div className="flex items-center justify-between gap-4">
            <div className="skeleton h-3 w-40" />
            <div className="skeleton h-3 w-14" />
          </div>
          <div className="skeleton mt-2.5 h-2.5 w-2/3" />
        </div>
      ))}
    </div>
  );
}

/** Skeleton for the panel body of a data-heavy view (grids of cards/values). */
export function PanelSkeleton({ tiles = 6, label = "Loading data…" }: { tiles?: number; label?: string }) {
  return (
    <div className="space-y-5" aria-busy="true">
      <span className="sr-only" role="status">
        {label}
      </span>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {Array.from({ length: tiles }).map((_, i) => (
          <div key={i} className="rounded-xl border border-edge-1 bg-surface-1/60 p-4">
            <div className="skeleton h-2.5 w-20" />
            <div className="skeleton mt-3 h-7 w-12" />
          </div>
        ))}
      </div>
      <div className="rounded-xl border border-edge-1 bg-surface-1/60 p-5">
        <div className="skeleton h-3 w-36" />
        <div className="mt-5 space-y-3">
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="skeleton h-9 w-full" />
          ))}
        </div>
      </div>
    </div>
  );
}

/** Suspense fallback inside the authenticated shell — keeps page rhythm. */
export function RouteFallback() {
  return (
    <div className={pageCls}>
      <div className="space-y-2">
        <div className="skeleton h-3 w-28" />
        <div className="skeleton h-6 w-64" />
      </div>
      <PanelSkeleton tiles={4} label="Opening view…" />
    </div>
  );
}

/** Suspense fallback for public routes, before the shell exists. */
export function SplashFallback() {
  return (
    <div
      className="flex min-h-full items-center justify-center bg-surface-0"
      role="status"
      aria-live="polite"
    >
      <div className="flex flex-col items-center gap-4">
        <span
          className="h-8 w-8 animate-spin rounded-full border-2 border-edge-2 border-t-accent"
          aria-hidden
        />
        <span className="text-xs text-ink-3">Loading SMAHG…</span>
      </div>
    </div>
  );
}

export function ErrorText({ message }: { message: string }) {
  return (
    <div className="flex items-start gap-2 rounded-lg border border-red-500/30 bg-red-muted px-3.5 py-2.5 text-xs text-red">
      <span aria-hidden>⚠</span>
      <span>{message}</span>
    </div>
  );
}

export function LiveSandboxPanel({ run_id, events, backend, duration_ms }: {
  run_id: string;
  events: Array<{ event_type: string; process?: string; pid?: number; parent_pid?: number; command_line?: string; target?: string; severity: string; confidence?: number; timestamp: string }>;
  backend: string | null;
  duration_ms: number | null;
}) {
  const [live, setLive] = useState<Array<Record<string, unknown>>>([]);
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    let open = true;
    let ws: WebSocket | null = null;
    try {
      ws = new WebSocket(sandboxStreamUrl(run_id, { view: "replay" }));
    } catch {
      return () => undefined;
    }
    ws.onopen = () => {
      if (open) setConnected(true);
    };
    ws.onmessage = (event) => {
      if (!open) return;
      let msg: unknown;
      try {
        msg = JSON.parse((event as MessageEvent).data);
      } catch {
        msg = String(event);
      }
      // Bare analyzer broadcasts carry no "type"; typed stream events carry "type": "event".
      if (typeof msg !== "object" || msg === null) return;
      const m = msg as Record<string, unknown>;
      if (m.type === "done" || m.type === "error") {
        if (m.type === "done") setConnected(false);
        return;
      }
      if (m.type === "meta") return;
      if (m.type === "phase" || m.type === "heartbeat") return;
      if (!m.event_type) return;
      // Framebuffer captures belong to the live console, not the behavior list.
      if (m.event_type === "screen_frame") return;
      setLive((prev) => {
        const dup =
          prev.some(
            (e) =>
              e.event_type === m.event_type &&
              e.pid === m.pid &&
              e.target === m.target &&
              e.process === m.process,
          );
        return dup ? prev : [...prev, m];
      });
    };
    ws.onclose = () => {
      if (open) setConnected(false);
    };
    ws.onerror = () => {
      if (open) setConnected(false);
    };
    return () => {
      open = false;
      ws?.close();
    };
  }, [run_id]);

  // Normalize stored + streamed events into one typed list for rendering.
  const merged = [
    ...events,
    ...live.map((e) => ({
      event_type: String(e.event_type ?? "other"),
      process: (e.process as string | undefined) ?? "",
      pid: typeof e.pid === "number" ? e.pid : undefined,
      parent_pid: typeof e.parent_pid === "number" ? e.parent_pid : undefined,
      command_line: (e.command_line as string | undefined) ?? "",
      target: (e.target as string | undefined) ?? "",
      severity: String(e.severity ?? "INFO"),
      confidence: typeof e.confidence === "number" ? e.confidence : undefined,
      timestamp: (e.timestamp as string | undefined) ?? "",
    })),
  ];

  const byType: Record<string, number> = {};
  for (const e of merged) byType[e.event_type] = (byType[e.event_type] ?? 0) + 1;
  const typeTone: Record<string, string> = {
    process_created: "bg-blue-muted text-blue border-sky-500/30",
    process_attempt: "bg-amber-muted text-amber border-amber-500/30",
    file_written: "bg-amber-muted text-amber border-orange-500/30",
    file_opened: "bg-slate-500/10 text-slate-300 border-slate-500/30",
    file_deleted: "bg-red-muted text-red border-red-500/30",
    file_renamed: "bg-amber-muted text-amber border-orange-500/30",
    network_connect: "bg-violet-500/10 text-violet-300 border-violet-500/30",
    network_send: "bg-violet-500/10 text-violet-300 border-violet-500/30",
    network_dns: "bg-purple/12 text-indigo-300 border-indigo-500/30",
    registry_write: "bg-amber-muted text-amber border-amber-500/30",
  };
  const wsDot =
    connected
      ? "bg-green glow-dot"
      : merged.length > 0
        ? "bg-slate-400"
        : "bg-amber";
  const wsLabel =
    connected ? "LIVE" : merged.length > 0 ? "SYNCED" : "OFFLINE";

  const consoleAction = (
    <Link
      to={`/sandbox/live?run=${run_id}`}
      className="rounded-md border border-accent/40 px-2.5 py-1.5 text-[11px] font-bold uppercase tracking-wider text-accent transition hover:bg-accent/10"
    >
      Open live console →
    </Link>
  );

  return (
    <Card title={`Behavior Telemetry — Sandbox · ${run_id}`} flush right={consoleAction} pad={false}>
      <div className="border-b border-edge-1 px-5 py-3.5">
        <div className="flex items-center justify-between">
          <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs">
            <KV k="Backend" v={<span className="hash-mono text-accent">{backend}</span>} />
            <KV
              k="Duration"
              v={<span className="hash-mono">{duration_ms != null ? `${(duration_ms / 1000).toFixed(1)}s` : "—"}</span>}
            />
            <KV k="Processes" v={String(merged.length)} />
            <KV k="Events" v={String(merged.length)} />
          </div>
          <span className="flex items-center gap-1.5 rounded-md border border-edge-2 bg-surface-1/60 px-2 py-1 text-[10px] font-bold uppercase tracking-wider text-ink-1">
            <span className={`h-1.5 w-1.5 rounded-full ${wsDot}`} /> {wsLabel}
          </span>
        </div>
      </div>
      <div className="p-5">
        {merged.length === 0 ? (
          <EmptyState
            glyph="◷"
            title="No detonation yet"
            hint="When a sandbox backend runs the sample, process, file and network events appear here live and drive behavior-based risk and ATT&CK mapping. Open the live console to watch the detonation in real time."
          />
        ) : (
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <div>
              <div className="mb-2 text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">Event mix</div>
              <div className="flex flex-wrap gap-1.5">
                {Object.entries(byType)
                  .sort((a, b) => b[1] - a[1])
                  .map(([t, n]) => (
                    <span
                      key={t}
                      className={`rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${
                        typeTone[t] ?? "bg-surface-3/60 text-ink-2 border-edge-2"
                      }`}
                    >
                      {t} ×{n}
                    </span>
                  ))}
              </div>
            </div>
            <div className="max-h-[22rem] overflow-y-auto">
              <div className="mb-2 text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
                Event log ({merged.length})
              </div>
              <ol className="space-y-1.5">
                {merged.slice(0, 80).map((e, i) => (
                  <li key={i} className="rounded-md border border-edge-1 bg-surface-1/40 px-2.5 py-1.5 text-xs">
                    <div className="flex items-center gap-2">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider ${
                          e.severity === "HIGH"
                            ? "bg-red-muted text-red"
                            : e.severity === "MEDIUM"
                              ? "bg-amber-muted text-amber"
                              : "bg-surface-3 text-ink-3"
                        }`}
                      >
                        {e.event_type}
                      </span>
                      {e.process && <span className="hash-mono font-semibold text-ink-0">{e.process}</span>}
                      {e.target && <span className="hash-mono min-w-0 flex-1 truncate text-ink-2" title={e.target as string}>{e.target}</span>}
                    </div>
                    {e.command_line && e.command_line !== e.process && (
                      <div className="mt-1 hash-mono truncate text-[10px] text-ink-3" title={e.command_line as string}>
                        {e.command_line}
                      </div>
                    )}
                  </li>
                ))}
              </ol>
            </div>
          </div>
        )}
      </div>
    </Card>
  );
}
/* ── Live Desktop Panel ───────────────────────────────────────────────── */
export function LiveDesktopPanel({ run_id }: { run_id: string }) {
  const [frame, setFrame] = useState("");
  const [desktop, setDesktop] = useState<{
    vrde_enabled: boolean;
    vrde_port: number | null;
    vrde_host: string;
    latest_frame: string;
  } | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let open = true;
    async function poll() {
      try {
        const d = await api.sandboxDesktop(run_id);
        if (!open) return;
        setDesktop(d);
        if (d.latest_frame && d.latest_frame !== frame) {
          setFrame(d.latest_frame);
        }
      } catch {
        // ignore
      } finally {
        if (open) setLoading(false);
      }
    }
    poll();
    const id = setInterval(poll, 2000);
    return () => {
      open = false;
      clearInterval(id);
    };
  }, [run_id]);

  const frameUrl = frame ? api.sandboxScreenshotUrl(run_id, frame) : "";
  const rdpUrl = desktop?.vrde_port
    ? `rdp://full%20address=s:${desktop.vrde_host}:${desktop.vrde_port}`
    : "";

  return (
    <Card title="Live Desktop" flush>
      <div className="p-5">
        {loading ? (
          <Spinner label="Loading desktop view…" />
        ) : frameUrl ? (
          <div className="space-y-3">
            <div className="relative overflow-hidden rounded-lg border border-edge-2 bg-black">
              <img
                src={frameUrl}
                alt="Live desktop frame"
                className="w-full"
                style={{ imageRendering: "auto" }}
              />
              <div className="absolute top-2 right-2 flex items-center gap-1.5 rounded bg-black/70 px-2 py-1 text-[10px] font-bold text-green">
                <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-green" />
                LIVE
              </div>
            </div>
            {desktop?.vrde_enabled && desktop.vrde_port && (
              <div className="flex flex-wrap items-center gap-3 rounded-lg border border-edge-2 bg-surface-1/50 px-3 py-2.5 text-xs">
                <span className="text-ink-2">Interactive desktop (RDP):</span>
                <code className="hash-mono text-accent">
                  {desktop.vrde_host}:{desktop.vrde_port}
                </code>
                <a
                  href={rdpUrl}
                  className="ml-auto rounded border border-accent/40 px-2 py-1 text-[10px] font-bold uppercase tracking-wider text-accent transition hover:bg-accent/10"
                  title="Open RDP connection"
                >
                  Connect ↗
                </a>
              </div>
            )}
          </div>
        ) : (
          <EmptyState
            glyph="◷"
            title="No desktop view yet"
            hint="Frames are captured from the VM framebuffer while the sample runs. They appear here once the detonation begins."
          />
        )}
      </div>
    </Card>
  );
}

// -- Pagination ----------------------------------------------------------------
export function Pagination({
  page,
  totalPages,
  total,
  pageSize,
  onPage,
  onPageSize,
}: {
  page: number;
  totalPages: number;
  total: number;
  pageSize: number;
  onPage: (p: number) => void;
  onPageSize?: (s: number) => void;
}) {
  const from = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const to = Math.min(page * pageSize, total);
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-edge-1 px-4 py-3">
      <span className="text-[11px] text-ink-3">
        Showing <span className="font-semibold text-ink-1">{from}–{to}</span> of{" "}
        <span className="font-semibold text-ink-1">{total.toLocaleString()}</span>
      </span>
      <div className="flex items-center gap-2">
        {onPageSize && (
          <select
            className="rounded-md border border-edge-2 bg-surface-1 px-2 py-1 text-[11px] text-ink-1"
            value={pageSize}
            onChange={(e) => onPageSize(Number(e.target.value))}
          >
            {[25, 50, 100, 200, 500].map((s) => (
              <option key={s} value={s}>
                {s} / page
              </option>
            ))}
          </select>
        )}
        <button
          className="rounded-md border border-edge-2 bg-surface-3/60 px-2.5 py-1 text-[11px] font-semibold text-ink-1 disabled:opacity-40"
          onClick={() => onPage(1)}
          disabled={page <= 1}
        >
         ‹ First
        </button>
        <button
          className="rounded-md border border-edge-2 bg-surface-3/60 px-2.5 py-1 text-[11px] font-semibold text-ink-1 disabled:opacity-40"
          onClick={() => onPage(page - 1)}
          disabled={page <= 1}
        >
         ‹ Prev
        </button>
        <span className="text-[11px] text-ink-3">
          Page <span className="font-semibold text-ink-0">{page}</span> / {totalPages}
        </span>
        <button
          className="rounded-md border border-edge-2 bg-surface-3/60 px-2.5 py-1 text-[11px] font-semibold text-ink-1 disabled:opacity-40"
          onClick={() => onPage(page + 1)}
          disabled={page >= totalPages}
        >
          Next ›
        </button>
        <button
          className="rounded-md border border-edge-2 bg-surface-3/60 px-2.5 py-1 text-[11px] font-semibold text-ink-1 disabled:opacity-40"
          onClick={() => onPage(totalPages)}
          disabled={page >= totalPages}
        >
          Last ›
        </button>
      </div>
    </div>
  );
}

/* ══════════════════════════════════════════════════════════════════════════
   Table kit — sorting, search and filters.

   A list of 200 samples with no way to sort or narrow it is a wall, not a
   tool. These pieces are deliberately unstyled by default so a view can
   adopt them without being restructured.
   ══════════════════════════════════════════════════════════════════════════ */

export type SortDir = "asc" | "desc";
export type Sort = { key: string; dir: SortDir } | null;

/** Column key → how to read a comparable value out of a row. */
export type Accessors<T> = Record<string, (row: T) => string | number | null | undefined>;

/**
 * Apply a sort descriptor to rows. Null / undefined values always sink to the
 * bottom regardless of direction — an unknown risk score is never "lowest".
 */
export function sortRows<T>(rows: T[], sort: Sort, accessors: Accessors<T>): T[] {
  if (!sort) return rows;
  const read = accessors[sort.key];
  if (!read) return rows;
  const dir = sort.dir === "asc" ? 1 : -1;
  return [...rows].sort((a, b) => {
    const av = read(a);
    const bv = read(b);
    if (av === null || av === undefined) return 1;
    if (bv === null || bv === undefined) return -1;
    if (typeof av === "number" && typeof bv === "number") return (av - bv) * dir;
    return String(av).localeCompare(String(bv), undefined, { numeric: true }) * dir;
  });
}

/** Sort state for one table. First click sorts ascending, second reverses. */
export function useSort(initial: Sort = null) {
  const [sort, setSort] = useState<Sort>(initial);
  const toggle = (key: string) =>
    setSort((s) =>
      s?.key === key ? { key, dir: s.dir === "asc" ? "desc" : "asc" } : { key, dir: "asc" },
    );
  return { sort, toggle };
}

const SORT_GLYPH: Record<string, string> = {
  asc: "M8 12V4M5 7l3-3 3 3",
  desc: "M8 4v8M5 9l3 3 3-3",
  none: "M5 6l3-3 3 3M5 10l3 3 3-3",
};

/** Clickable column header with an explicit `aria-sort` state. */
export function SortableTh({
  label,
  sortKey,
  sort,
  onSort,
  className = "",
  align = "left",
}: {
  label: string;
  sortKey: string;
  sort: Sort;
  onSort: (key: string) => void;
  className?: string;
  align?: "left" | "right";
}) {
  const active = sort?.key === sortKey;
  const dir = active ? sort!.dir : "none";
  return (
    <th
      scope="col"
      aria-sort={active ? (dir === "asc" ? "ascending" : "descending") : "none"}
      className={`${thCls} ${className}`}
    >
      <button
        type="button"
        onClick={() => onSort(sortKey)}
        title={`Sort by ${label}`}
        className={`group inline-flex items-center gap-1.5 rounded transition-colors hover:text-ink-0 ${
          active ? "text-accent" : ""
        } ${align === "right" ? "flex-row-reverse" : ""}`}
      >
        {label}
        <svg
          viewBox="0 0 16 16"
          className={`h-3 w-3 shrink-0 transition-opacity ${
            active ? "opacity-100" : "opacity-30 group-hover:opacity-70"
          }`}
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden
        >
          <path d={SORT_GLYPH[dir]} />
        </svg>
      </button>
    </th>
  );
}

/** Search field sized for a table toolbar. */
export function SearchInput({
  value,
  onChange,
  placeholder = "Search…",
  label = "Search",
  className = "",
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  label?: string;
  className?: string;
}) {
  return (
    <div className={`relative ${className}`}>
      <svg
        viewBox="0 0 24 24"
        className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-3"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        aria-hidden
      >
        <path d="M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16ZM21 21l-4.35-4.35" />
      </svg>
      <input
        type="search"
        value={value}
        aria-label={label}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        className="w-full rounded-lg border border-edge-2 bg-surface-1/70 py-1.5 pl-9 pr-8 text-[12.5px] text-ink-0 placeholder:text-ink-3 transition focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20"
      />
      {value && (
        <button
          type="button"
          onClick={() => onChange("")}
          aria-label="Clear search"
          className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-ink-3 transition-colors hover:text-ink-0"
        >
          <svg viewBox="0 0 16 16" className="h-3 w-3" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
            <path d="M4 4l8 8M12 4l-8 8" />
          </svg>
        </button>
      )}
    </div>
  );
}

/**
 * Single-select filter chips. `value === "ALL"` clears the filter, so callers
 * can expose an explicit "everything" option without a separate mechanism.
 */
export function FilterChips({
  options,
  value,
  onChange,
  counts,
  label,
}: {
  options: readonly string[];
  value: string;
  onChange: (v: string) => void;
  counts?: Record<string, number>;
  label: string;
}) {
  return (
    <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label={label}>
      {options.map((o) => {
        const active = value === o;
        return (
          <button
            key={o}
            type="button"
            aria-pressed={active}
            onClick={() => onChange(o)}
            className={`rounded-md border px-2.5 py-1 text-[10.5px] font-bold uppercase tracking-wider transition-colors ${
              active
                ? "border-accent/40 bg-accent-muted text-accent"
                : "border-edge-2 text-ink-2 hover:border-edge-3 hover:text-ink-0"
            }`}
          >
            {o === "ALL" ? "All" : o.charAt(0) + o.slice(1).toLowerCase().replace(/_/g, " ")}
            {counts?.[o] !== undefined && (
              <span className={`ml-1.5 tabular-nums ${active ? "opacity-80" : "opacity-50"}`}>
                {counts[o]}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

/** Toolbar strip that sits above a table, inside its card. */
export function TableToolbar({ children }: { children: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center gap-3 border-b border-edge-1 px-4 py-3">
      {children}
    </div>
  );
}

/** "Showing X of Y" — only rendered when a filter is actually hiding rows. */
export function ResultCount({ shown, total }: { shown: number; total: number }) {
  if (shown === total) return null;
  return (
    <span className="ml-auto shrink-0 text-[11px] text-ink-3" aria-live="polite">
      Showing <span className="font-semibold text-ink-1">{shown}</span> of {total}
    </span>
  );
}
