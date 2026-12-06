import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { btnGhost, btnPrimary, Card, ErrorText, PageHeader, pageCls, StatCard } from "../components";
import { useToast } from "../components/Toast";

/* ══════════════════════════════════════════════════════════════════════════
   Operations readiness.

   Every other screen answers a question about *a sample*. This one answers the
   question an operator, an auditor or a buyer asks before trusting the platform
   with evidence: is this deployment actually able to do its job right now, and
   what has it done lately?

   The board is built from `/api/v1/operations/readiness`, which probes each
   subsystem live rather than echoing configuration. That distinction is the
   whole point: the old health payload reported the sandbox as available while
   every detonation was failing, because it only proved an image existed on disk.
   ══════════════════════════════════════════════════════════════════════════ */

type CheckStatus = "ok" | "degraded" | "down" | "optional";

interface Check {
  id: string;
  label: string;
  status: CheckStatus;
  detail: string;
  latency_ms: number | null;
  checks?: { id: string; ok: boolean; detail: string }[];
  providers?: Breaker[];
}

interface Breaker {
  name: string;
  state: string;
  consecutive_failures: number;
  last_error: string;
  retry_in_s: number;
  total_calls: number;
  total_failures: number;
  short_circuits: number;
}

interface WindowStat {
  window_hours?: number;
  window_days?: number;
  total?: number;
  completed: number;
  failed: number;
  running?: number;
  success_rate: number | null;
}

interface Readiness {
  status: CheckStatus;
  generated_at: string;
  version: string;
  environment: Record<string, string | boolean>;
  checks: Check[];
  attention: { id: string; status: CheckStatus; detail: string }[];
  outcome: {
    analyses_24h: WindowStat;
    analyses_7d: WindowStat;
    durations: { samples: number; mean_s: number | null; p95_s: number | null };
    detonations_7d: WindowStat;
  };
  resumable: { analysis_id: string; sample_id: string | null; error: string; created_at: string | null }[];
}

const TONE: Record<CheckStatus, { dot: string; text: string; border: string; bg: string; label: string }> = {
  ok: { dot: "bg-green", text: "text-green", border: "border-green/40", bg: "bg-green-muted", label: "Operational" },
  degraded: {
    dot: "bg-amber",
    text: "text-amber",
    border: "border-amber/40",
    bg: "bg-amber-muted",
    label: "Degraded",
  },
  down: { dot: "bg-red", text: "text-red", border: "border-red/40", bg: "bg-red-muted", label: "Down" },
  optional: {
    dot: "bg-ink-3",
    text: "text-ink-2",
    border: "border-edge-2",
    bg: "bg-surface-3/40",
    label: "Optional",
  },
};

function StatusPill({ status }: { status: CheckStatus }) {
  const tone = TONE[status];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${tone.border} ${tone.bg} ${tone.text}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${tone.dot}`} />
      {tone.label}
    </span>
  );
}

function pct(value: number | null | undefined): string {
  return value === null || value === undefined ? "—" : `${value}%`;
}

function secs(value: number | null | undefined): string {
  if (value === null || value === undefined) return "—";
  if (value < 60) return `${value}s`;
  return `${Math.floor(value / 60)}m ${Math.round(value % 60)}s`;
}

export default function Operations() {
  const [data, setData] = useState<Readiness | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [resuming, setResuming] = useState<string | null>(null);
  const [auto, setAuto] = useState(true);
  const toast = useToast();

  const load = useCallback(async () => {
    try {
      setData(await api.get<Readiness>("/operations/readiness"));
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load readiness");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!auto) return;
    const id = window.setInterval(() => void load(), 20_000);
    return () => window.clearInterval(id);
  }, [auto, load]);

  async function runPreflight() {
    setBusy(true);
    try {
      await load();
      toast.success("Preflight complete", "Every subsystem was probed just now.");
    } finally {
      setBusy(false);
    }
  }

  async function resetBreakers() {
    setBusy(true);
    try {
      await api.post("/operations/breakers/reset");
      await load();
      toast.success("Provider circuits reset");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Reset failed");
    } finally {
      setBusy(false);
    }
  }

  async function resume(analysisId: string) {
    setResuming(analysisId);
    try {
      await api.post(`/analyses/${analysisId}/resume`);
      toast.success("Analysis resumed", `${analysisId} re-entered the pipeline.`);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Resume failed");
    } finally {
      setResuming(null);
    }
  }

  const providers = useMemo(
    () => data?.checks.find((c) => c.id === "providers")?.providers ?? [],
    [data],
  );

  if (loading) {
    return (
      <div className={pageCls}>
        <PageHeader kicker="Platform" title="Operations readiness" />
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="h-24 animate-pulse rounded-xl border border-edge-1 bg-surface-1/60" />
          ))}
        </div>
      </div>
    );
  }

  if (!data) {
    return (
      <div className={pageCls}>
        <PageHeader kicker="Platform" title="Operations readiness" />
        <ErrorText message={error || "Readiness unavailable"} />
      </div>
    );
  }

  const overall = TONE[data.status];
  const o = data.outcome;

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="Platform"
        title="Operations readiness"
        desc="Live subsystem probes, recent outcome metrics and provider circuits — the deployment's own account of whether it can be trusted with evidence."
        actions={
          <>
            <button className={btnGhost} onClick={() => setAuto((v) => !v)}>
              {auto ? "Pause auto-refresh" : "Resume auto-refresh"}
            </button>
            <button className={btnGhost} onClick={() => void resetBreakers()} disabled={busy}>
              Reset circuits
            </button>
            <button className={btnPrimary} onClick={() => void runPreflight()} disabled={busy}>
              {busy ? "Probing…" : "Run preflight"}
            </button>
          </>
        }
      />

      {error && <ErrorText message={error} />}

      {/* Overall verdict */}
      <div
        className={`flex flex-wrap items-center justify-between gap-4 rounded-xl border px-5 py-4 ${overall.border} ${overall.bg}`}
      >
        <div className="flex items-center gap-3">
          <span className={`h-2.5 w-2.5 rounded-full ${overall.dot} glow-dot`} />
          <div>
            <div className={`text-sm font-bold uppercase tracking-[0.18em] ${overall.text}`}>
              {data.status === "ok" ? "All systems operational" : overall.label}
            </div>
            <div className="mt-0.5 text-xs text-ink-2">
              {data.attention.length === 0
                ? "Every required subsystem answered its own probe."
                : `${data.attention.length} subsystem(s) need attention: ${data.attention
                    .map((a) => a.id)
                    .join(", ")}`}
            </div>
          </div>
        </div>
        <div className="text-right font-mono text-[11px] text-ink-3">
          <div>
            v{data.version} · {String(data.environment.database)} · {String(data.environment.sandbox_backend)}
          </div>
          <div>probed {new Date(data.generated_at).toLocaleTimeString()}</div>
        </div>
      </div>

      {/* Outcome metrics */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Analyses · 24h"
          value={`${o.analyses_24h.completed}/${o.analyses_24h.total ?? 0}`}
          tone="text-ink-0"
        />
        <StatCard
          label="Success rate · 24h"
          value={pct(o.analyses_24h.success_rate)}
          tone={
            o.analyses_24h.success_rate !== null && o.analyses_24h.success_rate < 70
              ? "text-amber"
              : "text-green"
          }
          accent="bg-gradient-to-r from-green to-emerald-400"
        />
        <StatCard label="Mean time to verdict" value={secs(o.durations.mean_s)} />
        <StatCard
          label="Detonation success · 7d"
          value={pct(o.detonations_7d.success_rate)}
          tone="text-violet-300"
          accent="bg-gradient-to-r from-violet-500 to-fuchsia-500"
        />
      </div>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,380px)]">
        {/* Subsystem checks */}
        <Card title="Subsystem probes" flush>
          <ul className="divide-y divide-edge-1">
            {data.checks.map((check) => {
              const tone = TONE[check.status];
              const sub = check.checks ?? [];
              return (
                <li key={check.id} className="px-5 py-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex min-w-0 items-center gap-3">
                      <span className={`h-2 w-2 shrink-0 rounded-full ${tone.dot}`} />
                      <span className="text-sm font-semibold text-ink-0">{check.label}</span>
                      <StatusPill status={check.status} />
                    </div>
                    <div className="flex items-center gap-3 font-mono text-[11px] text-ink-3">
                      {check.latency_ms !== null && <span>{check.latency_ms} ms</span>}
                    </div>
                  </div>
                  <p className="mt-1.5 pl-5 text-xs leading-relaxed text-ink-2">{check.detail}</p>
                  {sub.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1.5 pl-5">
                      {sub.map((s) => (
                        <span
                          key={s.id}
                          title={s.detail}
                          className={
                            "rounded border px-1.5 py-0.5 font-mono text-[10px] " +
                            (s.ok
                              ? "border-edge-2 bg-surface-3/40 text-ink-2"
                              : "border-red/40 bg-red-muted text-red")
                          }
                        >
                          {s.ok ? "✓" : "✕"} {s.id}
                        </span>
                      ))}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        </Card>

        <div className="space-y-5">
          {/* Provider circuits */}
          <Card title="Provider circuits">
            {providers.length === 0 ? (
              <p className="text-xs text-ink-3">
                No external provider has been called this session. Breakers appear here once the
                platform reaches out to abuse.ch, VirusTotal or a news feed.
              </p>
            ) : (
              <ul className="space-y-2.5">
                {providers.map((b) => (
                  <li
                    key={b.name}
                    className="flex items-center justify-between gap-3 rounded-lg border border-edge-1 bg-surface-2/50 px-3 py-2"
                  >
                    <div className="min-w-0">
                      <div className="truncate font-mono text-xs text-ink-0">{b.name}</div>
                      <div className="mt-0.5 text-[10px] text-ink-3">
                        {b.total_calls} call(s) · {b.total_failures} failure(s)
                        {b.state === "open" && b.retry_in_s > 0 ? ` · retry in ${b.retry_in_s}s` : ""}
                      </div>
                    </div>
                    <span
                      className={
                        "shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-bold uppercase " +
                        (b.state === "closed"
                          ? "border-green/40 bg-green-muted text-green"
                          : b.state === "half_open"
                            ? "border-amber/40 bg-amber-muted text-amber"
                            : "border-red/40 bg-red-muted text-red")
                      }
                    >
                      {b.state.replace("_", " ")}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          {/* Resumable failures */}
          <Card title="Resumable failures">
            {data.resumable.length === 0 ? (
              <p className="text-xs text-ink-3">
                No analysis is sitting in a failed state. Nothing is waiting on a retry.
              </p>
            ) : (
              <ul className="space-y-2.5">
                {data.resumable.map((r) => (
                  <li key={r.analysis_id} className="rounded-lg border border-edge-1 bg-surface-2/50 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <Link
                        to={`/samples/${r.sample_id ?? ""}`}
                        className="font-mono text-xs text-accent hover:underline"
                      >
                        {r.analysis_id}
                      </Link>
                      <button
                        className="rounded-md border border-edge-2 px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-ink-1 transition hover:border-accent/60 hover:text-accent disabled:opacity-50"
                        onClick={() => void resume(r.analysis_id)}
                        disabled={resuming === r.analysis_id}
                      >
                        {resuming === r.analysis_id ? "Resuming…" : "Resume"}
                      </button>
                    </div>
                    <p className="mt-1.5 line-clamp-2 text-[11px] leading-relaxed text-ink-2">
                      {r.error || "no error recorded"}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          <Card title="Deployment">
            <dl className="space-y-1.5 text-[11px]">
              {Object.entries(data.environment).map(([k, v]) => (
                <div key={k} className="flex items-center justify-between gap-3">
                  <dt className="text-ink-3">{k.replace(/_/g, " ")}</dt>
                  <dd className="font-mono text-ink-1">{String(v)}</dd>
                </div>
              ))}
            </dl>
          </Card>
        </div>
      </div>
    </div>
  );
}
