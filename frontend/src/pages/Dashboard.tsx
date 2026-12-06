import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api";
import {
  btnGhost,
  btnPrimary,
  Card,
  EmptyState,
  PageHeader,
  pageCls,
  SeverityBadge,
  StatCard,
  StatusBadge,
  tdCls,
  thCls,
  VerdictBadge,
} from "../components";
import type { DashboardData } from "../types";

const RISK_LEVELS: Array<{ level: string; bar: string }> = [
  { level: "Critical", bar: "bg-red" },
  { level: "High", bar: "bg-amber" },
  { level: "Medium", bar: "bg-amber-500/80" },
  { level: "Low", bar: "bg-blue" },
  { level: "Informational", bar: "bg-slate-500/80" },
];

const SEV_STAT: Record<string, { tone: string; accent: string }> = {
  CRITICAL: { tone: "text-red", accent: "via-red/60 to-red/10" },
  HIGH: { tone: "text-amber", accent: "via-amber/60 to-amber/10" },
  MEDIUM: { tone: "text-amber", accent: "via-amber/60 to-amber/10" },
  LOW: { tone: "text-blue", accent: "via-blue/60 to-blue/10" },
};

/* Skeleton mirrors the real layout so the page never reflows on load. */
function DashboardSkeleton() {
  return (
    <div className={pageCls} aria-busy="true" aria-live="polite">
      <span className="sr-only">Loading platform posture…</span>
      <div className="space-y-2">
        <div className="skeleton h-3 w-28" />
        <div className="skeleton h-6 w-64" />
        <div className="skeleton h-3 w-96 max-w-full" />
      </div>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
        {Array.from({ length: 7 }).map((_, i) => (
          <div key={i} className="rounded-xl border border-edge-1 bg-surface-1/60 p-4">
            <div className="skeleton h-2.5 w-20" />
            <div className="skeleton mt-3 h-7 w-12" />
          </div>
        ))}
      </div>
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-5">
        <div className="rounded-xl border border-edge-1 bg-surface-1/60 p-5 xl:col-span-3">
          <div className="skeleton h-3 w-40" />
          <div className="mt-5 space-y-3">
            {Array.from({ length: 5 }).map((_, i) => (
              <div key={i} className="skeleton h-9 w-full" />
            ))}
          </div>
        </div>
        <div className="rounded-xl border border-edge-1 bg-surface-1/60 p-5 xl:col-span-2">
          <div className="skeleton h-3 w-32" />
          <div className="mt-5 space-y-3">
            {Array.from({ length: 5 }).map((_, i) => (
              <div key={i} className="skeleton h-5 w-full" />
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

export default function Dashboard() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [error, setError] = useState("");
  const [tick, setTick] = useState(0);
  const navigate = useNavigate();

  useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const d = await api.get<DashboardData>("/dashboard");
        if (!cancelled) {
          setData(d);
          setError("");
        }
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load");
      }
    }
    load();
    const id = setInterval(load, 10000);
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [tick]);

  // First load failed: say what happened, keep the page, offer a retry.
  if (!data && error) {
    return (
      <div className={pageCls}>
        <PageHeader
          kicker="Operations"
          title="Analyst Dashboard"
          desc="Platform-wide posture, active incidents and recent submissions."
        />
        <div className="mx-auto max-w-md rounded-xl border border-red-500/30 bg-red-muted p-6 text-center">
          <div className="text-sm font-semibold text-red">Could not load platform posture</div>
          <p className="mt-2 text-xs leading-relaxed text-ink-2">{error}</p>
          <p className="mt-3 text-[11px] text-ink-3">
            The API may be restarting — the dashboard retries automatically every 10 seconds.
          </p>
          <button onClick={() => setTick((t) => t + 1)} className={`${btnPrimary} mt-5`}>
            Retry now
          </button>
        </div>
      </div>
    );
  }

  if (!data) return <DashboardSkeleton />;

  const { counts } = data;
  const maxRisk = Math.max(1, ...Object.values(counts.risk_distribution));

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="Operations"
        title="Analyst Dashboard"
        desc="Platform-wide posture, active incidents and recent submissions."
        actions={
          <>
            <Link to="/samples" className={btnGhost}>
              ⬆ Upload sample
            </Link>
            <button onClick={() => navigate("/cases")} className={btnGhost}>
              ⬒ New case
            </button>
            <Link to="/samples" className={btnPrimary}>
              Open investigation console →
            </Link>
          </>
        }
      />

      {/* severity + posture tiles */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
        <StatCard
          label="Critical cases"
          value={counts.by_severity.CRITICAL ?? 0}
          tone={SEV_STAT.CRITICAL.tone}
          accent={SEV_STAT.CRITICAL.accent}
        />
        <StatCard label="High" value={counts.by_severity.HIGH ?? 0} tone={SEV_STAT.HIGH.tone} accent={SEV_STAT.HIGH.accent} />
        <StatCard label="Medium" value={counts.by_severity.MEDIUM ?? 0} tone={SEV_STAT.MEDIUM.tone} accent={SEV_STAT.MEDIUM.accent} />
        <StatCard label="Low" value={counts.by_severity.LOW ?? 0} tone={SEV_STAT.LOW.tone} accent={SEV_STAT.LOW.accent} />
        <StatCard label="Cases" value={counts.cases} accent="via-purple/60 to-purple/10" />
        <StatCard label="Samples" value={counts.samples} accent="via-blue/60 to-blue/10" />
        <StatCard label="IOCs tracked" value={counts.iocs} accent="via-green/60 to-green/10" />
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-5">
        {/* active incidents */}
        <Card
          title="Active Incidents"
          className="xl:col-span-3"
          right={
            <span className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-ink-3">
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-green" />
              {data.active_incidents.length} open
            </span>
          }
          pad={false}
        >
          {data.active_incidents.length === 0 ? (
            <div className="p-5">
              <EmptyState
                glyph="🛡"
                title="No open incidents"
                hint="Create a case when the next alert arrives — evidence, samples and timelines attach to it."
                action={
                  <Link to="/cases" className={btnPrimary}>
                    Create a case
                  </Link>
                }
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left">
                    <th className={`${thCls} pl-5`}>Case</th>
                    <th className={thCls}>Title</th>
                    <th className={thCls}>Severity</th>
                    <th className={`${thCls} text-right`}>Samples</th>
                    <th className={`${thCls} pr-5 text-right`}>Evidence</th>
                  </tr>
                </thead>
                <tbody>
                  {data.active_incidents.map((c) => (
                    <tr key={c.case_number} className="transition-colors hover:bg-surface-3/30">
                      <td className={`${tdCls} pl-5`}>
                        <Link
                          to={`/cases/${c.case_number}`}
                          className="hash-mono text-[13px] font-semibold text-accent hover:underline"
                        >
                          {c.case_number}
                        </Link>
                      </td>
                      <td className={tdCls}>
                        <Link to={`/cases/${c.case_number}`} className="text-ink-0 hover:text-accent">
                          {c.title}
                        </Link>
                      </td>
                      <td className={tdCls}>
                        <SeverityBadge value={c.severity} />
                      </td>
                      <td className={`${tdCls} text-right tabular-nums text-ink-1`}>{c.samples}</td>
                      <td className={`${tdCls} pr-5 text-right tabular-nums text-ink-1`}>{c.evidence}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        {/* risk distribution */}
        <Card title="Risk Distribution" className="xl:col-span-2">
          <div className="space-y-3">
            {RISK_LEVELS.map(({ level, bar }) => {
              const count = counts.risk_distribution[level] ?? 0;
              return (
                <div key={level} className="flex items-center gap-3 text-xs">
                  <span className="w-24 shrink-0 text-ink-2">{level}</span>
                  <div className="h-2 flex-1 overflow-hidden rounded-full bg-surface-3/70">
                    <div
                      className={`h-full rounded-full transition-all duration-700 ${bar}`}
                      style={{ width: `${(count / maxRisk) * 100}%` }}
                    />
                  </div>
                  <span className="w-7 shrink-0 text-right hash-mono text-ink-1 tabular-nums">{count}</span>
                </div>
              );
            })}
          </div>
          <div className="mt-5 rounded-lg border border-edge-1 bg-surface-1/50 px-3.5 py-2.5">
            <div className="text-[10px] font-bold uppercase tracking-wider text-ink-3">Verdict mix</div>
            <div className="mt-1.5 flex flex-wrap gap-2">
              {Object.entries(counts.verdicts).length === 0 ? (
                <span className="text-xs text-ink-3">No verdicts yet</span>
              ) : (
                Object.entries(counts.verdicts).map(([v, n]) => (
                  <span key={v} className="flex items-center gap-1.5">
                    <VerdictBadge value={v} />
                    <span className="hash-mono text-[11px] text-ink-2">{n}</span>
                  </span>
                ))
              )}
            </div>
          </div>
        </Card>
      </div>

      {/* MalwareBazaar live feed */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-5">
        <Card
          title="MalwareBazaar Feed"
          className="xl:col-span-5"
          right={
            <Link to="/threat-feed" className="text-[10px] font-bold uppercase tracking-wider text-accent hover:text-ink-0">
              view all →
            </Link>
          }
          pad={false}
        >
          {data.intel_feed.requires_key && (
            <div className="border-b border-amber-500/20 bg-amber-muted px-4 py-2.5 text-[11px] leading-relaxed text-amber">
              <span className="font-bold text-amber">Feed needs a working API key.</span>{" "}
              {data.intel_feed.key_error
                ? data.intel_feed.key_error
                : "Add MALWAREBAZAAR_API_KEY to .env and restart."}{" "}
              <a
                href="https://auth.abuse.ch/"
                target="_blank"
                rel="noopener noreferrer"
                className="font-bold text-amber-100 underline decoration-amber-400/50 hover:text-white"
              >
                Get free key →
              </a>
            </div>
          )}
          {data.intel_feed.samples.length === 0 ? (
            <div className="p-5">
              <EmptyState glyph="⌬" title="Feed empty" hint="Live samples appear here once the MalwareBazaar key works." />
            </div>
          ) : (
            <div className="max-h-96 overflow-y-auto">
              <table className="w-full text-sm">
                <thead className="sticky top-0 bg-surface-1">
                  <tr className="text-left">
                    <th className={`${thCls} pl-4`}>Signature</th>
                    <th className={thCls}>Type</th>
                    <th className={`${thCls} pr-4 text-right`}>Seen</th>
                  </tr>
                </thead>
                <tbody>
                  {data.intel_feed.samples.map((s) => (
                    <tr key={s.sha256} className="transition-colors hover:bg-surface-3/30">
                      <td className={`${tdCls} pl-4`}>
                        <Link to={`/samples/${s.sample_id ?? s.sha256}`} className="block">
                          <span className="text-[12.5px] font-semibold text-ink-0 hover:text-accent">
                            {s.signature || s.filename || s.sha256.slice(0, 12)}
                          </span>
                          <span className="mt-0.5 flex flex-wrap gap-1">
                            {s.tags.slice(0, 3).map((t) => (
                              <span key={t} className="rounded bg-surface-3 px-1.5 py-px text-[9px] font-bold uppercase tracking-wide text-ink-3">
                                {t}
                              </span>
                            ))}
                          </span>
                        </Link>
                      </td>
                      <td className={`${tdCls} max-w-40 truncate text-xs text-ink-3`} title={s.file_type}>
                        {s.file_type || "—"}
                      </td>
                      <td className={`${tdCls} pr-4 text-right tabular-nums text-ink-2`}>
                        {s.times_seen > 0 ? `${s.times_seen}×` : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>

      {/* Sandbox posture + latest detonations */}
      <Card
        title="Sandbox & Detonations"
        right={
          <span className="flex flex-wrap items-center gap-1.5">
            {(data.sandbox.status.backends ?? []).map((b) => (
              <span
                key={b.backend}
                title={b.reason}
                className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[9.5px] font-bold uppercase tracking-wider ${
                  b.available ? "border-green/40 bg-green-muted text-green" : "border-edge-2 bg-surface-1/60 text-ink-3"
                }`}
              >
                <span className={`h-1 w-1 rounded-full ${b.available ? "bg-green" : "bg-slate-500"}`} />
                {b.backend}
              </span>
            ))}
            <Link to="/sandbox/live" className="text-xs font-semibold text-accent hover:text-ink-0 transition">
              Open lab →
            </Link>
          </span>
        }
        pad={false}
      >
        {data.sandbox.runs.length === 0 ? (
          <div className="p-5">
            <EmptyState
              glyph="⚙"
              title="No detonations yet"
              hint="Upload a sample and watch it detonate live in the lab — or detonate from the lab directly."
              action={
                <Link to="/sandbox/live" className={btnPrimary}>
                  Open detonation lab
                </Link>
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left">
                  <th className={`${thCls} pl-5`}>Run</th>
                  <th className={thCls}>Sample</th>
                  <th className={thCls}>Backend</th>
                  <th className={thCls}>Status</th>
                  <th className={`${thCls} text-right`}>Events</th>
                  <th className={`${thCls} text-right`}>Artifacts</th>
                  <th className={`${thCls} pr-5 text-right`}>Duration</th>
                </tr>
              </thead>
              <tbody>
                {data.sandbox.runs.map((r) => (
                  <tr key={r.run_id} className="transition-colors hover:bg-surface-3/30">
                    <td className={`${tdCls} pl-5`}>
                      <Link to={`/sandbox/live?run=${r.run_id}`} className="hash-mono text-[13px] font-semibold text-accent hover:underline">
                        {r.run_id}
                      </Link>
                    </td>
                    <td className={`${tdCls} max-w-44 truncate text-ink-0`} title={r.sample?.filename ?? ""}>
                      {r.sample?.filename ?? "—"}
                    </td>
                    <td className={`${tdCls} text-xs text-ink-3`}>{r.backend}</td>
                    <td className={tdCls}>
                      <StatusBadge value={r.status} />
                    </td>
                    <td className={`${tdCls} text-right tabular-nums text-ink-1`}>
                      {r.process_count + r.file_event_count + r.network_event_count}
                    </td>
                    <td className={`${tdCls} text-right tabular-nums text-ink-1`}>{r.artifact_count || "—"}</td>
                    <td className={`${tdCls} pr-5 text-right tabular-nums text-ink-2`}>
                      {r.duration_ms ? `${(r.duration_ms / 1000).toFixed(1)}s` : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* recent samples */}
      <Card
        title="Recent Samples"
        right={
          <Link to="/samples" className="text-xs font-semibold text-accent hover:text-ink-0 transition">
            View all →
          </Link>
        }
        pad={false}
      >
        {data.recent_samples.length === 0 ? (
          <div className="p-5">
            <EmptyState
              glyph="⌬"
              title="No samples yet"
              hint="Upload your first suspect and watch the 14-stage pipeline reconstruct its behavior."
              action={
                <Link to="/samples" className={btnPrimary}>
                  Upload a sample
                </Link>
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left">
                  <th className={`${thCls} pl-5`}>Sample</th>
                  <th className={thCls}>Filename</th>
                  <th className={thCls}>SHA256</th>
                  <th className={thCls}>Status</th>
                  <th className={thCls}>Verdict</th>
                  <th className={`${thCls} pr-5 text-right`}>Risk</th>
                </tr>
              </thead>
              <tbody>
                {data.recent_samples.map((s) => (
                  <tr key={s.sample_id} className="transition-colors hover:bg-surface-3/30">
                    <td className={`${tdCls} pl-5`}>
                      <Link
                        to={`/samples/${s.sample_id}`}
                        className="hash-mono text-[13px] font-semibold text-accent hover:underline"
                      >
                        {s.sample_id}
                      </Link>
                    </td>
                    <td className={`${tdCls} font-medium text-ink-0`}>{s.filename}</td>
                    <td className={tdCls}>
                      <code className="hash-mono text-xs text-ink-3">{s.sha256.slice(0, 18)}…</code>
                    </td>
                    <td className={tdCls}>
                      <StatusBadge value={s.status} />
                    </td>
                    <td className={tdCls}>
                      <VerdictBadge value={s.verdict} />
                    </td>
                    <td className={`${tdCls} pr-5 text-right`}>
                      {s.risk_score === null ? (
                        <span className="text-ink-3">—</span>
                      ) : (
                        <span className="hash-mono text-[13px] tabular-nums text-ink-0">
                          {s.risk_score}
                          <span className="ml-1 text-[10px] text-ink-3">{s.risk_level}</span>
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}