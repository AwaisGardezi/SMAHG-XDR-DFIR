import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api, getUser } from "../api";
import {
  btnGhost,
  btnPrimary,
  Card,
  EmptyState,
  ErrorText,
  PageHeader,
  pageCls,
  PanelSkeleton,
  SeverityBadge,
  StatCard,
  StatusBadge,
  tdCls,
  thCls,
} from "../components";
import type {
  HuntFinding,
  RetroHunt as RetroHuntRow,
  RetroIndex,
  RetroRunResult,
  RetroStatus,
} from "../types";

const CAN_HUNT = ["THREAT_INTEL_ANALYST", "SOC_MANAGER", "SUPER_ADMIN"];

function timeAgo(iso: string | null): string {
  if (!iso) return "-";
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return "-";
  const mins = Math.max(0, Math.round((Date.now() - then) / 60000));
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.round(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.round(hrs / 24);
  return days === 1 ? "yesterday" : `${days}d ago`;
}

const KIND_TONE: Record<string, string> = {
  yara: "text-green",
  sigma: "text-blue",
  intel: "text-amber",
};

function KindTag({ kind }: { kind: string }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border border-edge-2 bg-surface-3/50 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${
        KIND_TONE[kind] ?? "text-ink-2"
      }`}
    >
      {kind}
    </span>
  );
}

export default function RetroHunt() {
  const user = getUser();
  const canHunt = !!user && CAN_HUNT.includes(user.role);

  const [status, setStatus] = useState<RetroStatus | null>(null);
  const [index, setIndex] = useState<RetroIndex | null>(null);
  const [findings, setFindings] = useState<HuntFinding[]>([]);
  const [findingsTotal, setFindingsTotal] = useState(0);
  const [hunts, setHunts] = useState<RetroHuntRow[]>([]);
  const [kindFilter, setKindFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [recheckIntel, setRecheckIntel] = useState(false);
  const [busy, setBusy] = useState(false);
  const [lastRun, setLastRun] = useState<RetroRunResult | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      const [st, idx, fnd, hist] = await Promise.all([
        api.retroStatus(),
        api.retroIndex(),
        api.retroFindings({
          limit: 200,
          kind: kindFilter || undefined,
          severity: severityFilter || undefined,
        }),
        api.retroHunts(25),
      ]);
      setStatus(st);
      setIndex(idx);
      setFindings(fnd.findings);
      setFindingsTotal(fnd.total);
      setHunts(hist.hunts);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load retro-hunt state");
    } finally {
      setLoading(false);
    }
  }, [kindFilter, severityFilter]);

  useEffect(() => {
    load();
  }, [load]);

  async function runHunt() {
    setBusy(true);
    setError("");
    try {
      const result = await api.runRetroHunt({ recheck_intel: recheckIntel || undefined });
      setLastRun(result);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Hunt failed to run");
    } finally {
      setBusy(false);
    }
  }

  const byKind = useMemo(() => status?.findings_by_kind ?? {}, [status]);
  const enabled = status?.enabled ?? false;

  if (loading)
    return (
      <div className={pageCls}>
        <PanelSkeleton tiles={4} label="Loading retro-hunt state…" />
      </div>
    );

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="Threat hunting"
        title="Retro-Hunting"
        desc="Apply the current rule set to the whole historical corpus. Unlike a re-derive, this re-reads stored sample bytes — it is the only path a rule shipped after analysis has to an old sample."
        actions={
          <>
            <span
              className={`flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-[11px] font-semibold ${
                enabled
                  ? "border-emerald-500/30 bg-green-muted text-green"
                  : "border-amber-500/30 bg-amber-muted text-amber"
              }`}
            >
              <span className={`h-1.5 w-1.5 rounded-full ${enabled ? "bg-green" : "bg-amber"}`} />
              {enabled ? "Armed" : "Disabled"}
            </span>
            {canHunt && (
              <button onClick={runHunt} disabled={busy} className={btnPrimary}>
                {busy ? "Hunting..." : "Run hunt now"}
              </button>
            )}
          </>
        }
      />

      {error && <ErrorText message={error} />}

      {lastRun && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 rounded-lg border border-edge-2/80 bg-surface-1/50 px-4 py-3 text-xs text-ink-2">
          <span className="font-semibold text-ink-0">{lastRun.hunt_id}</span>
          <StatusBadge value={lastRun.status} />
          {lastRun.ok ? (
            <>
              <span>{lastRun.findings ?? 0} novel findings</span>
              <span className="text-ink-3">
                {lastRun.samples_scanned ?? 0} samples · {lastRun.rules_scanned ?? 0} rules
              </span>
            </>
          ) : (
            <span className="text-red">{lastRun.error}</span>
          )}
        </div>
      )}

      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        <StatCard label="Hunts run" value={status?.total_hunts ?? 0} />
        <StatCard
          label="Open findings"
          value={status?.total_findings ?? 0}
          tone="text-amber-200"
          accent="bg-amber-500/70"
        />
        <StatCard label="YARA findings" value={byKind.yara ?? 0} tone="text-emerald-200" accent="bg-emerald-500/70" />
        <StatCard
          label="Enabled rules"
          value={index?.yara_rules_enabled ?? 0}
          tone="text-sky-200"
          accent="bg-sky-500/70"
        />
      </div>

      <div className="grid grid-cols-1 items-start gap-5 lg:grid-cols-3">
        <Card title="Hunt configuration" className="lg:col-span-1">
          <div className="space-y-3.5 text-sm">
            <label className="flex items-center justify-between gap-3">
              <span className="text-xs font-semibold text-ink-2">Re-check intel</span>
              <input
                type="checkbox"
                checked={recheckIntel}
                onChange={(e) => setRecheckIntel(e.target.checked)}
                className="h-4 w-4 accent-sky-400"
              />
            </label>
            <p className="text-[11px] leading-relaxed text-ink-3">
              Off by default: a hunt re-scans local bytes and stored telemetry. Turning this on adds
              hash lookups against the intelligence provider — a throttled network job.
            </p>
            <div className="rounded-lg border border-edge-1 bg-surface-1/50 px-3.5 py-3 text-[11px] text-ink-2">
              <div className="flex justify-between py-0.5">
                <span className="text-ink-3">Interval</span>
                <span>{status?.interval_minutes ?? "-"} min</span>
              </div>
              <div className="flex justify-between py-0.5">
                <span className="text-ink-3">Sample ceiling</span>
                <span>{status?.max_samples ?? "-"}</span>
              </div>
              <div className="flex justify-between py-0.5">
                <span className="text-ink-3">Detectors</span>
                <span>{(status?.detectors ?? []).join(" · ")}</span>
              </div>
            </div>
            {index && (
              <div className="rounded-lg border border-edge-1 bg-surface-1/50 px-3.5 py-3 text-[11px] leading-relaxed text-ink-3">
                <div className="mb-1 font-bold uppercase tracking-wider text-ink-2">What is new</div>
                {Object.entries(index.novelty).map(([k, v]) => (
                  <div key={k} className="mt-1">
                    <span className="font-semibold text-ink-1">{k}</span>: {v}
                  </div>
                ))}
              </div>
            )}
            {!canHunt && (
              <p className="text-[11px] text-amber/90">
                Your role can view hunts but not launch them.
              </p>
            )}
          </div>
        </Card>

        <Card
          title={`Findings worklist (${findingsTotal})`}
          className="lg:col-span-2"
          right={
            <div className="flex items-center gap-2">
              <select
                value={kindFilter}
                onChange={(e) => setKindFilter(e.target.value)}
                className="rounded-md border border-edge-2 bg-surface-1/70 px-2 py-1 text-[11px] text-ink-0 focus:border-accent focus:outline-none"
              >
                <option value="">All detectors</option>
                <option value="yara">YARA</option>
                <option value="sigma">Sigma</option>
                <option value="intel">Intel</option>
              </select>
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="rounded-md border border-edge-2 bg-surface-1/70 px-2 py-1 text-[11px] text-ink-0 focus:border-accent focus:outline-none"
              >
                <option value="">All severity</option>
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
              </select>
            </div>
          }
          pad={false}
        >
          {findings.length === 0 ? (
            <div className="p-5">
              <EmptyState
                glyph="⌖"
                title="No novel findings"
                hint="Nothing in the corpus is newly true under the current rule set. Add or enable a rule, then run a hunt."
              />
            </div>
          ) : (
            <div className="max-h-[560px] overflow-auto">
              <table className="w-full text-sm">
                <thead className="sticky top-0 z-10 bg-surface-1">
                  <tr className="text-left">
                    <th className={`${thCls} pl-5`}>Detector</th>
                    <th className={thCls}>Rule</th>
                    <th className={thCls}>Sample</th>
                    <th className={thCls}>Severity</th>
                    <th className={thCls}>Technique</th>
                    <th className={`${thCls} pr-5 text-right`}>Found</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((f) => (
                    <tr key={f.id} className="transition-colors hover:bg-surface-3/30">
                      <td className={`${tdCls} pl-5`}>
                        <KindTag kind={f.kind} />
                      </td>
                      <td className={`${tdCls} hash-mono text-[12.5px] text-ink-0`}>{f.rule_name}</td>
                      <td className={tdCls}>
                        {f.detail.sample_id ? (
                          <Link
                            to={`/samples/${String(f.detail.sample_id)}`}
                            className="hash-mono text-[12.5px] text-accent hover:underline"
                          >
                            {String(f.detail.sample_id)}
                          </Link>
                        ) : (
                          <span className="text-xs text-ink-3">—</span>
                        )}
                      </td>
                      <td className={tdCls}>
                        <SeverityBadge value={f.severity || "INFO"} />
                      </td>
                      <td className={`${tdCls} hash-mono text-xs text-ink-2`}>{f.technique_id || "—"}</td>
                      <td className={`${tdCls} pr-5 text-right text-xs text-ink-3`}>
                        {timeAgo(f.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>

      <Card
        title={`Hunt history (${hunts.length})`}
        right={
          <button onClick={load} className={`${btnGhost} !px-3 !py-1 !text-xs`}>
            Refresh
          </button>
        }
        pad={false}
      >
        {hunts.length === 0 ? (
          <div className="p-5">
            <EmptyState
              glyph="⌛"
              title="No hunts recorded"
              hint="A hunt runs on demand, after a rule change, or on the scheduled interval. Its history appears here."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left">
                  <th className={`${thCls} pl-5`}>Hunt</th>
                  <th className={thCls}>Status</th>
                  <th className={thCls}>Detectors</th>
                  <th className={thCls}>Trigger</th>
                  <th className={thCls}>Samples</th>
                  <th className={thCls}>Findings</th>
                  <th className={`${thCls} pr-5 text-right`}>Started</th>
                </tr>
              </thead>
              <tbody>
                {hunts.map((h) => (
                  <tr key={h.hunt_id} className="transition-colors hover:bg-surface-3/30">
                    <td className={`${tdCls} pl-5 hash-mono text-[12.5px] font-semibold text-ink-0`}>
                      {h.hunt_id}
                    </td>
                    <td className={tdCls}>
                      <StatusBadge value={h.status} />
                    </td>
                    <td className={tdCls}>
                      <span className="flex flex-wrap gap-1">
                        {h.kinds.map((k) => (
                          <KindTag key={k} kind={k} />
                        ))}
                      </span>
                    </td>
                    <td className={`${tdCls} text-xs text-ink-3`}>{h.triggered_by}</td>
                    <td className={`${tdCls} text-xs text-ink-2`}>{h.samples_scanned}</td>
                    <td className={`${tdCls} text-xs font-semibold text-ink-0`}>{h.findings_total}</td>
                    <td className={`${tdCls} pr-5 text-right text-xs text-ink-3`}>
                      {timeAgo(h.started_at)}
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