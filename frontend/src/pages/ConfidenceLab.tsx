import { useCallback, useEffect, useMemo, useState } from "react";
import { Card, EmptyState, PageHeader, Spinner, btnGhost, pageCls } from "../components";
import { api } from "../api";
import type {
  ConfidenceClaim,
  ConfidenceEnvelope,
  ConfidencePortfolio,
  ConfidencePortfolioRow,
} from "../types";

/* ══════════════════════════════════════════════════════════════════════════
   Confidence Lab

   The platform already publishes a risk score. This page publishes the other
   half of the sentence: how much of that score is actually evidenced. A verdict
   without an evidence grade is an assertion; a verdict with one is a finding.
   ══════════════════════════════════════════════════════════════════════════ */

const gradeTone: Record<string, string> = {
  A: "border-green/40 bg-green-muted text-green",
  B: "border-accent/40 bg-accent-muted text-accent",
  C: "border-amber/40 bg-amber-muted text-amber",
  D: "border-red/40 bg-red-muted text-red",
};

const tierTone: Record<string, string> = {
  CORROBORATED: "border-green/40 bg-green-muted text-green",
  SINGLE_SOURCE: "border-amber/40 bg-amber-muted text-amber",
  CONTRADICTED: "border-red/40 bg-red-muted text-red",
  UNVERIFIED: "border-edge-2 bg-surface-3 text-ink-3",
};

const tierLabel: Record<string, string> = {
  CORROBORATED: "corroborated",
  SINGLE_SOURCE: "single source",
  CONTRADICTED: "contradicted",
  UNVERIFIED: "unverified",
};

const sevTone: Record<string, string> = {
  HIGH: "text-red",
  MEDIUM: "text-amber",
  LOW: "text-ink-2",
};

function pct(value: number, total: number): number {
  if (!total) return 0;
  return Math.max(0, Math.min(100, Math.round((value / total) * 100)));
}

/* ── the evidence band ───────────────────────────────────────────────────── */
function EvidenceBand({ envelope }: { envelope: ConfidenceEnvelope["envelope"] }) {
  const { risk_score, risk_low, risk_high, verdict, verdict_low, verdict_high, stable } = envelope;

  if (risk_score === null || risk_low === null || risk_high === null) {
    return (
      <div className="rounded-lg border border-dashed border-edge-2 px-4 py-3 text-xs text-ink-3">
        No verdict was produced, so there is no evidence band to display.
      </div>
    );
  }

  const width = Math.max(2, risk_high - risk_low);
  return (
    <div className="space-y-2">
      <div className="relative h-9 overflow-hidden rounded-lg border border-edge-1 bg-surface-0">
        {/* graded risk scale — red is the Chinese convention for "worse" here
            only in the sense of severity; this is not a market chart. */}
        <div className="absolute inset-0 flex">
          <div className="h-full bg-green/15" style={{ width: "30%" }} />
          <div className="h-full bg-amber/15" style={{ width: "40%" }} />
          <div className="h-full bg-red/15" style={{ width: "30%" }} />
        </div>
        {/* the band the evidence supports */}
        <div
          className={`absolute inset-y-0 border-x ${stable ? "border-accent/50 bg-accent/15" : "border-amber/60 bg-amber/15"}`}
          style={{ left: `${risk_low}%`, width: `${width}%` }}
        />
        {/* the point estimate */}
        <div className="absolute inset-y-0 w-[2px] bg-white" style={{ left: `${risk_score}%` }} />
      </div>
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 text-[11px]">
        <span className="font-mono text-ink-2">
          band {risk_low.toFixed(1)} – {risk_high.toFixed(1)} · point {risk_score.toFixed(1)}
        </span>
        <span className={stable ? "text-green" : "text-amber"}>
          {stable ? "verdict stable" : `${verdict_low} ↔ ${verdict_high}`}
        </span>
      </div>
      <p className="text-[11px] leading-relaxed text-ink-3">
        {verdict ? `Verdict ${verdict}. ` : ""}
        {envelope.note}
      </p>
    </div>
  );
}

/* ── confidence composition ──────────────────────────────────────────────── */
function ComponentBars({ envelope }: { envelope: ConfidenceEnvelope }) {
  const entries = Object.entries(envelope.confidence.components);
  const penalties = envelope.confidence.penalties;
  return (
    <div className="space-y-2.5">
      {entries.map(([key, value]) => (
        <div key={key}>
          <div className="mb-1 flex items-baseline justify-between gap-3 text-[11px]">
            <span className="font-semibold uppercase tracking-wider text-ink-2">
              {key.replace(/_/g, " ")}
            </span>
            <span className="font-mono text-ink-3">
              {value.points}/{value.max}
            </span>
          </div>
          <div className="h-1.5 overflow-hidden rounded-full bg-surface-3">
            <div
              className="h-full rounded-full bg-accent/80"
              style={{ width: `${pct(value.points, value.max)}%` }}
            />
          </div>
          <p className="mt-1 text-[10.5px] leading-snug text-ink-3">{value.reason}</p>
        </div>
      ))}
      <div className="mt-3 flex items-center justify-between border-t border-edge-1 pt-2.5 text-[11px]">
        <span className="text-ink-2">
          penalties — {penalties.contradictions} contradiction, {penalties.gaps} gap
        </span>
        <span className="font-mono font-bold text-ink-0">
          −{penalties.contradictions + penalties.gaps}
        </span>
      </div>
    </div>
  );
}

/* ── claim matrix ────────────────────────────────────────────────────────── */
function ClaimRow({ claim }: { claim: ConfidenceClaim }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-lg border border-edge-1 bg-surface-1/40">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-start gap-3 px-3.5 py-2.5 text-left"
      >
        <span
          className={`mt-0.5 shrink-0 rounded border px-1.5 py-0.5 text-[9.5px] font-bold uppercase tracking-wider ${tierTone[claim.tier] ?? tierTone.UNVERIFIED}`}
        >
          {tierLabel[claim.tier] ?? claim.tier}
        </span>
        <span className="min-w-0 flex-1">
          <span className="block text-[12.5px] font-medium text-ink-0">{claim.claim}</span>
          <span className="mt-0.5 block text-[11px] text-ink-3">{claim.rationale}</span>
        </span>
        <span className="shrink-0 font-mono text-[10.5px] text-ink-3">
          {claim.pillar_count} pillar{claim.pillar_count === 1 ? "" : "s"}
        </span>
      </button>
      {open && claim.supports.length > 0 && (
        <ul className="space-y-1 border-t border-edge-1 px-3.5 py-2.5">
          {claim.supports.map((support, index) => (
            <li key={`${support.pillar}-${index}`} className="flex gap-2 text-[11px]">
              <span className="w-24 shrink-0 font-mono uppercase tracking-wider text-accent/80">
                {support.pillar}
              </span>
              <span className="text-ink-2">{support.detail}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/* ── counterfactual ──────────────────────────────────────────────────────── */
function Counterfactual({ envelope }: { envelope: ConfidenceEnvelope }) {
  const rows = envelope.counterfactual;
  if (!rows.length) {
    return <p className="text-xs text-ink-3">No scored contribution to remove.</p>;
  }
  const maxPoints = Math.max(...rows.map((r) => r.points), 1);
  return (
    <div className="space-y-2">
      {rows.map((row) => (
        <div key={row.contribution} className="flex items-center gap-3">
          <span className="w-28 shrink-0 truncate text-[11px] text-ink-2">{row.label}</span>
          <div className="relative h-2 flex-1 overflow-hidden rounded-full bg-surface-3">
            <div
              className={`h-full rounded-full ${row.changes_verdict ? "bg-red/70" : "bg-accent/60"}`}
              style={{ width: `${pct(row.points, maxPoints)}%` }}
            />
          </div>
          <span className="w-24 shrink-0 text-right font-mono text-[10.5px] text-ink-3">
            −{row.points.toFixed(1)} → {row.score_without.toFixed(1)}
          </span>
        </div>
      ))}
      <p className="pt-1 text-[10.5px] leading-relaxed text-ink-3">
        Each bar re-runs the published risk formula with that contribution removed. A red bar means the
        verdict would change tier without it — that is the pillar the case is standing on.
      </p>
    </div>
  );
}

/* ── portfolio row ───────────────────────────────────────────────────────── */
function PortfolioRow({
  row,
  active,
  onClick,
}: {
  row: ConfidencePortfolioRow;
  active: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`flex w-full items-center gap-3 border-l-2 px-3.5 py-2.5 text-left transition-colors ${
        active
          ? "border-accent bg-accent-muted/40"
          : "border-transparent hover:border-edge-2 hover:bg-surface-2/60"
      }`}
    >
      <span
        className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-md border text-[12px] font-bold ${gradeTone[row.confidence.grade] ?? gradeTone.D}`}
      >
        {row.confidence.grade}
      </span>
      <span className="min-w-0 flex-1">
        <span className="block truncate text-[12px] font-medium text-ink-0">{row.filename || row.analysis_id}</span>
        <span className="block font-mono text-[10px] text-ink-3">{row.analysis_id}</span>
      </span>
      <span className="shrink-0 text-right">
        <span className="block font-mono text-[11px] text-ink-1">{row.confidence.score}</span>
        <span className={`block text-[9.5px] ${row.envelope.stable ? "text-green/80" : "text-amber"}`}>
          {row.envelope.stable ? "stable" : "unstable"}
        </span>
      </span>
    </button>
  );
}

/* ── page ────────────────────────────────────────────────────────────────── */
export default function ConfidenceLab() {
  const [portfolio, setPortfolio] = useState<ConfidencePortfolio | null>(null);
  const [selected, setSelected] = useState<ConfidenceEnvelope | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const body = await api.confidencePortfolio(20);
      setPortfolio(body);
      const rows = body.analyses || [];
      if (rows.length) {
        const first = rows[0];
        setSelected((current) =>
          current && rows.some((r) => r.analysis_id === current.analysis_id) ? current : first,
        );
      } else {
        setSelected(null);
      }
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : "Could not load the confidence portfolio.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const aggregate = portfolio?.aggregate;
  const rows = portfolio?.analyses ?? [];

  const gradeMix = useMemo(() => {
    const grades = aggregate?.grades ?? {};
    return ["A", "B", "C", "D"].map((grade) => ({ grade, count: grades[grade] ?? 0 }));
  }, [aggregate]);

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="Evidence adjudication"
        title="Confidence Lab"
        desc="A risk score says how dangerous a sample is. This says how far that score can be trusted: which claims independent evidence corroborates, where sources contradict each other, and which single pillar the verdict rests on."
        actions={
          <button type="button" className={btnGhost} onClick={() => void load()} disabled={loading}>
            {loading ? "Refreshing…" : "Refresh"}
          </button>
        }
      />

      {error && (
        <div className="rounded-lg border border-red/40 bg-red-muted px-4 py-3 text-xs text-red">{error}</div>
      )}

      {/* aggregate strip */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {[
          { label: "Analyses graded", value: aggregate?.analyses ?? 0, tone: "text-ink-0" },
          { label: "Mean confidence", value: aggregate?.mean_confidence ?? 0, tone: "text-accent" },
          { label: "Weakest verdict", value: aggregate?.min_confidence ?? 0, tone: "text-red" },
          { label: "Unstable verdicts", value: aggregate?.unstable ?? 0, tone: "text-amber" },
          {
            label: "Contradictions / gaps",
            value: `${aggregate?.contradictions ?? 0} / ${aggregate?.gaps ?? 0}`,
            tone: "text-ink-1",
          },
        ].map((tile) => (
          <div key={tile.label} className="rounded-xl border border-edge-1 bg-surface-1/60 px-4 py-3">
            <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">{tile.label}</div>
            <div className={`mt-1 font-mono text-[20px] font-bold ${tile.tone}`}>{tile.value}</div>
          </div>
        ))}
      </div>

      {loading && !portfolio ? (
        <div className="flex justify-center py-16">
          <Spinner label="Grading evidence…" />
        </div>
      ) : rows.length === 0 ? (
        <EmptyState
          glyph="◍"
          title="No completed analyses to grade"
          hint="Run an analysis first. The envelope is computed from stored evidence, so it needs an analysis that finished."
        />
      ) : (
        <div className="grid gap-4 lg:grid-cols-[300px_minmax(0,1fr)]">
          {/* portfolio list */}
          <Card title="Portfolio" pad={false} className="self-start">
            <div className="border-b border-edge-1 px-3.5 py-2">
              <div className="flex items-center justify-between gap-2">
                {gradeMix.map((g) => (
                  <div key={g.grade} className="flex items-center gap-1.5">
                    <span
                      className={`flex h-4 w-4 items-center justify-center rounded border text-[9px] font-bold ${gradeTone[g.grade]}`}
                    >
                      {g.grade}
                    </span>
                    <span className="font-mono text-[10.5px] text-ink-3">{g.count}</span>
                  </div>
                ))}
              </div>
            </div>
            <div className="max-h-[620px] overflow-y-auto">
              {rows.map((row) => (
                <PortfolioRow
                  key={row.analysis_id}
                  row={row}
                  active={selected?.analysis_id === row.analysis_id}
                  onClick={() => setSelected(row)}
                />
              ))}
            </div>
          </Card>

          {/* detail */}
          {selected && (
            <div className="space-y-4">
              <div className="grid gap-4 md:grid-cols-[220px_minmax(0,1fr)]">
                <Card>
                  <div className="flex flex-col items-center text-center">
                    <div
                      className={`flex h-20 w-20 items-center justify-center rounded-2xl border-2 text-[34px] font-bold ${gradeTone[selected.confidence.grade] ?? gradeTone.D}`}
                    >
                      {selected.confidence.grade}
                    </div>
                    <div className="mt-3 font-mono text-[13px] text-ink-0">
                      {selected.confidence.score}
                      <span className="text-ink-3">/100</span>
                    </div>
                    <div className="mt-0.5 text-[11px] uppercase tracking-[0.18em] text-ink-3">
                      {selected.confidence.label}
                    </div>
                  </div>
                </Card>

                <Card title="Evidence band">
                  <EvidenceBand envelope={selected.envelope} />
                </Card>
              </div>

              <div className="grid gap-4 lg:grid-cols-2">
                <Card title="How the grade is built">
                  <ComponentBars envelope={selected} />
                </Card>

                <Card title="Counterfactual — what the verdict stands on">
                  <Counterfactual envelope={selected} />
                </Card>
              </div>

              <Card
                title="Claims"
                right={
                  <span className="text-[10px] uppercase tracking-wider text-ink-3">
                    {selected.claims.filter((c) => c.tier === "CORROBORATED").length} corroborated
                  </span>
                }
              >
                <div className="space-y-2">
                  {selected.claims.map((claim) => (
                    <ClaimRow key={claim.id} claim={claim} />
                  ))}
                </div>
              </Card>

              {selected.contradictions.length > 0 && (
                <Card title="Contradictions" right={<span className="text-[10px] text-red">{selected.contradictions.length}</span>}>
                  <div className="space-y-3">
                    {selected.contradictions.map((item) => (
                      <div key={item.id} className="rounded-lg border border-red/25 bg-red-muted/30 px-3.5 py-3">
                        <div className="flex items-center gap-2">
                          <span className="rounded border border-red/40 bg-red-muted px-1.5 py-0.5 text-[9.5px] font-bold uppercase tracking-wider text-red">
                            {item.severity}
                          </span>
                          <span className="text-[12.5px] font-semibold text-ink-0">{item.title}</span>
                        </div>
                        <p className="mt-1.5 text-[11.5px] leading-relaxed text-ink-2">{item.detail}</p>
                        <p className="mt-1 text-[11.5px] leading-relaxed text-ink-3">{item.means}</p>
                        <p className="mt-1.5 text-[11px] leading-relaxed text-accent/90">
                          Resolve: {item.resolve}
                        </p>
                      </div>
                    ))}
                  </div>
                </Card>
              )}

              <Card title="Evidence gaps" right={<span className="text-[10px] text-amber">{selected.gaps.length}</span>}>
                {selected.gaps.length === 0 ? (
                  <p className="text-xs text-green">No gaps — every pillar contributed.</p>
                ) : (
                  <div className="space-y-2">
                    {selected.gaps.map((gap) => (
                      <div key={gap.id} className="rounded-lg border border-edge-1 bg-surface-1/40 px-3.5 py-2.5">
                        <div className="flex items-center gap-2">
                          <span className={`text-[9.5px] font-bold uppercase tracking-wider ${sevTone[gap.severity] ?? "text-ink-3"}`}>
                            {gap.severity}
                          </span>
                          <span className="text-[12px] font-medium text-ink-0">{gap.title}</span>
                        </div>
                        <p className="mt-1 text-[11px] leading-relaxed text-ink-2">{gap.detail}</p>
                        <p className="mt-1 text-[11px] leading-relaxed text-ink-3">{gap.impact}</p>
                        <p className="mt-1 text-[10.5px] leading-relaxed text-accent/80">{gap.remediation}</p>
                      </div>
                    ))}
                  </div>
                )}
              </Card>

              <Card title="Reading">
                <p className="text-[12px] leading-relaxed text-ink-1">{selected.summary}</p>
                <p className="mt-2 text-[10.5px] leading-relaxed text-ink-3">{selected.methodology}</p>
              </Card>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
