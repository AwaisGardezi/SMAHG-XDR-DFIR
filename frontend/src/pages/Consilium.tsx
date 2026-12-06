import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError } from "../api";
import {
  Card,
  EmptyState,
  ErrorText,
  PageHeader,
  Spinner,
  btnPrimary,
  pageCls,
} from "../components";
import { useToast } from "../components/Toast";
import type {
  CouncilConformalDiagnostic,
  CouncilLearnerRow,
  CouncilScore,
  CouncilStatus,
  FalsifierReceipt,
} from "../types";

/* ══════════════════════════════════════════════════════════════════════════
   CONSILIUM — the model council

   One boosted model is a single opinion in the costume of a fact. This page
   shows what happens when you stop pretending otherwise: five algorithms from
   three families vote, the arbitration between them is measured rather than
   assumed, the ensemble is calibrated so its probability means what it says,
   and every decision carries the error rate it was made at.

   The two panels that matter most are the ones most tools do not ship:

   · **Lift** — if the council is not measurably better than its best member,
     the page says so instead of printing a bigger number.
   · **Falsification** — the observations that, if removed, would overturn the
     verdict. A verdict you cannot falsify is not a finding, it is a mood.
   ══════════════════════════════════════════════════════════════════════════ */

const FAMILY_TONE: Record<string, { text: string; bg: string; border: string }> = {
  boosting: { text: "text-accent", bg: "bg-accent-muted", border: "border-accent/40" },
  bagging: { text: "text-purple", bg: "bg-purple/10", border: "border-purple/40" },
  linear: { text: "text-blue", bg: "bg-blue-muted", border: "border-blue/40" },
};

function tone(family: string) {
  return FAMILY_TONE[family] ?? { text: "text-ink-2", bg: "bg-surface-2", border: "border-edge-2" };
}

const pct = (value: number | null | undefined, digits = 1) =>
  value === null || value === undefined || Number.isNaN(value)
    ? "—"
    : `${(value * 100).toFixed(digits)}%`;

const num = (value: number | null | undefined, digits = 4) =>
  value === null || value === undefined || Number.isNaN(value) ? "—" : value.toFixed(digits);

function bytes(size: number): string {
  if (!size) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const index = Math.min(units.length - 1, Math.floor(Math.log(size) / Math.log(1024)));
  return `${(size / Math.pow(1024, index)).toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
}

/* ── probability bar with the decision threshold marked ─────────────────── */
function ProbabilityBar({ value, threshold }: { value: number; threshold: number }) {
  const width = Math.max(0, Math.min(1, value)) * 100;
  const mark = Math.max(0, Math.min(1, threshold)) * 100;
  const colour = value >= threshold ? "bg-red" : "bg-green";
  return (
    <div className="relative h-2.5 w-full overflow-hidden rounded-full bg-surface-3">
      <div className={`h-full rounded-full ${colour} transition-all duration-700`} style={{ width: `${width}%` }} />
      <div
        className="absolute top-0 h-full w-px bg-ink-1"
        style={{ left: `${mark}%` }}
        title={`decision threshold ${threshold.toFixed(2)}`}
      />
    </div>
  );
}

/* ── one learner row ─────────────────────────────────────────────────────── */
function LearnerRow({ row, weight, best }: { row: CouncilLearnerRow; weight: number; best: boolean }) {
  const familyTone = tone(row.family);
  const metrics = row.metrics;
  return (
    <div
      className={`grid grid-cols-[minmax(0,1.6fr)_repeat(4,minmax(0,0.7fr))_minmax(0,0.8fr)] items-center gap-2 rounded-lg border px-3 py-2 ${
        best ? "border-accent/40 bg-accent-muted/20" : "border-transparent hover:bg-surface-2/50"
      }`}
    >
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          <span className="truncate text-[12px] font-semibold text-ink-0">{row.label}</span>
          <span
            className={`shrink-0 rounded border px-1.5 py-px text-[9px] font-semibold uppercase tracking-wider ${familyTone.text} ${familyTone.bg} ${familyTone.border}`}
          >
            {row.family}
          </span>
          {best && (
            <span className="shrink-0 rounded border border-accent/40 bg-accent-muted px-1.5 py-px text-[9px] font-bold text-accent">
              BEST
            </span>
          )}
        </div>
        <div className="truncate text-[9.5px] text-ink-3">{row.note}</div>
      </div>
      <div className="text-right font-mono text-[11px] text-ink-0">{num(metrics.roc_auc, 3)}</div>
      <div className="text-right font-mono text-[11px] text-ink-1">{num(metrics.f1, 3)}</div>
      <div className="text-right font-mono text-[11px] text-ink-1">{num(metrics.brier, 3)}</div>
      <div className={`text-right font-mono text-[11px] ${metrics.ece > 0.08 ? "text-amber" : "text-green"}`}>
        {num(metrics.ece, 3)}
      </div>
      <div className="flex items-center justify-end gap-1.5">
        <div className="h-1 w-10 overflow-hidden rounded-full bg-surface-3">
          <div className="h-full rounded-full bg-accent" style={{ width: `${Math.min(100, weight * 400)}%` }} />
        </div>
        <span className="w-9 text-right font-mono text-[10px] text-ink-3">{pct(weight, 0)}</span>
      </div>
    </div>
  );
}

/* ── diversity heatmap ───────────────────────────────────────────────────── */
function DiversityMatrix({ matrix, order }: { matrix: number[][]; order: string[] }) {
  const label = (id: string) =>
    ({ lightgbm: "LGB", xgboost: "XGB", hist_gb: "HGB", extra_trees: "ET", logistic: "LR" }[id] ?? id);
  return (
    <div className="overflow-x-auto">
      <table className="border-separate border-spacing-0.5 text-[10px]">
        <thead>
          <tr>
            <th className="w-10" />
            {order.map((id) => (
              <th key={id} className="px-1 pb-1 font-mono text-[9px] font-normal text-ink-3">
                {label(id)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {matrix.map((row, rowIndex) => (
            <tr key={order[rowIndex]}>
              <td className="pr-1 text-right font-mono text-[9px] text-ink-3">{label(order[rowIndex])}</td>
              {row.map((value, colIndex) => {
                const self = rowIndex === colIndex;
                const intensity = Math.min(1, value / 0.3);
                return (
                  <td key={colIndex} className="p-0">
                    <div
                      className="flex h-6 w-9 items-center justify-center rounded-sm font-mono text-[9px]"
                      style={{
                        background: self
                          ? "var(--color-surface-3)"
                          : `rgba(34, 211, 238, ${0.08 + intensity * 0.55})`,
                        color: self ? "var(--color-ink-3)" : intensity > 0.5 ? "#04141a" : "var(--color-ink-1)",
                      }}
                      title={`${order[rowIndex]} vs ${order[colIndex]}: ${(value * 100).toFixed(1)}% disagreement`}
                    >
                      {self ? "—" : value.toFixed(2)}
                    </div>
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/* ── conformal trade-off ─────────────────────────────────────────────────── */
function ConformalRow({
  row,
  active,
  onPick,
}: {
  row: CouncilConformalDiagnostic;
  active: boolean;
  onPick: () => void;
}) {
  const met = row.empirical_coverage >= row.guarantee - 1e-9;
  return (
    <button
      type="button"
      onClick={onPick}
      className={`w-full rounded-lg border px-3 py-2 text-left transition ${
        active ? "border-accent/50 bg-accent-muted/20" : "border-transparent hover:border-edge-2 hover:bg-surface-2/50"
      }`}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="font-mono text-[11px] text-ink-0">
          {pct(row.guarantee, 0)} guarantee
          <span className="ml-2 text-[9px] text-ink-3">q = {row.q.toFixed(3)}</span>
        </span>
        <span className={`font-mono text-[11px] ${met ? "text-green" : "text-amber"}`}>
          {pct(row.empirical_coverage)} measured
        </span>
      </div>
      <div className="mt-1.5 flex items-center gap-2">
        <div className="relative h-1.5 flex-1 overflow-hidden rounded-full bg-surface-3">
          <div className="h-full rounded-full bg-accent" style={{ width: `${row.commit_rate * 100}%` }} />
        </div>
        <span className="w-24 text-right font-mono text-[9.5px] text-ink-3">
          commits {pct(row.commit_rate, 0)}
        </span>
      </div>
      <div className="mt-1 text-[9px] text-ink-3">
        abstains on {pct(row.abstain_rate, 0)}
        {row.empty_rate > 0 && ` · ${pct(row.empty_rate, 0)} with no label surviving`}
      </div>
    </button>
  );
}

/* ── falsification receipt ───────────────────────────────────────────────── */
function FalsificationPanel({ receipt }: { receipt: FalsifierReceipt }) {
  if (receipt.available === false) {
    return (
      <div className="rounded-lg border border-amber/40 bg-amber-muted px-3 py-2 text-[11px] text-amber">
        Falsification unavailable — {receipt.reason}
      </div>
    );
  }
  if (receipt.applicable === false) {
    return (
      <div className="rounded-lg border border-edge-2 bg-surface-1/60 px-3 py-2.5 text-[11px] leading-relaxed text-ink-2">
        <span className="font-semibold text-ink-0">Nothing to falsify.</span> {receipt.verdict}
      </div>
    );
  }
  return (
    <div className="space-y-3">
      <div
        className={`rounded-lg border px-3 py-2.5 text-[11px] leading-relaxed ${
          receipt.flipped
            ? "border-amber/40 bg-amber-muted text-amber"
            : "border-green/40 bg-green-muted text-green"
        }`}
      >
        <span className="font-semibold">
          {receipt.flipped ? "Falsifiable verdict" : "Robust verdict"}
        </span>
        <span className="text-ink-1"> — {receipt.verdict}</span>
      </div>

      {receipt.support.length > 0 && (
        <div className="space-y-1">
          <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
            Support set — neutralise these and the verdict changes
          </div>
          {receipt.support.map((step) => (
            <div
              key={step.index}
              className={`flex items-center gap-2 rounded border px-2 py-1.5 ${
                step.crossed
                  ? "border-amber/50 bg-amber-muted/40"
                  : step.marginal
                    ? "border-edge-1/60 bg-surface-0/30"
                    : "border-edge-1 bg-surface-0/60"
              }`}
            >
              <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-edge-2 font-mono text-[9px] text-ink-3">
                {step.rank}
              </span>
              <span className="min-w-0 flex-1">
                <span className={`block truncate text-[11px] ${step.marginal ? "text-ink-2" : "text-ink-1"}`}>
                  {step.feature}
                </span>
                <span className="block font-mono text-[9px] text-ink-3">
                  value {step.value.toFixed(3)} · contribution {step.contribution > 0 ? "+" : ""}
                  {step.contribution.toFixed(3)}
                </span>
              </span>
              <span className="shrink-0 font-mono text-[10px] text-ink-2">
                p → {step.probability_after.toFixed(3)}
              </span>
              <span
                className={`shrink-0 font-mono text-[10px] ${step.delta < 0 ? "text-green" : "text-red"}`}
              >
                {step.delta > 0 ? "+" : ""}
                {step.delta.toFixed(3)}
              </span>
              {step.crossed && (
                <span className="shrink-0 rounded border border-amber/50 px-1 py-px text-[8px] font-bold uppercase text-amber">
                  crosses
                </span>
              )}
            </div>
          ))}
        </div>
      )}

      {receipt.single && (
        <div className="text-[10px] text-ink-3">
          Strongest single observation: <span className="text-ink-1">{receipt.single.feature}</span> — neutralising
          it alone moves the score to {receipt.single.probability_after.toFixed(3)}
          {receipt.single.decisive ? " and flips the verdict on its own." : " without flipping the verdict."}
        </div>
      )}

      <div className="rounded border border-edge-1 bg-surface-0/40 px-2.5 py-2 text-[9.5px] leading-relaxed text-ink-3">
        {receipt.caveat}
      </div>
    </div>
  );
}

/* ── score result ────────────────────────────────────────────────────────── */
function ScoreResult({ score, alpha }: { score: CouncilScore; alpha: number }) {
  if (!score.available) {
    return (
      <div className="rounded-lg border border-amber/40 bg-amber-muted px-3 py-2.5 text-[11px] text-amber">
        Not scored — {score.reason}
      </div>
    );
  }
  const decisionTone =
    score.decision === "MALICIOUS"
      ? "border-red/50 bg-red-muted text-red"
      : score.decision === "BENIGN"
        ? "border-green/50 bg-green-muted text-green"
        : "border-amber/50 bg-amber-muted text-amber";

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <span className={`rounded-lg border px-3 py-1.5 text-[13px] font-bold tracking-wide ${decisionTone}`}>
          {score.decision}
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-baseline justify-between gap-2">
            <span className="truncate text-[11px] text-ink-2">
              {score.filename} · {bytes(score.size)}
            </span>
            <span className="font-mono text-[11px] text-ink-1">
              P(malicious) {num(score.probability, 4)}
            </span>
          </div>
          <div className="mt-1.5">
            <ProbabilityBar value={score.probability ?? 0} threshold={score.threshold ?? 0.5} />
          </div>
        </div>
      </div>

      <div className="flex flex-wrap gap-x-5 gap-y-1 font-mono text-[10px] text-ink-3">
        <span>
          label <span className="text-ink-0">{score.label}</span>
        </span>
        <span>
          conformal set{" "}
          <span className="text-ink-0">
            {(score.conformal?.set ?? []).join(" ∪ ") || "∅"}
          </span>
        </span>
        <span>
          q <span className="text-ink-0">{num(score.conformal?.q, 3)}</span>
        </span>
        <span>
          learner agreement <span className="text-ink-0">{pct(score.agreement, 0)}</span>
        </span>
        <span>
          threshold <span className="text-ink-0">{num(score.threshold, 2)}</span>
        </span>
      </div>

      <div className="rounded-lg border border-edge-1 bg-surface-0/50 px-3 py-2 text-[11px] leading-relaxed text-ink-2">
        {score.rationale}
        {score.overrode_point_estimate && (
          <span className="text-amber">
            {" "}
            The 0.5 cut would have said {score.point_label}; the conformal layer overruled it.
          </span>
        )}
      </div>

      <div className="space-y-1">
        <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
          Votes — five algorithms, one arbitration
        </div>
        {(score.votes ?? []).map((vote) => {
          const familyTone = tone(vote.family);
          return (
            <div key={vote.id} className="flex items-center gap-2">
              <span className="w-24 shrink-0 truncate text-[11px] text-ink-1">{vote.label}</span>
              <span
                className={`w-14 shrink-0 rounded border px-1 py-px text-center text-[8.5px] font-semibold uppercase ${familyTone.text} ${familyTone.bg} ${familyTone.border}`}
              >
                {vote.family}
              </span>
              <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-surface-3">
                <div
                  className={`h-full rounded-full ${vote.probability >= (score.threshold ?? 0.5) ? "bg-red" : "bg-green"}`}
                  style={{ width: `${vote.probability * 100}%` }}
                />
              </div>
              <span className="w-12 shrink-0 text-right font-mono text-[10px] text-ink-1">
                {vote.probability.toFixed(3)}
              </span>
              <span className={`w-4 shrink-0 text-center text-[10px] ${vote.agrees ? "text-green" : "text-amber"}`}>
                {vote.agrees ? "✓" : "✗"}
              </span>
            </div>
          );
        })}
      </div>

      {score.falsification && (
        <div className="space-y-2 border-t border-edge-1 pt-3">
          <div className="flex items-baseline justify-between gap-2">
            <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
              Falsification — what would change the verdict
            </div>
            <span className="font-mono text-[9px] text-ink-3">α = {alpha}</span>
          </div>
          <FalsificationPanel receipt={score.falsification} />
        </div>
      )}
    </div>
  );
}

/* ── page ────────────────────────────────────────────────────────────────── */
export default function Consilium() {
  const toast = useToast();
  const [status, setStatus] = useState<CouncilStatus | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [alpha, setAlpha] = useState(0.05);
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [score, setScore] = useState<CouncilScore | null>(null);
  const [scoreError, setScoreError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    setLoadError(null);
    try {
      setStatus(await api.councilStatus());
    } catch (error) {
      setLoadError(error instanceof ApiError ? error.message : "Unable to reach the council");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const run = useCallback(
    async (candidate: File) => {
      setBusy(true);
      setScoreError(null);
      setScore(null);
      try {
        const result = await api.councilScore(candidate, alpha);
        setScore(result);
        if (!result.available) {
          toast.error(result.reason || "The council could not score this file");
        } else if (result.decision === "ABSTAIN") {
          toast.info("The council abstained — the conformal set is not a singleton");
        } else {
          toast.success(`Council decided ${result.decision}`);
        }
      } catch (error) {
        const message = error instanceof ApiError ? error.message : "Scoring failed";
        setScoreError(message);
        toast.error(message);
      } finally {
        setBusy(false);
      }
    },
    [alpha, toast],
  );

  const conformalRows = useMemo(() => {
    const diagnostics = status?.conformal?.diagnostics ?? {};
    return Object.entries(diagnostics).sort((a, b) => Number(a[0]) - Number(b[0]));
  }, [status]);

  const activeDiagnostic = status?.conformal?.diagnostics?.[alpha.toFixed(2)];
  const bestId = status?.best_member?.id;

  if (!status && !loadError) {
    return (
      <div className={pageCls}>
        <Spinner label="Loading the council" />
      </div>
    );
  }

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="CONSILIUM · calibrated model council"
        title="Five opinions, one measured decision"
        desc="A single boosted model reports a probability and the world cuts at 0.5. This council spans three algorithm families, weights each member by skill × disagreement, calibrates the result so the number means what it says, and abstains — with a stated error rate — when it cannot separate a file."
        actions={
          <Link
            to="/sentinel"
            className="rounded-lg border border-edge-2 px-3 py-1.5 text-[11px] text-ink-2 transition hover:border-edge-3 hover:text-ink-0"
          >
            Sentinel model →
          </Link>
        }
      />

      {loadError && <ErrorText message={loadError} />}

      {status && !status.available && (
        <Card title="Council not installed">
          <div className="space-y-2 text-[12px] leading-relaxed text-ink-2">
            <p>{status.reason}</p>
            <p className="font-mono text-[11px] text-ink-3">
              .venv/Scripts/python.exe scripts/train_council.py --samples 1200 --folds 4 --install
            </p>
            <p className="text-[11px] text-ink-3">
              The trainer builds a labelled corpus, extracts EMBER v2 features, cross-fits every learner,
              and signs the manifest. Nothing is scored until that artefact exists — an untrained council
              is not an empty chart, it is an absence.
            </p>
          </div>
        </Card>
      )}

      {status?.available && (
        <>
          {/* ── provenance strip ─────────────────────────────────────────── */}
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 rounded-lg border border-edge-1 bg-surface-1/60 px-4 py-2.5 font-mono text-[10px] text-ink-3">
            <span>
              engine <span className="text-ink-0">{status.engine}</span>
            </span>
            <span>
              combiner <span className="text-ink-0">{status.combiner?.chosen}</span>
            </span>
            <span>
              corpus{" "}
              <span className="text-ink-0">
                {status.corpus?.rows} × {status.corpus?.features}
              </span>
            </span>
            <span>
              folds <span className="text-ink-0">{status.corpus?.folds}</span>
            </span>
            <span>
              signature{" "}
              <span className={status.signature_valid ? "text-green" : "text-amber"}>
                {status.signature_valid ? "verified" : "unsigned"}
              </span>
            </span>
            {status.corpus?.shortcut?.max_auc !== null && status.corpus?.shortcut?.max_auc !== undefined && (
              <span>
                max single-feature AUC{" "}
                <span
                  className={
                    (status.corpus.shortcut.max_auc ?? 0) >= 0.98 ? "text-amber" : "text-ink-0"
                  }
                >
                  {status.corpus.shortcut.max_auc.toFixed(3)}
                </span>
              </span>
            )}
            <span>
              digest <span className="text-ink-0">{(status.digest ?? "").slice(0, 16)}…</span>
            </span>
          </div>

          {/* ── honesty banners ──────────────────────────────────────────── */}
          <div className="grid gap-3 lg:grid-cols-2">
            <div
              className={`rounded-lg border px-3.5 py-3 text-[11px] leading-relaxed ${
                status.lift && status.lift.low > 0
                  ? "border-green/40 bg-green-muted text-green"
                  : "border-amber/40 bg-amber-muted text-amber"
              }`}
            >
              <div className="mb-1 text-[10px] font-bold uppercase tracking-[0.16em]">
                Ensemble lift — measured, not assumed
              </div>
              <div className="text-ink-1">{status.lift?.claim}</div>
              {status.lift && (
                <div className="mt-1 font-mono text-[9.5px] text-ink-3">
                  95% CI {status.lift.low.toFixed(4)} … {status.lift.high.toFixed(4)} · mean{" "}
                  {status.lift.mean.toFixed(4)}
                </div>
              )}
            </div>
            <div
              className={`rounded-lg border px-3.5 py-3 text-[11px] leading-relaxed ${
                status.corpus?.shortcut?.warn
                  ? "border-amber/40 bg-amber-muted text-amber"
                  : "border-edge-2 bg-surface-1/60 text-ink-2"
              }`}
            >
              <div className="mb-1 text-[10px] font-bold uppercase tracking-[0.16em]">
                Shortcut audit — is one column doing all the work?
              </div>
              <div className="text-ink-1">
                {status.corpus?.shortcut?.warn ||
                  `No single feature separates the corpus. The strongest column scores ${status.corpus?.shortcut?.max_auc?.toFixed(3)} AUC on its own, so the metrics below describe learned structure rather than a giveaway.`}
              </div>
            </div>
          </div>

          {/* ── roster ───────────────────────────────────────────────────── */}
          <Card
            title="The council"
            right={
              <span className="font-mono text-[10px] text-ink-3">
                {status.learners?.length ?? 0} learners · {Object.keys(status.weights ?? {}).length} weighted
              </span>
            }
          >
            <div className="grid grid-cols-[minmax(0,1.6fr)_repeat(4,minmax(0,0.7fr))_minmax(0,0.8fr)] gap-2 px-3 pb-1 text-[9px] font-bold uppercase tracking-[0.12em] text-ink-3">
              <span>learner</span>
              <span className="text-right">roc auc</span>
              <span className="text-right">f1</span>
              <span className="text-right">brier</span>
              <span className="text-right">ece</span>
              <span className="text-right">weight</span>
            </div>
            <div className="space-y-1">
              {(status.learners ?? []).map((row) => (
                <LearnerRow
                  key={row.id}
                  row={row}
                  weight={status.weights?.[row.id] ?? 0}
                  best={row.id === bestId}
                />
              ))}
            </div>
            {status.ensemble && (
              <div className="mt-2 grid grid-cols-[minmax(0,1.6fr)_repeat(4,minmax(0,0.7fr))_minmax(0,0.8fr)] items-center gap-2 rounded-lg border border-accent/40 bg-accent-muted/25 px-3 py-2">
                <div>
                  <div className="text-[12px] font-bold text-accent">CONSILIUM</div>
                  <div className="text-[9.5px] text-ink-3">
                    {status.combiner?.chosen} combiner · calibrated · {status.corpus?.folds}-fold out-of-sample
                  </div>
                </div>
                <div className="text-right font-mono text-[11px] text-ink-0">
                  {num(status.ensemble.roc_auc, 3)}
                </div>
                <div className="text-right font-mono text-[11px] text-ink-1">{num(status.ensemble.f1, 3)}</div>
                <div className="text-right font-mono text-[11px] text-ink-1">{num(status.ensemble.brier, 3)}</div>
                <div className="text-right font-mono text-[11px] text-green">{num(status.ensemble.ece, 3)}</div>
                <div className="text-right font-mono text-[10px] text-ink-3">—</div>
              </div>
            )}
            <p className="mt-2 text-[10px] leading-relaxed text-ink-3">
              Every metric is out-of-fold: no learner is scored on a row it trained on, and the meta-learner
              that arbitrates between them is cross-fitted too. Brier and ECE measure whether the
              probability means anything; AUC measures only whether the ranking is right.
            </p>
          </Card>

          {/* ── diversity + calibration ──────────────────────────────────── */}
          <div className="grid gap-4 xl:grid-cols-2">
            <Card title="Diversity — who actually disagrees">
              {status.diversity?.matrix && status.diversity.matrix.length > 0 ? (
                <>
                  <DiversityMatrix matrix={status.diversity.matrix} order={status.diversity.order} />
                  <p className="mt-3 text-[10px] leading-relaxed text-ink-3">
                    Pairwise disagreement on out-of-fold decisions. Two learners at 0.00 are the same
                    opinion wearing two names, and the weighting discounts them — a model that is right
                    and redundant earns less than one that is right and different.
                  </p>
                  <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 font-mono text-[9.5px] text-ink-3">
                    {Object.entries(status.diversity.mean_disagreement ?? {}).map(([id, value]) => (
                      <span key={id}>
                        {id} <span className="text-ink-1">{value.toFixed(3)}</span>
                      </span>
                    ))}
                  </div>
                </>
              ) : (
                <EmptyState title="No diversity matrix" hint="The manifest has no pairwise data." />
              )}
            </Card>

            <Card title="Calibration — does the number mean anything?">
              {status.calibration && (
                <div className="space-y-4">
                  <div className="grid grid-cols-2 gap-3">
                    {[
                      { label: "Expected calibration error", key: "ece" as const, lower: true },
                      { label: "Brier score", key: "brier" as const, lower: true },
                    ].map((item) => {
                      const before = status.calibration!.before[item.key];
                      const after = status.calibration!.after[item.key];
                      const improvement = before > 0 ? (before - after) / before : 0;
                      return (
                        <div key={item.key} className="rounded-lg border border-edge-1 bg-surface-0/50 p-3">
                          <div className="text-[9px] font-bold uppercase tracking-[0.14em] text-ink-3">
                            {item.label}
                          </div>
                          <div className="mt-1 flex items-baseline gap-2">
                            <span className="font-mono text-[16px] text-ink-0">{after.toFixed(3)}</span>
                            <span className="font-mono text-[10px] text-ink-3 line-through">
                              {before.toFixed(3)}
                            </span>
                          </div>
                          <div className={`mt-1 font-mono text-[9.5px] ${improvement > 0 ? "text-green" : "text-amber"}`}>
                            {improvement > 0
                              ? `${(improvement * 100).toFixed(0)}% better calibrated`
                              : "no calibration gain"}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                  <div className="rounded border border-edge-1 bg-surface-0/40 px-2.5 py-2 text-[9.5px] leading-relaxed text-ink-3">
                    {status.calibration.note}
                  </div>
                  {status.combiner && (
                    <div className="space-y-1">
                      <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
                        Combiner choice
                      </div>
                      <div className="flex items-center gap-3 font-mono text-[10px] text-ink-2">
                        <span>
                          weighted{" "}
                          <span className={status.combiner.chosen === "weighted" ? "text-accent" : "text-ink-3"}>
                            {num(status.combiner.weighted_auc, 3)}
                          </span>
                        </span>
                        <span>
                          stack{" "}
                          <span className={status.combiner.chosen === "stack" ? "text-accent" : "text-ink-3"}>
                            {num(status.combiner.stack_auc, 3)}
                          </span>
                        </span>
                        <span className="text-ink-3">→ shipping {status.combiner.chosen}</span>
                      </div>
                      <div className="text-[9.5px] leading-relaxed text-ink-3">{status.combiner.rule}</div>
                    </div>
                  )}
                </div>
              )}
            </Card>
          </div>

          {/* ── conformal ────────────────────────────────────────────────── */}
          <Card
            title="Error control — the guarantee, and what it costs"
            right={
              <span className="font-mono text-[10px] text-ink-3">
                scoring at α = {alpha.toFixed(2)}
              </span>
            }
          >
            <div className="grid gap-3 lg:grid-cols-3">
              {conformalRows.map(([key, row]) => (
                <ConformalRow
                  key={key}
                  row={row}
                  active={Math.abs(Number(key) - alpha) < 1e-9}
                  onPick={() => setAlpha(Number(key))}
                />
              ))}
            </div>
            <p className="mt-3 text-[10px] leading-relaxed text-ink-3">
              Split conformal gives a distribution-free guarantee: the true label is inside the prediction
              set at least {pct(activeDiagnostic?.guarantee ?? 0.95, 0)} of the time. The commit rate is the
              price — a 99% guarantee only lets the council answer on{" "}
              {pct(status.conformal?.diagnostics?.["0.01"]?.commit_rate ?? 0, 0)} of files. Pick the level
              your triage policy can live with; the abstentions are not failures, they are the files a human
              should see.
            </p>
          </Card>

          {/* ── scoring ──────────────────────────────────────────────────── */}
          <Card
            title="Score a file"
            right={
              <span className="font-mono text-[10px] text-ink-3">
                council + falsification receipt
              </span>
            }
          >
            <div className="grid gap-4 lg:grid-cols-[minmax(0,0.85fr)_minmax(0,1.15fr)]">
              <div
                role="button"
                tabIndex={0}
                aria-label="Choose a PE file to score"
                onClick={() => !busy && inputRef.current?.click()}
                onKeyDown={(event) => {
                  if ((event.key === "Enter" || event.key === " ") && !busy) inputRef.current?.click();
                }}
                onDragOver={(event) => event.preventDefault()}
                onDrop={(event) => {
                  event.preventDefault();
                  const dropped = event.dataTransfer.files?.[0];
                  if (dropped && !busy) {
                    setFile(dropped);
                    void run(dropped);
                  }
                }}
                className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-5 py-9 text-center transition ${
                  busy
                    ? "pointer-events-none border-edge-2 opacity-60"
                    : "border-edge-2 bg-surface-0/50 hover:border-accent/50 hover:bg-surface-1/60"
                }`}
              >
                <input
                  ref={inputRef}
                  type="file"
                  className="hidden"
                  onChange={(event) => {
                    const picked = event.target.files?.[0] ?? null;
                    if (picked) {
                      setFile(picked);
                      void run(picked);
                    }
                  }}
                />
                {busy ? (
                  <Spinner label="The council is deliberating" />
                ) : (
                  <>
                    <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-edge-2 bg-surface-2 text-accent">
                      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className="h-5 w-5">
                        <path d="M12 16V4M7 9l5-5 5 5M4 16v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" strokeLinecap="round" strokeLinejoin="round" />
                      </svg>
                    </div>
                    <div className="mt-2.5 text-[12px] font-semibold text-ink-0">
                      {file ? file.name : "Drop a PE file"}
                    </div>
                    <div className="mt-1 text-[10px] text-ink-3">
                      PE32 / PE32+ · EMBER v2 features · 2 381 dimensions
                    </div>
                  </>
                )}
              </div>

              <div>
                {scoreError && <ErrorText message={scoreError} />}
                {score ? (
                  <ScoreResult score={score} alpha={alpha} />
                ) : (
                  <EmptyState
                    title="No file scored yet"
                    hint="The council reports five votes, the arbitration between them, the conformal set at the chosen guarantee, and the observations that would overturn its own verdict."
                  />
                )}
              </div>
            </div>
          </Card>

          {/* ── provenance ───────────────────────────────────────────────── */}
          {status.provenance && Object.keys(status.provenance).length > 0 && (
            <Card title="Where this council comes from">
              <div className="grid gap-2 text-[11px] leading-relaxed text-ink-2 sm:grid-cols-2">
                {Object.entries(status.provenance).map(([key, value]) => (
                  <div key={key} className="rounded border border-edge-1 bg-surface-0/50 px-2.5 py-2">
                    <div className="text-[9px] font-bold uppercase tracking-[0.14em] text-ink-3">
                      {key.replace(/_/g, " ")}
                    </div>
                    <div className="mt-0.5 text-ink-1">{String(value)}</div>
                  </div>
                ))}
              </div>
            </Card>
          )}
        </>
      )}

      <div className="flex justify-end">
        <button type="button" className={btnPrimary} onClick={() => void load()}>
          Refresh
        </button>
      </div>
    </div>
  );
}
