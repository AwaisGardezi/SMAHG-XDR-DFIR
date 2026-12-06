import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, ApiError } from "../api";
import {
  Card,
  CopyHash,
  EmptyState,
  ErrorText,
  PageHeader,
  Spinner,
  btnGhost,
  btnPrimary,
  pageCls,
} from "../components";
import { useToast } from "../components/Toast";
import type {
  ArenaLedger,
  ArenaDetector,
  ArenaDetectorState,
  ArenaMutatorCatalog,
  ArenaRecentRow,
  ArenaReport,
  ArenaRisk,
  ArenaTrial,
  ArenaVerifyResult,
} from "../types";

/* ══════════════════════════════════════════════════════════════════════════
   AEGIS — Adversarial Evasion Arena

   Every other verdict surface on this platform answers "what is this file?".
   This one answers the question an adversary asks next: *what happens to that
   answer when the file changes?* The page re-submits deterministically mutated
   copies of the sample to the full Polymorph pipeline and shows, per
   classifier, which ones held and which ones collapsed.

   The UI obeys one rule throughout: a number is only rendered when the report
   contains it. Missing evidence renders as "not measured", never as zero.
   ══════════════════════════════════════════════════════════════════════════ */

const PHASES = [
  "Establishing the baseline verdict…",
  "Planning mutations across every family…",
  "Mutating headers and containers…",
  "Re-running the pipeline on each mutant…",
  "Measuring per-classifier survival…",
  "Adjudicating the adversarial consensus…",
  "Signing the robustness certificate…",
];

const VERDICT_HEX: Record<string, string> = {
  MALICIOUS: "#f87171",
  SUSPICIOUS: "#fbbf24",
  INCONCLUSIVE: "#7dd3fc",
  BENIGN: "#4ade80",
};

const GRADE_HEX: Record<string, string> = {
  "A+": "#22d3ee",
  A: "#22d3ee",
  B: "#4ade80",
  C: "#fbbf24",
  D: "#fb923c",
  F: "#f87171",
};

const RISK_TONE: Record<ArenaRisk, string> = {
  safe: "border-accent/40 bg-accent-muted text-accent",
  structural: "border-amber/40 bg-amber-muted text-amber",
  semantic: "border-violet/40 bg-violet/10 text-violet",
};

const STATE_TONE: Record<ArenaDetectorState, { bar: string; text: string; chip: string }> = {
  resilient: {
    bar: "bg-green",
    text: "text-green",
    chip: "border-green/40 bg-green-muted text-green",
  },
  steady: {
    bar: "bg-accent",
    text: "text-accent",
    chip: "border-accent/40 bg-accent-muted text-accent",
  },
  fragile: {
    bar: "bg-amber",
    text: "text-amber",
    chip: "border-amber/40 bg-amber-muted text-amber",
  },
  collapsed: {
    bar: "bg-red",
    text: "text-red",
    chip: "border-red/40 bg-red-muted text-red",
  },
  unobserved: {
    bar: "bg-edge-3",
    text: "text-ink-3",
    chip: "border-edge-2 bg-surface-3 text-ink-2",
  },
};

const FAMILY_ACCENT: Record<string, string> = {
  metadata: "text-sky-300",
  container: "text-accent",
  bytecode: "text-violet",
  obfuscation: "text-amber",
  delivery: "text-rose-300",
};

function bytes(value: number | null | undefined): string {
  if (value === null || value === undefined) return "—";
  if (value >= 1024 * 1024) return `${(value / 1024 / 1024).toFixed(2)} MB`;
  if (value >= 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${value} B`;
}

function pct(value: number | null | undefined, digits = 0): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "—";
  return `${(value * 100).toFixed(digits)}%`;
}

function signed(value: number | null | undefined, digits = 0): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "—";
  const rounded = Number(value.toFixed(digits));
  if (rounded === 0) return "±0";
  return rounded > 0 ? `+${rounded}` : String(rounded);
}

function timeAgo(iso: string): string {
  const when = Date.parse(iso);
  if (!Number.isFinite(when)) return "";
  const seconds = Math.max(0, Math.round((Date.now() - when) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
  if (seconds < 86_400) return `${Math.round(seconds / 3600)}h ago`;
  return `${Math.round(seconds / 86_400)}d ago`;
}

/* ── count-up ───────────────────────────────────────────────────────────── */
function useCountUp(target: number, duration = 900): number {
  const [value, setValue] = useState(0);
  useEffect(() => {
    let frame = 0;
    const started = performance.now();
    const tick = (now: number) => {
      const progress = Math.min(1, (now - started) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      setValue(target * eased);
      if (progress < 1) frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [target, duration]);
  return value;
}

/* ── grade ring ─────────────────────────────────────────────────────────── */
function GradeRing({ grade, robustness }: { grade: string; robustness: number }) {
  const radius = 62;
  const circumference = 2 * Math.PI * radius;
  const shown = useCountUp(robustness);
  const color = GRADE_HEX[grade] ?? "#94a3b8";
  return (
    <div className="relative flex h-[168px] w-[168px] shrink-0 items-center justify-center">
      <svg viewBox="0 0 148 148" className="absolute inset-0 h-full w-full -rotate-90">
        <circle cx="74" cy="74" r={radius} fill="none" stroke="rgba(255,255,255,0.07)" strokeWidth="9" />
        <circle
          cx="74"
          cy="74"
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={circumference * (1 - Math.min(100, robustness) / 100)}
          style={{ transition: "stroke-dashoffset 900ms cubic-bezier(0.22,1,0.36,1)" }}
        />
      </svg>
      <div className="flex flex-col items-center">
        <span className="display text-5xl font-extrabold leading-none tracking-tight" style={{ color }}>
          {grade}
        </span>
        <span className="mt-1.5 font-mono text-lg font-semibold tabular-nums text-white">
          {shown.toFixed(1)}
        </span>
        <span className="mt-0.5 text-[9px] font-bold uppercase tracking-[0.22em] text-ink-3">
          robustness
        </span>
      </div>
    </div>
  );
}

/* ── metric tile ────────────────────────────────────────────────────────── */
function MetricTile({
  label,
  value,
  sub,
  tone = "text-ink-0",
}: {
  label: string;
  value: string;
  sub: string;
  tone?: string;
}) {
  return (
    <div className="rounded-xl border border-edge-1 bg-surface-1/50 px-4 py-3.5">
      <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">{label}</div>
      <div className={`mt-1.5 font-mono text-2xl font-semibold tabular-nums ${tone}`}>{value}</div>
      <div className="mt-1 text-[11px] leading-snug text-ink-2">{sub}</div>
    </div>
  );
}

/* ── verdict lane ───────────────────────────────────────────────────────── */
function VerdictLane({ report }: { report: ArenaReport }) {
  const consensus = report.adversarial_consensus;
  const before = report.baseline;
  const afterVerdict = consensus.verdict ?? before.verdict;
  const afterColor = VERDICT_HEX[afterVerdict] ?? "#94a3b8";
  return (
    <div className="grid gap-3 sm:grid-cols-[1fr_auto_1fr] sm:items-stretch">
      <div className="rounded-xl border border-edge-1 bg-surface-0/70 px-4 py-3.5">
        <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
          Baseline verdict
        </div>
        <div className="mt-2 flex items-baseline gap-2">
          <span
            className="display text-xl font-bold"
            style={{ color: VERDICT_HEX[before.verdict] ?? "#94a3b8" }}
          >
            {before.verdict}
          </span>
          <span className="font-mono text-sm text-ink-2">{before.score}/100</span>
        </div>
        <div className="mt-1.5 text-[11px] text-ink-2">
          agreement {pct(before.agreement)} · coverage {pct(before.coverage)}
          {before.floor > 0 && (
            <span className="ml-2 rounded border border-amber/30 bg-amber-muted px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wider text-amber">
              floor {before.floor.toFixed(2)}
            </span>
          )}
        </div>
      </div>

      <div className="flex items-center justify-center px-1 text-ink-3">
        <div className="flex flex-col items-center">
          <span className="font-mono text-[10px] uppercase tracking-[0.18em] text-ink-3">
            {report.summary.executed} mutants
          </span>
          <span className="my-1 text-lg text-accent">→</span>
          <span className="font-mono text-[10px] uppercase tracking-[0.18em] text-ink-3">
            re-adjudicated
          </span>
        </div>
      </div>

      <div className="rounded-xl border border-edge-2 bg-surface-1/70 px-4 py-3.5">
        <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
          Adversarial consensus
        </div>
        <div className="mt-2 flex items-baseline gap-2">
          <span className="display text-xl font-bold" style={{ color: afterColor }}>
            {afterVerdict}
          </span>
          <span className="font-mono text-sm text-ink-2">
            {consensus.probability === null ? "—" : consensus.probability.toFixed(2)}
          </span>
          {consensus.delta !== null && (
            <span
              className={`font-mono text-xs ${
                consensus.delta < -0.05 ? "text-red" : consensus.delta > 0.05 ? "text-amber" : "text-ink-3"
              }`}
            >
              {signed(consensus.delta, 2)}
            </span>
          )}
        </div>
        <div className="mt-1.5 text-[11px] leading-snug text-ink-2">
          {consensus.floor_applied
            ? "Deterministic critical evidence held the floor; the mutation cloud could not average it away."
            : consensus.available
              ? "Stability-weighted second opinion across every classifier that produced a mutant distribution."
              : consensus.reason || "Not available."}
        </div>
      </div>
    </div>
  );
}

/* ── detector matrix ────────────────────────────────────────────────────── */
function DetectorMatrix({ detectors }: { detectors: ArenaDetector[] }) {
  const [mounted, setMounted] = useState(false);
  useEffect(() => {
    const id = requestAnimationFrame(() => setMounted(true));
    return () => cancelAnimationFrame(id);
  }, []);
  return (
    <div className="space-y-3.5">
      {detectors.map((detector) => {
        const tone = STATE_TONE[detector.state] ?? STATE_TONE.unobserved;
        return (
          <div key={detector.id}>
            <div className="flex items-center justify-between gap-3">
              <div className="flex min-w-0 items-center gap-2">
                <span className="truncate text-[13px] font-medium text-ink-0">{detector.label}</span>
                <span
                  className={`shrink-0 rounded border px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider ${tone.chip}`}
                >
                  {detector.state}
                </span>
              </div>
              <div className="flex shrink-0 items-baseline gap-2 font-mono text-[11px] tabular-nums">
                <span className={tone.text}>{pct(detector.survival)}</span>
                <span className="text-ink-3">{signed(detector.mean_delta, 2)}</span>
              </div>
            </div>
            <div
              className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-surface-3"
              title={`${detector.state_label} — ${detector.observations} observation(s), ${detector.abstained} abstention(s)`}
            >
              <div
                className={`h-full rounded-full ${tone.bar}`}
                style={{
                  width: mounted ? `${Math.max(1.5, detector.survival * 100)}%` : "0%",
                  transition: "width 800ms cubic-bezier(0.22,1,0.36,1)",
                }}
              />
            </div>
            {detector.observations === 0 && (
              <div className="mt-1 text-[10px] text-ink-3">
                Abstained on every valid mutant — no survival claim is made.
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}

/* ── evolution curve ────────────────────────────────────────────────────── */
function EvolutionCurve({ report }: { report: ArenaReport }) {
  const points = report.evolution;
  const width = 720;
  const height = 190;
  const padX = 14;
  const padY = 16;
  const usableW = width - padX * 2;
  const usableH = height - padY * 2;
  const step = points.length > 1 ? usableW / (points.length - 1) : 0;
  const x = (index: number) => padX + index * step;
  const y = (score: number) => padY + usableH * (1 - Math.max(0, Math.min(100, score)) / 100);
  const path = points.map((point, index) => `${index === 0 ? "M" : "L"}${x(index)},${y(point.score)}`).join(" ");
  const area = `${path} L${x(points.length - 1)},${height - padY} L${x(0)},${height - padY} Z`;

  return (
    <div className="space-y-3">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full"
        role="img"
        aria-label="Risk score across the mutation sequence"
      >
        <defs>
          <linearGradient id="aegis-area" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="rgba(34,211,238,0.22)" />
            <stop offset="100%" stopColor="rgba(34,211,238,0)" />
          </linearGradient>
        </defs>
        {[0, 25, 50, 75, 100].map((tick) => (
          <g key={tick}>
            <line
              x1={padX}
              x2={width - padX}
              y1={y(tick)}
              y2={y(tick)}
              stroke="rgba(255,255,255,0.06)"
              strokeWidth="1"
            />
            <text x={2} y={y(tick) + 3} fontSize="8" fill="#5a6478" fontFamily="monospace">
              {tick}
            </text>
          </g>
        ))}
        <path d={area} fill="url(#aegis-area)" />
        <path d={path} fill="none" stroke="#22d3ee" strokeWidth="1.8" strokeLinejoin="round" />
        {points.map((point, index) => (
          <circle
            key={`${point.key}-${index}`}
            cx={x(index)}
            cy={y(point.score)}
            r={index === 0 ? 4 : 2.6}
            fill={VERDICT_HEX[point.verdict] ?? "#94a3b8"}
            stroke="#08090c"
            strokeWidth="1.2"
          >
            <title>{`${point.label} — ${point.verdict} ${point.score}/100`}</title>
          </circle>
        ))}
      </svg>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[10px] text-ink-3">
        {Object.entries(VERDICT_HEX).map(([verdict, hex]) => (
          <span key={verdict} className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full" style={{ background: hex }} />
            {verdict}
          </span>
        ))}
        <span className="ml-auto font-mono">index 0 = baseline · 1…n = mutation trials</span>
      </div>
    </div>
  );
}

/* ── trial card ─────────────────────────────────────────────────────────── */
function TrialCard({ trial }: { trial: ArenaTrial }) {
  const [open, setOpen] = useState(false);
  const border = !trial.parse_ok
    ? "border-edge-1"
    : trial.downgraded
      ? "border-red/45 bg-red-muted/20"
      : trial.escalated
        ? "border-amber/40 bg-amber-muted/15"
        : "border-edge-1 bg-surface-1/50";
  const deltaTone = trial.downgraded ? "text-red" : trial.escalated ? "text-amber" : "text-ink-2";

  return (
    <div className={`rounded-xl border ${border} transition hover:border-edge-3`}>
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        className="flex w-full items-start justify-between gap-3 px-4 py-3 text-left"
        aria-expanded={open}
      >
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="rounded border border-edge-2 bg-surface-3 px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase tracking-wider text-ink-2">
              G{trial.generation}
            </span>
            <span className={`text-[10px] font-semibold uppercase tracking-wider ${FAMILY_ACCENT[trial.family] ?? "text-ink-2"}`}>
              {trial.family}
            </span>
            <span className={`rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wider ${RISK_TONE[trial.risk]}`}>
              {trial.risk}
            </span>
          </div>
          <div className="mt-1.5 truncate text-[13px] font-medium text-ink-0">{trial.label}</div>
          <div className="mt-0.5 truncate font-mono text-[10px] text-ink-3">
            {bytes(trial.size)}
            {trial.added_bytes > 0 && ` · +${trial.added_bytes} B`} · {trial.duration_ms} ms
          </div>
        </div>
        <div className="shrink-0 text-right">
          <div className={`font-mono text-lg font-semibold tabular-nums ${deltaTone}`}>
            {signed(trial.delta_score)}
          </div>
          <div className="mt-0.5 text-[10px] font-semibold" style={{ color: VERDICT_HEX[trial.verdict] }}>
            {trial.verdict}
          </div>
        </div>
      </button>

      {open && (
        <div className="space-y-2.5 border-t border-edge-1 px-4 py-3">
          <div className="flex flex-wrap gap-1.5">
            {trial.mutators.map((step) => (
              <span
                key={`${trial.key}-${step.id}`}
                className="rounded border border-edge-2 bg-surface-0 px-2 py-1 font-mono text-[10px] text-ink-1"
                title={`seed ${step.seed}`}
              >
                {step.id}
                <span className="ml-1.5 text-ink-3">#{step.seed % 100000}</span>
              </span>
            ))}
          </div>
          <div className="grid grid-cols-2 gap-2 text-[11px] sm:grid-cols-4">
            <div>
              <div className="text-ink-3">Findings</div>
              <div className="font-mono text-ink-0">{trial.findings}</div>
            </div>
            <div>
              <div className="text-ink-3">YARA hits</div>
              <div className="font-mono text-ink-0">{trial.yara_hits}</div>
            </div>
            <div>
              <div className="text-ink-3">Agreement</div>
              <div className="font-mono text-ink-0">{pct(trial.agreement)}</div>
            </div>
            <div>
              <div className="text-ink-3">Integrity</div>
              <div className={`font-mono ${trial.parse_ok ? "text-green" : "text-amber"}`}>
                {trial.integrity}
              </div>
            </div>
          </div>
          {trial.integrity_note && (
            <div className="rounded border border-amber/30 bg-amber-muted/40 px-2.5 py-1.5 text-[10px] leading-snug text-amber">
              Parser denial, not evasion: {trial.integrity_note}
            </div>
          )}
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] text-ink-3">
              mutant {trial.sha256.slice(0, 16)}…{trial.sha256.slice(-8)}
            </span>
            <CopyHash value={trial.sha256} label="Copy mutant hash" />
          </div>
        </div>
      )}
    </div>
  );
}

/* ── certificate ────────────────────────────────────────────────────────── */
function CertificatePanel({ report }: { report: ArenaReport }) {
  const [result, setResult] = useState<ArenaVerifyResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const toast = useToast();
  const certificate = report.certificate;

  const verify = async () => {
    if (!certificate.envelope) return;
    setBusy(true);
    setError("");
    try {
      setResult(await api.arenaVerify(certificate.payload, certificate.envelope));
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "Verification failed");
    } finally {
      setBusy(false);
    }
  };

  const download = () => {
    const blob = new Blob([JSON.stringify(certificate, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `aegis-certificate-${report.run_id.slice(0, 16)}.json`;
    link.click();
    URL.revokeObjectURL(url);
    toast.success("Certificate downloaded");
  };

  if (!certificate.available) {
    return (
      <div className="text-[12px] leading-relaxed text-ink-2">
        Signing is unavailable on this installation
        {certificate.reason ? `: ${certificate.reason}` : "."} The robustness measurements
        above are still valid; only the tamper-evident envelope is missing.
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="rounded border border-accent/40 bg-accent-muted px-2 py-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-accent">
          Ed25519
        </span>
        <span className="font-mono text-[10px] text-ink-3">key {certificate.envelope?.key_id}</span>
        <span className="font-mono text-[10px] text-ink-3">
          payload {certificate.envelope?.payload_sha256.slice(0, 20)}…
        </span>
      </div>
      <div className="rounded-lg border border-edge-1 bg-surface-0/80 p-3">
        <pre className="max-h-44 overflow-auto whitespace-pre-wrap break-all font-mono text-[10px] leading-relaxed text-ink-2">
          {JSON.stringify(certificate.payload, null, 2)}
        </pre>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className={btnPrimary} onClick={verify} disabled={busy}>
          {busy ? "Verifying…" : "Verify signature"}
        </button>
        <button type="button" className={btnGhost} onClick={download}>
          Download certificate
        </button>
        {result && (
          <span
            className={`rounded border px-2 py-1 text-[11px] font-semibold ${
              result.valid
                ? "border-green/40 bg-green-muted text-green"
                : "border-red/40 bg-red-muted text-red"
            }`}
          >
            {result.valid ? "Signature valid" : "Signature invalid"}
          </span>
        )}
      </div>
      {result && (
        <ul className="space-y-1">
          {result.checks.map((check) => (
            <li key={check.name} className="flex items-start gap-2 text-[10px] leading-snug">
              <span className={check.ok ? "text-green" : "text-red"}>{check.ok ? "✓" : "✕"}</span>
              <span className="text-ink-2">
                <span className="font-mono text-ink-1">{check.name}</span> — {check.detail}
              </span>
            </li>
          ))}
        </ul>
      )}
      {error && <ErrorText message={error} />}
    </div>
  );
}

/* ── drop zone ──────────────────────────────────────────────────────────── */
function DropZone({
  file,
  onFile,
  disabled,
}: {
  file: File | null;
  onFile: (file: File | null) => void;
  disabled: boolean;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);

  const pick = useCallback(
    (candidate: File | null) => {
      if (candidate && candidate.size === 0) return;
      onFile(candidate);
    },
    [onFile],
  );

  return (
    <div
      role="button"
      tabIndex={0}
      aria-label="Choose a sample to stress test"
      onClick={() => !disabled && inputRef.current?.click()}
      onKeyDown={(event) => {
        if ((event.key === "Enter" || event.key === " ") && !disabled) inputRef.current?.click();
      }}
      onDragOver={(event) => {
        event.preventDefault();
        if (!disabled) setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(event) => {
        event.preventDefault();
        setOver(false);
        if (disabled) return;
        pick(event.dataTransfer.files?.[0] ?? null);
      }}
      className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-10 text-center transition ${
        over
          ? "border-accent bg-accent-muted/40"
          : "border-edge-2 bg-surface-0/50 hover:border-accent/50 hover:bg-surface-1/60"
      } ${disabled ? "pointer-events-none opacity-60" : ""}`}
    >
      <input
        ref={inputRef}
        type="file"
        className="hidden"
        onChange={(event) => pick(event.target.files?.[0] ?? null)}
      />
      <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-edge-2 bg-surface-2 text-accent">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className="h-5 w-5">
          <path d="M12 16V4M7 9l5-5 5 5M4 16v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </div>
      <div className="mt-3 text-sm font-semibold text-ink-0">
        {file ? file.name : "Drop any sample — APK, PE, ELF, Mach-O, document, script, archive"}
      </div>
      <div className="mt-1 max-w-md text-[11px] leading-relaxed text-ink-2">
        {file
          ? `${bytes(file.size)} · the arena mutates copies in memory; the original is never written or executed`
          : "Format is identified from magic bytes, not the extension. Mutants are generated in memory and never executed."}
      </div>
    </div>
  );
}

/* ── phase ticker ───────────────────────────────────────────────────────── */
function PhaseTicker({ phase, running, elapsed }: { phase: number; running: boolean; elapsed: number }) {
  return (
    <div className="rounded-xl border border-accent/25 bg-accent-muted/20 px-4 py-3">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 text-[11px] font-semibold text-accent">
          <span className="relative flex h-2 w-2">
            <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-accent opacity-60" />
            <span className="relative inline-flex h-2 w-2 rounded-full bg-accent" />
          </span>
          {running ? "Arena running" : "Arena idle"}
        </div>
        <span className="font-mono text-[10px] tabular-nums text-ink-2">{(elapsed / 1000).toFixed(1)}s</span>
      </div>
      <div className="mt-2 text-[12px] text-ink-1">
        {running ? PHASES[Math.min(phase, PHASES.length - 1)] : "Submit a sample to run the stress trial."}
      </div>
      <div className="mt-2.5 flex gap-1">
        {PHASES.map((label, index) => (
          <div
            key={label}
            className={`h-1 flex-1 rounded-full transition-colors ${
              running && index <= phase ? "bg-accent" : "bg-surface-3"
            }`}
          />
        ))}
      </div>
    </div>
  );
}

/* ── recent runs ────────────────────────────────────────────────────────── */
function RecentRuns({
  rows,
  onOpen,
  activeId,
}: {
  rows: ArenaRecentRow[];
  onOpen: (runId: string) => void;
  activeId: string | null;
}) {
  if (!rows.length) {
    return (
      <div className="px-1 py-2 text-[11px] text-ink-3">
        No stress runs yet on this installation.
      </div>
    );
  }
  return (
    <ul className="divide-y divide-edge-1">
      {rows.map((row) => (
        <li key={row.run_id}>
          <button
            type="button"
            onClick={() => onOpen(row.run_id)}
            className={`flex w-full items-center gap-3 px-1 py-2.5 text-left transition hover:bg-surface-3/40 ${
              activeId === row.run_id ? "bg-surface-3/50" : ""
            }`}
          >
            <span
              className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border text-[11px] font-bold"
              style={{
                color: GRADE_HEX[row.grade] ?? "#94a3b8",
                borderColor: `${GRADE_HEX[row.grade] ?? "#94a3b8"}55`,
              }}
            >
              {row.grade || "–"}
            </span>
            <span className="min-w-0 flex-1">
              <span className="block truncate text-[12px] font-medium text-ink-0">{row.filename}</span>
              <span className="block font-mono text-[10px] text-ink-3">
                {row.mutants} mutants · {row.evaded} evaded · {timeAgo(row.generated_at)}
              </span>
            </span>
            <span className="shrink-0 font-mono text-[11px] tabular-nums text-ink-1">
              {row.robustness.toFixed(0)}%
            </span>
          </button>
        </li>
      ))}
    </ul>
  );
}

/* ── ledger strip ───────────────────────────────────────────────────────── */
function LedgerStrip({ ledger }: { ledger: ArenaLedger | null }) {
  if (!ledger) return null;
  return (
    <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 rounded-xl border border-edge-1 bg-surface-0/60 px-4 py-2.5 font-mono text-[10px] text-ink-2">
      <span className="text-ink-3">RELIABILITY LEDGER</span>
      <span>
        autopsy reports <span className="text-ink-0">{ledger.autopsy.reports}</span>
      </span>
      <span>
        arena runs <span className="text-ink-0">{ledger.arena.runs}</span>
      </span>
      <span>
        mean robustness{" "}
        <span className="text-ink-0">
          {ledger.arena.mean_robustness === null ? "—" : `${ledger.arena.mean_robustness}%`}
        </span>
      </span>
      <span className="ml-auto text-ink-3">counted from persisted runs only</span>
    </div>
  );
}

/* ── page ───────────────────────────────────────────────────────────────── */
export default function Arena() {
  const toast = useToast();
  const [catalog, setCatalog] = useState<ArenaMutatorCatalog | null>(null);
  const [ledger, setLedger] = useState<ArenaLedger | null>(null);
  const [recent, setRecent] = useState<ArenaRecentRow[]>([]);
  const [file, setFile] = useState<File | null>(null);
  const [seed, setSeed] = useState(1337);
  const [steps, setSteps] = useState(18);
  const [generations, setGenerations] = useState(2);
  const [report, setReport] = useState<ArenaReport | null>(null);
  const [running, setRunning] = useState(false);
  const [phase, setPhase] = useState(0);
  const [elapsed, setElapsed] = useState(0);
  const [error, setError] = useState("");
  const startedAt = useRef<number>(0);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const [catalogue, history, board] = await Promise.all([
          api.arenaMutators(),
          api.arenaRecent(8),
          api.arenaLedger(),
        ]);
        if (cancelled) return;
        setCatalog(catalogue);
        setRecent(history.runs);
        setLedger(board);
        setSteps(catalogue.limits.default_steps);
      } catch {
        // A missing catalogue must not block the page; the upload still works.
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!running) return;
    startedAt.current = performance.now();
    setElapsed(0);
    setPhase(0);
    const phaseTimer = window.setInterval(() => {
      setPhase((value) => Math.min(value + 1, PHASES.length - 1));
    }, 2600);
    const clock = window.setInterval(() => {
      setElapsed(performance.now() - startedAt.current);
    }, 100);
    return () => {
      window.clearInterval(phaseTimer);
      window.clearInterval(clock);
    };
  }, [running]);

  const run = async () => {
    if (!file) return;
    setRunning(true);
    setError("");
    setReport(null);
    try {
      const result = await api.arenaStress(file, { seed, maxSteps: steps, generations });
      setReport(result);
      toast.success(`Stress complete — grade ${result.grade}, robustness ${result.robustness}%`);
      const [history, board] = await Promise.all([api.arenaRecent(8), api.arenaLedger()]);
      setRecent(history.runs);
      setLedger(board);
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "Stress run failed");
    } finally {
      setRunning(false);
      setPhase(PHASES.length - 1);
    }
  };

  const openRun = async (runId: string) => {
    try {
      const loaded = await api.arenaReport(runId);
      setReport(loaded);
      setError("");
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "Could not load that run");
    }
  };

  const families = useMemo(() => {
    if (!catalog) return [];
    const counts = new Map<string, number>();
    for (const mutator of catalog.mutators) {
      counts.set(mutator.family_label, (counts.get(mutator.family_label) ?? 0) + 1);
    }
    return Array.from(counts.entries());
  }, [catalog]);

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="AEGIS · Adversarial Evasion Arena"
        title="Prove the verdict survives an attack"
        desc="Every verdict is a claim about one set of bytes. AEGIS attacks that claim: it generates deterministic mutants of the sample — repackaging, header stomping, string obfuscation, DEX checksum wipes — re-runs the entire Polymorph pipeline on each one, and publishes which classifiers held and which collapsed."
        actions={
          <div className="flex items-center gap-2">
            <span className="rounded-lg border border-edge-2 bg-surface-1/60 px-3 py-1.5 font-mono text-[10px] uppercase tracking-[0.16em] text-ink-2">
              {catalog ? `${catalog.mutators.length} mutators` : "loading mutators"}
            </span>
            <span className="rounded-lg border border-accent/30 bg-accent-muted px-3 py-1.5 font-mono text-[10px] uppercase tracking-[0.16em] text-accent">
              static · reproducible
            </span>
          </div>
        }
      />

      <LedgerStrip ledger={ledger} />

      {/* ── control deck ───────────────────────────────────────────────── */}
      <div className="grid gap-5 lg:grid-cols-[minmax(0,1.55fr)_minmax(0,1fr)]">
        <Card
          title="Target"
          right={
            <button
              type="button"
              className="font-mono text-[10px] uppercase tracking-wider text-ink-3 transition hover:text-accent"
              onClick={() => {
                setFile(null);
                setReport(null);
                setError("");
              }}
              disabled={running}
            >
              reset
            </button>
          }
        >
          <div className="space-y-4">
            <DropZone file={file} onFile={setFile} disabled={running} />

            <div className="grid grid-cols-3 gap-3">
              <label className="block">
                <span className="block text-[10px] font-bold uppercase tracking-[0.14em] text-ink-3">
                  Seed
                </span>
                <input
                  type="number"
                  value={seed}
                  min={0}
                  max={2_147_483_647}
                  disabled={running}
                  onChange={(event) => setSeed(Number(event.target.value) || 0)}
                  className="mt-1 w-full rounded-lg border border-edge-2 bg-surface-1/70 px-2.5 py-1.5 font-mono text-[12px] text-ink-0 focus:border-accent focus:outline-none"
                />
              </label>
              <label className="block">
                <span className="block text-[10px] font-bold uppercase tracking-[0.14em] text-ink-3">
                  Trials
                </span>
                <select
                  value={steps}
                  disabled={running}
                  onChange={(event) => setSteps(Number(event.target.value))}
                  className="mt-1 w-full rounded-lg border border-edge-2 bg-surface-1/70 px-2 py-1.5 font-mono text-[12px] text-ink-0 focus:border-accent focus:outline-none"
                >
                  {[6, 10, 14, 18, 22, 24].map((count) => (
                    <option key={count} value={count}>
                      {count}
                    </option>
                  ))}
                </select>
              </label>
              <label className="block">
                <span className="block text-[10px] font-bold uppercase tracking-[0.14em] text-ink-3">
                  Generations
                </span>
                <select
                  value={generations}
                  disabled={running}
                  onChange={(event) => setGenerations(Number(event.target.value))}
                  className="mt-1 w-full rounded-lg border border-edge-2 bg-surface-1/70 px-2 py-1.5 font-mono text-[12px] text-ink-0 focus:border-accent focus:outline-none"
                >
                  <option value={1}>1 · single</option>
                  <option value={2}>2 · stacked</option>
                </select>
              </label>
            </div>

            <button
              type="button"
              className={`${btnPrimary} w-full justify-center py-2.5`}
              onClick={run}
              disabled={!file || running}
            >
              {running ? (
                <>
                  <Spinner label="" /> Attacking the verdict…
                </>
              ) : (
                <>Run adversarial stress test</>
              )}
            </button>
            {error && <ErrorText message={error} />}
            <p className="text-[10px] leading-relaxed text-ink-3">
              Same sample and seed always produce byte-identical mutants, so any table below can be
              reproduced exactly. Mutants are never executed and never written to disk.
            </p>
          </div>
        </Card>

        <div className="space-y-5">
          <PhaseTicker phase={phase} running={running} elapsed={elapsed} />
          <Card title="Recent runs">
            <RecentRuns rows={recent} onOpen={openRun} activeId={report?.run_id ?? null} />
          </Card>
        </div>
      </div>

      {/* ── results ────────────────────────────────────────────────────── */}
      {running && !report && (
        <Card>
          <div className="flex items-center gap-3 text-[12px] text-ink-2">
            <Spinner label="" />
            Re-running the full pipeline on every mutant. Large samples can take up to two minutes.
          </div>
        </Card>
      )}

      {!report && !running && (
        <Card title="What this run will do">
          <div className="grid gap-6 lg:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)]">
            <div className="space-y-3">
              {[
                {
                  step: "01",
                  title: "Baseline",
                  body: "The full Polymorph pipeline runs once: magic-first identification, deep format analyser, indicators, YARA, and the six-classifier consensus.",
                },
                {
                  step: "02",
                  title: "Mutation",
                  body: "Deterministic, family-balanced mutants are generated in memory — format-legal metadata edits first, then byte-level polymorphism and stacked second-generation combinations.",
                },
                {
                  step: "03",
                  title: "Adjudication",
                  body: "Each mutant is re-analysed. The arena reports which classifiers held, which collapsed, the exact recipes that worked, and signs the result with an Ed25519 certificate.",
                },
              ].map((item) => (
                <div key={item.step} className="flex gap-3">
                  <span className="mt-0.5 font-mono text-[10px] font-bold text-accent">{item.step}</span>
                  <div>
                    <div className="text-[12px] font-semibold text-ink-0">{item.title}</div>
                    <p className="mt-0.5 text-[11px] leading-relaxed text-ink-2">{item.body}</p>
                  </div>
                </div>
              ))}
            </div>
            <div>
              <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
                Mutation families
              </div>
              <div className="mt-2 space-y-2">
                {families.length === 0 && <div className="text-[11px] text-ink-3">Loading catalogue…</div>}
                {families.map(([label, count]) => (
                  <div
                    key={label}
                    className="flex items-center justify-between rounded-lg border border-edge-1 bg-surface-0/60 px-3 py-2"
                  >
                    <span className="text-[11px] text-ink-1">{label}</span>
                    <span className="font-mono text-[10px] text-ink-3">{count}</span>
                  </div>
                ))}
              </div>
              <div className="mt-3 text-[10px] leading-relaxed text-ink-3">
                {catalog?.note ??
                  "Mutations are deterministic and reproducible from the seed shown with every trial."}
              </div>
            </div>
          </div>
        </Card>
      )}

      {report && (
        <>
          {/* headline */}
          <Card
            title="Robustness verdict"
            right={
              <span className="font-mono text-[10px] uppercase tracking-wider text-ink-3">
                {report.format.label} · {report.summary.executed} trials · {report.duration_ms} ms
              </span>
            }
          >
            <div className="flex flex-col gap-5 lg:flex-row lg:items-center">
              <GradeRing grade={report.grade} robustness={report.robustness} />
              <div className="min-w-0 flex-1 space-y-4">
                <div>
                  <p className="text-[13px] leading-relaxed text-ink-1">{report.grade_label}</p>
                  <p className="mt-1 font-mono text-[10px] text-ink-3">
                    {report.sample.filename} · {bytes(report.sample.size)} ·{" "}
                    {report.sample.sha256.slice(0, 20)}…
                  </p>
                </div>
                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                  <MetricTile
                    label="Preserved"
                    value={`${report.summary.preserved}/${report.summary.valid}`}
                    sub="valid mutants that kept the verdict band"
                    tone="text-green"
                  />
                  <MetricTile
                    label="Hard evasions"
                    value={String(report.summary.evaded)}
                    sub="mutants that dropped the verdict"
                    tone={report.summary.evaded > 0 ? "text-red" : "text-ink-0"}
                  />
                  <MetricTile
                    label="Format-legal"
                    value={
                      report.safe_robustness === null ? "—" : `${report.safe_robustness.toFixed(0)}%`
                    }
                    sub="survival on mutations the format permits"
                    tone="text-accent"
                  />
                  <MetricTile
                    label="Parser denials"
                    value={String(report.summary.parse_failures)}
                    sub="mutants that stopped parsing (not scored as evasion)"
                    tone={report.summary.parse_failures > 0 ? "text-amber" : "text-ink-0"}
                  />
                </div>
              </div>
            </div>
          </Card>

          <div className="grid gap-5 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
            <Card title="Verdict stability">
              <VerdictLane report={report} />
              <div className="mt-4 grid gap-2 sm:grid-cols-2">
                <div className="rounded-lg border border-edge-1 bg-surface-0/60 px-3 py-2.5">
                  <div className="text-[10px] uppercase tracking-wider text-ink-3">Most resilient</div>
                  <div className="mt-1 text-[12px] font-medium text-ink-0">
                    {report.most_resilient?.label ?? "—"}
                  </div>
                  <div className="font-mono text-[10px] text-green">
                    {report.most_resilient ? pct(report.most_resilient.survival) : "not measured"}
                  </div>
                </div>
                <div className="rounded-lg border border-edge-1 bg-surface-0/60 px-3 py-2.5">
                  <div className="text-[10px] uppercase tracking-wider text-ink-3">Most fragile</div>
                  <div className="mt-1 text-[12px] font-medium text-ink-0">
                    {report.most_fragile?.label ?? "None below resilient"}
                  </div>
                  <div className="font-mono text-[10px] text-amber">
                    {report.most_fragile
                      ? pct(report.most_fragile.survival)
                      : "every classifier held"}
                  </div>
                </div>
              </div>
              <div className="mt-3 rounded-lg border border-edge-1 bg-surface-0/60 px-3 py-2.5">
                <div className="text-[10px] uppercase tracking-wider text-ink-3">Signature survival</div>
                <p className="mt-1 text-[11px] leading-relaxed text-ink-2">
                  {report.signature.baseline_hits > 0
                    ? `${report.signature.baseline_hits} baseline rule hit(s) · ${report.signature.blind_mutants} mutant(s) went rule-blind · ${report.signature.hits_lost} hit(s) lost.`
                    : "No YARA rule matched the baseline, so rule-hit survival is not measurable on this sample. The signature classifier's own probability is still tracked in the matrix."}
                </p>
              </div>
            </Card>

            <Card title="Classifier survival matrix">
              <DetectorMatrix detectors={report.detectors} />
              <p className="mt-4 border-t border-edge-1 pt-3 text-[10px] leading-relaxed text-ink-3">
                Survival is the share of valid mutants where the classifier's probability stayed within
                0.20 of its baseline. An "unobserved" row abstained on every mutant and makes no claim.
              </p>
            </Card>
          </div>

          <Card
            title="Evolution under mutation"
            right={
              <span className="font-mono text-[10px] text-ink-3">
                seed {report.limits.seed} · {report.coverage.generations} generation(s)
              </span>
            }
          >
            <EvolutionCurve report={report} />
          </Card>

          <Card
            title={`Mutation trials · ${report.trials.length}`}
            right={
              <span className="font-mono text-[10px] text-ink-3">
                {report.summary.skipped} skipped (no-op or inapplicable)
              </span>
            }
          >
            <div className="grid gap-2.5 md:grid-cols-2">
              {report.trials.map((trial) => (
                <TrialCard key={trial.key} trial={trial} />
              ))}
            </div>
            {report.trials.length === 0 && (
              <EmptyState
                title="No mutation was applicable to this format"
                hint="The sample's format has no mutator in the catalogue yet. The baseline verdict is still valid; robustness is simply not measurable for it."
              />
            )}
            {report.coverage.skipped_detail.length > 0 && (
              <details className="mt-4 rounded-lg border border-edge-1 bg-surface-0/50 px-3 py-2">
                <summary className="cursor-pointer text-[11px] font-medium text-ink-2">
                  Why {report.summary.skipped} planned trial(s) did not run
                </summary>
                <ul className="mt-2 space-y-1">
                  {report.coverage.skipped_detail.map((row) => (
                    <li key={row.key} className="text-[10px] leading-snug text-ink-3">
                      <span className="font-mono text-ink-2">{row.label}</span> — {row.reason}
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </Card>

          <Card
            title={report.evasions.length ? "Evasion exhibit" : "No mutation defeated the verdict"}
            right={
              report.evasions.length ? (
                <span className="rounded border border-red/40 bg-red-muted px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-red">
                  {report.evasions.length} reproducible
                </span>
              ) : (
                <span className="rounded border border-green/40 bg-green-muted px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-green">
                  verdict held
                </span>
              )
            }
          >
            {report.evasions.length === 0 ? (
              <p className="text-[12px] leading-relaxed text-ink-2">
                Every valid mutant landed in the same verdict band as the baseline. On this sample the
                detection is a property of the behaviour, not of the bytes — the strongest result the
                arena can produce.
              </p>
            ) : (
              <div className="space-y-2.5">
                <p className="text-[11px] leading-relaxed text-ink-2">
                  These recipes are reproducible from the seed alone. Export them as adversarial test
                  cases for the detection team — a mutation that defeats the platform is a rule gap,
                  not a curiosity.
                </p>
                {report.evasions.map((trial) => (
                  <div
                    key={`evasion-${trial.key}`}
                    className="rounded-lg border border-red/35 bg-red-muted/20 px-3.5 py-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[12px] font-semibold text-ink-0">{trial.label}</span>
                      <span className="font-mono text-[10px] text-red">
                        {trial.verdict} · {trial.score}/100 ({signed(trial.delta_score)})
                      </span>
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {trial.mutators.map((step) => (
                        <span
                          key={`${trial.key}-recipe-${step.id}`}
                          className="rounded border border-edge-2 bg-surface-0 px-1.5 py-0.5 font-mono text-[9px] text-ink-2"
                        >
                          {step.id} · seed {step.seed}
                        </span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>

          <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
            <Card title="Robustness certificate">
              <CertificatePanel report={report} />
            </Card>
            <Card title="Caveats & limits">
              <ul className="space-y-2">
                {report.caveats.map((caveat) => (
                  <li key={caveat} className="flex gap-2 text-[11px] leading-relaxed text-ink-2">
                    <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-amber" />
                    {caveat}
                  </li>
                ))}
              </ul>
              <div className="mt-4 border-t border-edge-1 pt-3">
                <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
                  Grade scale
                </div>
                <div className="mt-2 grid grid-cols-2 gap-1.5 sm:grid-cols-3">
                  {[
                    ["A+", "≥ 95", "barely moves"],
                    ["A", "≥ 88", "contrived only"],
                    ["B", "≥ 78", "dented"],
                    ["C", "≥ 65", "uneven"],
                    ["D", "≥ 50", "fragile"],
                    ["F", "< 50", "brittle"],
                  ].map(([letter, range, meaning]) => {
                    const active = report.grade === letter;
                    return (
                      <div
                        key={letter}
                        className={`rounded-md border px-2 py-1.5 ${
                          active
                            ? "border-accent/50 bg-accent-muted"
                            : "border-edge-1 bg-surface-0/50"
                        }`}
                      >
                        <div className="flex items-baseline justify-between">
                          <span
                            className={`font-mono text-[11px] font-bold ${
                              active ? "text-accent" : "text-ink-1"
                            }`}
                          >
                            {letter}
                          </span>
                          <span className="font-mono text-[9px] text-ink-3">{range}</span>
                        </div>
                        <div className="text-[9px] text-ink-3">{meaning}</div>
                      </div>
                    );
                  })}
                </div>
              </div>
              <div className="mt-4 border-t border-edge-1 pt-3 font-mono text-[10px] text-ink-3">
                engine {report.engine} · {report.limits.max_steps} max trials ·{" "}
                {report.limits.budget_seconds}s budget · static only
              </div>
            </Card>
          </div>
        </>
      )}
    </div>
  );
}
