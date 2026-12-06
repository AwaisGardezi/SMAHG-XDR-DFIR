import { useEffect, useState } from "react";

/* ══════════════════════════════════════════════════════════════════════════
   LivePipeline — a self-playing run of the real 14-stage state machine.

   The platform's whole claim is that analysis is observable, so the marketing
   page shouldn't *describe* the pipeline in static cards — it should show one
   running. Every line below mirrors a stage the API actually writes.
   ══════════════════════════════════════════════════════════════════════════ */

type Stage = { name: string; detail: string };

const STAGES: Stage[] = [
  { name: "SUBMITTED", detail: "invoice_9634.exe · 412 KB" },
  { name: "HASHING", detail: "sha256 3f2a9c1b…f3a2b" },
  { name: "INTELLIGENCE_LOOKUP", detail: "MalwareBazaar · family unresolved" },
  { name: "STATIC_ANALYSIS", detail: "PE32+ · 7 sections · entropy 7.41 · packed" },
  { name: "YARA_ANALYSIS", detail: "3 matches · win_crypto_stealer" },
  { name: "SANDBOX_QUEUED", detail: "clone smahg-win10-base → snapshot restored" },
  { name: "SANDBOX_RUNNING", detail: "detonating · 42s · headless" },
  { name: "BEHAVIOR_PROCESSING", detail: "61 events · 9 processes · 4 endpoints" },
  { name: "IOC_EXTRACTION", detail: "8 IOCs · 3 domains · 2 hashes" },
  { name: "CORRELATION", detail: "process → file → network chain resolved" },
  { name: "ATT&CK_MAPPING", detail: "T1059 · T1547 · T1071" },
  { name: "RISK_SCORING", detail: "34.5 / 100 · SUSPICIOUS" },
  { name: "REPORT_GENERATION", detail: "report + Sigma/YARA/Suricata bundle" },
  { name: "COMPLETED", detail: "case SMAHG-2026-0918 opened" },
];

const STAGE_MS = 380;
const HOLD_MS = 2600;

function usePrefersReducedMotion() {
  const [reduced, setReduced] = useState(false);
  useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    setReduced(mq.matches);
    const on = () => setReduced(mq.matches);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);
  return reduced;
}

export default function LivePipeline() {
  // `done` = how many stages have completed; the one at that index is running.
  const [done, setDone] = useState(0);
  const [paused, setPaused] = useState(false);
  const reduced = usePrefersReducedMotion();

  useEffect(() => {
    if (reduced) {
      setDone(STAGES.length);
      return;
    }
    if (paused) return;
    const finished = done >= STAGES.length;
    const t = window.setTimeout(
      () => setDone(finished ? 0 : done + 1),
      finished ? HOLD_MS : STAGE_MS,
    );
    return () => window.clearTimeout(t);
  }, [done, paused, reduced]);

  const pct = Math.round((Math.min(done, STAGES.length) / STAGES.length) * 100);
  const running = done < STAGES.length;
  const current = STAGES[Math.min(done, STAGES.length - 1)];

  return (
    <div
      className="glass overflow-hidden"
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
      onFocusCapture={() => setPaused(true)}
      onBlurCapture={() => setPaused(false)}
      role="img"
      aria-label={`An SMahg analysis run progressing through ${STAGES.length} stages, from submission to a completed report.`}
    >
      {/* ── Console chrome ── */}
      <div className="flex items-center gap-3 border-b border-edge-1 bg-surface-2/60 px-4 py-2.5">
        <span className="flex gap-1.5" aria-hidden>
          <span className="h-2 w-2 rounded-full bg-red-500/60" />
          <span className="h-2 w-2 rounded-full bg-amber/60" />
          <span className="h-2 w-2 rounded-full bg-green/60" />
        </span>
        <span className="hash-mono truncate text-[10.5px] text-ink-3">
          analysis · run_9f3a21c4
        </span>
        <span className="ml-auto flex shrink-0 items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider">
          <span
            className={`h-1.5 w-1.5 rounded-full ${
              running ? "bg-accent animate-pulse-dot" : "bg-green glow-dot"
            }`}
          />
          <span className={running ? "text-accent" : "text-green"}>
            {running ? "running" : "complete"}
          </span>
        </span>
      </div>

      {/* ── Progress ── */}
      <div className="border-b border-edge-1 px-4 py-3">
        <div className="flex items-baseline justify-between">
          <span className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
            stage {Math.min(done + (running ? 1 : 0), STAGES.length)} / {STAGES.length}
          </span>
          <span className="hash-mono text-[11px] font-semibold text-accent">{pct}%</span>
        </div>
        <div className="mt-2 h-1 overflow-hidden rounded-full bg-surface-3">
          <div
            className="h-full rounded-full bg-gradient-to-r from-accent-dim via-accent to-sky-300 transition-[width] duration-300 ease-out"
            style={{ width: `${pct}%` }}
          />
        </div>
        <div className="hash-mono mt-2 truncate text-[11px] text-ink-2">
          <span className="text-accent">›</span> {current.name.toLowerCase()}
          <span className="text-ink-3"> — {current.detail}</span>
        </div>
      </div>

      {/* ── Stage log ── */}
      <ol className="max-h-[21rem] overflow-y-auto px-3 py-2.5" aria-hidden>
        {STAGES.map((s, i) => {
          const state = i < done ? "done" : i === done ? "running" : "pending";
          return (
            <li
              key={s.name}
              className={`flex items-center gap-2.5 rounded-md px-2 py-1.5 text-[11px] transition-colors duration-200 ${
                state === "running" ? "bg-accent-muted" : ""
              }`}
            >
              <span className="flex h-3.5 w-3.5 shrink-0 items-center justify-center">
                {state === "done" && (
                  <svg
                    viewBox="0 0 16 16"
                    className="h-3 w-3 text-green"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="2.4"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  >
                    <path d="M3.5 8.5l3 3 6-7" />
                  </svg>
                )}
                {state === "running" && (
                  <span className="h-2.5 w-2.5 animate-spin rounded-full border-[1.5px] border-accent/30 border-t-accent" />
                )}
                {state === "pending" && <span className="h-1.5 w-1.5 rounded-full bg-edge-2" />}
              </span>

              <span
                className={`hash-mono w-[13.5rem] shrink-0 truncate ${
                  state === "pending"
                    ? "text-ink-3/70"
                    : state === "running"
                      ? "font-semibold text-accent"
                      : "text-ink-1"
                }`}
              >
                {s.name}
              </span>

              <span
                className={`min-w-0 flex-1 truncate ${
                  state === "pending" ? "text-ink-3/50" : "text-ink-2"
                }`}
              >
                {state === "pending" ? "" : s.detail}
              </span>
            </li>
          );
        })}
      </ol>

      <div className="flex items-center justify-between border-t border-edge-1 px-4 py-2.5 text-[10px] text-ink-3">
        <span>{paused && !reduced ? "paused — hover off to resume" : "self-playing demonstration"}</span>
        <span className="hash-mono">evidence written per stage</span>
      </div>
    </div>
  );
}
