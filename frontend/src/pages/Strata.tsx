import { useEffect, useMemo, useRef, useState } from "react";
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
  StrataCatalog,
  StrataCoverage,
  StrataPhase,
  StrataPhaseId,
  StrataPlan,
  StrataPlaybook,
  StrataTarget,
} from "../types";

/* ══════════════════════════════════════════════════════════════════════════
   STRATA — reverse-engineering method engine

   Reverse engineering usually fails on ordering, not on skill: reading strings
   in a packed binary, auditing Kotlin before the DEX is decoded, diffing a web
   server that is still inside a squashfs image. This page encodes the order.

   The interface is a stratigraphic column: six layers, each one deeper and more
   expensive than the last. Pick a layer to see the toolchain that opens it, the
   evidence it must produce, and the decision that tells you to change track.
   ══════════════════════════════════════════════════════════════════════════ */

const PHASE_TONE: Record<StrataPhaseId, { band: string; text: string; border: string; glow: string }> = {
  frame: {
    band: "from-slate-500/70 to-slate-400/30",
    text: "text-slate-300",
    border: "border-slate-400/40",
    glow: "bg-slate-400",
  },
  fingerprint: {
    band: "from-sky-500/70 to-sky-400/30",
    text: "text-sky-300",
    border: "border-sky-400/40",
    glow: "bg-sky-400",
  },
  map: {
    band: "from-accent/70 to-accent/30",
    text: "text-accent",
    border: "border-accent/40",
    glow: "bg-accent",
  },
  decompile: {
    band: "from-violet/70 to-violet/30",
    text: "text-violet",
    border: "border-violet/40",
    glow: "bg-violet",
  },
  observe: {
    band: "from-amber/70 to-amber/30",
    text: "text-amber",
    border: "border-amber/40",
    glow: "bg-amber",
  },
  prove: {
    band: "from-green/70 to-green/30",
    text: "text-green",
    border: "border-green/40",
    glow: "bg-green",
  },
};

function bytes(value: number): string {
  if (value >= 1024 * 1024) return `${(value / 1024 / 1024).toFixed(2)} MB`;
  if (value >= 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${value} B`;
}

function pct(value: number, digits = 0): string {
  return `${(value * 100).toFixed(digits)}%`;
}

/* ── command block ──────────────────────────────────────────────────────── */
function CommandBlock({ command }: { command: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      /* clipboard can be blocked; the text stays selectable */
    }
  };
  return (
    <div className="group relative rounded-lg border border-edge-1 bg-surface-0">
      <pre className="overflow-x-auto px-3 py-2.5 pr-16 font-mono text-[11px] leading-relaxed text-ink-1">
        {command}
      </pre>
      <button
        type="button"
        onClick={copy}
        className="absolute right-2 top-2 rounded border border-edge-2 bg-surface-2 px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-wider text-ink-3 transition hover:border-accent/50 hover:text-accent"
        aria-label={`Copy command: ${command}`}
      >
        {copied ? "copied" : "copy"}
      </button>
    </div>
  );
}

/* ── target picker ──────────────────────────────────────────────────────── */
function TargetPicker({
  targets,
  selected,
  onSelect,
}: {
  targets: StrataTarget[];
  selected: string | null;
  onSelect: (id: string) => void;
}) {
  const [query, setQuery] = useState("");
  const groups = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const filtered = needle
      ? targets.filter(
          (target) =>
            target.label.toLowerCase().includes(needle) ||
            target.subtitle.toLowerCase().includes(needle) ||
            target.aliases.some((alias) => alias.includes(needle)),
        )
      : targets;
    const map = new Map<string, { label: string; rows: StrataTarget[] }>();
    for (const target of filtered) {
      const entry = map.get(target.family) ?? { label: target.family_label, rows: [] };
      entry.rows.push(target);
      map.set(target.family, entry);
    }
    return Array.from(map.values());
  }, [targets, query]);

  return (
    <div className="space-y-4">
      <input
        value={query}
        onChange={(event) => setQuery(event.target.value)}
        placeholder="Filter classes — try “apk”, “firmware”, “driver”, “model”…"
        className="w-full rounded-lg border border-edge-2 bg-surface-1/70 px-3 py-2 text-[13px] text-ink-0 placeholder:text-ink-3 focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20"
        aria-label="Filter artefact classes"
      />
      {groups.length === 0 && (
        <div className="text-[12px] text-ink-3">No class matches that filter.</div>
      )}
      {groups.map((group) => (
        <div key={group.label}>
          <div className="mb-2 text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
            {group.label}
          </div>
          <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
            {group.rows.map((target) => {
              const active = target.id === selected;
              return (
                <button
                  key={target.id}
                  type="button"
                  onClick={() => onSelect(target.id)}
                  className={`rounded-lg border px-3 py-2.5 text-left transition ${
                    active
                      ? "border-accent/60 bg-accent-muted"
                      : "border-edge-1 bg-surface-1/50 hover:border-edge-3 hover:bg-surface-2/60"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <span
                      className={`text-[12px] font-semibold ${active ? "text-accent" : "text-ink-0"}`}
                    >
                      {target.label}
                    </span>
                    <span className="shrink-0 font-mono text-[9px] text-ink-3">
                      {target.platform_executable}/{target.phases}
                    </span>
                  </div>
                  <div className="mt-0.5 truncate text-[10px] text-ink-2">{target.subtitle}</div>
                  <div className="mt-1.5 h-1 overflow-hidden rounded-full bg-surface-3">
                    <div
                      className={`h-full rounded-full ${active ? "bg-accent" : "bg-edge-3"}`}
                      style={{ width: `${Math.max(4, target.coverage * 100)}%` }}
                    />
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      ))}
    </div>
  );
}

/* ── phase rail ─────────────────────────────────────────────────────────── */
function PhaseRail({
  phases,
  active,
  onSelect,
}: {
  phases: StrataPhase[];
  active: StrataPhaseId;
  onSelect: (id: StrataPhaseId) => void;
}) {
  return (
    <div className="space-y-1">
      {phases.map((phase, index) => {
        const tone = PHASE_TONE[phase.id];
        const selected = phase.id === active;
        return (
          <button
            key={phase.id}
            type="button"
            onClick={() => onSelect(phase.id)}
            className={`relative flex w-full items-start gap-2.5 rounded-lg border px-3 py-2.5 text-left transition ${
              selected
                ? `${tone.border} bg-surface-2/80`
                : "border-transparent hover:border-edge-2 hover:bg-surface-2/40"
            }`}
            aria-current={selected ? "step" : undefined}
          >
            <span className="flex flex-col items-center">
              <span
                className={`flex h-6 w-6 items-center justify-center rounded-full border text-[10px] font-bold ${
                  selected ? `${tone.border} ${tone.text}` : "border-edge-2 text-ink-3"
                }`}
              >
                {index + 1}
              </span>
              {index < phases.length - 1 && (
                <span className="mt-1 h-6 w-px bg-edge-2" aria-hidden />
              )}
            </span>
            <span className="min-w-0">
              <span
                className={`block text-[12px] font-semibold ${
                  selected ? tone.text : "text-ink-1"
                }`}
              >
                {phase.label}
              </span>
              <span className="mt-0.5 block truncate text-[10px] text-ink-3">
                {phase.question}
              </span>
              {phase.observed.length > 0 && (
                <span className="mt-1 inline-flex items-center gap-1 rounded border border-green/30 bg-green-muted px-1.5 py-0.5 text-[9px] font-semibold text-green">
                  evidence attached
                </span>
              )}
            </span>
          </button>
        );
      })}
    </div>
  );
}

/* ── phase detail ───────────────────────────────────────────────────────── */
function PhaseDetail({ phase }: { phase: StrataPhase }) {
  const tone = PHASE_TONE[phase.id];
  return (
    <div className="space-y-4">
      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className={`text-[10px] font-bold uppercase tracking-[0.18em] ${tone.text}`}>
            {phase.glyph} {phase.label}
          </span>
          {phase.module && (
            <Link
              to={phase.module.path}
              className="rounded border border-accent/40 bg-accent-muted px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wider text-accent transition hover:brightness-110"
            >
              run here · {phase.module.label}
            </Link>
          )}
          {phase.external && (
            <span className="rounded border border-amber/40 bg-amber-muted px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wider text-amber">
              external tool or device
            </span>
          )}
          {phase.satisfied && (
            <span className="rounded border border-green/40 bg-green-muted px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wider text-green">
              pre-filled from your sample
            </span>
          )}
        </div>
        <h3 className="mt-2 text-[15px] font-semibold leading-snug text-ink-0">
          {phase.question}
        </h3>
        <p className="mt-1.5 text-[12px] leading-relaxed text-ink-2">{phase.why}</p>
      </div>

      {phase.observed.length > 0 && (
        <div className="rounded-lg border border-green/30 bg-green-muted/25 px-3.5 py-3">
          <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-green">
            Observed on this sample
          </div>
          <ul className="mt-2 space-y-1">
            {phase.observed.map((line) => (
              <li key={line} className="flex gap-2 font-mono text-[11px] leading-relaxed text-ink-1">
                <span className="text-green">›</span>
                <span className="min-w-0 break-words">{line}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {phase.tools.length > 0 && (
        <div>
          <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
            Toolchain
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            {phase.tools.map((tool) => (
              <span
                key={tool}
                className="rounded border border-edge-2 bg-surface-1 px-2 py-1 font-mono text-[10px] text-ink-1"
              >
                {tool}
              </span>
            ))}
          </div>
        </div>
      )}

      {phase.commands.length > 0 && (
        <div>
          <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
            Commands
          </div>
          <div className="mt-1.5 space-y-1.5">
            {phase.commands.map((command) => (
              <CommandBlock key={command} command={command} />
            ))}
          </div>
          <p className="mt-1.5 text-[10px] text-ink-3">
            Placeholders like <span className="font-mono">sample.apk</span> are literal — substitute
            your artefact path.
          </p>
        </div>
      )}

      {phase.look_for.length > 0 && (
        <div>
          <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
            What you are looking for
          </div>
          <ul className="mt-1.5 space-y-1.5">
            {phase.look_for.map((item) => (
              <li key={item} className="flex gap-2 text-[11.5px] leading-relaxed text-ink-1">
                <span className={`mt-1.5 h-1 w-1 shrink-0 rounded-full ${tone.glow}`} />
                {item}
              </li>
            ))}
          </ul>
        </div>
      )}

      {phase.checkpoint && (
        <div className="rounded-lg border border-amber/40 bg-amber-muted/30 px-3.5 py-3">
          <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-amber">
            Decision checkpoint
          </div>
          <p className="mt-1 text-[12px] leading-relaxed text-ink-0">{phase.checkpoint}</p>
        </div>
      )}

      {phase.note && (
        <p className="text-[11px] leading-relaxed text-ink-2">{phase.note}</p>
      )}

      {phase.evidence && (
        <div className="border-t border-edge-1 pt-3">
          <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
            Evidence to record
          </div>
          <p className="mt-1 text-[11.5px] leading-relaxed text-ink-1">{phase.evidence}</p>
        </div>
      )}
    </div>
  );
}

/* ── playbook ───────────────────────────────────────────────────────────── */
function Playbook({ book }: { book: StrataPlaybook }) {
  const [active, setActive] = useState<StrataPhaseId>("frame");
  useEffect(() => {
    setActive("frame");
  }, [book.id]);
  const phase = book.phases.find((row) => row.id === active) ?? book.phases[0];

  return (
    <div className="grid gap-5 lg:grid-cols-[220px_minmax(0,1fr)]">
      <div>
        <PhaseRail phases={book.phases} active={phase.id} onSelect={setActive} />
      </div>
      <div className="min-w-0 space-y-5">
        <PhaseDetail phase={phase} />
        <div className="grid gap-3 border-t border-edge-1 pt-4 sm:grid-cols-2">
          <div>
            <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
              Pitfalls
            </div>
            <ul className="mt-1.5 space-y-1.5">
              {book.pitfalls.map((pitfall) => (
                <li key={pitfall} className="flex gap-2 text-[11px] leading-relaxed text-ink-2">
                  <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-red" />
                  {pitfall}
                </li>
              ))}
            </ul>
          </div>
          <div>
            <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
              Deliverable
            </div>
            <p className="mt-1.5 text-[11px] leading-relaxed text-ink-1">{book.deliverable}</p>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {book.signatures.map((signature) => (
                <span
                  key={signature}
                  className="rounded border border-edge-2 bg-surface-0 px-1.5 py-0.5 font-mono text-[9px] text-ink-3"
                >
                  {signature}
                </span>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

/* ── page ───────────────────────────────────────────────────────────────── */
export default function Strata() {
  const toast = useToast();
  const inputRef = useRef<HTMLInputElement>(null);
  const [catalog, setCatalog] = useState<StrataCatalog | null>(null);
  const [coverage, setCoverage] = useState<StrataCoverage | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [book, setBook] = useState<StrataPlaybook | null>(null);
  const [plan, setPlan] = useState<StrataPlan | null>(null);
  const [pickerOpen, setPickerOpen] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const [catalogue, matrix] = await Promise.all([api.strataTargets(), api.strataCoverage()]);
        if (cancelled) return;
        setCatalog(catalogue);
        setCoverage(matrix);
        const first = catalogue.targets[0]?.id ?? null;
        setSelected(first);
      } catch (exc) {
        if (!cancelled) setError(exc instanceof ApiError ? exc.message : "Could not load the catalogue");
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!selected) return;
    let cancelled = false;
    (async () => {
      try {
        const loaded = await api.strataPlaybook(selected);
        if (!cancelled) setBook(loaded);
      } catch (exc) {
        if (!cancelled) setError(exc instanceof ApiError ? exc.message : "Could not load that playbook");
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [selected]);

  const runPlan = async (file: File) => {
    setLoading(true);
    setError("");
    try {
      const result = await api.strataPlan(file);
      setPlan(result);
      setBook(result);
      setSelected(result.id);
      setPickerOpen(false);
      const candidate = result.routing.candidates[0];
      toast.success(
        `Routed to ${result.label} (${pct(candidate?.confidence ?? 0)} confidence)`,
      );
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "Planning failed");
    } finally {
      setLoading(false);
    }
  };

  const choose = (id: string) => {
    setSelected(id);
    setPlan(null);
    setPickerOpen(false);
  };

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="STRATA · Reverse-Engineering Method Engine"
        title="Every artefact has layers. Open the right one first."
        desc="Reverse engineering usually fails on ordering, not skill: reading strings in a packed binary, auditing Kotlin before the DEX is decoded, diffing a web server still inside a squashfs image. STRATA routes any artefact to its class, then gives the six-phase method — toolchain, evidence and the decision point where you change track."
        actions={
          <div className="flex items-center gap-2">
            <span className="rounded-lg border border-edge-2 bg-surface-1/60 px-3 py-1.5 font-mono text-[10px] uppercase tracking-[0.16em] text-ink-2">
              {catalog ? `${catalog.targets.length} classes` : "loading"}
            </span>
            <button
              type="button"
              className={btnPrimary}
              onClick={() => inputRef.current?.click()}
              disabled={loading}
            >
              {loading ? "Routing…" : "Plan from a file"}
            </button>
            <input
              ref={inputRef}
              type="file"
              className="hidden"
              onChange={(event) => {
                const file = event.target.files?.[0];
                if (file) void runPlan(file);
                event.target.value = "";
              }}
            />
          </div>
        }
      />

      {error && <ErrorText message={error} />}

      {plan && (
        <Card title="Routing">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-start">
            <div className="min-w-0 flex-1 space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded border border-accent/40 bg-accent-muted px-2 py-1 text-[11px] font-semibold text-accent">
                  {plan.label}
                </span>
                <span className="font-mono text-[10px] text-ink-3">
                  {plan.sample.filename} · {bytes(plan.sample.size)} · confidence{" "}
                  {pct(plan.routing.confidence)}
                </span>
              </div>
              {plan.live && (
                <div className="flex flex-wrap gap-x-5 gap-y-1 font-mono text-[10px] text-ink-2">
                  <span>
                    format <span className="text-ink-0">{plan.live.label ?? plan.live.format}</span>
                  </span>
                  <span>
                    verdict <span className="text-ink-0">{plan.live.verdict ?? "—"}</span>
                  </span>
                  <span>
                    score <span className="text-ink-0">{plan.live.score ?? "—"}</span>
                  </span>
                  <span>
                    findings <span className="text-ink-0">{plan.live.findings}</span>
                  </span>
                  <span className="text-ink-3">{plan.live.duration_ms} ms</span>
                </div>
              )}
            </div>
            <div className="w-full shrink-0 space-y-1.5 lg:w-72">
              <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
                Other candidates
              </div>
              {plan.routing.candidates
                .filter((row) => row.id !== plan.id)
                .map((row) => (
                  <button
                    key={row.id}
                    type="button"
                    onClick={() => choose(row.id)}
                    className="flex w-full items-center justify-between gap-2 rounded border border-edge-1 bg-surface-0/60 px-2 py-1.5 text-left transition hover:border-edge-3"
                  >
                    <span className="min-w-0">
                      <span className="block truncate text-[11px] text-ink-1">{row.label}</span>
                      <span className="block truncate text-[9px] text-ink-3">
                        {row.reasons[0] ?? ""}
                      </span>
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-ink-3">
                      {pct(row.confidence)}
                    </span>
                  </button>
                ))}
              {plan.routing.candidates.length <= 1 && (
                <div className="text-[10px] text-ink-3">No competing class scored above zero.</div>
              )}
              {plan.routing.ambiguous && (
                <div className="rounded border border-amber/40 bg-amber-muted px-2 py-1.5 text-[10px] leading-relaxed text-amber">
                  Evidence is tied between {plan.routing.candidates.filter((row) => row.tied).length}{" "}
                  classes — the extension or marker is shared. Confirm the class before trusting the
                  playbook.
                </div>
              )}
            </div>
          </div>
        </Card>
      )}

      <Card
        title={selected ? "Playbook" : "Choose an artefact class"}
        right={
          <div className="flex items-center gap-2">
            {book && (
              <span className="font-mono text-[10px] text-ink-3">
                {book.coverage.platform_executable}/{book.coverage.phases} phases run here
              </span>
            )}
            <button
              type="button"
              className="font-mono text-[10px] uppercase tracking-wider text-ink-3 transition hover:text-accent"
              onClick={() => setPickerOpen((value) => !value)}
            >
              {pickerOpen ? "hide classes" : "change class"}
            </button>
          </div>
        }
      >
        {pickerOpen && catalog && (
          <TargetPicker targets={catalog.targets} selected={selected} onSelect={choose} />
        )}

        {!pickerOpen && book && (
          <div className="space-y-5">
            <div className="flex flex-wrap items-end justify-between gap-3 border-b border-edge-1 pb-3">
              <div>
                <h2 className="text-[15px] font-semibold text-ink-0">{book.label}</h2>
                <p className="text-[11px] text-ink-2">{book.subtitle}</p>
              </div>
              <span className="rounded border border-edge-2 bg-surface-0 px-2 py-0.5 font-mono text-[9px] uppercase tracking-wider text-ink-3">
                {book.family_label}
              </span>
            </div>
            <p className="text-[12px] leading-relaxed text-ink-2">{book.why}</p>
            <Playbook book={book} />
          </div>
        )}

        {!pickerOpen && !book && (
          <div className="flex items-center gap-3 text-[12px] text-ink-2">
            <Spinner label="" /> Loading playbook…
          </div>
        )}

        {pickerOpen && !catalog && (
          <div className="flex items-center gap-3 text-[12px] text-ink-2">
            <Spinner label="" /> Loading catalogue…
          </div>
        )}
      </Card>

      {coverage && (
        <Card
          title="Platform coverage"
          right={
            <span className="font-mono text-[10px] text-ink-3">
              {pct(coverage.platform_ratio)} of all phases run here
            </span>
          }
        >
          <div className="mb-4 h-2 overflow-hidden rounded-full bg-surface-3">
            <div
              className="h-full rounded-full bg-gradient-to-r from-accent to-accent-hover"
              style={{ width: `${coverage.platform_ratio * 100}%` }}
            />
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[11px]">
              <thead>
                <tr className="border-b border-edge-1 text-[9px] uppercase tracking-wider text-ink-3">
                  <th className="py-1.5 pr-3 font-semibold">Class</th>
                  <th className="py-1.5 pr-3 font-semibold">Runs here</th>
                  <th className="py-1.5 pr-3 font-semibold">Manual tool</th>
                  <th className="py-1.5 font-semibold">Needs a device</th>
                </tr>
              </thead>
              <tbody>
                {coverage.matrix.map((row) => (
                  <tr key={row.id} className="border-b border-edge-1/60">
                    <td className="py-1.5 pr-3 text-ink-1">{row.label}</td>
                    <td className="py-1.5 pr-3 font-mono text-[10px] text-green">
                      {row.executable.length ? row.executable.join(", ") : "—"}
                    </td>
                    <td className="py-1.5 pr-3 font-mono text-[10px] text-ink-2">
                      {row.manual.length ? row.manual.join(", ") : "—"}
                    </td>
                    <td className="py-1.5 font-mono text-[10px] text-amber">
                      {row.external.length ? row.external.join(", ") : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-3 text-[10px] leading-relaxed text-ink-3">{coverage.note}</p>
        </Card>
      )}

      {!catalog && !error && (
        <EmptyState
          title="Loading the method catalogue"
          hint="Sixteen artefact classes, six phases each."
        />
      )}
    </div>
  );
}
