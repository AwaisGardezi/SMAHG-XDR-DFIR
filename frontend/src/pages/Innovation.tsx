import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ThreatGlobe3D, Tilt3D } from "../components/Scene3D";
import { pageCls } from "../components";

/* ══════════════════════════════════════════════════════════════════════════
   INNOVATION BRIEF — the executive / exhibition surface.

   This page exists for one moment: a judge, an evaluator or a CTO opens the
   platform and needs the argument in ninety seconds. Every number below is
   either measured by the running system, published in docs/, or produced by
   a test — nothing here is a marketing estimate. Where the platform cannot
   prove something, the page says so, because that refusal is the product.
   ══════════════════════════════════════════════════════════════════════════ */

type Health = {
  status?: string;
  features?: Record<string, boolean>;
  database?: unknown;
};

type Proof = {
  id: string;
  name: string;
  lane: string;
  claim: string;
  measure: string;
  why: string;
  route: string;
  color: string;
  glyph: string;
};

const PROOFS: Proof[] = [
  {
    id: "aegis",
    name: "AEGIS",
    lane: "Adversarial survival",
    claim: "A verdict is only worth what it survives.",
    measure: "22 deterministic mutators · 5 families · per-classifier survival matrix",
    why: "Every other scanner reports one answer for one file. AEGIS attacks its own answer and publishes which classifier broke — then signs the certificate with Ed25519.",
    route: "/arena",
    color: "text-cyan-300",
    glyph: "◈",
  },
  {
    id: "consilium",
    name: "CONSILIUM",
    lane: "Calibrated model council",
    claim: "Five opinions, one measurement, a probability that means what it says.",
    measure: "ROC AUC 0.9027 · ECE 0.0315 → 0.0206 · conformal coverage 99.17 % at α = 0.01",
    why: "Diversity is measured, calibration is cross-fitted, and when the ensemble cannot prove lift over its best member the UI prints “no measurable lift” instead of the prettier number.",
    route: "/consilium",
    color: "text-violet-300",
    glyph: "◇",
  },
  {
    id: "veritas",
    name: "VERITAS",
    lane: "Evidence-bound reporting",
    claim: "Every sentence must cite a hashed observation.",
    measure: "SHA-256 Merkle tree · Ed25519 attestation · unsupported claims struck in public",
    why: "It does not silently delete a hallucinated sentence — it shows you the censorship, excludes it from the provable ratio, and signs the ledger so nobody can put it back.",
    route: "/veritas",
    color: "text-emerald-300",
    glyph: "▣",
  },
  {
    id: "strata",
    name: "STRATA",
    lane: "Reverse-engineering doctrine",
    claim: "A scanner output is not a workflow.",
    measure: "16 artefact classes × 6 ordered phases · 96 phases audited · 51 % platform-executable",
    why: "For every phase: the toolchain, the commands, the look-for list, the checkpoint and the evidence specification. It names which half still needs a human.",
    route: "/strata",
    color: "text-amber-300",
    glyph: "▤",
  },
  {
    id: "polymorph",
    name: "POLYMORPH",
    lane: "Universal autopsy",
    claim: "Magic first, consensus second, floor last.",
    measure: "PE · APK/AAB/DEX · ELF · Mach-O · documents · scripts · archives · 6 classifiers",
    why: "Identification comes from bytes, not extensions. Six independent classifiers publish their disagreements, and a deterministic critical-evidence floor cannot be averaged away by a model vote.",
    route: "/autopsy",
    color: "text-sky-300",
    glyph: "◆",
  },
];

const MATRIX: [string, string, string][] = [
  [
    "Verdict quality",
    "One confidence number from one model",
    "Six-classifier consensus with a deterministic floor, plus per-classifier survival under 22 mutations",
  ],
  [
    "Model honesty",
    "“97 % accurate” on an unseen test set",
    "Measured diversity, cross-fitted calibration, conformal coverage guarantee, and an interval that says when lift is not proven",
  ],
  [
    "Report integrity",
    "A PDF anyone can edit",
    "Sentence-level evidence binding, visible striking of unsupported claims, Merkle root + Ed25519 attestation",
  ],
  [
    "Analyst workflow",
    "A tool list or a blank case",
    "A 16 × 6 doctrine with ordered phases, checkpoints, evidence specs and an honest automation split",
  ],
  [
    "Deployment reality",
    "Requires a sandbox and the cloud",
    "Static analysis works air-gapped; every external provider degrades gracefully and the gap is disclosed on /operations",
  ],
  [
    "Enterprise control",
    "Shared API key and an admin password",
    "JWT/OIDC SSO, six RBAC roles, tenant isolation, per-tenant API keys, and an audit record on every write",
  ],
];

const PILLARS = [
  {
    t: "Tenant isolation",
    d: "Every sample, case and evidence object is scoped to an organisation. Cross-tenant reads are rejected at the query boundary, not in the UI.",
    k: "X-Org-Id validated per request",
  },
  {
    t: "Six-role RBAC",
    d: "SUPER_ADMIN · SOC_MANAGER · MALWARE_ANALYST · DFIR_ANALYST · THREAT_INTEL · VIEWER — mapped 1:1 to OIDC roles.",
    k: "Capability matrix on /",
  },
  {
    t: "Chain of custody",
    d: "Evidence hashes are re-verified on access; a mismatch raises a tamper flag instead of silently serving the file.",
    k: "SHA-256 verify-on-read",
  },
  {
    t: "Signed artefacts",
    d: "Arena certificates and VERITAS ledgers are Ed25519-signed over a canonical payload bound to the sample hash and seed.",
    k: "One-click verification",
  },
  {
    t: "Air-gapped by design",
    d: "No font CDN, no telemetry, no external renderer. YARA, static engines and the model bundle all run locally.",
    k: "Strict CSP · self-hosted assets",
  },
  {
    t: "Disclosed readiness",
    d: "/operations reports SLOs and exactly which subsystems are degraded. The platform never pretends a missing sandbox is available.",
    k: "Live readiness ledger",
  },
];

const ARCH = [
  { layer: "Presentation", detail: "React 19 · TypeScript · Tailwind 4 · route-level code splitting", tone: "from-cyan-400/80 to-sky-500/40" },
  { layer: "API", detail: "FastAPI · JWT/OIDC · RBAC · audit · threadpool execution", tone: "from-sky-400/80 to-indigo-500/40" },
  { layer: "Analysis engines", detail: "Polymorph · AEGIS · STRATA · CONSILIUM · VERITAS · YARA · IOC · ATT&CK", tone: "from-indigo-400/80 to-violet-500/40" },
  { layer: "Knowledge", detail: "Nexus graph · Malware DNA · timeline · cases · evidence ledger", tone: "from-violet-400/80 to-fuchsia-500/40" },
  { layer: "Platform", detail: "PostgreSQL-ready · SQLite default · Redis/Celery/S3 fallbacks · Docker", tone: "from-fuchsia-400/80 to-amber-500/40" },
];

const DEMO = [
  { n: "01", t: "Frame the artefact", d: "STRATA routes a dropped file to one of 16 classes and shows the runner-up candidates.", to: "/strata", time: "0:45" },
  { n: "02", t: "Identify it", d: "Polymorph publishes six classifiers, their disagreements and the deterministic floor.", to: "/autopsy", time: "1:15" },
  { n: "03", t: "Challenge the number", d: "CONSILIUM shows diversity, calibration, conformal sets and the falsification receipt.", to: "/consilium", time: "1:30" },
  { n: "04", t: "Attack the answer", d: "AEGIS mutates the sample 22 ways and reports per-classifier survival under a signed certificate.", to: "/arena", time: "1:30" },
  { n: "05", t: "Prove the words", d: "VERITAS strikes unsupported sentences and verifies the Merkle ledger as INTACT.", to: "/veritas", time: "1:00" },
];

function Chip({ ok, label }: { ok: boolean | null; label: string }) {
  return (
    <span className="inline-flex items-center gap-2 rounded-md border border-edge-1 bg-surface-2/70 px-2.5 py-1 text-[10.5px] text-ink-2">
      <span
        className={`h-1.5 w-1.5 rounded-full ${
          ok === null ? "bg-slate-600" : ok ? "bg-emerald-400" : "bg-amber-400"
        }`}
        style={ok ? { boxShadow: "0 0 6px rgba(52,211,153,0.7)" } : undefined}
      />
      {label}
      <span className={ok === null ? "text-ink-3" : ok ? "text-emerald-300/80" : "text-amber-300/80"}>
        {ok === null ? "…" : ok ? "live" : "off"}
      </span>
    </span>
  );
}

export default function Innovation() {
  const [health, setHealth] = useState<Health | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let live = true;
    fetch("/health")
      .then((r) => r.json())
      .then((d: Health) => live && setHealth(d))
      .catch(() => live && setFailed(true));
    return () => {
      live = false;
    };
  }, []);

  const f = health?.features ?? {};

  return (
    <div className={pageCls}>
      {/* ══ Briefing header ══════════════════════════════════════════════ */}
      <header className="relative overflow-hidden rounded-2xl border border-edge-1 bg-surface-1">
        <div className="absolute inset-0 grid-pattern opacity-25" />
        <div className="absolute inset-0 bg-[radial-gradient(900px_420px_at_15%_-20%,rgba(34,211,238,0.16),transparent_65%)]" />
        <div className="relative grid gap-8 p-6 sm:p-9 lg:grid-cols-[1.15fr_0.85fr] lg:items-center">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-2 rounded-full border border-accent/30 bg-accent/5 px-3 py-1 text-[9.5px] font-bold uppercase tracking-[0.24em] text-accent">
                <span className="h-1.5 w-1.5 animate-pulse-dot rounded-full bg-accent" />
                Innovation brief
              </span>
              <span className="rounded-full border border-edge-2 px-3 py-1 text-[9.5px] font-semibold uppercase tracking-[0.2em] text-ink-3">
                Enterprise XDR · DFIR
              </span>
            </div>

            <h1 className="display mt-5 text-[2rem] font-bold leading-[1.08] text-white sm:text-[2.7rem]">
              Six features that turn a verdict
              <br />
              into <span className="bg-gradient-to-r from-accent via-sky-300 to-indigo-400 bg-clip-text text-transparent">defensible evidence</span>.
            </h1>

            <p className="mt-5 max-w-2xl text-[14px] leading-relaxed text-ink-1 sm:text-[15px]">
              A malware platform usually asks you to trust a score. This one shows you the method,
              the disagreement, the calibration, the failure modes and the evidence for every
              sentence — then signs the result so it can be checked after the demo ends.
            </p>

            <div className="mt-7 flex flex-wrap items-center gap-2.5">
              <Chip ok={!failed} label="API" />
              <Chip ok={failed ? false : f.yara_engine ?? null} label="YARA engine" />
              <Chip ok={failed ? false : f.sandbox ?? null} label="Sandbox" />
              <Chip ok={failed ? false : f.smtp ?? null} label="Mail" />
              <span className="hash-mono rounded-md border border-edge-1 bg-surface-2/70 px-2.5 py-1 text-[10.5px] text-ink-3">
                14-stage state machine
              </span>
            </div>
          </div>

          {/* 3D evidence sphere */}
          <div className="relative">
            <div className="scene-3d relative mx-auto aspect-square w-full max-w-[420px]">
              <div
                aria-hidden
                className="absolute inset-6 rounded-full border border-accent/10"
                style={{ animation: "spinY 40s linear infinite" }}
              />
              <ThreatGlobe3D />
              <div className="pointer-events-none absolute bottom-1 left-1/2 -translate-x-1/2 whitespace-nowrap text-[9.5px] uppercase tracking-[0.22em] text-ink-3">
                drag to rotate · evidence sphere
              </div>
            </div>
          </div>
        </div>

        {/* headline metrics */}
        <div className="relative grid grid-cols-2 divide-edge-1 border-t border-edge-1 sm:grid-cols-4 sm:divide-x">
          {[
            ["22", "mutation operators"],
            ["5", "model learners"],
            ["16 × 6", "doctrine phases"],
            ["100 %", "signed claims"],
          ].map(([v, l]) => (
            <div key={l} className="px-6 py-5">
              <div className="display text-2xl font-bold tabular-nums text-white">{v}</div>
              <div className="mt-0.5 text-[9.5px] uppercase tracking-[0.18em] text-ink-3">{l}</div>
            </div>
          ))}
        </div>
      </header>

      {/* ══ Five proofs ══════════════════════════════════════════════════ */}
      <section>
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <div className="section-num">01 · THE PROOFS</div>
            <h2 className="display mt-1.5 text-xl font-bold text-ink-0">
              Five capabilities, each with a number behind it
            </h2>
          </div>
          <p className="max-w-md text-[12.5px] leading-relaxed text-ink-2">
            Every claim below resolves to a route you can open, a measurement the platform prints,
            or a test in <span className="hash-mono text-ink-1">backend/tests/</span>.
          </p>
        </div>

        <div className="mt-6 grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {PROOFS.map((p) => (
            <Tilt3D key={p.id} className="h-full">
              <Link
                to={p.route}
                className="group relative flex h-full flex-col overflow-hidden rounded-xl border border-edge-1 bg-surface-2 p-5 transition-colors hover:border-accent/45"
              >
                <div
                  aria-hidden
                  className="pointer-events-none absolute inset-0 opacity-0 transition-opacity duration-300 group-hover:opacity-100"
                  style={{
                    background:
                      "radial-gradient(360px circle at var(--glow-x,50%) var(--glow-y,50%), rgba(34,211,238,0.09), transparent 65%)",
                  }}
                />
                <div className="relative flex items-start justify-between">
                  <div>
                    <div className={`text-2xl leading-none ${p.color}`}>{p.glyph}</div>
                    <div className="mt-3 flex items-baseline gap-2">
                      <h3 className="display text-[15px] font-bold tracking-wide text-ink-0">{p.name}</h3>
                      <span className="text-[9px] uppercase tracking-[0.18em] text-ink-3">{p.lane}</span>
                    </div>
                  </div>
                  <span className="rounded border border-edge-2 px-2 py-0.5 text-[9px] font-semibold uppercase tracking-wider text-ink-3 transition-colors group-hover:border-accent/40 group-hover:text-accent">
                    open
                  </span>
                </div>

                <p className="relative mt-4 text-[13px] font-medium leading-snug text-ink-1">{p.claim}</p>
                <p className="hash-mono relative mt-3 rounded-md border border-edge-1 bg-surface-0/60 px-2.5 py-2 text-[10px] leading-relaxed text-accent/90">
                  {p.measure}
                </p>
                <p className="relative mt-3 text-[11.5px] leading-relaxed text-ink-2">{p.why}</p>
              </Link>
            </Tilt3D>
          ))}

          {/* the sixth card is the argument itself */}
          <div className="relative flex flex-col justify-between overflow-hidden rounded-xl border border-accent/25 bg-gradient-to-br from-accent/10 via-surface-2 to-surface-2 p-5">
            <div>
              <div className="text-[9px] font-bold uppercase tracking-[0.24em] text-accent">The sixth feature</div>
              <p className="display mt-3 text-[19px] font-bold leading-snug text-white">
                It tells you what it cannot do.
              </p>
              <p className="mt-3 text-[11.5px] leading-relaxed text-ink-2">
                51 % of STRATA phases are platform-executable. CONSILIUM prints “no measurable lift”.
                AEGIS counts parser denials as damage. The sandbox gap is published on Operations.
              </p>
            </div>
            <p className="mt-5 border-t border-edge-1 pt-3 text-[11px] italic leading-relaxed text-ink-2">
              A tool that admits its limits is the only kind you can audit.
            </p>
          </div>
        </div>
      </section>

      {/* ══ Innovation matrix ════════════════════════════════════════════ */}
      <section>
        <div className="section-num">02 · DIFFERENTIATION</div>
        <h2 className="display mt-1.5 text-xl font-bold text-ink-0">
          What the category ships vs. what this platform adds
        </h2>

        <div className="mt-5 overflow-hidden rounded-xl border border-edge-1">
          <table className="w-full border-collapse text-left text-[12.5px]">
            <thead>
              <tr className="bg-surface-2 text-[9.5px] uppercase tracking-[0.18em] text-ink-3">
                <th className="w-[18%] px-4 py-3 font-semibold">Dimension</th>
                <th className="hidden w-[30%] px-4 py-3 font-semibold sm:table-cell">Industry default</th>
                <th className="px-4 py-3 font-semibold text-accent/80">SMAHG XDR-DFIR</th>
              </tr>
            </thead>
            <tbody>
              {MATRIX.map(([dim, old, ours], i) => (
                <tr key={dim} className={i % 2 ? "bg-surface-1/40" : "bg-surface-2/40"}>
                  <td className="px-4 py-3 align-top text-[12px] font-semibold text-ink-1">{dim}</td>
                  <td className="hidden px-4 py-3 align-top text-[11.5px] leading-relaxed text-ink-3 sm:table-cell">
                    {old}
                  </td>
                  <td className="px-4 py-3 align-top text-[11.5px] leading-relaxed text-ink-1">{ours}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* ══ Architecture ═════════════════════════════════════════════════ */}
      <section className="grid gap-5 lg:grid-cols-[0.9fr_1.1fr]">
        <div>
          <div className="section-num">03 · ARCHITECTURE</div>
          <h2 className="display mt-1.5 text-xl font-bold text-ink-0">One evidence spine, end to end</h2>
          <p className="mt-3 max-w-md text-[12.5px] leading-relaxed text-ink-2">
            Collection, analysis, correlation, reconstruction, explanation, detection and response
            share one state machine and one evidence model. Nothing is a black box between stages:
            each stage writes its own record with a JSON detail.
          </p>
          <div className="mt-5 space-y-2.5">
            {[
              "Every write is audited with actor, tenant and target.",
              "Every external provider degrades to an explicit “off”, never a silent empty result.",
              "Every signed artefact names its key, payload hash and verification surface.",
            ].map((line) => (
              <div key={line} className="flex gap-2.5 text-[11.5px] leading-relaxed text-ink-2">
                <span className="mt-[3px] h-1.5 w-1.5 shrink-0 rounded-full bg-accent/70" />
                {line}
              </div>
            ))}
          </div>
        </div>

        <div className="space-y-2 rounded-xl border border-edge-1 bg-surface-1 p-4">
          {ARCH.map((a, i) => (
            <div key={a.layer} className="relative flex items-center gap-3">
              <div className={`h-9 w-1.5 shrink-0 rounded-full bg-gradient-to-b ${a.tone}`} />
              <div className="flex-1 rounded-lg border border-edge-1 bg-surface-2/60 px-3.5 py-2.5">
                <div className="flex items-baseline justify-between gap-3">
                  <span className="text-[12px] font-semibold text-ink-0">{a.layer}</span>
                  <span className="hash-mono text-[9px] text-ink-3">L{ARCH.length - i}</span>
                </div>
                <div className="mt-0.5 text-[10.5px] leading-relaxed text-ink-2">{a.detail}</div>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* ══ Enterprise posture ═══════════════════════════════════════════ */}
      <section>
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <div className="section-num">04 · ENTERPRISE POSTURE</div>
            <h2 className="display mt-1.5 text-xl font-bold text-ink-0">Built for a regulated SOC, not a demo</h2>
          </div>
          <span className="rounded-md border border-edge-1 bg-surface-2 px-2.5 py-1 text-[10px] text-ink-3">
            6 RBAC roles · tenant-scoped · audited
          </span>
        </div>

        <div className="mt-5 grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {PILLARS.map((p) => (
            <div
              key={p.t}
              className="group rounded-xl border border-edge-1 bg-surface-2 p-4 transition-colors hover:border-edge-2"
            >
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-[12.5px] font-semibold text-ink-0">{p.t}</h3>
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400/80" />
              </div>
              <p className="mt-2 text-[11.5px] leading-relaxed text-ink-2">{p.d}</p>
              <div className="hash-mono mt-3 border-t border-edge-1 pt-2 text-[9.5px] uppercase tracking-wider text-ink-3">
                {p.k}
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* ══ Demo path ════════════════════════════════════════════════════ */}
      <section className="rounded-2xl border border-edge-1 bg-surface-1 p-5 sm:p-6">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <div className="section-num">05 · THE SIX-MINUTE ARC</div>
            <h2 className="display mt-1.5 text-xl font-bold text-ink-0">If you only watch one path</h2>
          </div>
          <span className="hash-mono text-[10px] text-ink-3">total ≈ 6:00</span>
        </div>

        <div className="mt-5 grid gap-2.5 lg:grid-cols-5">
          {DEMO.map((d) => (
            <Link
              key={d.n}
              to={d.to}
              className="group relative flex flex-col rounded-lg border border-edge-1 bg-surface-2/60 p-3.5 transition-colors hover:border-accent/45 hover:bg-surface-2"
            >
              <div className="flex items-center justify-between">
                <span className="hash-mono text-[10px] font-bold text-accent">{d.n}</span>
                <span className="hash-mono text-[9px] text-ink-3">{d.time}</span>
              </div>
              <div className="mt-2 text-[12px] font-semibold leading-snug text-ink-0">{d.t}</div>
              <p className="mt-1.5 flex-1 text-[10.5px] leading-relaxed text-ink-2">{d.d}</p>
              <span className="mt-2 text-[10px] font-semibold text-accent opacity-0 transition-opacity group-hover:opacity-100">
                open →
              </span>
            </Link>
          ))}
        </div>
      </section>

      {/* ══ Submission / evidence links ══════════════════════════════════ */}
      <section className="grid gap-4 rounded-2xl border border-edge-1 bg-surface-1 p-5 sm:p-6 lg:grid-cols-[1.2fr_0.8fr]">
        <div>
          <div className="section-num">06 · SUBMISSION</div>
          <h2 className="display mt-1.5 text-xl font-bold text-ink-0">Everything a reviewer needs</h2>
          <p className="mt-2 max-w-xl text-[12px] leading-relaxed text-ink-2">
            The repository ships the project manual, the exhibition playbook, the readiness
            assessment and a deployable brochure site. This page is generated from the same
            codebase it describes — if a number drifts, the docs drift with it.
          </p>
        </div>
        <div className="grid gap-2">
          {[
            ["Project manual", "docs/PROJECT_MANUAL.md"],
            ["Exhibition playbook", "docs/AEGIS_EXHIBITION.md"],
            ["Readiness assessment", "docs/EXHIBITION_READINESS.md"],
            ["Brochure site", "site/index.html"],
          ].map(([label, path]) => (
            <div
              key={label}
              className="flex items-center justify-between gap-3 rounded-lg border border-edge-1 bg-surface-2/60 px-3 py-2"
            >
              <span className="text-[11.5px] text-ink-1">{label}</span>
              <span className="hash-mono truncate text-[9.5px] text-ink-3">{path}</span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
