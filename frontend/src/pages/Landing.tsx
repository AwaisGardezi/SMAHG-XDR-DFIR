import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { AuroraField, PillarRing3D, type Pillar } from "../components/ThreeD";
import LivePipeline from "../components/LivePipeline";
import { LogoLockup } from "../components/Logo";

/* ══════════════════════════════════════════════════════════════════════════
   Author block — edit these values (and frontend/public/author.jpg) to
   change who is presented as the platform author.
   ══════════════════════════════════════════════════════════════════════════ */
const AUTHOR = {
  name: "Syed Muhammad Awais Haider Gardezi",
  /** Short form for the footer and other tight spots. */
  short: "Awais Haider Gardezi",
  role: "Security Researcher & Platform Author",
  org: "SMAHG XDR-DFIR · Malware Intelligence Laboratory",
  thesis:
    "Can heterogeneous malware intelligence and forensic telemetry be automatically correlated to reconstruct an attack — and surface previously unseen malware behavior?",
  focus: [
    "Malware analysis & reverse engineering",
    "Digital forensics & incident response",
    "Detection engineering (YARA · Sigma)",
    "Threat intelligence correlation",
  ],
  stats: [
    ["14", "pipeline stages"],
    ["8", "platform pillars"],
    ["6", "RBAC roles"],
  ],
};
/* ══════════════════════════════════════════════════════════════════════════ */

const RING_PILLARS: Pillar[] = [
  { id: "m", glyph: "🦠", label: "Malware Analysis", sub: "PE · strings · YARA" },
  { id: "s", glyph: "🧪", label: "Sandbox", sub: "Disposable VMs" },
  { id: "i", glyph: "🛰", label: "Threat Intel", sub: "VT · MB · MISP" },
  { id: "f", glyph: "🔍", label: "Forensics", sub: "Disk · Memory" },
  { id: "d", glyph: "🧬", label: "Malware DNA", sub: "Similarity" },
  { id: "c", glyph: "🔗", label: "Correlation", sub: "ATT&CK chains" },
  { id: "a", glyph: "🔎", label: "Evidence Explorer", sub: "Evidence-grounded" },
  { id: "e", glyph: "🏢", label: "Enterprise SOC", sub: "RBAC · SSO · audit" },
];

const PHASES = [
  { n: "01", t: "Submit", d: "Files, URLs, hashes, PCAPs, memory dumps, endpoint telemetry.", meta: "multipart · size-capped" },
  { n: "02", t: "Identify", d: "SHA-256 attribution across VirusTotal, MalwareBazaar and the local corpus.", meta: "sha256 · tlsh · imphash" },
  { n: "03", t: "Analyze", d: "Static engines and YARA first, then live detonation in disposable sandboxes.", meta: "pe · strings · entropy" },
  { n: "04", t: "Correlate", d: "Process trees, network flows and IOCs fused into one evidence timeline.", meta: "process · file · net" },
  { n: "05", t: "Reconstruct", d: "ATT&CK attack-chain mapping with per-step evidence and confidence.", meta: "kill chain · ttp" },
  { n: "06", t: "Investigate", d: "Reports, cases and response actions grounded in the evidence collected.", meta: "report · case · dna" },
];

const STACK = [
  { layer: "Interface", tone: "text-sky-300", modules: "React · TypeScript · Threat Graph · Binary Autopsy · Timeline · DNA Lab" },
  { layer: "Services", tone: "text-accent", modules: "Cases · Samples · Analysis · Autopsy · Intel · Forensics · Correlation · Reports" },
  { layer: "Engines", tone: "text-indigo-300", modules: "PE · APK/DEX · ELF · Mach-O · Documents · Strings · YARA · IOC · ATT&CK · Risk · Similarity" },
  { layer: "Sandbox", tone: "text-emerald-300", modules: "VM Manager · Windows & Linux agents · Telemetry · Network capture" },
  { layer: "Intelligence", tone: "text-fuchsia-300", modules: "VirusTotal · MalwareBazaar · MISP · STIX · normalized schema" },
  { layer: "Platform", tone: "text-amber-300", modules: "PostgreSQL · Redis · MinIO · OpenSearch · Keycloak SSO · Mail" },
];

const VERIFY = [
  ["JWT · OIDC", "Keycloak SSO + Google OAuth, roles mapped 1:1 to platform RBAC"],
  ["Chain of custody", "Every evidence hash re-verified, tamper flag on mismatch"],
  ["Graceful intel", "The pipeline completes even when every external API is offline"],
  ["Audit trail", "Every analyst action logged, tenant isolated by design"],
] as const;

/* Capability matrix — replaces consumer "pricing tiers" with what an
   enterprise actually evaluates: which role may do which.              */
const ROLES = [
  "SUPER_ADMIN",
  "SOC_MANAGER",
  "MALWARE_ANALYST",
  "DFIR_ANALYST",
  "THREAT_INTEL",
  "VIEWER",
] as const;

type Cap = { label: string; allow: (typeof ROLES)[number][] };

const CAPS: Cap[] = [
  { label: "Submit & triage samples", allow: ["SUPER_ADMIN", "SOC_MANAGER", "MALWARE_ANALYST", "DFIR_ANALYST", "THREAT_INTEL"] },
  { label: "Run detonation in sandbox", allow: ["SUPER_ADMIN", "SOC_MANAGER", "MALWARE_ANALYST"] },
  { label: "Import & verify evidence", allow: ["SUPER_ADMIN", "SOC_MANAGER", "DFIR_ANALYST"] },
  { label: "Author YARA / detection rules", allow: ["SUPER_ADMIN", "SOC_MANAGER", "MALWARE_ANALYST", "THREAT_INTEL"] },
  { label: "Retro-hunt across the corpus", allow: ["SUPER_ADMIN", "SOC_MANAGER", "THREAT_INTEL"] },
  { label: "Close a case & sign the report", allow: ["SUPER_ADMIN", "SOC_MANAGER"] },
  { label: "Manage users, roles & tenancy", allow: ["SUPER_ADMIN"] },
];

const INTEGRATIONS = [
  "VirusTotal", "MalwareBazaar", "MISP", "STIX 2.1", "YARA", "ClamAV", "URLhaus",
  "ThreatFox", "Keycloak OIDC", "PostgreSQL", "Redis", "MinIO", "OpenSearch",
  "Docker", "VirtualBox", "Sigma",
];

/* Illustrative specimen — shaped like a real investigation payload. */
const SPECIMEN = {
  file: "invoice_9634.exe",
  sha256: "3f2a9c1b7e4d5a86c0f1e2b3d4a5968778695a4b3c2d1e0f9a8b7c6d5e4f3a2b",
  verdict: "SUSPICIOUS",
  score: 34.5,
  ttps: ["T1059", "T1547", "T1071"],
  iocs: 8,
};

/* ── Scroll reveal (IntersectionObserver, fires once, never on scroll-up) ── */
function useScrollReveal() {
  useEffect(() => {
    const els = Array.from(document.querySelectorAll<HTMLElement>(".reveal"));
    if (!("IntersectionObserver" in window)) {
      els.forEach((el) => el.classList.add("is-in"));
      return;
    }
    const io = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-in");
            io.unobserve(entry.target);
          }
        }
      },
      { threshold: 0.12, rootMargin: "0px 0px -64px 0px" },
    );
    els.forEach((el) => io.observe(el));
    return () => io.disconnect();
  }, []);
}

function useActiveSection(ids: string[]) {
  const [active, setActive] = useState(ids[0] ?? "");
  const key = ids.join(",");
  useEffect(() => {
    const sections = key
      .split(",")
      .map((id) => document.getElementById(id))
      .filter((el): el is HTMLElement => Boolean(el));
    if (!sections.length) return;
    const io = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((e) => e.isIntersecting)
          .sort((a, b) => b.intersectionRatio - a.intersectionRatio)[0];
        if (visible) setActive(visible.target.id);
      },
      { rootMargin: "-45% 0px -50% 0px", threshold: [0, 0.2, 0.5, 1] },
    );
    sections.forEach((s) => io.observe(s));
    return () => io.disconnect();
  }, [key]);
  return active;
}

/* ── Small building blocks ─────────────────────────────────────────────── */
function SectionHead({
  num,
  kicker,
  title,
  desc,
}: {
  num: string;
  kicker: string;
  title: React.ReactNode;
  desc?: string;
}) {
  return (
    <div className="reveal max-w-3xl">
      <div className="flex items-center gap-3">
        <span className="section-num">{num}</span>
        <span className="rule-fade w-10" />
        <span className="text-[10px] font-bold uppercase tracking-[0.28em] text-ink-2">{kicker}</span>
      </div>
      <h2 className="display mt-5 text-3xl font-bold leading-[1.12] text-white sm:text-4xl">{title}</h2>
      {desc && <p className="mt-4 max-w-2xl text-[15px] leading-relaxed text-ink-2">{desc}</p>}
    </div>
  );
}

function Check({ on }: { on: boolean }) {
  if (!on) return <span className="text-[11px] text-ink-3/70">—</span>;
  return (
    <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-accent">
      <svg
        viewBox="0 0 16 16"
        className="h-3.5 w-3.5"
        aria-hidden
        fill="none"
        stroke="currentColor"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        <path d="M3.5 8.5l3 3 6-7" />
      </svg>
      full
    </span>
  );
}

export default function Landing() {
  useScrollReveal();
  const [scrolled, setScrolled] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const active = useActiveSection([
    "platform",
    "pipeline",
    "capabilities",
    "architecture",
    "access",
    "author",
  ]);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 10);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  const NAV = [
    { id: "platform", label: "Platform" },
    { id: "pipeline", label: "Pipeline" },
    { id: "capabilities", label: "Capabilities" },
    { id: "architecture", label: "Architecture" },
    { id: "access", label: "Access model" },
    { id: "author", label: "Author" },
  ];

  return (
    <div className="min-h-full overflow-x-hidden bg-surface-0 text-ink-0">
      {/* ══ Frosted nav ══════════════════════════════════════════════════ */}
      <header
        className={`fixed inset-x-0 top-0 z-50 transition-colors duration-300 ${
          scrolled
            ? "border-b border-edge-1 bg-surface-0/80 backdrop-blur-xl backdrop-saturate-150"
            : "border-b border-transparent"
        }`}
      >
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between gap-6 px-5 sm:px-8">
          <Link to="/" className="shrink-0" aria-label="SMAHG XDR-DFIR home">
            <LogoLockup size={34} compact />
          </Link>

          <nav className="hidden items-center gap-1 md:flex" aria-label="Sections">
            {NAV.map((n) => (
              <a
                key={n.id}
                href={`#${n.id}`}
                aria-current={active === n.id ? "true" : undefined}
                className={`relative rounded-md px-3 py-2 text-[13px] font-medium transition-colors ${
                  active === n.id ? "text-accent" : "text-ink-2 hover:text-ink-0"
                }`}
              >
                {n.label}
                {active === n.id && (
                  <span className="absolute inset-x-3 -bottom-px h-px bg-gradient-to-r from-transparent via-accent to-transparent" />
                )}
              </a>
            ))}
          </nav>

          <div className="flex items-center gap-2">
            <Link
              to="/login"
              className="rounded-lg px-3 py-1.5 text-[13px] font-medium text-ink-1 transition-colors hover:text-accent"
            >
              Sign in
            </Link>
            <Link
              to="/register"
              className="group inline-flex items-center gap-1.5 rounded-lg bg-accent px-4 py-2 text-[13px] font-semibold text-surface-0 transition-all hover:bg-accent-hover"
            >
              Get started
              <span className="transition-transform group-hover:translate-x-0.5">→</span>
            </Link>
            <button
              onClick={() => setMenuOpen((v) => !v)}
              aria-label="Toggle navigation"
              aria-expanded={menuOpen}
              className="rounded-lg border border-edge-2 p-2 text-ink-1 md:hidden"
            >
              <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
                {menuOpen ? <path d="M6 6l12 12M18 6L6 18" /> : <path d="M3 6h18M3 12h18M3 18h18" />}
              </svg>
            </button>
          </div>
        </div>

        {menuOpen && (
          <nav
            className="border-t border-edge-1 bg-surface-0/95 px-5 pb-4 backdrop-blur-xl md:hidden"
            aria-label="Sections"
          >
            {NAV.map((n) => (
              <a
                key={n.id}
                href={`#${n.id}`}
                onClick={() => setMenuOpen(false)}
                className="block border-b border-edge-0/60 py-3 text-sm text-ink-1 last:border-0"
              >
                {n.label}
              </a>
            ))}
          </nav>
        )}
      </header>

      {/* ══ Hero ═════════════════════════════════════════════════════════ */}
      <section id="platform" className="grain relative scroll-mt-16 overflow-hidden pt-16">
        <div className="absolute inset-0 bg-[radial-gradient(1100px_620px_at_18%_-10%,rgba(34,211,238,0.13),transparent_62%)]" />
        <div className="absolute inset-0 bg-[radial-gradient(900px_520px_at_88%_18%,rgba(139,92,246,0.10),transparent_60%)]" />
        <div className="grid-pattern absolute inset-0 opacity-40" />
        <AuroraField className="opacity-30" />

        <div className="relative z-10 mx-auto grid max-w-7xl items-center gap-16 px-5 pb-24 pt-20 sm:px-8 lg:grid-cols-[1.02fr_1fr] lg:pb-28 lg:pt-24">
          <div className="anim-fade-up">
            <div className="inline-flex items-center gap-2.5 rounded-full border border-accent/25 bg-accent/5 px-3.5 py-1.5 text-[10px] font-bold uppercase tracking-[0.22em] text-accent">
              <span className="relative flex h-1.5 w-1.5">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-accent opacity-60" />
                <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-accent" />
              </span>
              Enterprise XDR · Malware Intel · DFIR
            </div>

            <h1 className="display mt-7 text-[2.6rem] font-bold leading-[1.04] text-white sm:text-[3.4rem] xl:text-[4rem]">
              See the whole attack,
              <br />
              <span className="bg-gradient-to-r from-accent via-sky-300 to-indigo-400 bg-clip-text text-transparent">
                file by file.
              </span>
            </h1>

            <p className="mt-7 max-w-xl text-[15px] leading-relaxed text-ink-1 sm:text-base">
              SMAHG accepts suspicious files, URLs, hashes, forensic evidence and endpoint
              telemetry — then analyzes, correlates and reconstructs the attack into an
              investigation an analyst can act on. Every conclusion carries its evidence.
            </p>

            <div className="mt-9 flex flex-wrap items-center gap-3">
              <Link
                to="/register"
                className="group inline-flex items-center gap-2 rounded-xl bg-accent px-6 py-3 text-sm font-semibold text-surface-0 transition-all hover:bg-accent-hover"
              >
                Launch the platform
                <span className="transition-transform group-hover:translate-x-0.5">→</span>
              </Link>
              <a
                href="#pipeline"
                className="inline-flex items-center gap-2 rounded-xl border border-edge-2 px-6 py-3 text-sm font-medium text-ink-1 transition-all hover:border-accent/50 hover:text-ink-0"
              >
                See how it works
              </a>
            </div>

            <dl className="mt-12 grid max-w-xl grid-cols-2 gap-x-6 gap-y-7 sm:grid-cols-4">
              {[
                ["8", "pillars"],
                ["14", "stages"],
                ["6", "RBAC roles"],
                ["100%", "evidence-backed"],
              ].map(([v, l]) => (
                <div key={l} className="border-l border-edge-1 pl-4">
                  <dd className="display text-2xl font-bold tabular-nums text-white">{v}</dd>
                  <dt className="mt-1 text-[10px] uppercase tracking-[0.16em] text-ink-3">{l}</dt>
                </div>
              ))}
            </dl>
          </div>

          {/* 3D pillar ring + specimen card */}
          <div className="relative hidden lg:flex lg:items-center lg:justify-center">
            <div className="origin-center scale-[0.82] xl:scale-95">
              <PillarRing3D pillars={RING_PILLARS} />
            </div>

            <div className="glass absolute -bottom-4 left-0 w-[19rem] p-4">
              <div className="flex items-center justify-between">
                <span className="hash-mono truncate text-xs font-semibold text-ink-0">{SPECIMEN.file}</span>
                <span className="flex shrink-0 items-center gap-1.5 rounded-md border border-amber-500/30 bg-amber-muted px-2 py-0.5 text-[9.5px] font-bold tracking-wider text-amber">
                  <span className="h-1.5 w-1.5 rounded-full bg-amber" />
                  {SPECIMEN.verdict}
                </span>
              </div>
              <div className="hash-mono mt-2.5 truncate text-[10px] text-ink-3" title={SPECIMEN.sha256}>
                {SPECIMEN.sha256}
              </div>
              <div className="mt-3 space-y-1.5">
                <div className="flex items-center justify-between text-[10px]">
                  <span className="text-ink-3">composite risk</span>
                  <span className="hash-mono font-semibold text-ink-0">{SPECIMEN.score}/100</span>
                </div>
                <div className="h-1.5 overflow-hidden rounded-full bg-surface-3">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-accent to-amber"
                    style={{ width: `${SPECIMEN.score}%` }}
                  />
                </div>
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-1.5 border-t border-edge-1 pt-3">
                {SPECIMEN.ttps.map((t) => (
                  <span key={t} className="hash-mono rounded border border-edge-2 px-1.5 py-0.5 text-[9.5px] text-ink-2">
                    {t}
                  </span>
                ))}
                <span className="ml-auto text-[9.5px] text-ink-3">{SPECIMEN.iocs} IOCs</span>
              </div>
            </div>
          </div>
        </div>

        {/* ── Integration credibility strip ── */}
        <div className="relative border-y border-edge-1 bg-surface-1/40 py-5">
          <div className="mx-auto mb-3 max-w-7xl px-5 sm:px-8">
            <span className="text-[9.5px] font-bold uppercase tracking-[0.28em] text-ink-3">
              Normalizes and works alongside
            </span>
          </div>
          <div
            className="relative overflow-hidden"
            style={{ maskImage: "linear-gradient(90deg, transparent, #000 8%, #000 92%, transparent)" }}
          >
            <div className="anim-tape flex w-max gap-3">
              {[...INTEGRATIONS, ...INTEGRATIONS].map((name, i) => (
                <span
                  key={`${name}-${i}`}
                  className="shrink-0 rounded-lg border border-edge-1 bg-surface-2/60 px-3.5 py-1.5 text-[11.5px] font-medium text-ink-2"
                >
                  {name}
                </span>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* ══ Pipeline ═════════════════════════════════════════════════════ */}
      <section id="pipeline" className="relative scroll-mt-16 border-b border-edge-1 py-24">
        <div className="mx-auto grid max-w-7xl gap-14 px-5 sm:px-8 lg:grid-cols-[1fr_1.02fr] lg:items-start">
          <div>
            <SectionHead
              num="01"
              kicker="The pipeline"
              title={
                <>
                  From one file to a signed, <span className="text-accent">evidence-backed</span> report
                </>
              }
              desc="A real 14-stage state machine. Every stage writes its own record with a JSON detail — nothing is a black box, and nothing is a fake progress spinner."
            />

            <ol className="mt-12 space-y-6">
              {PHASES.map((p, i) => (
                <li key={p.t} className={`reveal d${Math.min(i + 1, 7)} spine`}>
                  <div className="flex items-baseline gap-3">
                    <span className="hash-mono text-[11px] font-semibold tracking-widest text-accent">
                      {p.n}
                    </span>
                    <h3 className="text-[15px] font-semibold text-ink-0">{p.t}</h3>
                    <span className="rule-fade hidden flex-1 sm:block" />
                    <span className="hash-mono hidden shrink-0 text-[9.5px] uppercase tracking-wider text-ink-3 sm:block">
                      {p.meta}
                    </span>
                  </div>
                  <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-2">{p.d}</p>
                </li>
              ))}
            </ol>
          </div>

          {/* The demonstration itself — the section's focal point. */}
          <div className="reveal d2 lg:sticky lg:top-24">
            <LivePipeline />
          </div>
        </div>
      </section>

      {/* ══ Capabilities (bento) ═════════════════════════════════════════ */}
      <section id="capabilities" className="relative scroll-mt-16 border-b border-edge-1 py-24">
        <div className="absolute inset-0 bg-[radial-gradient(900px_500px_at_10%_20%,rgba(34,211,238,0.07),transparent_60%)]" />
        <div className="relative mx-auto max-w-7xl px-5 sm:px-8">
          <SectionHead
            num="02"
            kicker="Capabilities"
            title={
              <>
                Deterministic engines first, <span className="text-accent">intelligence layered on top</span>
              </>
            }
            desc="Each engine is independently observable and degrades gracefully. You always know which conclusion came from which source."
          />

          <div className="mt-14 grid gap-4 lg:grid-cols-4">
            {/* wide — static analysis */}
            <article className="reveal glass glass-hover col-span-1 p-6 lg:col-span-2">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <h3 className="text-lg font-semibold text-ink-0">Own static analysis engine</h3>
                  <p className="mt-2 max-w-md text-[12.5px] leading-relaxed text-ink-2">
                    PE headers, sections with Shannon entropy, imports, exports, resources,
                    signatures, overlay, imphash and packer heuristics — plus a magic-first
                    universal autopsy for APK/DEX, Java, ELF, Mach-O, documents, scripts and
                    archives. Computed locally, offline, with no sample ever leaving your
                    perimeter.
                  </p>
                </div>
                <span className="shrink-0 rounded-lg border border-accent/25 bg-accent/5 px-2.5 py-1 text-[9.5px] font-bold uppercase tracking-wider text-accent">
                  offline
                </span>
              </div>
              <div className="mt-6 space-y-2">
                {(
                  [
                    ["PE headers · sections", 100],
                    ["Strings & classification", 92],
                    ["Imports / imphash", 84],
                    ["Packer heuristics", 61],
                  ] as const
                ).map(([label, pct]) => (
                  <div key={label} className="flex items-center gap-3">
                    <span className="w-40 shrink-0 text-[11px] text-ink-2">{label}</span>
                    <span className="h-1 flex-1 overflow-hidden rounded-full bg-surface-3">
                      <span
                        className="block h-full rounded-full bg-gradient-to-r from-accent-dim to-accent"
                        style={{ width: `${pct}%` }}
                      />
                    </span>
                  </div>
                ))}
              </div>
            </article>

            {/* tall — malware DNA */}
            <article className="reveal d1 glass glass-hover row-span-2 flex flex-col p-6">
              <h3 className="text-lg font-semibold text-ink-0">Malware DNA</h3>
              <p className="mt-2 text-[12.5px] leading-relaxed text-ink-2">
                Feature vectors and multi-method similarity cluster unknown samples against
                your corpus — where new malware hides.
              </p>
              <div className="mt-6 flex-1 space-y-2.5">
                {(
                  [
                    ["a1f3", "invoice_9634.exe", 96],
                    ["b7c2", "inv_2026_q1.exe", 81],
                    ["c04e", "svchost_upd.exe", 57],
                    ["d9a7", "unknown_payload.bin", 23],
                  ] as const
                ).map(([id, name, sim]) => (
                  <div key={id} className="rounded-lg border border-edge-1 bg-surface-0/40 p-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="hash-mono truncate text-[10.5px] text-ink-2">{name}</span>
                      <span className="hash-mono text-[10.5px] font-semibold text-accent">{sim}%</span>
                    </div>
                    <div className="mt-1.5 h-1 overflow-hidden rounded-full bg-surface-3">
                      <div className="h-full rounded-full bg-accent/70" style={{ width: `${sim}%` }} />
                    </div>
                  </div>
                ))}
              </div>
              <p className="mt-4 text-[10px] leading-snug text-ink-3">
                Candidate families only — the platform never fabricates attribution.
              </p>
            </article>

            {[
              {
                t: "Live sandbox telemetry",
                d: "Disposable VM clones capture process trees, dropped files, registry persistence, network endpoints and before/after desktop frames.",
                tag: "vbox · docker",
              },
              {
                t: "ATT&CK with confidence",
                d: "Every technique is mapped from evidence, not guessed — with the artifact that produced it attached.",
                tag: "kill chain",
              },
              {
                t: "Transparent risk scoring",
                d: "Static, YARA, intel, behavior, persistence and C2 contribute visibly, normalized against the attainable maximum.",
                tag: "0–100",
              },
              {
                t: "Unified case timeline",
                d: "Analysis events and analyst notes interleave into one chronology per case, exportable for the report.",
                tag: "case · report",
              },
            ].map((c, i) => (
              <article key={c.t} className={`reveal d${i + 2} glass glass-hover p-5`}>
                <div className="flex items-start justify-between gap-3">
                  <h3 className="text-[15px] font-semibold text-ink-0">{c.t}</h3>
                  <span className="hash-mono shrink-0 text-[9px] uppercase tracking-wider text-ink-3">{c.tag}</span>
                </div>
                <p className="mt-2 text-[12px] leading-relaxed text-ink-2">{c.d}</p>
              </article>
            ))}
          </div>
        </div>
      </section>

      {/* ══ Architecture ═════════════════════════════════════════════════ */}
      <section id="architecture" className="relative scroll-mt-16 border-b border-edge-1 py-24">
        <div className="mx-auto grid max-w-7xl gap-14 px-5 sm:px-8 lg:grid-cols-[1fr_1.05fr]">
          <div>
            <SectionHead
              num="03"
              kicker="Architecture"
              title={
                <>
                  Layered by design — <span className="text-accent">never a monolith of trust</span>
                </>
              }
              desc="Deterministic engines run first. Every external feed normalizes into one internal schema, every analysis state is observable, and every engine can degrade gracefully when offline."
            />

            <ul className="mt-10 space-y-5">
              {VERIFY.map(([t, d], i) => (
                <li key={t} className={`reveal d${i + 1} spine`}>
                  <div className="text-sm font-semibold text-ink-0">{t}</div>
                  <div className="mt-1 text-[12.5px] leading-relaxed text-ink-2">{d}</div>
                </li>
              ))}
            </ul>
          </div>

          <div className="reveal d1 space-y-2.5">
            {STACK.map((s) => (
              <div key={s.layer} className="glass glass-hover flex items-center gap-4 px-4 py-3.5">
                <div className={`w-28 shrink-0 text-[12.5px] font-bold tracking-wide ${s.tone}`}>{s.layer}</div>
                <div className="rule-fade flex-1" />
                <div className="max-w-[58%] text-right text-[11px] leading-relaxed text-ink-2">{s.modules}</div>
              </div>
            ))}
            <p className="pt-2 text-[10.5px] leading-relaxed text-ink-3">
              Provider-normalized intel schema:{" "}
              <span className="hash-mono">
                provider · object_type · object_id · verdict · categories · relationships · first_seen · last_seen
              </span>
            </p>
          </div>
        </div>
      </section>

      {/* ══ Access model ═════════════════════════════════════════════════ */}
      <section id="access" className="relative scroll-mt-16 border-b border-edge-1 py-24">
        <div className="mx-auto max-w-7xl px-5 sm:px-8">
          <SectionHead
            num="04"
            kicker="Access model"
            title={
              <>
                Six roles, explicit grants, <span className="text-accent">nothing implied</span>
              </>
            }
            desc="Least privilege is enforced server-side on every endpoint. SSO roles from Keycloak map one-to-one onto platform RBAC, so your directory remains the single source of truth."
          />

          <div className="reveal d1 glass mt-12 overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] border-collapse text-left">
                <thead>
                  <tr className="border-b border-edge-1">
                    <th className="px-5 py-4 text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
                      Capability
                    </th>
                    {ROLES.map((r) => (
                      <th
                        key={r}
                        className="px-3 py-4 text-center text-[9.5px] font-bold uppercase tracking-wider text-ink-2"
                      >
                        {r.replace("_", " ")}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {CAPS.map((c) => (
                    <tr
                      key={c.label}
                      className="border-b border-edge-0/70 transition-colors last:border-0 hover:bg-surface-3/30"
                    >
                      <td className="px-5 py-3.5 text-[12.5px] text-ink-1">{c.label}</td>
                      {ROLES.map((r) => (
                        <td key={r} className="px-3 py-3.5 text-center">
                          <Check on={c.allow.includes(r)} />
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="reveal d2 mt-6 grid gap-4 sm:grid-cols-3">
            {(
              [
                ["Self-hosted", "Your data stays in your perimeter. SQLite for a lab, PostgreSQL for a SOC."],
                ["SSO or local", "Keycloak OIDC, Google OAuth, or local JWT accounts with PBKDF2 hashing."],
                ["Audited", "Sensitive actions — logins, uploads, rule changes, case edits — are recorded."],
              ] as const
            ).map(([t, d]) => (
              <div key={t} className="rounded-xl border border-edge-1 bg-surface-1/50 p-4">
                <div className="text-[13px] font-semibold text-ink-0">{t}</div>
                <div className="mt-1.5 text-[11.5px] leading-relaxed text-ink-2">{d}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ══ Author ═══════════════════════════════════════════════════════ */}
      <section id="author" className="relative scroll-mt-16 border-b border-edge-1 py-24">
        <div className="absolute inset-0 bg-[radial-gradient(800px_460px_at_50%_0%,rgba(34,211,238,0.09),transparent_62%)]" />
        <div className="relative mx-auto max-w-6xl px-5 sm:px-8">
          <SectionHead
            num="05"
            kicker="About the author"
            title={
              <>
                Built by one researcher, <span className="text-accent">for the people who do the work</span>
              </>
            }
          />

          <div className="reveal d1 glass mt-12 grid gap-10 p-7 sm:p-10 lg:grid-cols-[auto_1fr] lg:items-start">
            {/* Portrait */}
            <div className="mx-auto lg:mx-0">
              <div className="relative">
                <div
                  aria-hidden
                  className="anim-pulse-ring absolute -inset-3 rounded-2xl border border-accent/25"
                />
                <div aria-hidden className="absolute -inset-3 rounded-2xl bg-accent/10 blur-2xl" />
                <picture>
                  <source srcSet="/author.webp" type="image/webp" />
                  <img
                    src="/author.jpg"
                    alt={`${AUTHOR.name} — ${AUTHOR.role}`}
                    width={208}
                    height={208}
                    loading="lazy"
                    decoding="async"
                    className="relative h-52 w-52 rounded-2xl border border-edge-2 object-cover shadow-[0_18px_50px_rgba(0,0,0,0.5)]"
                  />
                </picture>
                <span className="absolute -bottom-2 -right-2 flex items-center gap-1.5 rounded-full border border-accent/40 bg-surface-0 px-2.5 py-1 text-[9.5px] font-bold uppercase tracking-widest text-accent">
                  <span className="h-1.5 w-1.5 rounded-full bg-accent glow-dot" />
                  author
                </span>
              </div>
            </div>

            {/* Content */}
            <div className="min-w-0">
              <h3 className="display text-balance text-[1.5rem] font-bold leading-tight text-white sm:text-[1.75rem]">
                {AUTHOR.name}
              </h3>
              <div className="mt-2 text-[11px] font-bold uppercase tracking-[0.24em] text-accent">
                {AUTHOR.role}
              </div>
              <div className="mt-1.5 text-[12.5px] text-ink-2">{AUTHOR.org}</div>

              <blockquote className="spine mt-7 text-[14.5px] italic leading-relaxed text-ink-1">
                “{AUTHOR.thesis}”
              </blockquote>

              <div className="mt-8 grid gap-x-8 gap-y-2.5 sm:grid-cols-2">
                {AUTHOR.focus.map((f) => (
                  <div key={f} className="flex items-start gap-2.5 text-[12.5px] text-ink-1">
                    <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-accent" />
                    {f}
                  </div>
                ))}
              </div>

              <dl className="mt-8 flex flex-wrap gap-x-10 gap-y-4 border-t border-edge-1 pt-6">
                {AUTHOR.stats.map(([v, l]) => (
                  <div key={l}>
                    <dd className="display text-xl font-bold tabular-nums text-white">{v}</dd>
                    <dt className="mt-0.5 text-[10px] uppercase tracking-[0.16em] text-ink-3">{l}</dt>
                  </div>
                ))}
              </dl>

              <div className="mt-7 flex flex-wrap gap-2">
                {["FastAPI", "React · TypeScript", "Keycloak OIDC", "YARA", "PostgreSQL", "MinIO", "Docker"].map(
                  (t) => (
                    <span key={t} className="rounded-full border border-edge-2 px-3 py-1 text-[10.5px] text-ink-2">
                      {t}
                    </span>
                  ),
                )}
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* ══ CTA + footer ═════════════════════════════════════════════════ */}
      <section className="relative overflow-hidden py-24">
        <div className="absolute inset-0 bg-[radial-gradient(900px_420px_at_50%_118%,rgba(34,211,238,0.20),transparent_65%)]" />
        <div className="grid-pattern-fine absolute inset-0 opacity-50" />
        <div className="relative mx-auto max-w-2xl px-5 text-center">
          <div className="reveal">
            <h2 className="display text-3xl font-bold text-white sm:text-4xl">
              Ready to <span className="text-accent">investigate</span>?
            </h2>
            <p className="mt-4 text-sm leading-relaxed text-ink-2">
              Create an analyst account, upload your first sample, and watch the full pipeline
              reconstruct the attack — stage by stage, evidence by evidence.
            </p>
            <div className="mt-9 flex flex-wrap justify-center gap-3">
              <Link
                to="/register"
                className="group inline-flex items-center gap-2 rounded-xl bg-accent px-8 py-3.5 text-sm font-semibold text-surface-0 transition-all hover:bg-accent-hover"
              >
                Create account
                <span className="transition-transform group-hover:translate-x-0.5">→</span>
              </Link>
              <Link
                to="/login"
                className="inline-flex items-center rounded-xl border border-edge-2 px-8 py-3.5 text-sm font-medium text-ink-0 transition-all hover:border-accent/50"
              >
                Sign in
              </Link>
            </div>
            <p className="mt-5 text-[10.5px] text-ink-3">
              Self-service accounts are created with the least-privilege VIEWER role.
            </p>
          </div>
        </div>
      </section>

      <footer className="border-t border-edge-1 py-10">
        <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-5 px-5 sm:px-8 md:flex-row">
          <LogoLockup size={30} compact />
          <p className="text-center text-[11px] text-ink-3 md:text-right">
            SMAHG XDR-DFIR · {AUTHOR.short} · v0.2 — research &amp; education deployment
          </p>
        </div>
      </footer>
    </div>
  );
}
