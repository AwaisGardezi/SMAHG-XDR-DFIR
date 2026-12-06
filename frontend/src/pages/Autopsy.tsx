import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api";
import {
  btnGhost,
  btnPrimary,
  Card,
  CopyHash,
  EmptyState,
  ErrorText,
  PageHeader,
  Spinner,
  VerdictBadge,
  pageCls,
} from "../components";
import { useToast } from "../components/Toast";
import type {
  AutopsyFinding,
  AutopsyFormatMatrix,
  AutopsyFormatRow,
  AutopsyRecentRow,
  AutopsyReport,
  AutopsyTechnique,
  AutopsyVoter,
} from "../types";

/* ══════════════════════════════════════════════════════════════════════════
   Polymorph / Universal Binary Autopsy

   The platform's other investigation surfaces ask "what does this sample do?"
   after a pipeline that assumes a known format. This one starts earlier: it
   fingerprints the bytes, runs the deepest analyser the format has, and then
   publishes not just a verdict but the argument for it — six independent
   classifiers, their agreement, and the deterministic findings that no model
   is allowed to average away.

   Everything rendered here comes from the report. When the engine could not
   inspect something, the page says so instead of showing a reassuring zero.
   ══════════════════════════════════════════════════════════════════════════ */

const SEVERITY_TONE: Record<string, string> = {
  CRITICAL: "border-red/40 bg-red-muted text-red",
  HIGH: "border-amber/50 bg-amber-muted text-amber",
  MEDIUM: "border-amber/30 bg-amber-muted/60 text-amber",
  LOW: "border-edge-2 bg-surface-3 text-ink-2",
  INFO: "border-edge-2 bg-surface-3 text-ink-3",
};

const VERDICT_TONE: Record<string, string> = {
  MALICIOUS: "text-red",
  SUSPICIOUS: "text-amber",
  INCONCLUSIVE: "text-sky-300",
  BENIGN: "text-green",
};

const VERDICT_HEX: Record<string, string> = {
  MALICIOUS: "#f87171",
  SUSPICIOUS: "#fbbf24",
  INCONCLUSIVE: "#7dd3fc",
  BENIGN: "#4ade80",
};

const VOTER_TONE: Record<string, { dot: string; bar: string; text: string }> = {
  structural: { dot: "bg-sky-400", bar: "bg-sky-400/80", text: "text-sky-300" },
  capability: { dot: "bg-red-400", bar: "bg-red-400/80", text: "text-red-300" },
  indicator: { dot: "bg-amber-400", bar: "bg-amber-400/80", text: "text-amber-300" },
  statistical: { dot: "bg-violet-400", bar: "bg-violet-400/80", text: "text-violet-300" },
  signature: { dot: "bg-emerald-400", bar: "bg-emerald-400/80", text: "text-emerald-300" },
  ml: { dot: "bg-accent", bar: "bg-accent/80", text: "text-accent" },
};

const PHASES = [
  "Fingerprinting magic bytes…",
  "Walking container structures…",
  "Reading code and constant pools…",
  "Extracting indicators and credentials…",
  "Scoring curated signatures…",
  "Adjudicating independent classifiers…",
];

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

function timeAgo(iso: string): string {
  const when = Date.parse(iso);
  if (!Number.isFinite(when)) return "";
  const seconds = Math.max(0, Math.round((Date.now() - when) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
  if (seconds < 86_400) return `${Math.round(seconds / 3600)}h ago`;
  return `${Math.round(seconds / 86_400)}d ago`;
}

function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function asNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

/* ── score dial ─────────────────────────────────────────────────────────── */
function ScoreDial({ score, verdict }: { score: number; verdict: string }) {
  const color = VERDICT_HEX[verdict] ?? "#94a3b8";
  return (
    <div
      className="relative h-32 w-32 shrink-0 rounded-full"
      style={{
        background: `conic-gradient(${color} ${Math.max(0, Math.min(100, score)) * 3.6}deg, rgba(255,255,255,0.07) 0deg)`,
      }}
      role="img"
      aria-label={`Risk score ${score} of 100, verdict ${verdict}`}
    >
      <div className="absolute inset-[7px] flex flex-col items-center justify-center rounded-full border border-edge-1 bg-surface-0">
        <span className="display text-4xl font-extrabold leading-none tracking-tight text-white tabular-nums">
          {score}
        </span>
        <span className="mt-1 text-[9px] font-bold uppercase tracking-[0.22em] text-ink-3">
          / 100
        </span>
      </div>
    </div>
  );
}

/* ── consensus spectrum ─────────────────────────────────────────────────── */
function ConsensusSpectrum({ report }: { report: AutopsyReport }) {
  const active = report.consensus.voters.filter((voter) => !voter.abstained);
  const abstained = report.consensus.voters.filter((voter) => voter.abstained);
  return (
    <div className="space-y-3">
      <div className="relative h-[70px] overflow-hidden rounded-lg border border-edge-1 bg-surface-0/80">
        <div className="absolute inset-x-4 top-[27px] h-2 rounded-full bg-gradient-to-r from-green/25 via-amber/25 to-red/35" />
        {[0.25, 0.5, 0.75].map((tick) => (
          <div
            key={tick}
            className="absolute top-[22px] h-4 w-px bg-white/10"
            style={{ left: `calc(1rem + ${tick * 100}% - ${tick * 2}rem)` }}
            aria-hidden
          />
        ))}
        {active.map((voter, index) => {
          const tone = VOTER_TONE[voter.id] ?? VOTER_TONE.statistical;
          return (
            <span
              key={voter.id}
              className={`absolute top-[24px] h-3.5 w-3.5 -translate-x-1/2 rounded-full border-2 border-surface-0 ${tone.dot} shadow-[0_0_10px_rgba(255,255,255,0.18)]`}
              style={{ left: `calc(1rem + ${voter.probability * 100}% - ${voter.probability * 2}rem)` }}
              title={`${voter.label}: ${voter.probability.toFixed(2)}`}
            >
              <span
                className="absolute text-[8px] font-bold text-ink-2"
                style={{ top: index % 2 === 0 ? "-14px" : "18px", left: "-4px" }}
              >
                {voter.id === "ml" ? "ML" : voter.id.slice(0, 4)}
              </span>
            </span>
          );
        })}
        <div className="absolute bottom-1 left-4 text-[9px] font-bold uppercase tracking-wider text-green/70">
          benign 0.0
        </div>
        <div className="absolute bottom-1 right-4 text-[9px] font-bold uppercase tracking-wider text-red/70">
          1.0 malicious
        </div>
      </div>
      <div className="flex flex-wrap gap-x-4 gap-y-1.5">
        {active.map((voter) => {
          const tone = VOTER_TONE[voter.id] ?? VOTER_TONE.statistical;
          return (
            <span key={voter.id} className="flex items-center gap-1.5 text-[10.5px] text-ink-2">
              <span className={`h-1.5 w-1.5 rounded-full ${tone.dot}`} />
              {voter.label}
              <span className={`font-mono ${tone.text}`}>{voter.probability.toFixed(2)}</span>
            </span>
          );
        })}
        {abstained.map((voter) => (
          <span key={voter.id} className="flex items-center gap-1.5 text-[10.5px] text-ink-3">
            <span className="h-1.5 w-1.5 rounded-full border border-ink-3" />
            {voter.label} abstained
          </span>
        ))}
      </div>
    </div>
  );
}

/* ── voter card ─────────────────────────────────────────────────────────── */
function VoterCard({ voter }: { voter: AutopsyVoter }) {
  const tone = VOTER_TONE[voter.id] ?? VOTER_TONE.statistical;
  return (
    <div
      className={`rounded-lg border p-3.5 ${
        voter.abstained
          ? "border-dashed border-edge-2 bg-surface-0/40"
          : "border-edge-1 bg-surface-1/50"
      }`}
    >
      <div className="flex items-start justify-between gap-2">
        <div className={`text-[11px] font-bold uppercase tracking-[0.14em] ${voter.abstained ? "text-ink-3" : tone.text}`}>
          {voter.label}
        </div>
        <span
          className={`rounded px-1.5 py-0.5 text-[9px] font-bold tracking-wider ${
            voter.abstained
              ? "bg-surface-3 text-ink-3"
              : voter.probability >= 0.62
                ? "bg-red-muted text-red"
                : voter.probability >= 0.25
                  ? "bg-amber-muted text-amber"
                  : "bg-green-muted text-green"
          }`}
        >
          {voter.vote}
        </span>
      </div>
      <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-surface-3">
        <div
          className={`h-full rounded-full ${voter.abstained ? "bg-ink-3/30" : tone.bar}`}
          style={{ width: `${voter.abstained ? 0 : voter.probability * 100}%` }}
        />
      </div>
      <div className="mt-1.5 flex items-center justify-between text-[10px] text-ink-3">
        <span className="font-mono">p={voter.abstained ? "—" : voter.probability.toFixed(2)}</span>
        <span>confidence {voter.abstained ? "—" : pct(voter.confidence)}</span>
      </div>
      <p className="mt-2 text-[10.5px] leading-snug text-ink-3">{voter.method}</p>
      {voter.abstained && voter.notes && (
        <p className="mt-2 border-l-2 border-ink-3/40 pl-2 text-[10.5px] leading-snug text-ink-2">
          {voter.notes}
        </p>
      )}
      {!voter.abstained && voter.evidence.length > 0 && (
        <ul className="mt-2 space-y-1">
          {voter.evidence.slice(0, 3).map((item, index) => (
            <li key={index} className="truncate text-[10.5px] text-ink-2" title={item}>
              · {item}
            </li>
          ))}
        </ul>
      )}
      {!voter.abstained && voter.notes && (
        <p className="mt-2 text-[10px] leading-snug text-ink-3/80">{voter.notes}</p>
      )}
    </div>
  );
}

/* ── findings ───────────────────────────────────────────────────────────── */
function FindingRow({ finding }: { finding: AutopsyFinding }) {
  return (
    <details className="group border-t border-edge-1 first:border-t-0">
      <summary className="flex cursor-pointer list-none items-start gap-3 px-4 py-3 transition hover:bg-surface-3/30">
        <span className={`mt-0.5 shrink-0 rounded border px-1.5 py-0.5 text-[9px] font-bold tracking-wider ${SEVERITY_TONE[finding.severity] ?? SEVERITY_TONE.INFO}`}>
          {finding.severity}
        </span>
        <span className="min-w-0 flex-1">
          <span className="block text-[12.5px] font-semibold text-ink-0">{finding.title}</span>
          <span className="mt-0.5 block font-mono text-[10px] text-ink-3">
            {finding.id} · {finding.category} · confidence {pct(finding.confidence)}
          </span>
        </span>
        <span className="mt-0.5 shrink-0 text-[10px] text-ink-3 transition group-open:rotate-90">▶</span>
      </summary>
      <div className="border-t border-edge-1/60 bg-surface-0/35 px-4 py-3">
        <p className="text-[11.5px] leading-relaxed text-ink-2">{finding.description}</p>
        {finding.evidence.length > 0 && (
          <ul className="mt-2.5 space-y-1">
            {finding.evidence.map((item, index) => (
              <li key={index} className="break-all rounded bg-surface-2/60 px-2 py-1 font-mono text-[10.5px] text-ink-2">
                {item}
              </li>
            ))}
          </ul>
        )}
        {finding.attack.length > 0 && (
          <div className="mt-2.5 flex flex-wrap gap-1.5">
            {finding.attack.map((technique) => (
              <span key={technique} className="rounded border border-accent/25 bg-accent-muted px-1.5 py-0.5 font-mono text-[10px] text-accent">
                {technique}
              </span>
            ))}
          </div>
        )}
      </div>
    </details>
  );
}

/* ── ATT&CK ─────────────────────────────────────────────────────────────── */
function AttackPanel({ report }: { report: AutopsyReport }) {
  const grouped = useMemo(() => {
    const map = new Map<string, AutopsyTechnique[]>();
    for (const technique of report.attack.techniques) {
      const key = `${technique.tactic}|${technique.domain}`;
      const bucket = map.get(key) ?? [];
      bucket.push(technique);
      map.set(key, bucket);
    }
    return [...map.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [report]);

  if (grouped.length === 0) {
    return (
      <p className="text-xs leading-relaxed text-ink-3">
        No ATT&amp;CK technique was asserted. That means the findings did not name a
        behaviour the release index recognises — not that the sample is safe.
      </p>
    );
  }

  return (
    <div className="space-y-4">
      {grouped.map(([key, techniques]) => {
        const [tactic, domain] = key.split("|");
        const mobile = domain === "mobile-attack";
        return (
          <div key={key}>
            <div className="mb-1.5 flex items-center gap-2">
              <span className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">{tactic}</span>
              <span className={`rounded px-1.5 py-0.5 text-[8.5px] font-bold uppercase tracking-wider ${mobile ? "bg-violet-500/15 text-violet-300" : "bg-sky-500/15 text-sky-300"}`}>
                {mobile ? "Mobile" : "Enterprise"}
              </span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {techniques.map((technique) => (
                <span
                  key={`${technique.domain}-${technique.id}`}
                  className="rounded-md border border-edge-2 bg-surface-1/70 px-2 py-1 text-[10.5px] text-ink-2"
                  title={`${technique.id} · ${technique.name}`}
                >
                  <span className="font-mono font-bold text-accent">{technique.id}</span>{" "}
                  {technique.name}
                </span>
              ))}
            </div>
          </div>
        );
      })}
      {report.attack.unresolved.length > 0 && (
        <p className="rounded border border-amber/30 bg-amber-muted/40 px-3 py-2 text-[10.5px] text-amber">
          Unresolved IDs (not emitted as techniques): {report.attack.unresolved.join(", ")}
        </p>
      )}
    </div>
  );
}

/* ── indicators ─────────────────────────────────────────────────────────── */
function IndicatorsPanel({ report }: { report: AutopsyReport }) {
  const counts = report.iocs.counts;
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-3 gap-2 sm:grid-cols-6">
        {[
          ["urls", counts.urls ?? report.strings.urls.length],
          ["domains", counts.domains ?? report.strings.domains.length],
          ["ips", counts.ips ?? report.strings.ips.length],
          ["emails", counts.emails ?? report.strings.emails.length],
          ["deployable", counts.deployable ?? report.iocs.iocs.length],
          ["filtered", counts.filtered ?? report.iocs.filtered.length],
        ].map(([label, value]) => (
          <div key={String(label)} className="rounded-lg border border-edge-1 bg-surface-0/50 px-2.5 py-2">
            <div className="text-[9px] font-bold uppercase tracking-wider text-ink-3">{label}</div>
            <div className="mt-0.5 font-mono text-sm font-bold text-ink-0">{value}</div>
          </div>
        ))}
      </div>

      {report.iocs.iocs.length === 0 ? (
        <p className="rounded border border-dashed border-edge-2 px-3 py-2 text-[11px] text-ink-3">
          No deployable indicator survived scoring. Non-routable, reserved and
          filename-shaped strings are listed under filtered evidence below.
        </p>
      ) : (
        <div className="overflow-hidden rounded-lg border border-edge-1">
          <table className="w-full border-separate border-spacing-0 text-left">
            <thead>
              <tr className="bg-surface-2/60 text-[9.5px] uppercase tracking-wider text-ink-3">
                <th className="px-3 py-2 font-bold">Type</th>
                <th className="px-3 py-2 font-bold">Value</th>
                <th className="px-3 py-2 font-bold">Source</th>
                <th className="px-3 py-2 text-right font-bold">Score</th>
              </tr>
            </thead>
            <tbody>
              {report.iocs.iocs.slice(0, 40).map((ioc, index) => (
                <tr key={`${ioc.type}-${ioc.value}-${index}`} className="border-t border-edge-1/70">
                  <td className="px-3 py-2">
                    <span className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[9.5px] uppercase text-ink-2">
                      {ioc.type}
                    </span>
                  </td>
                  <td className="max-w-[420px] break-all px-3 py-2 font-mono text-[11px] text-ink-0">
                    {ioc.value}
                  </td>
                  <td className="px-3 py-2 text-[10.5px] text-ink-3">{ioc.source || "strings"}</td>
                  <td className="px-3 py-2 text-right font-mono text-[10.5px] text-ink-2">
                    {typeof ioc.score === "number" ? ioc.score.toFixed(2) : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {report.secrets.length > 0 && (
        <div>
          <div className="mb-2 text-[10px] font-bold uppercase tracking-[0.16em] text-amber">
            Credential-shaped material
          </div>
          <div className="space-y-1.5">
            {report.secrets.slice(0, 12).map((secret, index) => (
              <div key={`${secret.type}-${index}`} className="flex flex-wrap items-center gap-2 rounded border border-amber/20 bg-amber-muted/30 px-2.5 py-1.5">
                <span className="rounded bg-amber-muted px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider text-amber">
                  {secret.type.replace(/_/g, " ")}
                </span>
                <span className="font-mono text-[10.5px] text-ink-2">{secret.label}</span>
                <span className="min-w-0 flex-1 truncate font-mono text-[10.5px] text-ink-1">{secret.value}</span>
              </div>
            ))}
          </div>
          <p className="mt-1.5 text-[10px] text-ink-3">
            A secret is a lead, not attribution: it may be a developer fixture, a
            stolen credential, or the operator&apos;s own infrastructure.
          </p>
        </div>
      )}

      {report.iocs.filtered.length > 0 && (
        <details className="rounded-lg border border-edge-1 bg-surface-0/40 px-3 py-2">
          <summary className="cursor-pointer text-[10.5px] font-semibold text-ink-2">
            {report.iocs.filtered.length} extracted value(s) withheld as non-deployable
          </summary>
          <ul className="mt-2 space-y-1">
            {report.iocs.filtered.slice(0, 20).map((ioc, index) => (
              <li key={`${ioc.value}-${index}`} className="break-all text-[10px] text-ink-3">
                <span className="font-mono text-ink-2">{ioc.type}</span> {ioc.value}
                {ioc.reasons && ioc.reasons.length > 0 && ` — ${ioc.reasons[0]}`}
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

/* ── APK anatomy ────────────────────────────────────────────────────────── */
function ApkAnatomy({ report }: { report: AutopsyReport }) {
  const apk = report.apk ?? {};
  const manifest = apk.manifest ?? {};
  const permissions = manifest.permissions?.permissions ?? [];
  const dexRows = apk.dex ?? [];
  const signatures = apk.signatures ?? {};
  const certificates = signatures.summary?.certificates ?? [];
  const application = manifest.application ?? {};
  const packers = apk.packers ?? [];
  const native = apk.native ?? {};
  const assets = apk.assets ?? {};
  const components = (manifest.components ?? {}) as Record<string, unknown>;
  const abiRows = Object.entries(native.abis ?? {});

  return (
    <div className="space-y-5">
      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
        {[
          ["Package", manifest.package || "—"],
          ["SDK", `min ${manifest.min_sdk ?? "?"} · target ${manifest.target_sdk ?? "?"}`],
          ["DEX files", dexRows.length],
          ["Permissions", permissions.length],
        ].map(([label, value]) => (
          <div key={String(label)} className="rounded-lg border border-edge-1 bg-surface-0/50 px-3 py-2.5">
            <div className="text-[9px] font-bold uppercase tracking-wider text-ink-3">{label}</div>
            <div className="mt-0.5 break-all font-mono text-[11.5px] text-ink-0">{value}</div>
          </div>
        ))}
      </div>

      <div className="flex flex-wrap gap-2">
        {[
          ["launcher activity", manifest.launcher === true],
          ["debuggable", application.debuggable === true],
          ["allow backup", application.allow_backup === true],
          ["cleartext traffic", application.uses_cleartext_traffic === true],
          ["test only", application.test_only === true],
        ].map(([label, active]) => (
          <span
            key={String(label)}
            className={`rounded-md border px-2 py-1 text-[10px] font-semibold ${
              active ? "border-amber/40 bg-amber-muted text-amber" : "border-edge-1 bg-surface-1/60 text-ink-3"
            }`}
          >
            {active ? "● " : "○ "}
            {label}
          </span>
        ))}
        <span className="rounded-md border border-edge-1 bg-surface-1/60 px-2 py-1 text-[10px] text-ink-3">
          {Number(components.total ?? 0)} components · {Number(components.activities ?? 0)} activities ·{" "}
          {Number(components.services ?? 0)} services · {Number(components.receivers ?? 0)} receivers
        </span>
      </div>

      <div>
        <div className="mb-2 text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
          DEX bytecode
        </div>
        {dexRows.length === 0 ? (
          <p className="text-[11px] text-ink-3">No DEX member was readable.</p>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-edge-1">
            <table className="w-full border-separate border-spacing-0 text-left">
              <thead>
                <tr className="bg-surface-2/60 text-[9px] uppercase tracking-wider text-ink-3">
                  <th className="px-2.5 py-2 font-bold">Member</th>
                  <th className="px-2.5 py-2 font-bold">Ver</th>
                  <th className="px-2.5 py-2 text-right font-bold">Classes</th>
                  <th className="px-2.5 py-2 text-right font-bold">Methods</th>
                  <th className="px-2.5 py-2 text-right font-bold">Strings</th>
                  <th className="px-2.5 py-2 text-right font-bold">Checksum</th>
                </tr>
              </thead>
              <tbody>
                {dexRows.map((dex, index) => (
                  <tr key={`${dex.path ?? "dex"}-${index}`} className="border-t border-edge-1/70">
                    <td className="max-w-[220px] truncate px-2.5 py-2 font-mono text-[10px] text-ink-2">
                      {dex.path || `classes${index + 1}.dex`}
                    </td>
                    <td className="px-2.5 py-2 font-mono text-[10px] text-ink-3">{dex.version || "—"}</td>
                    <td className="px-2.5 py-2 text-right font-mono text-[10px] text-ink-2">{dex.class_count ?? "—"}</td>
                    <td className="px-2.5 py-2 text-right font-mono text-[10px] text-ink-2">{dex.method_count ?? "—"}</td>
                    <td className="px-2.5 py-2 text-right font-mono text-[10px] text-ink-2">{dex.string_count ?? "—"}</td>
                    <td className="px-2.5 py-2 text-right">
                      <span className={`text-[9px] font-bold ${dex.checksum_ok === false ? "text-red" : "text-green"}`}>
                        {dex.checksum_ok === false ? "MISMATCH" : "match"}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div>
        <div className="mb-2 flex items-center justify-between gap-2">
          <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
            Declared permissions
          </div>
          <div className="text-[9.5px] text-ink-3">
            {permissions.filter((row) => row.severity === "CRITICAL").length} critical ·{" "}
            {permissions.filter((row) => row.severity === "HIGH").length} high
          </div>
        </div>
        <div className="grid gap-1.5 md:grid-cols-2">
          {permissions.slice(0, 24).map((permission) => (
            <div key={permission.name} className="rounded-md border border-edge-1 bg-surface-0/45 px-2.5 py-2">
              <div className="flex items-start justify-between gap-2">
                <span className="min-w-0 break-all font-mono text-[10px] text-ink-1">{permission.name}</span>
                <span className={`shrink-0 rounded px-1 py-0.5 text-[8.5px] font-bold ${SEVERITY_TONE[permission.severity] ?? SEVERITY_TONE.INFO}`}>
                  {permission.severity}
                </span>
              </div>
              <p className="mt-1 text-[10px] leading-snug text-ink-3">{permission.description}</p>
            </div>
          ))}
        </div>
        {permissions.length > 24 && (
          <p className="mt-1.5 text-[10px] text-ink-3">+{permissions.length - 24} more permissions in the report payload.</p>
        )}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <div>
          <div className="mb-2 text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
            Signing certificates
          </div>
          {certificates.length === 0 ? (
            <p className="rounded border border-red/25 bg-red-muted/40 px-2.5 py-2 text-[10.5px] text-red">
              No v1 or v2/v3 signature was found. A sideloaded copy has no provenance.
            </p>
          ) : (
            <div className="space-y-1.5">
              {certificates.slice(0, 6).map((certificate, index) => (
                <div key={`${certificate.sha256 ?? certificate.subject ?? index}`} className="rounded-md border border-edge-1 bg-surface-0/45 px-2.5 py-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-[10px] text-ink-1">{certificate.subject || "unknown subject"}</span>
                    {certificate.is_debug && (
                      <span className="shrink-0 rounded bg-red-muted px-1.5 py-0.5 text-[8.5px] font-bold text-red">DEBUG</span>
                    )}
                  </div>
                  <div className="mt-0.5 truncate text-[9.5px] text-ink-3">
                    {certificate.issuer || "unknown issuer"} · {certificate.signature_algorithm || "unknown algorithm"}
                  </div>
                  {(certificate.not_before || certificate.not_after) && (
                    <div className="mt-0.5 font-mono text-[9px] text-ink-3">
                      {asString(certificate.not_before)} → {asString(certificate.not_after)}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        <div>
          <div className="mb-2 text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">
            Native code, packers and assets
          </div>
          <div className="space-y-2">
            <div className="rounded-md border border-edge-1 bg-surface-0/45 px-2.5 py-2">
              <div className="text-[9px] font-bold uppercase tracking-wider text-ink-3">Native libraries</div>
              <div className="mt-1 flex flex-wrap gap-1">
                {abiRows.length === 0 ? (
                  <span className="text-[10px] text-ink-3">none</span>
                ) : (
                  abiRows.map(([abi, libraries]) => (
                    <span key={abi} className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[9px] text-ink-2">
                      {abi} · {libraries.length}
                    </span>
                  ))
                )}
              </div>
            </div>
            <div className="rounded-md border border-edge-1 bg-surface-0/45 px-2.5 py-2">
              <div className="text-[9px] font-bold uppercase tracking-wider text-ink-3">Detected packers</div>
              <div className="mt-1 text-[10.5px] text-ink-2">
                {packers.length > 0
                  ? packers.map((row) => row.product).join(", ")
                  : "no named packer marker"}
              </div>
            </div>
            <div className="rounded-md border border-edge-1 bg-surface-0/45 px-2.5 py-2">
              <div className="text-[9px] font-bold uppercase tracking-wider text-ink-3">
                Assets
              </div>
              <div className="mt-1 text-[10.5px] text-ink-2">
                {asNumber(assets.count) ?? 0} file(s), {bytes(asNumber(assets.total_bytes) ?? 0)}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

/* ── generic anatomy ────────────────────────────────────────────────────── */
function GenericAnatomy({ report }: { report: AutopsyReport }) {
  const key = report.sections[0]?.key ?? "generic";
  const section = (report[key] ?? {}) as Record<string, unknown>;
  const preferred = [
    "kind",
    "version",
    "language",
    "type",
    "arch",
    "machine",
    "bits",
    "endianness",
    "interpreter",
    "pages",
    "objects",
    "streams",
    "decoded_streams",
    "features",
    "javascript",
    "launch",
    "automatic_actions",
    "member_count",
    "uncompressed_bytes",
    "encrypted",
    "embedded",
    "lines",
    "characters",
    "encoding",
    "class_name",
    "super_class",
    "major",
    "constant_pool",
    "fields",
    "methods",
  ];
  const entries = preferred
    .filter((name) => section[name] !== undefined && section[name] !== null && section[name] !== "")
    .slice(0, 18)
    .map((name) => [name, section[name]] as const);

  if (entries.length === 0) {
    return (
      <p className="text-xs text-ink-3">
        The {report.format.label} analyser recorded no extra structure summary.
        Findings and indicators above remain the evidence.
      </p>
    );
  }

  return (
    <div className="grid gap-x-8 gap-y-2 sm:grid-cols-2">
      {entries.map(([name, value]) => (
        <div key={name} className="flex items-start justify-between gap-4 border-b border-edge-1/50 py-1.5">
          <span className="shrink-0 text-[10px] font-bold uppercase tracking-wider text-ink-3">
            {name.replace(/_/g, " ")}
          </span>
          <span className="min-w-0 break-all text-right font-mono text-[10.5px] text-ink-1">
            {Array.isArray(value)
              ? value.length === 0
                ? "none"
                : value.every((row) => typeof row !== "object")
                  ? value.slice(0, 8).join(", ")
                  : `${value.length} row(s)`
              : typeof value === "object"
                ? "structured record"
                : typeof value === "boolean"
                  ? value
                    ? "yes"
                    : "no"
                  : String(value)}
          </span>
        </div>
      ))}
    </div>
  );
}

/* ── format matrix ──────────────────────────────────────────────────────── */
function FormatMatrix({ matrix }: { matrix: AutopsyFormatMatrix | null }) {
  const grouped = useMemo(() => {
    const map = new Map<string, AutopsyFormatRow[]>();
    for (const row of matrix?.formats ?? []) {
      const bucket = map.get(row.family) ?? [];
      bucket.push(row);
      map.set(row.family, bucket);
    }
    return [...map.entries()];
  }, [matrix]);

  if (!matrix) {
    return <p className="text-xs text-ink-3">Loading the format capability matrix…</p>;
  }

  return (
    <div className="space-y-5">
      <div className="grid gap-2 sm:grid-cols-3">
        {[
          ["Engine", matrix.engine],
          ["Upload limit", `${matrix.limits.max_upload_mb} MB`],
          ["Analysis budget", `${matrix.limits.analysis_budget_seconds}s`],
        ].map(([label, value]) => (
          <div key={label} className="rounded-lg border border-edge-1 bg-surface-0/45 px-3 py-2">
            <div className="text-[9px] font-bold uppercase tracking-wider text-ink-3">{label}</div>
            <div className="mt-0.5 font-mono text-[11px] text-ink-1">{value}</div>
          </div>
        ))}
      </div>
      <p className="text-[11px] leading-relaxed text-ink-3">{matrix.note}</p>
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {grouped.map(([family, rows]) => (
          <div key={family} className="rounded-lg border border-edge-1 bg-surface-0/40 p-3">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-[10px] font-bold uppercase tracking-[0.18em] text-accent/90">{family}</span>
              <span className="font-mono text-[9.5px] text-ink-3">{rows.length}</span>
            </div>
            <div className="space-y-2">
              {rows.map((row) => (
                <div key={row.format} className="border-t border-edge-1/60 pt-2 first:border-t-0 first:pt-0">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-[11.5px] font-semibold text-ink-0">{row.label}</span>
                    <span className="shrink-0 font-mono text-[9px] uppercase text-ink-3">{row.container}</span>
                  </div>
                  <div className="mt-1 flex flex-wrap gap-1">
                    {row.analysers.map((analyser) => (
                      <span key={analyser} className="rounded bg-surface-3 px-1 py-0.5 text-[8.5px] font-semibold uppercase tracking-wider text-ink-3">
                        {analyser}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

/* ── recent list ────────────────────────────────────────────────────────── */
function RecentList({
  rows,
  activeId,
  loading,
  onOpen,
}: {
  rows: AutopsyRecentRow[];
  activeId: string;
  loading: boolean;
  onOpen: (id: string) => void;
}) {
  if (rows.length === 0) {
    return (
      <p className="rounded-lg border border-dashed border-edge-2 px-3 py-5 text-center text-[11px] leading-relaxed text-ink-3">
        No autopsy has been stored yet. The first scan becomes the most recent
        report and can be reopened by its SHA-256.
      </p>
    );
  }
  return (
    <div className="space-y-1.5">
      {rows.map((row) => (
        <button
          key={row.report_id}
          onClick={() => onOpen(row.report_id)}
          disabled={loading}
          className={`flex w-full items-center gap-2.5 rounded-lg border px-2.5 py-2 text-left transition disabled:opacity-60 ${
            row.report_id === activeId
              ? "border-accent/50 bg-accent-muted/40"
              : "border-edge-1 bg-surface-0/35 hover:border-accent/30 hover:bg-surface-2/50"
          }`}
        >
          <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${row.verdict === "MALICIOUS" ? "bg-red" : row.verdict === "SUSPICIOUS" ? "bg-amber" : "bg-green"}`} />
          <span className="min-w-0 flex-1">
            <span className="block truncate text-[11px] font-semibold text-ink-0">{row.filename}</span>
            <span className="block font-mono text-[9px] text-ink-3">
              {row.format} · {row.score}/100 · {row.findings} finding{row.findings === 1 ? "" : "s"}
            </span>
          </span>
          <span className="shrink-0 text-[9px] text-ink-3">{timeAgo(row.generated_at)}</span>
        </button>
      ))}
    </div>
  );
}

/* ── page ───────────────────────────────────────────────────────────────── */
export default function Autopsy() {
  const [matrix, setMatrix] = useState<AutopsyFormatMatrix | null>(null);
  const [report, setReport] = useState<AutopsyReport | null>(null);
  const [recent, setRecent] = useState<AutopsyRecentRow[]>([]);
  const [busy, setBusy] = useState(false);
  const [hydrating, setHydrating] = useState(false);
  const [phase, setPhase] = useState(0);
  const [dragOver, setDragOver] = useState(false);
  const [error, setError] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);
  const reportRef = useRef<HTMLDivElement>(null);
  const toast = useToast();

  const loadRecent = useCallback(async () => {
    try {
      const payload = await api.autopsyRecent(8);
      setRecent(payload.reports ?? []);
    } catch {
      // History is convenience; a failure must not block a fresh scan.
      setRecent([]);
    }
  }, []);

  useEffect(() => {
    void api.autopsyFormats().then(setMatrix).catch(() => setMatrix(null));
    void loadRecent();
  }, [loadRecent]);

  useEffect(() => {
    if (!busy) return;
    const id = window.setInterval(() => setPhase((value) => (value + 1) % PHASES.length), 1500);
    return () => window.clearInterval(id);
  }, [busy]);

  const scan = useCallback(
    async (file: File) => {
      if (busy) return;
      setBusy(true);
      setError("");
      setPhase(0);
      try {
        const result = await api.autopsyScan(file);
        setReport(result);
        toast.success(`Autopsy complete — ${result.verdict}`, `${result.format.label} · ${result.score}/100`);
        await loadRecent();
        window.setTimeout(() => {
          reportRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
        }, 80);
      } catch (err) {
        setError(err instanceof Error ? err.message : "The autopsy could not be completed");
      } finally {
        setBusy(false);
      }
    },
    [busy, loadRecent, toast],
  );

  const openReport = useCallback(async (reportId: string) => {
    if (hydrating) return;
    setHydrating(true);
    setError("");
    try {
      const result = await api.autopsyReport(reportId);
      setReport(result);
      reportRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      setError(err instanceof Error ? err.message : "That report could not be loaded");
    } finally {
      setHydrating(false);
    }
  }, [hydrating]);

  function onFiles(files: FileList | null) {
    const file = files?.[0];
    if (file) void scan(file);
  }

  const findingsBySeverity = useMemo(() => {
    if (!report) return [];
    const order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
    return [...report.findings].sort(
      (a, b) => order.indexOf(a.severity) - order.indexOf(b.severity),
    );
  }, [report]);

  const criticalCount = report?.findings.filter((row) => row.severity === "CRITICAL").length ?? 0;
  const highCount = report?.findings.filter((row) => row.severity === "HIGH").length ?? 0;

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="Polymorph · Universal Binary Autopsy"
        title="Reverse anything. Show the evidence."
        desc="Magic-first identification and per-format structure recovery for APKs, DEX, PE, ELF, Mach-O, documents, scripts and archives. Six independent classifiers argue; the report shows the argument, not just the number."
        onBack={() => window.history.back()}
        actions={
          <div className="flex items-center gap-2">
            <a href="#coverage" className={btnGhost}>
              Format coverage
            </a>
            <button className={btnPrimary} onClick={() => inputRef.current?.click()} disabled={busy}>
              {busy ? "Autopsying…" : "Choose a file"}
            </button>
          </div>
        }
      />

      <input
        ref={inputRef}
        type="file"
        className="hidden"
        onChange={(event) => {
          onFiles(event.target.files);
          event.target.value = "";
        }}
      />

      {/* ── scan deck ────────────────────────────────────────────────────── */}
      <div className="grid gap-5 lg:grid-cols-[1.65fr_1fr]">
        <div
          onDragOver={(event) => {
            event.preventDefault();
            setDragOver(true);
          }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(event) => {
            event.preventDefault();
            setDragOver(false);
            onFiles(event.dataTransfer.files);
          }}
          onClick={() => !busy && inputRef.current?.click()}
          role="button"
          tabIndex={0}
          onKeyDown={(event) => {
            if (event.key === "Enter" || event.key === " ") inputRef.current?.click();
          }}
          className={`relative flex min-h-[260px] cursor-pointer flex-col items-center justify-center overflow-hidden rounded-2xl border-2 border-dashed px-6 py-10 text-center transition ${
            busy
              ? "border-accent/60 bg-accent-muted/20"
              : dragOver
                ? "border-accent bg-accent-muted/30 shadow-[0_0_45px_rgba(56,189,248,0.18)]"
                : "border-edge-2 bg-surface-1/35 hover:border-accent/60 hover:bg-surface-1/60"
          }`}
        >
          <div className="pointer-events-none absolute inset-0 opacity-40" aria-hidden>
            <div className="absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-accent/70 to-transparent" />
            <div className="absolute inset-x-0 bottom-0 h-px bg-gradient-to-r from-transparent via-accent/40 to-transparent" />
          </div>

          <div className={`relative flex h-20 w-20 items-center justify-center rounded-full border ${busy ? "animate-pulse border-accent/60 bg-accent-muted" : "border-edge-2 bg-surface-0/70"}`}>
            <span className="absolute inset-2 rounded-full border border-dashed border-accent/25" aria-hidden />
            <span className="display text-3xl text-accent">⌬</span>
          </div>

          {busy ? (
            <div className="mt-5 space-y-2">
              <div className="text-sm font-semibold text-ink-0">Dissecting the sample</div>
              <div className="font-mono text-[11px] text-accent">{PHASES[phase]}</div>
              <div className="mx-auto mt-3 h-1 w-56 overflow-hidden rounded-full bg-surface-3">
                <div className="h-full w-1/3 animate-[pulse_1.1s_ease-in-out_infinite] rounded-full bg-gradient-to-r from-accent-dim via-accent to-sky-300" />
              </div>
            </div>
          ) : (
            <>
              <h2 className="mt-5 text-lg font-bold tracking-tight text-white">
                Drop any sample. The bytes decide.
              </h2>
              <p className="mt-1.5 max-w-xl text-[12px] leading-relaxed text-ink-2">
                APK · AAB · DEX · JAR · CLASS · PE · .NET · ELF · Mach-O · PDF ·
                OOXML · OLE · RTF · scripts · archives · raw binaries
              </p>
              <div className="mt-4 flex flex-wrap items-center justify-center gap-2 text-[10px] text-ink-3">
                <span className="rounded-full border border-edge-2 bg-surface-0/60 px-2.5 py-1">static only</span>
                <span className="rounded-full border border-edge-2 bg-surface-0/60 px-2.5 py-1">never executed</span>
                <span className="rounded-full border border-edge-2 bg-surface-0/60 px-2.5 py-1">keyed by SHA-256</span>
                <span className="rounded-full border border-edge-2 bg-surface-0/60 px-2.5 py-1">
                  {matrix ? `${matrix.formats.length} formats mapped` : "mapping formats"}
                </span>
              </div>
            </>
          )}
        </div>

        <Card
          title="Recent autopsies"
          right={
            <button className="text-[10px] font-semibold text-ink-3 transition hover:text-accent" onClick={() => void loadRecent()}>
              refresh
            </button>
          }
        >
          {hydrating ? (
            <Spinner label="Loading report…" />
          ) : (
            <RecentList
              rows={recent}
              activeId={report?.report_id ?? ""}
              loading={hydrating}
              onOpen={(id) => void openReport(id)}
            />
          )}
          <div className="mt-4 border-t border-edge-1 pt-3 text-[10px] leading-relaxed text-ink-3">
            Reports persist as JSON keyed by the sample digest. Reopening one
            replays the stored evidence without re-reading the bytes.
          </div>
        </Card>
      </div>

      {error && <ErrorText message={error} />}

      {/* ── empty state: three moves ─────────────────────────────────────── */}
      {!report && !busy && (
        <div className="grid gap-3 md:grid-cols-3">
          {[
            {
              step: "01",
              title: "Fingerprint the format",
              body: "Magic bytes first, container members second, filename last. A `.txt` that is really an APK is treated as an APK.",
            },
            {
              step: "02",
              title: "Recover the structure",
              body: "AXML manifest, DEX method tables, signing blocks, PDF actions, Office streams, Mach-O load commands — each format gets its own reader.",
            },
            {
              step: "03",
              title: "Adjudicate the evidence",
              body: "Structural, capability, indicator, statistical, signature and ML votes are weighted by confidence. Critical evidence is a floor, never an average.",
            },
          ].map((item) => (
            <div key={item.step} className="rounded-xl border border-edge-1 bg-surface-1/40 p-4">
              <div className="font-mono text-[10px] font-bold text-accent/80">{item.step}</div>
              <div className="mt-2 text-[12.5px] font-semibold text-ink-0">{item.title}</div>
              <p className="mt-1.5 text-[11px] leading-relaxed text-ink-2">{item.body}</p>
            </div>
          ))}
        </div>
      )}

      {/* ── report ───────────────────────────────────────────────────────── */}
      {report && (
        <div ref={reportRef} className="scroll-mt-20 space-y-5">
          {/* verdict banner */}
          <section className="relative overflow-hidden rounded-2xl border border-edge-1 bg-gradient-to-br from-surface-1/90 via-surface-1/60 to-surface-0/80 p-5 sm:p-6">
            <div
              className="pointer-events-none absolute -right-24 -top-24 h-64 w-64 rounded-full blur-3xl"
              style={{ background: `${VERDICT_HEX[report.verdict] ?? "#94a3b8"}22` }}
              aria-hidden
            />
            <div className="relative flex flex-wrap items-center gap-x-8 gap-y-5">
              <ScoreDial score={report.score} verdict={report.verdict} />
              <div className="min-w-[220px] flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <VerdictBadge value={report.verdict} />
                  <span className="rounded border border-edge-2 bg-surface-0/60 px-2 py-0.5 font-mono text-[9.5px] uppercase tracking-wider text-ink-2">
                    {report.format.format}
                  </span>
                  {report.consensus.dissent && (
                    <span className="rounded border border-amber/40 bg-amber-muted px-2 py-0.5 text-[9.5px] font-bold uppercase tracking-wider text-amber">
                      classifiers disagree
                    </span>
                  )}
                  {report.consensus.overridden_by_evidence && (
                    <span className="rounded border border-red/40 bg-red-muted px-2 py-0.5 text-[9.5px] font-bold uppercase tracking-wider text-red">
                      evidence floor applied
                    </span>
                  )}
                </div>
                <h2 className={`display mt-2 text-3xl font-extrabold tracking-tight ${VERDICT_TONE[report.verdict] ?? "text-ink-0"}`}>
                  {report.verdict}
                </h2>
                <p className="mt-1 break-all text-[12px] text-ink-2">
                  <span className="font-semibold text-ink-0">{report.sample.filename}</span>
                  {" · "}
                  {report.format.label}
                  {" · "}
                  {bytes(report.sample.size)}
                  {" · "}
                  {report.findings.length} finding{report.findings.length === 1 ? "" : "s"}
                </p>
                <p className="mt-1 text-[10.5px] text-ink-3">
                  {report.format.detected_by} · generated {new Date(report.generated_at).toLocaleString()} · {report.duration_ms} ms
                </p>
              </div>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-2 xl:grid-cols-4">
                {[
                  ["confidence", pct(report.consensus.confidence)],
                  ["agreement", pct(report.consensus.agreement)],
                  ["coverage", pct(report.consensus.coverage)],
                  ["floor", report.consensus.floor.toFixed(2)],
                ].map(([label, value]) => (
                  <div key={label} className="min-w-[78px] rounded-lg border border-edge-1 bg-surface-0/55 px-3 py-2">
                    <div className="text-[8.5px] font-bold uppercase tracking-[0.16em] text-ink-3">{label}</div>
                    <div className="mt-0.5 font-mono text-lg font-bold text-ink-0">{value}</div>
                  </div>
                ))}
              </div>
            </div>

            <div className="relative mt-5 border-t border-edge-1 pt-4">
              <div className="mb-2 flex items-center justify-between">
                <span className="text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3">Consensus constellation</span>
                <span className="font-mono text-[9.5px] text-ink-3">{report.consensus.method}</span>
              </div>
              <ConsensusSpectrum report={report} />
            </div>
          </section>

          {/* section nav */}
          <nav className="sticky top-0 z-10 -mx-1 flex gap-1 overflow-x-auto rounded-lg border border-edge-1 bg-surface-0/90 px-1.5 py-1.5 backdrop-blur">
            {[
              ["#report-consensus", "Consensus"],
              ["#report-findings", `Findings ${report.findings.length}`],
              ["#report-anatomy", "Anatomy"],
              ["#report-attack", `ATT&CK ${report.attack.techniques.length}`],
              ["#report-indicators", `Indicators ${report.iocs.iocs.length}`],
              ["#report-integrity", "Integrity"],
            ].map(([href, label]) => (
              <a
                key={href}
                href={href}
                className="shrink-0 rounded-md px-2.5 py-1 text-[10.5px] font-semibold text-ink-2 transition hover:bg-surface-2 hover:text-ink-0"
              >
                {label}
              </a>
            ))}
          </nav>

          {/* consensus */}
          <div id="report-consensus" className="scroll-mt-16 space-y-4">
            <Card
              title="How the six classifiers voted"
              right={<span className="font-mono text-[9.5px] text-ink-3">{report.consensus.engine}</span>}
            >
              <div className="grid gap-2.5 md:grid-cols-2 xl:grid-cols-3">
                {report.consensus.voters.map((voter) => (
                  <VoterCard key={voter.id} voter={voter} />
                ))}
              </div>
              <div className="mt-4 space-y-2 border-t border-edge-1 pt-4">
                {report.consensus.reasons.map((reason, index) => (
                  <p key={index} className="flex gap-2 text-[11px] leading-relaxed text-ink-2">
                    <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-accent/70" />
                    {reason}
                  </p>
                ))}
              </div>
              {report.consensus.overridden_by_evidence && (
                <div className="mt-3 rounded-lg border border-red/30 bg-red-muted/40 px-3.5 py-3">
                  <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-red">
                    Deterministic floor · {report.consensus.floor.toFixed(2)}
                  </div>
                  <p className="mt-1 text-[11px] leading-relaxed text-ink-2">
                    These findings set the verdict before any classifier average. A
                    benign model vote cannot clear them:
                  </p>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {report.consensus.floor_findings.map((id) => {
                      const finding = report.findings.find((row) => row.id === id);
                      return (
                        <span key={id} className="rounded border border-red/30 bg-surface-0/60 px-2 py-0.5 text-[10px] text-ink-1">
                          {finding?.title ?? id}
                        </span>
                      );
                    })}
                  </div>
                </div>
              )}
              {report.consensus.disagreements.length > 0 && (
                <div className="mt-3 border-t border-edge-1 pt-3">
                  <div className="mb-1.5 text-[10px] font-bold uppercase tracking-[0.16em] text-amber">
                    Recorded disagreements
                  </div>
                  {report.consensus.disagreements.map((row, index) => (
                    <p key={index} className="text-[10.5px] leading-relaxed text-ink-2">
                      <span className="font-mono text-amber">Δ {row.delta.toFixed(2)}</span> {row.detail}
                    </p>
                  ))}
                </div>
              )}
              <div className="mt-3 grid gap-1.5 border-t border-edge-1 pt-3">
                {report.consensus.caveats.map((caveat, index) => (
                  <p key={index} className="text-[10px] leading-relaxed text-ink-3">
                    — {caveat}
                  </p>
                ))}
              </div>
            </Card>
          </div>

          {/* findings */}
          <div id="report-findings" className="scroll-mt-16">
            <Card
              title="Findings"
              right={
                <div className="flex items-center gap-1.5">
                  {criticalCount > 0 && (
                    <span className="rounded bg-red-muted px-1.5 py-0.5 text-[9px] font-bold text-red">{criticalCount} critical</span>
                  )}
                  {highCount > 0 && (
                    <span className="rounded bg-amber-muted px-1.5 py-0.5 text-[9px] font-bold text-amber">{highCount} high</span>
                  )}
                  <span className="font-mono text-[9.5px] text-ink-3">{report.findings.length} total</span>
                </div>
              }
              flush
              pad={false}
            >
              {findingsBySeverity.length === 0 ? (
                <div className="p-5">
                  <EmptyState
                    glyph="✓"
                    title="No finding was recorded"
                    hint="An empty finding list means the analysers did not observe a risky capability. It is not a safety guarantee — read the caveats and problems before concluding."
                  />
                </div>
              ) : (
                <div>
                  {findingsBySeverity.map((finding) => (
                    <FindingRow key={finding.id} finding={finding} />
                  ))}
                </div>
              )}
            </Card>
          </div>

          {/* capabilities */}
          {report.capabilities.length > 0 && (
            <Card title="Observed capabilities" right={<span className="font-mono text-[9.5px] text-ink-3">{report.capabilities.length}</span>}>
              <div className="flex flex-wrap gap-1.5">
                {report.capabilities.map((capability) => (
                  <span
                    key={capability.id}
                    className={`rounded-md border px-2 py-1 text-[10.5px] ${SEVERITY_TONE[capability.severity] ?? SEVERITY_TONE.INFO}`}
                    title={capability.id}
                  >
                    {capability.title}
                  </span>
                ))}
              </div>
            </Card>
          )}

          {/* anatomy */}
          <div id="report-anatomy" className="scroll-mt-16">
            <Card
              title="Anatomy"
              right={<span className="font-mono text-[9.5px] text-ink-3">{report.format.family} · {report.format.mime}</span>}
            >
              {report.format.format === "apk" || report.format.format === "aab" ? (
                <ApkAnatomy report={report} />
              ) : (
                <GenericAnatomy report={report} />
              )}
            </Card>
          </div>

          {/* attack */}
          <div id="report-attack" className="scroll-mt-16">
            <Card
              title="ATT&CK coverage"
              right={
                <span className="font-mono text-[9.5px] text-ink-3">
                  {report.attack.techniques.length} technique(s) · {report.attack.domains.join(" + ") || "none"}
                </span>
              }
            >
              <AttackPanel report={report} />
            </Card>
          </div>

          {/* indicators */}
          <div id="report-indicators" className="scroll-mt-16">
            <Card title="Indicators of compromise">
              <IndicatorsPanel report={report} />
            </Card>
          </div>

          {/* integrity & evidence chain */}
          <div id="report-integrity" className="scroll-mt-16 grid gap-4 lg:grid-cols-2">
            <Card title="Sample identity">
              <div className="space-y-2.5">
                <div className="flex flex-wrap gap-2">
                  <CopyHash value={report.sample.sha256} label="SHA-256" />
                </div>
                <div className="flex flex-wrap gap-2">
                  <CopyHash value={report.sample.sha1} label="SHA-1" />
                  <CopyHash value={report.sample.md5} label="MD5" />
                </div>
                <div className="grid grid-cols-2 gap-2 pt-1">
                  {[
                    ["size", bytes(report.sample.size)],
                    ["entropy", report.sample.entropy.toFixed(2)],
                    ["printable", pct(report.sample.printable_ratio)],
                    ["duration", `${report.duration_ms} ms`],
                  ].map(([label, value]) => (
                    <div key={label} className="rounded border border-edge-1 bg-surface-0/45 px-2.5 py-1.5">
                      <div className="text-[8.5px] font-bold uppercase tracking-wider text-ink-3">{label}</div>
                      <div className="font-mono text-[11px] text-ink-1">{value}</div>
                    </div>
                  ))}
                </div>
                <div className="border-t border-edge-1 pt-2.5">
                  <div className="mb-1 text-[9px] font-bold uppercase tracking-wider text-ink-3">Sections analysed</div>
                  <div className="flex flex-wrap gap-1">
                    {report.sections.map((section) => (
                      <span key={section.key} className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[9px] text-ink-2">
                        {section.key} · {bytes(section.bytes)}
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            </Card>

            <Card title="Signatures, model and limits">
              <div className="space-y-3">
                <div className="rounded-lg border border-edge-1 bg-surface-0/45 px-3 py-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[10px] font-bold uppercase tracking-wider text-ink-3">YARA</span>
                    <span
                      className={`text-[9.5px] font-bold ${
                        report.yara.matches.length > 0
                          ? "text-red"
                          : report.yara.engine
                            ? "text-green"
                            : "text-amber"
                      }`}
                    >
                      {report.yara.matches.length > 0
                        ? `${report.yara.matches.length} match(es)`
                        : report.yara.engine
                          ? "evaluated · no match"
                          : "not evaluated"}
                    </span>
                  </div>
                  <p className="mt-1 text-[10px] leading-snug text-ink-3">{report.yara.state}</p>
                  {report.yara.matches.length > 0 && (
                    <ul className="mt-2 space-y-1">
                      {report.yara.matches.slice(0, 6).map((match, index) => (
                        <li key={`${match.rule_name ?? match.source_rule ?? index}`} className="text-[10.5px] text-ink-2">
                          <span className="font-mono text-accent">{match.rule_name || match.source_rule || "rule"}</span>
                          {match.scope && <span className="text-ink-3"> · {match.scope}</span>}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="rounded-lg border border-edge-1 bg-surface-0/45 px-3 py-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[10px] font-bold uppercase tracking-wider text-ink-3">Sentinel model</span>
                    <span className={`text-[9.5px] font-bold ${report.ml ? "text-ink-1" : "text-ink-3"}`}>
                      {report.ml ? (report.ml.available ? "voted" : "unavailable") : "abstained"}
                    </span>
                  </div>
                  <p className="mt-1 text-[10px] leading-snug text-ink-3">
                    {report.ml
                      ? report.ml.available
                        ? `Model ${asString(report.ml.model?.name) || "sentinel"} · label ${asString(report.ml.verdict?.label) || "unknown"} · confidence ${pct(asNumber(report.ml.verdict?.confidence))}`
                        : report.ml.reason || "The model is unavailable for this sample."
                      : "The PE model abstains on non-PE formats rather than guessing."}
                  </p>
                </div>

                <div className="rounded-lg border border-edge-1 bg-surface-0/45 px-3 py-2.5">
                  <div className="text-[10px] font-bold uppercase tracking-wider text-ink-3">Budget</div>
                  <p className="mt-1 font-mono text-[10.5px] text-ink-2">
                    {report.budget.elapsed_ms} ms of {report.budget.seconds * 1000} ms
                    {report.budget.expired ? " · EXPIRED (partial inspection)" : " · complete"}
                  </p>
                </div>

                {report.problems.length > 0 ? (
                  <div className="rounded-lg border border-amber/30 bg-amber-muted/35 px-3 py-2.5">
                    <div className="text-[10px] font-bold uppercase tracking-wider text-amber">Analyser problems</div>
                    <ul className="mt-1 space-y-1">
                      {report.problems.map((problem, index) => (
                        <li key={index} className="text-[10px] leading-snug text-ink-2">{problem}</li>
                      ))}
                    </ul>
                  </div>
                ) : (
                  <p className="text-[10px] text-ink-3">No analyser problem was recorded.</p>
                )}

                {report.warnings.length > 0 && (
                  <details className="rounded-lg border border-edge-1 bg-surface-0/40 px-3 py-2">
                    <summary className="cursor-pointer text-[10.5px] font-semibold text-ink-2">
                      {report.warnings.length} parser warning(s)
                    </summary>
                    <ul className="mt-1.5 space-y-1">
                      {report.warnings.slice(0, 12).map((warning, index) => (
                        <li key={index} className="break-all text-[10px] text-ink-3">{warning}</li>
                      ))}
                    </ul>
                  </details>
                )}
              </div>
            </Card>
          </div>

          <p className="rounded-lg border border-edge-1 bg-surface-0/35 px-4 py-3 text-[10.5px] leading-relaxed text-ink-3">
            <span className="font-semibold text-ink-2">What this is not:</span> the
            consensus score is agreement-gated triage, not a ground-truth accuracy
            claim. A clean report means the analysers did not observe hostile
            structure, code or indicators within the analysis budget — absence of
            evidence is not proof of safety.
          </p>
        </div>
      )}

      {/* ── format matrix ────────────────────────────────────────────────── */}
      <div id="coverage" className="scroll-mt-16">
        <Card title="Format coverage" right={<span className="font-mono text-[9.5px] text-ink-3">magic, not extension</span>}>
          <FormatMatrix matrix={matrix} />
        </Card>
      </div>
    </div>
  );
}
