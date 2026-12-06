import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api";
import {
  btnGhost,
  btnPrimary,
  Card,
  CopyHash,
  EmptyState,
  ErrorText,
  KV,
  pageCls,
  PanelSkeleton,
  RiskMeter,
  SeverityBadge,
  StageProgress,
  tdCls,
  thCls,
  VerdictBadge,
  LiveSandboxPanel,
  LiveDesktopPanel,
} from "../components";
import type { Case, SampleDetail as Detail } from "../types";

/* ═══════════════════════════════════════════════════════════════════════════════
   Types & helpers
   ═══════════════════════════════════════════════════════════════════════════════ */

interface StaticResult {
  format: string;
  error?: string | null;
  parse_error?: string;
  entropy?: number;
  size?: number;
  architecture?: string;
  imphash?: string | null;
  engine_available?: boolean;
  pe_header?: {
    machine_name?: string;
    subsystem_name?: string;
    compile_time?: string;
    entry_point?: number;
    image_base?: number;
  };
  sections?: Array<{ name: string; virtual_size: number; raw_size: number; entropy: number | null; flags?: string[] }>;
  imports?: Array<{ dll: string; functions: string[] }>;
  exports?: string[];
  resources?: Array<{ type_name: string; entries: number }>;
  security?: { certificates_present: boolean; size: number };
  overlay?: { present: boolean; size: number };
  suspicious_imports?: string[];
  packer?: { possible: boolean; upx: boolean; reasons: string[] };
  capa?: {
    available: boolean;
    reason?: string;
    capabilities?: Array<{
      rule_id: string;
      name: string;
      namespace: string;
      description: string;
      severity: string;
      confidence: number;
    }>;
    attck?: Array<{ technique_id: string; tactic: string; technique: string }>;
    capability_count?: number;
  };
  floss?: {
    available: boolean;
    reason?: string;
    strings?: Array<{ type: string; value: string }>;
    counts?: Record<string, number>;
    total?: number;
  };
}

function fmtSize(bytes: number) {
  if (bytes >= 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function fmtTs(ts?: string | null) {
  return (ts ?? "").slice(0, 19).replace("T", " ");
}

/** Render a similarity value as a whole-number percentage, never above 100.
 *
 * The backend `dna.similarity` contract returns these on a **0–100** scale
 * (`overall: 48.7`; the service test asserts `static > 50`). The view
 * previously multiplied by 100 again, so 48.7 rendered as 4870%. Values are
 * clamped to 0–100 so a mis-scaled or out-of-range value can never display
 * above 100% again.
 */
function pct(v: number | null | undefined): string {
  if (v == null || !Number.isFinite(v)) return "0";
  return Math.round(Math.max(0, Math.min(100, v))).toString();
}

function groupIocTypes(iocs: Detail["iocs"]): Array<{ type: string; count: number }> {
  const m: Record<string, number> = {};
  for (const ioc of iocs) m[ioc.type] = (m[ioc.type] ?? 0) + 1;
  return Object.entries(m)
    .map(([type, count]) => ({ type, count }))
    .sort((a, b) => b.count - a.count);
}

const IOC_TONE: Record<string, string> = {
  hash: "bg-blue-muted text-blue border-sky-500/30",
  sha256: "bg-blue-muted text-blue border-sky-500/30",
  ip: "bg-violet-500/10 text-violet-300 border-violet-500/30",
  domain: "bg-amber-muted text-amber border-amber-500/30",
  url: "bg-amber-muted text-amber border-orange-500/30",
  email: "bg-green-muted text-green border-emerald-500/30",
};

/* ═══════════════════════════════════════════════════════════════════════════════
   Tab system
   ═══════════════════════════════════════════════════════════════════════════════ */

type TabId = "overview" | "static" | "behavior" | "iocs" | "intel" | "timeline";

interface TabDef {
  id: TabId;
  label: string;
  icon: string;
  count?: number;
}

function TabBar({
  tabs,
  active,
  onChange,
}: {
  tabs: TabDef[];
  active: TabId;
  onChange: (id: TabId) => void;
}) {
  return (
    <div className="flex gap-1 overflow-x-auto border-b border-edge-1 scrollbar-none">
      {tabs.map((t) => {
        const isActive = t.id === active;
        return (
          <button
            key={t.id}
            onClick={() => onChange(t.id)}
            className={`group relative flex items-center gap-2 whitespace-nowrap px-4 py-3 text-[13px] font-medium transition-colors ${
              isActive
                ? "text-accent"
                : "text-ink-3 hover:text-ink-1"
            }`}
          >
            <span dangerouslySetInnerHTML={{ __html: t.icon }} className="h-4 w-4 opacity-70" />
            <span>{t.label}</span>
            {t.count !== undefined && (
              <span
                className={`rounded-full px-1.5 py-0.5 text-[9px] font-bold ${
                  isActive ? "bg-accent/15 text-accent" : "bg-surface-3/80 text-ink-3"
                }`}
              >
                {t.count}
              </span>
            )}
            {isActive && (
              <span className="absolute bottom-0 left-2 right-2 h-0.5 rounded-full bg-accent" />
            )}
          </button>
        );
      })}
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════════
   Quick-stats row shown under the header
   ═══════════════════════════════════════════════════════════════════════════════ */

function QuickStats({ detail }: { detail: Detail }) {
  const s = detail.sample;
  const riskBd = detail.latest_analysis?.risk_breakdown;
  const iocCount = detail.iocs.filter((i) => !i.filtered).length;
  const detCount = detail.detections?.length ?? 0;
  const yaraCount = detail.yara_matches.length;
  const attckCount = detail.attacks.length;

  const items = [
    { label: "Risk", value: riskBd?.score?.toFixed(1) ?? "—", color: riskBd?.level === "CRITICAL" ? "text-red" : riskBd?.level === "HIGH" ? "text-amber" : riskBd?.level === "MEDIUM" ? "text-amber" : "text-green" },
    { label: "IOCs", value: String(iocCount), color: iocCount > 0 ? "text-violet-300" : "text-ink-3" },
    { label: "Detections", value: String(detCount), color: detCount > 0 ? "text-red" : "text-ink-3" },
    { label: "YARA", value: String(yaraCount), color: yaraCount > 0 ? "text-red" : "text-ink-3" },
    { label: "ATT&CK", value: String(attckCount), color: attckCount > 0 ? "text-accent" : "text-ink-3" },
    { label: "Verdict", value: s.verdict || "PENDING", color: s.verdict === "MALICIOUS" ? "text-red" : s.verdict === "SUSPICIOUS" ? "text-amber" : "text-ink-2" },
  ];

  return (
    <div className="grid grid-cols-3 gap-px overflow-hidden rounded-xl border border-edge-1 bg-edge-1 sm:grid-cols-6">
      {items.map((item) => (
        <div key={item.label} className="bg-surface-1/80 px-4 py-3 text-center">
          <div className={`text-lg font-extrabold ${item.color}`}>{item.value}</div>
          <div className="text-[9.5px] font-bold uppercase tracking-[0.18em] text-ink-3">{item.label}</div>
        </div>
      ))}
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════════
   Tab content: Overview
   ═══════════════════════════════════════════════════════════════════════════════ */

function OverviewTab({ detail, similar }: { detail: Detail; similar: unknown[] }) {
  const s = detail.sample;

  return (
    <div className="space-y-5">
      {/* Identifiers + Intelligence side by side */}
      <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-3">
        <Card title="Identifiers">
          <div className="space-y-2">
            <CopyHash label="SHA256" value={s.sha256} />
            <CopyHash label="SHA1" value={s.sha1} />
            <CopyHash label="MD5" value={s.md5} />
          </div>
          <div className="mt-4 border-t border-edge-1 pt-3">
            <KV k="MIME" v={s.mime_type} mono />
            <KV k="Size" v={fmtSize(s.size)} />
            <KV k="Architecture" v={s.architecture || "—"} />
          </div>
          {detail.cases.length > 0 && (
            <div className="mt-3 rounded-lg border border-edge-1 bg-surface-1/50 px-3 py-2.5 text-xs">
              <span className="text-ink-3">Linked to </span>
              {detail.cases.map((c) => (
                <Link key={c.case_number} to={`/cases/${c.case_number}`} className="hash-mono text-accent hover:underline">
                  {c.case_number}
                </Link>
              ))}
            </div>
          )}
        </Card>

        <Card title="External Intelligence" className="xl:col-span-2">
          {detail.intel.length === 0 ? (
            <EmptyState
              glyph="◎"
              title="Unknown to external providers"
              hint="VirusTotal / MalwareBazaar had no record. Analysis continues on local static + behavioral signals — that is by design."
            />
          ) : (
            <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
              {detail.intel.map((r, i) => (
                <div key={i} className="rounded-lg border border-edge-1 bg-surface-1/40 p-3.5 transition hover:border-edge-2">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-bold uppercase tracking-wider text-ink-0">{r.provider}</span>
                    {r.verdict && (
                      <VerdictBadge value={r.verdict === "malicious" ? "MALICIOUS" : r.verdict.toUpperCase()} />
                    )}
                    {r.raw_reference && (
                      <a
                        href={r.raw_reference}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="ml-auto text-[11px] font-semibold text-accent hover:underline"
                      >
                        source ↗
                      </a>
                    )}
                  </div>
                  <div className="mt-2.5 space-y-1.5 text-xs">
                    <KV k="Signature" v={String(r.relationships?.signature ?? "—")} mono />
                    <KV k="Imphash" v={String(r.relationships?.imphash ?? "—")} mono />
                    <KV k="TLSH" v={String(r.relationships?.tlsh ?? "—")} mono />
                  </div>
                  {r.categories.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1">
                      {r.categories.slice(0, 8).map((tag) => (
                        <span
                          key={tag}
                          className="rounded bg-surface-3/80 px-1.5 py-0.5 text-[10px] font-semibold text-ink-2"
                        >
                          {tag}
                        </span>
                      ))}
                    </div>
                  )}
                  {(r.first_seen || r.last_seen) && (
                    <div className="mt-2 border-t border-edge-1/60 pt-1.5 text-[10px] hash-mono text-ink-3">
                      seen {r.first_seen || "?"} → {r.last_seen || "?"}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      {/* YARA + ATT&CK side by side */}
      <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-2">
        <Card title={`YARA Matches (${detail.yara_matches.length})`}>
          {detail.yara_matches.length === 0 ? (
            <EmptyState
              glyph="⛑"
              title="No signature matches"
              hint={
                detail.stages.find((x) => x.name === "YARA_ANALYSIS")?.detail?.engine_available
                  ? "Rule set scanned clean."
                  : "Engine unavailable on this host — the pipeline degrades gracefully."
              }
            />
          ) : (
            <div className="space-y-2">
              {detail.yara_matches.map((m, i) => (
                <div key={i} className="rounded-lg border border-red-500/20 bg-red-500/5 p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="hash-mono text-[13px] font-bold text-red">{m.rule_name}</span>
                    <SeverityBadge value={m.severity} />
                    {m.family && <span className="text-xs text-ink-2">{m.family}</span>}
                  </div>
                  {m.tags.length > 0 && (
                    <div className="mt-1.5 flex flex-wrap gap-1">
                      {m.tags.map((t) => (
                        <span key={t} className="rounded bg-surface-3/80 px-1.5 py-0.5 text-[10px] text-ink-3">
                          {t}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card title={`ATT&CK Mappings (${detail.attacks.length})`}>
          {detail.attacks.length === 0 ? (
            <EmptyState glyph="◎" title="No techniques mapped" hint="Correlation maps observed behavior to the MITRE ATT&CK framework." />
          ) : (
            <div className="space-y-2">
              {detail.attacks.map((a) => (
                <div key={a.technique_id} className="rounded-lg border border-edge-1 bg-surface-1/40 p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="hash-mono text-[13px] font-bold text-accent">{a.technique_id}</span>
                    <span className="text-sm font-medium text-ink-0">{a.technique_name}</span>
                    <span className="ml-auto rounded bg-surface-3 px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-ink-2">
                      conf {(a.confidence * 100).toFixed(0)}%
                    </span>
                  </div>
                  <div className="mt-1 text-[11px] text-ink-3">
                    {a.tactic} · evidence: {a.source}
                  </div>
                  <ul className="mt-1.5 space-y-0.5 border-l border-edge-2 pl-2.5">
                    {a.evidence.slice(0, 3).map((e, j) => (
                      <li key={j} className="text-[11px] text-ink-3">
                        — {e}
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      {/* Similar samples */}
      {(similar as Array<unknown>).length > 0 && (
        <Card title={`Similar Samples (${(similar as Array<unknown>).length})`}>
          <div className="space-y-2.5">
            {(similar as Array<{
              sample: { sample_id: string; filename: string };
              similarity: { overall: number; static: number; behavior: number | null; network: number };
            }>).map((sim, i) => (
              <Link
                key={`${sim.sample.sample_id}-${i}`}
                to={`/samples/${sim.sample.sample_id}`}
                className="block rounded-lg border border-edge-1 bg-surface-1/40 px-3.5 py-2.5 transition hover:border-accent/50"
              >
                <div className="flex items-center justify-between gap-3">
                  <span className="min-w-0 flex-1 truncate text-sm font-semibold text-ink-0">
                    {sim.sample.filename}
                  </span>
                  <span className="hash-mono shrink-0 text-sm font-bold text-accent">
                    {pct(sim.similarity.overall)}%
                  </span>
                </div>
                <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-0.5 text-[10px] uppercase tracking-wider text-ink-3">
                  <span>static {pct(sim.similarity.static)}%</span>
                  {sim.similarity.behavior != null && (
                    <span>behavior {pct(sim.similarity.behavior)}%</span>
                  )}
                  <span>network {pct(sim.similarity.network)}%</span>
                </div>
              </Link>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════════
   Tab content: Static Analysis
   ═══════════════════════════════════════════════════════════════════════════════ */

function StaticTab({ detail }: { detail: Detail }) {
  const st = (detail.static ?? {}) as unknown as StaticResult;

  return (
    <div className="space-y-5">
      <Card title={`PE Analysis${st.format ? ` — ${st.format}` : ""}`} flush>
        {st.parse_error && (
          <div className="m-5 mb-0">
            <ErrorText message={`parse error: ${st.parse_error}`} />
          </div>
        )}

        {/* Header grid */}
        <div className="grid grid-cols-2 gap-x-6 gap-y-2.5 p-5 text-xs sm:grid-cols-4">
          <KV k="Architecture" v={st.architecture || "—"} />
          <KV k="Machine" v={st.pe_header?.machine_name || "—"} />
          <KV k="Subsystem" v={st.pe_header?.subsystem_name || "—"} />
          <KV k="Compiled" v={<span className="hash-mono">{fmtTs(st.pe_header?.compile_time ?? "") || "—"}</span>} />
          <KV k="Entry point" v={<span className="hash-mono">0x{st.pe_header?.entry_point?.toString(16) ?? "—"}</span>} />
          <KV k="File entropy" v={<span className="hash-mono">{st.entropy ?? "—"}</span>} />
          <KV k="Imphash" v={<span className="hash-mono">{st.imphash ?? "—"}</span>} />
          <KV
            k="Packed"
            v={
              <span className={st.packer?.possible ? "font-bold text-amber" : ""}>
                {st.packer?.possible ? "Possible" : "No"}
              </span>
            }
          />
        </div>

        {/* Packer warning */}
        {st.packer?.possible && (
          <div className="mx-5 mb-4 flex items-start gap-2 rounded-lg border border-orange-500/25 bg-amber-muted px-3 py-2 text-xs text-orange-200">
            <span aria-hidden>⚠</span>
            <span>
              <b>Packer indicators:</b> {st.packer.reasons.join("; ")}
            </span>
          </div>
        )}

        {/* Suspicious imports */}
        {st.suspicious_imports && st.suspicious_imports.length > 0 && (
          <div className="mx-5 mb-4 rounded-lg border border-amber-500/25 bg-amber-muted/50 px-3 py-2.5 text-xs">
            <span className="font-bold text-amber">Suspicious imports: </span>
            <code className="hash-mono text-ink-0">{st.suspicious_imports.join(", ")}</code>
          </div>
        )}

        {/* Sections table */}
        {st.sections && st.sections.length > 0 && (
          <div className="px-2 pb-2">
            <div className="px-3 pt-1 pb-2 text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
              Sections
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="text-left">
                    <th className={`${thCls} pl-3`}>Name</th>
                    <th className={thCls}>VirtualSize</th>
                    <th className={thCls}>RawSize</th>
                    <th className={thCls}>Entropy</th>
                    <th className={`${thCls} pr-3`}>Flags</th>
                  </tr>
                </thead>
                <tbody>
                  {st.sections.slice(0, 14).map((sec) => {
                    const hot = (sec.entropy ?? 0) > 7.5;
                    return (
                      <tr key={sec.name + sec.virtual_size} className="transition-colors hover:bg-surface-3/30">
                        <td className={`${tdCls} pl-3 hash-mono font-semibold text-ink-0`}>{sec.name}</td>
                        <td className={`${tdCls} hash-mono text-ink-2`}>{sec.virtual_size}</td>
                        <td className={`${tdCls} hash-mono text-ink-2`}>{sec.raw_size}</td>
                        <td className={`${tdCls} hash-mono ${hot ? "font-bold text-amber" : "text-ink-2"}`}>
                          {sec.entropy ?? "—"}
                          {hot && " ▲"}
                        </td>
                        <td className={`${tdCls} pr-3 text-[10px] text-ink-3`}>{sec.flags?.join(" ") || "—"}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* Imports */}
        {st.imports && st.imports.length > 0 && (
          <div className="border-t border-edge-1 p-5 pt-4 text-xs">
            <div className="mb-2 text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
              Imports · {st.imports.length} DLLs
            </div>
            <div className="max-h-48 space-y-1 overflow-y-auto">
              {st.imports.slice(0, 12).map((imp) => (
                <div key={imp.dll} className="flex gap-2">
                  <span className="shrink-0 font-semibold text-accent">{imp.dll}</span>
                  <span className="truncate text-ink-2">
                    → {imp.functions.slice(0, 8).join(", ")}
                    {imp.functions.length > 8 ? `… (+${imp.functions.length - 8})` : ""}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </Card>

      {/* CAPA capabilities */}
      {st.capa?.available && (st.capa.capabilities?.length ?? 0) > 0 && (
        <Card title={`CAPA Capabilities (${st.capa.capability_count})`} flush>
          <div className="divide-y divide-soc-800/60">
            {(st.capa.capabilities ?? []).map((cap) => (
              <div key={cap.rule_id} className="flex flex-col gap-1 px-5 py-3 transition hover:bg-surface-3/25">
                <div className="flex items-center gap-2.5">
                  <SeverityBadge value={cap.severity} />
                  <span className="text-[13px] font-semibold text-ink-0">{cap.name}</span>
                  <span className="ml-auto text-[10px] text-ink-3">{cap.namespace}</span>
                </div>
                {cap.description && <p className="text-[12px] text-ink-3">{cap.description}</p>}
              </div>
            ))}
          </div>
          {((st.capa?.attck) ?? []).length > 0 && (
            <div className="flex flex-wrap gap-1.5 border-t border-edge-1 px-5 py-3">
              {(st.capa?.attck ?? []).slice(0, 12).map((a, i) => (
                <code key={i} className="hash-mono rounded bg-surface-3/70 px-1.5 py-0.5 text-[10px] text-ink-1" title={a.tactic}>
                  {a.technique_id}
                </code>
              ))}
            </div>
          )}
        </Card>
      )}

      {/* FLOSS hidden strings */}
      {st.floss?.available && (st.floss.total ?? 0) > 0 && (
        <Card title={`FLOSS Hidden Strings (${st.floss.total})`} flush>
          <div className="flex flex-wrap gap-1.5 border-b border-edge-1 px-5 py-3">
            {Object.entries(st.floss.counts ?? {}).map(([k, v]) =>
              v > 0 ? (
                <span key={k} className="rounded-md border border-edge-2 bg-surface-3/60 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-ink-2">
                  {k} ×{v}
                </span>
              ) : null
            )}
          </div>
          <div className="max-h-64 space-y-0.5 overflow-y-auto p-2.5 text-xs">
            {(st.floss.strings ?? []).slice(0, 100).map((s, i) => (
              <div key={i} className="flex items-center gap-2.5 rounded px-2.5 py-1.5 transition hover:bg-surface-3/40">
                <span className="w-14 shrink-0 text-[10px] font-bold uppercase tracking-wider text-ink-3">{s.type}</span>
                <code className="hash-mono min-w-0 flex-1 truncate text-ink-0" title={s.value}>{s.value}</code>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* Malware DNA */}
      <Card title="Malware DNA — feature vector" flush>
        {detail.dna ? (
          <pre className="hash-mono max-h-80 overflow-auto p-5 text-[11px] leading-relaxed text-ink-1">
            {JSON.stringify(detail.dna, null, 2)}
          </pre>
        ) : (
          <div className="p-5">
            <EmptyState glyph="◎" title="DNA pending" hint="The feature vector builds once analysis completes — entropy, import profile, strings and behavior signals." />
          </div>
        )}
      </Card>
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════════
   Tab content: Behavior (sandbox + detections + evidence)
   ═══════════════════════════════════════════════════════════════════════════════ */

function BehaviorTab({ detail }: { detail: Detail }) {
  return (
    <div className="space-y-5">
      {/* Live sandbox panel */}
      <BehaviorPanel detail={detail} />

      {/* Live desktop view */}
      {detail.sandbox_run && detail.sandbox_run.status === "RUNNING" && (
        <LiveDesktopPanel run_id={detail.sandbox_run.run_id} />
      )}

      {/* PCAP network analysis */}
      {detail.pcap?.available && (
        <Card title={`PCAP Network Capture (${(detail.pcap.packets as number) ?? 0} packets)`} flush>
          <div className="flex flex-wrap gap-1.5 border-b border-edge-1 px-5 py-3">
            {((detail.pcap.dns_queries as Array<{ query: string }>) ?? []).length > 0 && (
              <span className="rounded-md border border-edge-2 bg-surface-3/60 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-ink-2">
                DNS ×{((detail.pcap.dns_queries as Array<{ query: string }>) ?? []).length}
              </span>
            )}
            {((detail.pcap.tls_sni as string[]) ?? []).length > 0 && (
              <span className="rounded-md border border-edge-2 bg-surface-3/60 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-ink-2">
                TLS SNI ×{((detail.pcap.tls_sni as string[]) ?? []).length}
              </span>
            )}
            {((detail.pcap.http_hosts as string[]) ?? []).length > 0 && (
              <span className="rounded-md border border-edge-2 bg-surface-3/60 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-ink-2">
                HTTP ×{((detail.pcap.http_hosts as string[]) ?? []).length}
              </span>
            )}
          </div>
          {((detail.pcap.dns_queries as Array<{ query: string }>) ?? []).length > 0 && (
            <div className="max-h-48 space-y-0.5 overflow-y-auto p-2.5 text-xs">
              {((detail.pcap.dns_queries as Array<{ query: string }>) ?? []).slice(0, 50).map((d, i) => (
                <div key={i} className="flex items-center gap-2 rounded px-2 py-1 transition hover:bg-surface-3/40">
                  <span className="w-10 shrink-0 text-[10px] font-bold text-ink-3">DNS</span>
                  <code className="hash-mono min-w-0 flex-1 truncate text-ink-0">{d.query}</code>
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      {/* Memory forensics */}
      {detail.memory?.available && (
        <Card
          title={`Memory Forensics (${(detail.memory.counts?.processes as number) ?? 0} processes)`}
          flush
          right={detail.memory.suspicious ? <SeverityBadge value="HIGH" /> : null}
        >
          {(detail.memory.suspicious_reasons as string[])?.length > 0 && (
            <div className="border-b border-edge-1 px-5 py-3">
              {(detail.memory.suspicious_reasons as string[]).map((r, i) => (
                <div key={i} className="text-[12px] text-amber">⚠ {r}</div>
              ))}
            </div>
          )}
          <div className="grid grid-cols-3 gap-px divide-x divide-soc-800/60 border-b border-edge-1">
            {[
              { label: "Processes", value: (detail.memory.counts?.processes as number) ?? 0 },
              { label: "Network", value: (detail.memory.counts?.network as number) ?? 0 },
              { label: "Malfind", value: (detail.memory.counts?.malfind as number) ?? 0 },
            ].map((s) => (
              <div key={s.label} className="px-4 py-3 text-center">
                <div className="text-lg font-bold text-ink-0">{s.value}</div>
                <div className="text-[10px] font-bold uppercase tracking-wider text-ink-3">{s.label}</div>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* Detonation evidence */}
      {detail.sandbox_run &&
        (detail.sandbox_run.video || (detail.sandbox_run.screenshots?.length ?? 0) > 0) && (
          <Card
            title="Detonation Evidence — recording & screenshots"
            flush
            right={
              <a
                href={api.sandboxEvidenceUrl(detail.sandbox_run.run_id)}
                className="text-[11px] font-bold text-accent hover:underline"
                title="Recording, screenshots, events, artifacts and manifest in one ZIP"
              >
                ↓ Evidence bundle (.zip)
              </a>
            }
          >
            <div className="space-y-4 p-4">
              {detail.sandbox_run.video && (
                <div>
                  <div className="mb-2 flex items-center justify-between">
                    <span className="text-[11px] font-bold uppercase tracking-wider text-ink-2">
                      Screen recording · {detail.sandbox_run.video}
                    </span>
                    <a
                      href={api.sandboxVideoUrl(detail.sandbox_run.run_id)}
                      download
                      className="text-[10px] font-bold text-accent hover:underline"
                    >
                      ↓ Download video
                    </a>
                  </div>
                  <video
                    src={api.sandboxVideoUrl(detail.sandbox_run.run_id)}
                    controls
                    preload="metadata"
                    className="w-full rounded-lg border border-edge-2 bg-black"
                  />
                </div>
              )}
              {(detail.sandbox_run.screenshots?.length ?? 0) > 0 && (
                <div>
                  <div className="mb-2 text-[11px] font-bold uppercase tracking-wider text-ink-2">
                    Screenshots ({detail.sandbox_run.screenshots.length}) — click to download
                  </div>
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
                    {detail.sandbox_run.screenshots.slice(0, 12).map((name) => (
                      <a
                        key={name}
                        href={api.sandboxScreenshotUrl(detail.sandbox_run!.run_id, name)}
                        download
                        className="group rounded-lg border border-edge-1 bg-surface-1/60 p-2"
                      >
                        <img
                          src={api.sandboxScreenshotUrl(detail.sandbox_run!.run_id, name)}
                          alt={name}
                          loading="lazy"
                          className="w-full rounded border border-edge-2 bg-black"
                        />
                        <div className="mt-1.5 truncate text-[10px] text-ink-3 group-hover:text-accent">
                          {name}
                        </div>
                      </a>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </Card>
        )}

      {/* Unpacked artifacts */}
      {detail.sandbox_run?.artifacts && detail.sandbox_run.artifacts.length > 0 && (
        <Card title={`Unpacked Artifacts — extracted in sandbox (${detail.sandbox_run.artifacts.length})`} flush>
          <div className="grid grid-cols-1 gap-3 p-4 md:grid-cols-2 xl:grid-cols-3">
            {detail.sandbox_run.artifacts.map((a) => {
              const tone =
                a.verdict === "MALICIOUS"
                  ? "border-red/40 bg-red-muted text-red"
                  : a.verdict === "SUSPICIOUS"
                    ? "border-amber/40 bg-amber-muted text-amber"
                    : a.verdict === "BENIGN"
                      ? "border-green/40 bg-green-muted text-green"
                      : "border-slate-600/50 bg-slate-500/10 text-slate-300";
              return (
                <div key={a.name} className="rounded-lg border border-edge-1 bg-surface-1/60 p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="hash-mono min-w-0 truncate text-[12.5px] font-semibold text-ink-0" title={a.name}>
                      {a.name}
                    </span>
                    <span className={`shrink-0 rounded border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${tone}`}>
                      {a.verdict}
                      {a.score !== null && a.score !== undefined ? ` · ${a.score}` : ""}
                    </span>
                  </div>
                  <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-1 text-[10.5px] text-ink-3">
                    <span className="truncate" title={a.file_type}>{a.file_type || "unknown type"}</span>
                    <span>{fmtSize(a.size)}</span>
                    <span>events {a.event_count}</span>
                  </div>
                  {a.sha256 && (
                    <div className="mt-1.5">
                      <CopyHash label="SHA256" value={a.sha256} />
                    </div>
                  )}
                  {a.evidence.length > 0 && (
                    <ul className="mt-2 space-y-0.5 border-t border-edge-1 pt-2">
                      {a.evidence.map((ev, i) => (
                        <li key={i} className="flex gap-1.5 text-[10.5px] leading-relaxed text-ink-2">
                          <span className="text-accent">▸</span>
                          <span>{ev}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                  {a.yara_matches && a.yara_matches.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1">
                      {a.yara_matches.map((m) => (
                        <span key={m.rule_name} className="rounded bg-red-muted px-1.5 py-0.5 text-[10px] font-bold text-red">
                          {m.rule_name}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </Card>
      )}

      {/* Behavioural detections */}
      {(() => {
        const dets = detail.detections ?? [];
        const summary = detail.detection_summary;
        if (dets.length === 0) return null;
        const sevOrder = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
        const bySev = summary?.by_severity ?? {};
        return (
          <Card
            title={`Behavioural Detections (${dets.length})`}
            right={
              summary ? (
                <div className="flex flex-wrap items-center gap-1.5">
                  {sevOrder
                    .filter((s) => bySev[s])
                    .map((s) => (
                      <span key={s} className="flex items-center gap-1.5">
                        <SeverityBadge value={s} />
                        <span className="text-[10px] font-bold text-ink-3">×{bySev[s]}</span>
                      </span>
                    ))}
                </div>
              ) : null
            }
            flush
          >
            <div className="divide-y divide-soc-800/60">
              {dets.map((d) => (
                <div key={d.id} className="flex flex-col gap-1.5 px-5 py-3.5 transition hover:bg-surface-3/25">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <SeverityBadge value={d.severity} />
                    <span className="text-[13px] font-semibold text-ink-0">{d.name}</span>
                    {d.count > 1 && (
                      <span className="rounded border border-edge-2 bg-surface-3/60 px-1.5 py-0.5 text-[10px] font-bold text-ink-2">
                        ×{d.count}
                      </span>
                    )}
                    <span className="ml-auto flex items-center gap-2 text-[10px] text-ink-3">
                      {d.technique_id && (
                        <code className="hash-mono rounded bg-surface-3/70 px-1.5 py-0.5 text-ink-1" title={d.technique_name}>
                          {d.technique_id}
                        </code>
                      )}
                      <span>{(d.confidence * 100).toFixed(0)}% conf</span>
                    </span>
                  </div>
                  {d.description && <p className="text-[12px] leading-relaxed text-ink-3">{d.description}</p>}
                  {(d.technique_name || d.tactic) && (
                    <p className="text-[11px] text-ink-3">
                      {d.technique_name}
                      {d.tactic ? ` · ${d.tactic}` : ""}
                    </p>
                  )}
                </div>
              ))}
            </div>
          </Card>
        );
      })()}
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════════
   Tab content: IOCs
   ═══════════════════════════════════════════════════════════════════════════════ */

function IOCSTab({ detail }: { detail: Detail }) {
  const [iocFilter, setIocFilter] = useState<string>("all");
  const iocGroups = groupIocTypes(detail.iocs);
  const activeIocs = detail.iocs.filter((i) => !i.filtered);
  const filteredIocs = iocFilter === "all" ? activeIocs : activeIocs.filter((i) => i.type === iocFilter);
  const filteredCount = filteredIocs.length;

  return (
    <div className="space-y-5">
      <Card title={`Indicators of Compromise (${activeIocs.length} active${detail.iocs.length !== activeIocs.length ? `, ${detail.iocs.length - activeIocs.length} benign-filtered` : ""})`} flush>
        {activeIocs.length === 0 ? (
          <div className="p-5">
            <EmptyState glyph="◎" title="Nothing extracted" hint="No domains, IPs, URLs or file paths surfaced from this sample." />
          </div>
        ) : (
          <>
            {/* Filter bar */}
            <div className="flex flex-wrap items-center gap-2 border-b border-edge-1 px-5 py-3">
              <button
                onClick={() => setIocFilter("all")}
                className={`rounded-md border px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider transition-colors ${
                  iocFilter === "all"
                    ? "border-accent/40 bg-accent/10 text-accent"
                    : "border-edge-2 bg-surface-3/60 text-ink-3 hover:text-ink-1"
                }`}
              >
                All ×{activeIocs.length}
              </button>
              {iocGroups.map(({ type, count }) => (
                <button
                  key={type}
                  onClick={() => setIocFilter(type)}
                  className={`rounded-md border px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider transition-colors ${
                    iocFilter === type
                      ? `${IOC_TONE[type] ?? "border-accent/40 bg-accent/10 text-accent"} border`
                      : "border-edge-2 bg-surface-3/60 text-ink-3 hover:text-ink-1"
                  }`}
                >
                  {type} ×{count}
                </button>
              ))}
              <span className="ml-auto text-[10px] text-ink-3">
                Showing {filteredCount} of {activeIocs.length}
              </span>
            </div>

            {/* IOC list */}
            <div className="max-h-[32rem] divide-y divide-soc-800/40 overflow-y-auto text-xs">
              {filteredIocs.slice(0, 200).map((ioc, i) => (
                <div
                  key={i}
                  className="flex items-center gap-2.5 px-5 py-2.5 transition hover:bg-surface-3/30"
                  title={ioc.reasons?.length ? ioc.reasons.join("\n") : undefined}
                >
                  <span
                    className={`w-16 shrink-0 rounded border px-1.5 py-0.5 text-center text-[10px] font-bold uppercase tracking-wider ${
                      IOC_TONE[ioc.type] ?? "bg-surface-3/60 text-ink-2 border-edge-2"
                    }`}
                  >
                    {ioc.type}
                  </span>
                  <code className="hash-mono min-w-0 flex-1 truncate text-ink-0" title={ioc.value}>
                    {ioc.value}
                  </code>
                  <span className="shrink-0 text-[10px] text-ink-3">
                    {typeof ioc.score === "number" ? `${(ioc.score * 100).toFixed(0)}%` : `${(ioc.confidence * 100).toFixed(0)}%`}
                  </span>
                </div>
              ))}
            </div>
          </>
        )}
      </Card>
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════════
   Tab content: Analysis Pipeline + Timeline
   ═══════════════════════════════════════════════════════════════════════════════ */

function IntelTab({ detail }: { detail: Detail }) {
  const riskBd = detail.latest_analysis?.risk_breakdown;

  return (
    <div className="space-y-5">
      <Card title="Analysis Pipeline" flush>
        <div className="p-5">
          <StageProgress stages={detail.stages} />
        </div>
        {riskBd && (
          <div className="border-t border-edge-1 p-5 pt-4">
            <div className="mb-2.5 text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
              Risk contributions — transparent
            </div>
            <div className="space-y-2">
              {Object.entries(riskBd.contributions).map(([k, c]) => (
                <div key={k} className="flex items-center gap-2.5 text-xs">
                  <span className="w-36 shrink-0 text-ink-2">{k}</span>
                  <div className="h-2 flex-1 overflow-hidden rounded-full bg-surface-3">
                    <div className="h-full rounded-r bg-gradient-to-r from-accent to-accent-hover" style={{ width: `${Math.min(100, (c.points / (c.max || 1)) * 100)}%` }} />
                  </div>
                  <span className="hash-mono w-14 shrink-0 text-right text-ink-1">
                    {c.points}/{c.max}
                  </span>
                </div>
              ))}
            </div>
            <p className="mt-3 text-[10px] leading-relaxed text-ink-3">
              {detail.sandbox_run
                ? `Score normalized over ${riskBd.attainable_max}/${riskBd.max_total} attainable points — behavior is scored from the live sandbox run (${detail.sandbox_run.backend}).`
                : `Score normalized over ${riskBd.attainable_max}/${riskBd.max_total} attainable points — sandbox telemetry adds the remaining behavioral weight once a detonation is attached.`}
            </p>
          </div>
        )}
      </Card>

      <Card title={`Timeline (${detail.timeline.length})`} flush>
        {detail.timeline.length === 0 ? (
          <div className="p-5">
            <EmptyState glyph="◎" title="No events yet" hint="Artifacts and behavioral events will populate as analysis progresses." />
          </div>
        ) : (
          <div className="max-h-[36rem] overflow-y-auto p-5">
            <ol className="relative ml-1 space-y-3 border-l border-edge-1 pl-4">
              {detail.timeline.map((t) => (
                <li key={t.id} className="relative">
                  <span
                    className={`absolute -left-[21px] top-1 h-2 w-2 rounded-full border-2 border-soc-950 ${
                      t.severity === "HIGH" || t.severity === "CRITICAL"
                        ? "bg-red-400"
                        : t.severity === "MEDIUM"
                          ? "bg-amber"
                          : "bg-soc-600"
                    }`}
                  />
                  <div className="hash-mono text-[10px] text-ink-3">{fmtTs(t.timestamp)}</div>
                  <div className="mt-0.5 text-xs text-ink-0">{t.description}</div>
                  <div className="mt-0.5 text-[10px] uppercase tracking-wider text-ink-3">
                    {t.event_type} · {t.source} · {t.severity}
                  </div>
                </li>
              ))}
            </ol>
          </div>
        )}
      </Card>
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════════
   Main component
   ═══════════════════════════════════════════════════════════════════════════════ */

export default function SampleDetail() {
  const { ref } = useParams<{ ref: string }>();
  const [detail, setDetail] = useState<Detail | null>(null);
  const [error, setError] = useState("");
  const [cases, setCases] = useState<Case[]>([]);
  const [attachCase, setAttachCase] = useState("");
  const [notice, setNotice] = useState("");
  const [rederiving, setRederiving] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [similar, setSimilar] = useState<
    Array<{
      sample: { sample_id: string; filename: string };
      similarity: { overall: number; static: number; behavior: number | null; network: number };
    }>
  >([]);

  const load = useCallback(async () => {
    if (!ref) return;
    try {
      const d = await api.get<Detail>(`/samples/${ref}`);
      setDetail(d);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load sample");
    }
  }, [ref]);

  useEffect(() => { load(); }, [load]);

  useEffect(() => {
    api.get<Case[]>("/cases?limit=200").then(setCases).catch(() => undefined);
  }, []);

  const running = detail?.sample.status === "RUNNING" || detail?.sample.status === "SUBMITTED";
  useEffect(() => {
    if (!running) return;
    const id = setInterval(load, 3000);
    return () => clearInterval(id);
  }, [running, load]);

  async function reanalyze() {
    if (!ref) return;
    await api.post(`/samples/${ref}/reanalyze`);
    setNotice("Re-analysis queued — pipeline restarting");
    setTimeout(() => setNotice(""), 3000);
    load();
  }

  async function rederive() {
    if (!ref) return;
    setRederiving(true);
    try {
      const r = (await api.post(`/samples/${ref}/rederive`)) as {
        analyses?: number;
        detections?: number;
        attck?: number;
        attck_modes?: string[];
        iocs_filtered?: number;
        detections_skipped?: string[];
      };
      const skipped = r?.detections_skipped?.length
        ? ` — detections skipped for ${r.detections_skipped.join(", ")}`
        : "";
      const labelsOnly = r?.attck_modes?.includes("labels-only")
        ? " — ATT&CK labels corrected only (no stored run to replay)"
        : "";
      setNotice(
        `Findings refreshed from stored telemetry — ${r?.analyses ?? 1} analysis(es), ` +
          `${r?.detections ?? 0} detection(s), ${r?.attck ?? 0} ATT&CK technique(s), ` +
          `${r?.iocs_filtered ?? 0} benign IOC(s) filtered` +
          skipped +
          labelsOnly,
      );
      setTimeout(() => setNotice(""), 5000);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not refresh findings");
    } finally {
      setRederiving(false);
    }
  }

  async function exportDetections() {
    if (!ref) return;
    setExporting(true);
    try {
      const files = await api.sampleDetectionsBundle(ref);
      const manifest = JSON.parse(files["export_manifest.json"] || "{}") as {
        counts?: Record<string, number>;
      };
      const counts = manifest.counts ?? {};
      const sigma = counts.sigma_rules ?? 0;
      const yara = counts.yara_rules ?? 0;
      const suricata = counts.suricata_rules ?? 0;
      if (!sigma && !yara && !suricata) {
        setNotice("Nothing to export — this run yielded no provable detections");
        setTimeout(() => setNotice(""), 5000);
        return;
      }
      for (const [name, content] of Object.entries(files)) {
        const url = URL.createObjectURL(new Blob([content], { type: "text/plain" }));
        const a = document.createElement("a");
        a.href = url;
        a.download = name;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      }
      const withheld = counts.sigma_withheld ?? 0;
      const merged = counts.sigma_merged ?? 0;
      setNotice(
        `Exported ${sigma} Sigma (${counts.sigma_proven ?? 0} proven${
          merged ? `, ${merged} folded as duplicates` : ""
        }${withheld ? `, ${withheld} withheld` : ""}), ${yara} YARA, ${suricata} Suricata`,
      );
      setTimeout(() => setNotice(""), 6000);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not export detections");
    } finally {
      setExporting(false);
    }
  }

  async function attach() {
    if (!ref || !attachCase) return;
    try {
      await api.post(`/samples/${ref}/attach`, { sample_id: attachCase });
      setNotice(`Attached to ${attachCase}`);
      setTimeout(() => setNotice(""), 3000);
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Attach failed");
    }
  }

  useEffect(() => {
    if (!detail?.dna) return;
    api
      .get(`/samples/${detail.sample.sample_id}/similar`)
      .then((r) => setSimilar(r as never))
      .catch(() => undefined);
  }, [detail?.sample.sample_id, detail?.dna]);

  /* ── Build tab list ──
     Hook order matters: this sits ABOVE the early return below. A hook placed
     after `if (!detail) return` only runs once the fetch lands, so the second
     render then executes more hooks than the first — React error #310 ("Rendered
     more hooks than during the previous render") and a crashed view. */
  const tabs: TabDef[] = useMemo(() => {
    const iocActive = (detail?.iocs ?? []).filter((i) => !i.filtered).length;
    return [
      { id: "overview", label: "Overview", icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>' },
      { id: "static", label: "Static Analysis", icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M16 13H8M16 17H8M10 9H8"/></svg>' },
      { id: "behavior", label: "Behavior & Sandbox", icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg>' },
      { id: "iocs", label: "IOCs", icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>', count: iocActive || undefined },
      { id: "timeline", label: "Pipeline & Timeline", icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/></svg>' },
    ];
  }, [detail?.iocs]);

  /* ── Loading / error states ── */
  if (!detail)
    return error ? (
      <div className={pageCls}>
        <ErrorText message={error} />
      </div>
    ) : (
      <div className={pageCls}>
        <PanelSkeleton tiles={4} label="Loading analysis…" />
      </div>
    );

  const s = detail.sample;
  const riskBd = detail.latest_analysis?.risk_breakdown;

  return (
    <div className="p-5 sm:p-8 space-y-5 max-w-[1500px]">
      {/* ── Header ── */}
      <header className="flex flex-wrap items-start justify-between gap-x-8 gap-y-4">
        <div className="min-w-0">
          <div className="mb-1.5 flex items-center gap-2 text-[10px] font-bold uppercase tracking-[0.28em] text-accent/90">
            <span className="h-1.5 w-1.5 rounded-full bg-accent glow-dot" />
            Malware analysis · Sample
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="hash-mono text-[22px] font-extrabold tracking-tight text-soc-50 text-white">{s.sample_id}</h1>
            <VerdictBadge value={s.verdict} />
            {riskBd?.level && <SeverityBadge value={riskBd.level} />}
          </div>
          <p className="mt-1.5 text-sm text-ink-2">
            <span className="font-medium text-ink-0">{s.filename}</span>
            <span className="mx-1.5 text-ink-3">·</span>
            {s.mime_type}
            <span className="mx-1.5 text-ink-3">·</span>
            {fmtSize(s.size)}
            {s.architecture && (
              <>
                <span className="mx-1.5 text-ink-3">·</span>
                {s.architecture}
              </>
            )}
          </p>
          <div className="mt-1 text-xs text-ink-3">
            Submitted by <span className="text-ink-1">{s.submitted_by}</span>
            <span className="mx-1.5 text-ink-3">·</span>
            status <span className="hash-mono text-ink-1">{s.status}</span>
          </div>
        </div>

        <div className="flex shrink-0 items-start gap-4">
          <div className="rounded-xl border border-edge-1 bg-surface-1/60 p-3.5">
            <RiskMeter score={s.risk_score} level={s.risk_level || "PENDING"} />
          </div>
          <div className="flex flex-col gap-2">
            <button onClick={reanalyze} className={btnGhost}>
              <span aria-hidden>↻</span> Re-analyze
            </button>
            <button
              onClick={rederive}
              className={btnGhost}
              disabled={rederiving}
              title="Recompute detections, IOC ranking and ATT&CK mapping from telemetry already collected — no VM needed"
            >
              <span aria-hidden>⟳</span> {rederiving ? "Refreshing…" : "Refresh findings"}
            </button>
            <button
              onClick={exportDetections}
              className={btnGhost}
              disabled={exporting}
              title="Download the Sigma, YARA and Suricata rules derived from this run"
            >
              <span aria-hidden>⤓</span> {exporting ? "Exporting…" : "Export detections"}
            </button>
            {detail.latest_analysis?.analysis_id && (
              <>
                <a
                  href={api.analysisReportUrl(detail.latest_analysis.analysis_id)}
                  target="_blank"
                  rel="noreferrer"
                  className={`${btnGhost} text-center`}
                  title="Open the full investigation report — identification, risk breakdown, static and dynamic analysis, detections, ATT&CK, IOCs and integrity, as a printable document"
                >
                  <span aria-hidden>▤</span> Investigation report
                </a>
                <a
                  href={api.analysisReportPdfUrl(detail.latest_analysis.analysis_id)}
                  target="_blank"
                  rel="noreferrer"
                  className={`${btnGhost} text-center`}
                  title="Download the detailed investigation report as a self-contained PDF"
                >
                  <span aria-hidden>⤓</span> Download PDF
                </a>
              </>
            )}
            <div className="flex gap-2">
              <select
                value={attachCase}
                onChange={(e) => setAttachCase(e.target.value)}
                className="rounded-lg border border-edge-2 bg-surface-1/70 px-2.5 py-1.5 text-xs text-ink-0 focus:border-accent focus:outline-none"
              >
                <option value="">Attach to case…</option>
                {cases.map((c) => (
                  <option key={c.case_number} value={c.case_number}>
                    {c.case_number} — {c.title}
                  </option>
                ))}
              </select>
              <button onClick={attach} disabled={!attachCase} className={btnPrimary}>
                Attach
              </button>
            </div>
          </div>
        </div>
      </header>

      {/* ── Notices ── */}
      {notice && (
        <div className="rounded-lg border border-emerald-500/30 bg-green-muted px-3.5 py-2.5 text-xs text-green">
          ✓ {notice}
        </div>
      )}
      {error && <ErrorText message={error} />}

      {/* ── Quick stats ── */}
      <QuickStats detail={detail} />

      {/* ── Tabs ── */}
      <div className="rounded-xl border border-edge-1 bg-surface-1/40">
        <TabBar tabs={tabs} active={activeTab} onChange={setActiveTab} />
        <div className="p-5">
          {activeTab === "overview" && <OverviewTab detail={detail} similar={similar} />}
          {activeTab === "static" && <StaticTab detail={detail} />}
          {activeTab === "behavior" && <BehaviorTab detail={detail} />}
          {activeTab === "iocs" && <IOCSTab detail={detail} />}
          {activeTab === "timeline" && <IntelTab detail={detail} />}
        </div>
      </div>
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════════
   BehaviorPanel sub-component
   ═══════════════════════════════════════════════════════════════════════════════ */

function BehaviorPanel({ detail }: { detail: Detail }) {
  const run = detail.sandbox_run;
  const events = detail.behavior_events;
  if (!run) return null;

  const skippedStage = detail.stages.find(
    (s) => s.name === "SANDBOX_RUNNING" || s.name === "SANDBOX_QUEUED",
  );
  if (run.status === "SKIPPED" || skippedStage?.status === "SKIPPED") {
    return (
      <Card title={`Behavior Telemetry — Sandbox · ${run.run_id}`} flush>
        <EmptyState
          glyph="◷"
          title="Sandbox stage skipped"
          hint={run.error || "No detonation backend was available for this analysis."}
        />
      </Card>
    );
  }

  return (
    <LiveSandboxPanel
      run_id={run.run_id}
      events={events.map((e) => ({
        event_type: e.event_type,
        process: e.process,
        pid: e.pid ?? undefined,
        parent_pid: e.parent_pid ?? undefined,
        command_line: e.command_line,
        target: e.target,
        severity: e.severity,
        confidence: e.confidence,
        timestamp: e.timestamp,
      }))}
      backend={run.backend}
      duration_ms={run.duration_ms}
    />
  );
}
