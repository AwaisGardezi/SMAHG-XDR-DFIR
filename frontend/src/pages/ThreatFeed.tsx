import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api, getUser } from "../api";
import {
  btnGhost,
  btnPrimary,
  Card,
  CopyHash,
  EmptyState,
  ErrorText,
  FilterChips,
  PageHeader,
  Pagination,
  ResultCount,
  RiskMeter,
  SearchInput,
  SortableTh,
  sortRows,
  StatCard,
  TableSkeleton,
  TableToolbar,
  useSort,
  VerdictBadge,
  tdCls,
  thCls,
  tableCls,
} from "../components";
import type { IntelSample, ThreatFeedResponse } from "../types";

const CAN_REFRESH = ["THREAT_INTEL_ANALYST", "SOC_MANAGER", "SUPER_ADMIN", "MALWARE_ANALYST"];
const CAN_IMPORT = ["MALWARE_ANALYST", "SOC_MANAGER", "SUPER_ADMIN"];

type View = "table" | "gallery";

/* ══════════════════════════════════════════════════════════════════════════
   MalwareBazaar speaks MIME, not file extensions.

   Observed feed values: application/x-dosexec, application/x-executable,
   /x-sharedlib, /x-msi, /x-iso9660-image, text/x-shellscript, text/x-msdos-batch,
   /zip, text/plain. Order matters — `x-executable` contains "exe" but is an
   ELF, so the ELF rule must be tested before the generic PE rule or every
   Linux binary is mislabelled as a Windows one.
   ══════════════════════════════════════════════════════════════════════════ */
const TYPE_RULES: { match: RegExp; short: string; label: string; cls: string }[] = [
  {
    match: /(x-executable|x-sharedlib|\.so\b|elf|mach-o|x-mach|linux)/i,
    short: "ELF",
    label: "Linux / ELF binary",
    cls: "border-emerald-500/40 bg-green-muted text-green",
  },
  {
    /* Must precede the PE rule: `text/x-msdos-batch` is a script, while
       `application/x-msdos-program` is a DOS executable. */
    match: /(shellscript|x-sh\b|shell|batch|powershell|x-python|javascript|\.php|script)/i,
    short: "SCR",
    label: "Script",
    cls: "border-violet-500/40 bg-violet-500/10 text-violet-300",
  },
  {
    match: /(x-dosexec|msdownload|x-msi\b|x-msdos-program|portable-executable|\bpe\b|dll|\.exe)/i,
    short: "PE",
    label: "Windows executable",
    cls: "border-red/40 bg-red-muted text-red",
  },
  {
    match: /(zip|rar|7z|tar|gzip|x-archive|compressed)/i,
    short: "ARC",
    label: "Archive",
    cls: "border-sky-500/40 bg-blue-muted text-blue",
  },
  {
    match: /(iso9660|iso-image|\biso\b)/i,
    short: "ISO",
    label: "Disk image",
    cls: "border-amber/40 bg-amber-muted text-amber",
  },
  {
    match: /(word|msword|officedocument|excel|spreadsheet|powerpoint|pdf|rtf|onenote)/i,
    short: "DOC",
    label: "Document",
    cls: "border-amber/40 bg-amber-muted text-amber",
  },
  {
    match: /(apk|android|dex\b)/i,
    short: "APK",
    label: "Android package",
    cls: "border-emerald-500/40 bg-green-muted text-green",
  },
  {
    match: /(html|xml|json|text\/plain)/i,
    short: "TXT",
    label: "Text / markup",
    cls: "border-edge-2 bg-surface-3/50 text-ink-2",
  },
];

/** Last segment of a MIME type, minus vendor prefixes, as a 3-letter chip. */
function fallbackShort(type: string): string {
  const tail = (type || "").split("/").pop() ?? "";
  const cleaned = tail.replace(/^(x-|vnd\.|x\.)/i, "").replace(/[^a-z0-9]/gi, "");
  return (cleaned.slice(0, 3) || "?").toUpperCase();
}

function typeOf(type: string): { short: string; label: string; cls: string } {
  for (const r of TYPE_RULES) if (r.match.test(type)) return r;
  return {
    short: fallbackShort(type),
    label: type || "unknown type",
    cls: "border-edge-2 bg-surface-3/50 text-ink-2",
  };
}

function TypeChip({ type }: { type: string }) {
  const t = typeOf(type);
  return (
    <span
      className={`hash-mono inline-flex h-7 w-9 shrink-0 items-center justify-center rounded-md border text-[10px] font-bold tracking-tight ${t.cls}`}
      title={t.label}
    >
      {t.short}
    </span>
  );
}

/* ── Triage score ─────────────────────────────────────────────────────────
   `score` is the *provider's* own tag-weighted triage priority, derived
   backend-side (services/malwarebazaar._recent_score): 7-18 points per matched
   family/campaign tag, +5 when a family is attributed, and +min(8, times_seen)
   — except `times_seen` arrives as 0 on every live row, so that term never
   fires and a live page tops out around 35.

   The previous bands (85/70/50) were lifted from a 0-100 risk scale, so on
   real data every sampled row rendered "Low": a five-band control that could
   only ever produce one band. These bands are calibrated to the weights the
   scorer actually uses, so one strong tag lands in Medium and a stacked
   campaign reaches High.

   This is deliberately NOT the platform's risk score. That one is
   `Sample.risk_score`, produced by the 14-stage pipeline after import, and is
   surfaced on the sample page. */
const TRIAGE_BANDS: [number, string][] = [
  [45, "Critical"],
  [25, "High"],
  [10, "Medium"],
  [1, "Low"],
];

/** True when the provider sent a number — 0 is a reading, not an absence. */
function hasScore(score: number | null | undefined): score is number {
  return typeof score === "number" && Number.isFinite(score);
}

/** 0 is the scorer's "no positive signal", which is a result, not a gap. */
function triageTier(score: number | null | undefined): string {
  if (!hasScore(score)) return "Not scored";
  for (const [min, label] of TRIAGE_BANDS) if (score >= min) return label;
  return "No signal";
}

/* ── Tag hygiene ──────────────────────────────────────────────────────────
   45% of the live feed's tag chips carry no intelligence: 8% are the
   *reporting account's* 32-hex id, and 37% are bare file extensions ("exe",
   "dll", "sh") that only restate the MIME chip already sitting next to them.
   22 of 99 rows led with the reporter's opaque account id in their most
   prominent tag slot.

   Strip both and what remains is genuinely useful: campaign handles
   (dropped-by-remus), families (Mirai, JOMANGY, ConnectWise), packers (upx)
   and collection source (cowrie, honeypot). Dedupe case-insensitively too —
   the feed ships both `Mirai` and `mirai` on the same page. */
const REPORTER_ID = /^(?:[0-9a-f]{32}|[0-9a-f]{64})$/i;
const EXTENSION_TAG = new Set([
  "exe", "dll", "sys", "scr", "com", "msi", "bat", "cmd", "ps1", "vbs",
  "js", "jar", "elf", "so", "sh", "py", "pl", "rb", "php", "apk", "dex",
  "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "rtf", "zip", "rar",
  "7z", "gz", "tar", "iso", "img", "bin", "dat", "txt",
]);

function isNoiseTag(tag: string): boolean {
  return REPORTER_ID.test(tag) || EXTENSION_TAG.has(tag.toLowerCase());
}

function splitTags(tags: string[]): { signal: string[]; noise: string[] } {
  const signal: string[] = [];
  const noise: string[] = [];
  const seen = new Set<string>();
  for (const raw of tags ?? []) {
    const t = (raw ?? "").trim();
    if (!t) continue;
    const key = t.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    (isNoiseTag(t) ? noise : signal).push(t);
  }
  return { signal, noise };
}

/* ── Campaigns ────────────────────────────────────────────────────────────
   Two of every three rows on a live page share an identical signal tag-set:
   22 rows of `dropped-by-remus/exe`, 9 of `Mirai/elf`, 7 of `sh`. Rendered
   flat that is 22 indistinguishable hash-prefixed cards. Grouping on the
   signal tags turns 99 rows into ~10 campaigns an analyst can triage. */
const WEAK_TAGS = /^(signed|unsigned|honeypot|cowrie|upx|upx-dec)$/i;

type Campaign = { key: string; name: string; note: string };

function campaignOf(s: IntelSample): Campaign {
  const { signal } = splitTags(s.tags ?? []);
  const identifying = signal.filter((t) => !WEAK_TAGS.test(t));
  const fromTag = identifying[0] ?? signal[0] ?? "";
  const name = s.signature || fromTag || typeOf(s.file_type).label;
  /* Group on the resolved identity, not the raw tag-set: `Mirai` alone and
     `Mirai + upx-dec` are the same campaign. But a row with neither a family
     nor any campaign tag has nothing to group on — a class label like "Script"
     is a file type, not a campaign — so it stands alone as its own card. */
  const key = s.signature || fromTag ? name.toLowerCase() : `sha256:${s.sha256}`;
  return { key, name, note: signal.join(" · ") || name };
}

function groupByCampaign(rows: IntelSample[]) {
  const map = new Map<string, Campaign & { items: IntelSample[] }>();
  for (const s of rows) {
    const c = campaignOf(s);
    const hit = map.get(c.key);
    if (hit) hit.items.push(s);
    else map.set(c.key, { ...c, items: [s] });
  }
  /* Members can carry different context tags (`upx` vs `upx-dec`), so the
     note is the union across the group rather than the first row's. */
  for (const g of map.values()) {
    if (g.items.length < 2) continue;
    const tags = new Set<string>();
    for (const s of g.items) for (const t of splitTags(s.tags ?? []).signal) tags.add(t);
    g.note = Array.from(tags).join(" · ");
  }
  /* Biggest campaigns first — that is the whole point of collapsing them. */
  return Array.from(map.values()).sort(
    (a, b) => b.items.length - a.items.length || a.name.localeCompare(b.name),
  );
}

/* ── Identity ─────────────────────────────────────────────────────────────
   A quarter of the feed ships the literal filename "file". The family and the
   hash are the real identity, so lead with the family and demote the filename
   to a subtitle rather than titling two dozen cards "file". */
function identity(s: IntelSample): { primary: string; sub: string | null } {
  const fn = (s.filename ?? "").trim();
  const generic = !fn || /^file$/i.test(fn);
  if (s.signature) return { primary: s.signature, sub: generic ? null : fn };
  if (!generic) return { primary: fn, sub: null };
  /* Filename is missing or the literal "file". The campaign handle
     ("dropped-by-remus", "JOMANGY") names the sample far better than a
     16-character hash prefix does. */
  return { primary: campaignOf(s).name, sub: `${s.sha256.slice(0, 16)}…` };
}

function RiskRing({ score, size = 46 }: { score: number | null; size?: number }) {
  const has = hasScore(score);
  const pct = has ? Math.max(0, Math.min(100, score)) : 0;
  const r = (size - 7) / 2;
  const circ = 2 * Math.PI * r;
  /* Same bands as TRIAGE_BANDS, so the ring and the tier word never disagree. */
  const stroke = !has
    ? "var(--color-edge-2)"
    : pct >= 45
      ? "var(--color-red)"
      : pct >= 25
        ? "var(--color-amber)"
        : pct >= 10
          ? "var(--color-blue)"
          : "var(--color-edge-3)";
  return (
    <svg
      width={size}
      height={size}
      viewBox={`0 0 ${size} ${size}`}
      className="shrink-0 text-ink-0"
      role="img"
      aria-label={has ? `Provider triage score ${Math.round(pct)} of 100` : "No triage score from the provider"}
    >
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--color-surface-3)" strokeWidth="4" />
      {has && (
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={stroke}
          strokeWidth="4"
          strokeLinecap="round"
          strokeDasharray={`${(pct / 100) * circ} ${circ}`}
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
        />
      )}
      <text
        x="50%"
        y="53%"
        textAnchor="middle"
        dominantBaseline="middle"
        fontSize={size * (has ? 0.3 : 0.34)}
        fontWeight="700"
        fill="currentColor"
        style={{ fontVariantNumeric: "tabular-nums" }}
      >
        {has ? Math.round(pct) : "–"}
      </text>
    </svg>
  );
}

function fmtSize(bytes: number): string {
  if (!bytes) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function seenDate(s: IntelSample): string {
  const d = s.first_seen || s.last_seen || "";
  return d ? d.slice(0, 10) : "—";
}

function SigBadge({ signature, compact = false }: { signature: string; compact?: boolean }) {
  if (!signature) return <span className="text-[11px] italic text-ink-3">unattributed</span>;
  return (
    <span
      className={`inline-flex max-w-full items-center gap-1.5 rounded-md border border-red/40 bg-red-muted px-2 py-0.5 text-[11px] font-bold text-red ${
        compact ? "truncate" : ""
      }`}
      title={signature}
    >
      <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-red-400" />
      <span className="truncate">{signature}</span>
    </span>
  );
}

/** `includeNoise` is for the expanded detail panel, where raw provider
    provenance should still be visible — demoted, not discarded. */
function Tags({
  tags,
  limit = 3,
  includeNoise = false,
}: {
  tags: string[];
  limit?: number;
  includeNoise?: boolean;
}) {
  const { signal, noise } = splitTags(tags);
  const combined = includeNoise ? [...signal, ...noise] : signal;
  if (!combined.length) return null;
  const shown = combined.slice(0, limit);
  const rest = combined.length - shown.length;
  return (
    <div className="flex flex-wrap items-center gap-1">
      {shown.map((t) =>
        isNoiseTag(t) ? (
          <span
            key={t}
            className="hash-mono rounded border border-edge-2 bg-surface-3/40 px-1.5 py-0.5 text-[10px] text-ink-3"
            title={`Provider metadata, not intelligence: ${t}`}
          >
            {t}
          </span>
        ) : (
          <span
            key={t}
            className="rounded border border-accent/25 bg-accent-muted px-1.5 py-0.5 text-[10px] font-medium text-accent"
            title={`Campaign tag: ${t}`}
          >
            {t}
          </span>
        ),
      )}
      {rest > 0 && (
        <span className="text-[10px] text-ink-3" title={combined.slice(limit).join(", ")}>
          +{rest}
        </span>
      )}
    </div>
  );
}

function ImportButton({ sha256, onDone }: { sha256: string; onDone: () => void }) {
  const [busy, setBusy] = useState(false);
  const [state, setState] = useState<"idle" | "done" | "error">("idle");
  const [msg, setMsg] = useState("");

  const run = async () => {
    setBusy(true);
    setState("idle");
    try {
      const sample = await api.importIntelSample(sha256);
      setState("done");
      setMsg(`Queued ${sample.filename} → analysis pipeline`);
      onDone();
    } catch (e) {
      setState("error");
      setMsg(e instanceof Error ? e.message : "Import failed");
    } finally {
      setBusy(false);
    }
  };

  if (state === "done") return <span className="text-[11px] font-semibold text-green">{msg}</span>;
  if (state === "error")
    return (
      <span className="text-[11px] text-red" title={msg}>
        ✕ import failed
      </span>
    );
  return (
    <button
      onClick={run}
      disabled={busy}
      className="rounded-md border border-accent/50 px-2.5 py-1 text-[11px] font-semibold text-accent transition hover:bg-accent/10 disabled:opacity-50"
    >
      {busy ? "Pulling…" : "＋ Import & analyze"}
    </button>
  );
}

function GalleryCard({
  s,
  canImport,
  onImported,
}: {
  s: IntelSample;
  canImport: boolean;
  onImported: () => void;
}) {
  const id = identity(s);
  const campaign = campaignOf(s);
  const signalTags = splitTags(s.tags ?? []).signal;
  return (
    <article className="flex flex-col rounded-xl border border-edge-1 bg-surface-1/60 p-4 transition-colors hover:border-edge-2">
      <div className="flex items-start gap-3">
        <TypeChip type={s.file_type} />
        <div className="min-w-0 flex-1">
          <div className="truncate text-[13.5px] font-semibold text-ink-0" title={id.primary}>
            {id.primary}
          </div>
          {id.sub && (
            <div className="hash-mono mt-0.5 truncate text-[10.5px] text-ink-3" title={id.sub}>
              {id.sub}
            </div>
          )}
          <div className="mt-1.5 flex flex-wrap items-center gap-2">
            <VerdictBadge value={s.verdict} />
            {s.signature && campaign.name !== s.signature && (
              <span
                className="truncate rounded border border-accent/25 bg-accent-muted px-1.5 py-0.5 text-[9.5px] font-semibold text-accent"
                title={`Campaign: ${campaign.note}`}
              >
                {campaign.name}
              </span>
            )}
            {s.imported && (
              <span className="text-[9.5px] font-bold uppercase tracking-wider text-green">
                in platform
              </span>
            )}
          </div>
        </div>
        <RiskRing score={s.score} />
      </div>

      {signalTags.length > 0 && (
        <div className="mt-3">
          <Tags tags={signalTags} limit={4} />
        </div>
      )}

      <dl className="mt-3 grid grid-cols-3 gap-2 border-t border-edge-1 pt-3 text-[10.5px]">
        <div>
          <dt className="uppercase tracking-wider text-ink-3">Size</dt>
          <dd className="hash-mono mt-0.5 text-ink-1">{fmtSize(s.file_size)}</dd>
        </div>
        <div>
          <dt className="uppercase tracking-wider text-ink-3">Origin</dt>
          <dd className="hash-mono mt-0.5 text-ink-1">{s.origin_country || "—"}</dd>
        </div>
        <div>
          <dt className="uppercase tracking-wider text-ink-3">First seen</dt>
          <dd className="hash-mono mt-0.5 text-ink-1">{seenDate(s)}</dd>
        </div>
      </dl>

      <div className="mt-3 flex-1">
        <CopyHash value={s.sha256} label="SHA256" />
      </div>

      <div className="mt-3 flex items-center justify-between gap-2 border-t border-edge-1 pt-3">
        <span
          className="hash-mono truncate text-[10px] text-ink-3"
          title={`Provider triage: ${triageTier(s.score)} (score ${s.score ?? "none"})`}
        >
          {hasScore(s.score)
            ? `triage ${Math.round(s.score)}/100 · ${triageTier(s.score)}`
            : "no triage score"}
        </span>
        {canImport && !s.imported ? (
          <ImportButton sha256={s.sha256} onDone={onImported} />
        ) : s.imported ? (
          <span className="text-[11px] font-semibold text-green">✓ analyzed</span>
        ) : (
          <span className="text-[11px] text-ink-3">read-only</span>
        )}
      </div>
    </article>
  );
}

const TIER_TONE: Record<string, string> = {
  Critical: "text-red",
  High: "text-amber",
  Medium: "text-amber",
  Low: "text-blue",
};

/* ── Campaign roll-up ─────────────────────────────────────────────────────
   The live page is mostly repeats: 22 rows of `dropped-by-remus/exe`, 9 of
   `Mirai/elf`, 7 of `sh`. Shown flat, the signal drowns under near-identical
   hash-prefixed cards, so a campaign collapses into one summary row that
   expands into its members. A campaign of one *is* the sample, so it renders
   as a plain card rather than a header wrapping a single child. */
function CampaignSection({
  group,
  open,
  onToggle,
  canImport,
  onImported,
}: {
  group: Campaign & { items: IntelSample[] };
  open: boolean;
  onToggle: () => void;
  canImport: boolean;
  onImported: () => void;
}) {
  const { name, note, items } = group;

  if (items.length === 1) {
    return <GalleryCard s={items[0]} canImport={canImport} onImported={onImported} />;
  }

  const classes = Array.from(new Set(items.map((s) => typeOf(s.file_type).short)));
  const origins = new Set(items.map((s) => s.origin_country).filter(Boolean));
  const names = new Set(items.map((s) => s.filename).filter((f) => f && !/^file$/i.test(f)));
  const scores = items.map((s) => s.score).filter(hasScore);
  const peak = scores.length ? Math.max(...scores) : null;
  const tier = triageTier(peak);
  const days = Array.from(new Set(items.map(seenDate).filter((d) => d && d !== "—"))).sort();
  const span =
    days.length === 0 ? "—" : days.length === 1 ? days[0] : `${days[0]} → ${days[days.length - 1]}`;
  const inPlatform = items.filter((s) => s.imported).length;

  return (
    <article className="overflow-hidden rounded-xl border border-edge-1 bg-surface-1/60 transition-colors hover:border-edge-2">
      <button
        onClick={onToggle}
        aria-expanded={open}
        className="flex w-full flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3 text-left transition-colors hover:bg-surface-3/30"
      >
        <svg
          viewBox="0 0 16 16"
          className={`h-3.5 w-3.5 shrink-0 text-ink-3 transition-transform ${open ? "rotate-90" : ""}`}
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
        >
          <path d="M6 4l4 4-4 4" />
        </svg>

        <span className="flex min-w-0 items-center gap-2">
          <span className="truncate text-[13.5px] font-semibold text-ink-0" title={note}>
            {name}
          </span>
          <span className="hash-mono shrink-0 rounded-full border border-accent/30 bg-accent-muted px-2 py-0.5 text-[10px] font-bold text-accent">
            {items.length} samples
          </span>
        </span>

        <span className="flex shrink-0 items-center gap-1">
          {classes.slice(0, 4).map((c) => (
            <span
              key={c}
              className="hash-mono rounded border border-edge-2 bg-surface-3/50 px-1.5 py-0.5 text-[9.5px] text-ink-2"
            >
              {c}
            </span>
          ))}
          {classes.length > 4 && <span className="text-[9.5px] text-ink-3">+{classes.length - 4}</span>}
        </span>

        <span className="hash-mono shrink-0 text-[10.5px] text-ink-3">
          {origins.size} origin{origins.size === 1 ? "" : "s"} · {span}
        </span>

        <span className="ml-auto flex shrink-0 items-center gap-3">
          {names.size > 1 && (
            <span
              className="hash-mono text-[10px] text-ink-3"
              title="Distinct filenames across this campaign"
            >
              {names.size} names
            </span>
          )}
          {inPlatform > 0 && (
            <span className="text-[10px] font-bold uppercase tracking-wider text-green">
              {inPlatform} in platform
            </span>
          )}
          <span
            className={`flex items-center gap-1.5 text-[11px] font-bold ${
              TIER_TONE[tier] ?? "text-ink-3"
            }`}
            title={`Peak provider triage across this campaign: ${tier}`}
          >
            <span className="h-1.5 w-1.5 rounded-full bg-current" />
            {tier}
            {peak !== null && <span className="hash-mono">· {Math.round(peak)}</span>}
          </span>
        </span>
      </button>

      {open && (
        <div className="grid gap-3 border-t border-edge-1 bg-surface-0/30 p-4 sm:grid-cols-2 xl:grid-cols-3">
          {items.map((s) => (
            <GalleryCard key={s.sha256} s={s} canImport={canImport} onImported={onImported} />
          ))}
        </div>
      )}
    </article>
  );
}

/* ── Ranked distribution panel ────────────────────────────────────────────
   Used for both families and origin countries: the same "what is running hot
   right now" question, answered for two different dimensions. */
function RankedPanel({
  title,
  entries,
  active,
  onSelect,
  emptyHint,
  tone = "red",
}: {
  title: string;
  entries: [string, number][];
  active: string | null;
  onSelect: (v: string | null) => void;
  emptyHint: string;
  tone?: "red" | "accent";
}) {
  const max = entries[0]?.[1] ?? 1;
  return (
    <div className="min-w-0">
      <div className="mb-3 flex items-center justify-between gap-2">
        <span className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">{title}</span>
        {active ? (
          <button
            onClick={() => onSelect(null)}
            className="rounded border border-accent/40 bg-accent-muted px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-accent transition hover:bg-accent/20"
          >
            {active} ✕
          </button>
        ) : (
          <span className="text-[10px] text-ink-3">click to filter</span>
        )}
      </div>
      {entries.length === 0 ? (
        <p className="py-3 text-[11px] text-ink-3">{emptyHint}</p>
      ) : (
        <ul className="space-y-2">
          {entries.map(([name, count]) => {
            const on = active === name;
            return (
              <li key={name}>
                <button
                  onClick={() => onSelect(on ? null : name)}
                  aria-pressed={on}
                  className="group flex w-full items-center gap-3 rounded px-1 py-0.5 text-left transition-colors hover:bg-surface-3/40"
                >
                  <span
                    className={`hash-mono w-32 shrink-0 truncate text-[11.5px] ${
                      on ? "font-semibold text-accent" : "text-ink-1"
                    }`}
                    title={name}
                  >
                    {name}
                  </span>
                  <span className="h-1.5 flex-1 overflow-hidden rounded-full bg-surface-3">
                    <span
                      className={`block h-full rounded-full transition-[width] duration-300 ${
                        on ? "bg-accent" : tone === "red" ? "bg-red-500/70" : "bg-sky-500/70"
                      }`}
                      style={{ width: `${Math.max(4, (count / max) * 100)}%` }}
                    />
                  </span>
                  <span className="hash-mono w-7 shrink-0 text-right text-[11px] tabular-nums text-ink-2">
                    {count}
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

function MetaRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-baseline justify-between gap-4 py-1">
      <dt className="shrink-0 text-[10px] uppercase tracking-wider text-ink-3">{label}</dt>
      <dd className="hash-mono min-w-0 truncate text-right text-[11px] text-ink-1" title={value}>
        {value || "—"}
      </dd>
    </div>
  );
}

function HashLookup() {
  const [value, setValue] = useState("");
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const lookup = async () => {
    const v = value.trim();
    if (!v) return;
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const res = await api.get<Record<string, unknown>>(`/intelligence/${v}`);
      setResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Lookup failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="w-full">
      <div className="flex gap-2">
        <input
          value={value}
          onChange={(e) => setValue(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && lookup()}
          placeholder="Paste a hash to query the intel store…"
          aria-label="Hash to look up"
          className="hash-mono w-full rounded-lg border border-edge-2 bg-surface-1/70 px-3 py-2 text-sm text-ink-0 placeholder:text-ink-3 focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20"
        />
        <button className={btnGhost} onClick={lookup} disabled={busy || !value.trim()}>
          {busy ? "Querying…" : "Lookup"}
        </button>
      </div>
      {error && <div className="mt-2 text-xs text-red">{error}</div>}
      {result && (
        <div className="mt-3 rounded-lg border border-edge-1 bg-surface-1/70 p-3 text-xs text-ink-2">
          {Array.isArray(result) && result.length === 0 ? (
            <span className="text-ink-3">No intel records cached for this hash yet.</span>
          ) : (
            <pre className="hash-mono whitespace-pre-wrap break-all text-ink-1">
              {JSON.stringify(result, null, 2)}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}

/* ══════════════════════════════════════════════════════════════════════════ */
export default function ThreatFeed() {
  const [data, setData] = useState<ThreatFeedResponse | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [keyConfigured, setKeyConfigured] = useState<boolean | null>(null);
  const [query, setQuery] = useState("");
  const [verdictFilter, setVerdictFilter] = useState<string>("ALL");
  const [familyFilter, setFamilyFilter] = useState<string | null>(null);
  const [countryFilter, setCountryFilter] = useState<string | null>(null);
  const [view, setView] = useState<View>("gallery");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [classFilter, setClassFilter] = useState<string>("ALL");
  const [grouped, setGrouped] = useState(true);
  const [openGroups, setOpenGroups] = useState<Set<string>>(new Set());
  const { sort, toggle: toggleSort } = useSort();

  useEffect(() => {
    api
      .getAPIKeyStatus()
      .then((keys) => {
        setKeyConfigured(!!keys.find((k) => k.provider === "malwarebazaar")?.configured);
      })
      .catch(() => setKeyConfigured(null));
  }, []);

  const role = useMemo(() => getUser()?.role ?? "", []);
  const canRefresh = CAN_REFRESH.includes(role);
  const canImport = CAN_IMPORT.includes(role);

  const load = useCallback(async () => {
    try {
      setError("");
      const res = await api.threatFeed({ page, page_size: pageSize });
      setData(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load feed");
    } finally {
      setLoading(false);
    }
  }, [page, pageSize]);

  useEffect(() => {
    load();
  }, [load]);

  const refresh = useCallback(async () => {
    setRefreshing(true);
    setError("");
    setPage(1); // newest pulls land on page 1
    try {
      const res = await api.refreshThreatFeed(100);
      setData(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Feed refresh failed");
    } finally {
      setRefreshing(false);
    }
  }, []);

  const samples = data?.samples ?? [];

  /* Aggregates describe the loaded page; `ResultCount` and the page indicator
     keep that scope explicit rather than implying feed-wide totals. */
  /* "Malicious" and "Scored" were dead stats on live data: the backend stamps
     `verdict` from `signature or tags`, which is every row on a real page, and
     a triage score of 0 is a reading rather than a gap. Campaigns and the
     High/Critical count both vary, so they replace them. */
  const stats = useMemo(() => {
    const attributed = samples.filter((s) => s.signature).length;
    const inPlatform = samples.filter((s) => s.imported).length;
    const hot = samples.filter((s) => {
      const t = triageTier(s.score);
      return t === "High" || t === "Critical";
    }).length;
    const classes = new Set(samples.map((s) => typeOf(s.file_type).short)).size;
    const campaigns = groupByCampaign(samples).length;
    return { attributed, inPlatform, hot, classes, campaigns };
  }, [samples]);

  const rank = (pick: (s: IntelSample) => string) => {
    const counts = new Map<string, number>();
    for (const s of samples) {
      const key = pick(s);
      if (key) counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    return Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 6);
  };

  const topFamilies = useMemo(() => rank((s) => s.signature), [samples]);
  const topOrigins = useMemo(() => rank((s) => s.origin_country), [samples]);

  const verdictOptions = useMemo(() => {
    const seen = new Set<string>();
    for (const s of samples) {
      const v = (s.verdict || "").toUpperCase();
      if (v) seen.add(v);
    }
    return ["ALL", ...Array.from(seen).sort()];
  }, [samples]);

  const verdictCounts = useMemo(() => {
    const c: Record<string, number> = { ALL: samples.length };
    for (const s of samples) {
      const v = (s.verdict || "").toUpperCase();
      if (v) c[v] = (c[v] ?? 0) + 1;
    }
    return c;
  }, [samples]);

  /* The provider stamps one verdict for the whole feed (`malicious` whenever a
     row has any tag), so a verdict filter that offers exactly one real choice
     is a control that cannot change anything. Artifact class partitions the
     same page ~44/26/20/7, so it replaces it — and the verdict chips stay only
     when a second verdict actually shows up. */
  const showVerdict = verdictOptions.length > 2;

  const classCounts = useMemo(() => {
    const c: Record<string, number> = { ALL: samples.length };
    for (const s of samples) {
      const k = typeOf(s.file_type).short;
      c[k] = (c[k] ?? 0) + 1;
    }
    return c;
  }, [samples]);

  const classOptions = useMemo(
    () =>
      ["ALL", ...Object.keys(classCounts).filter((k) => k !== "ALL")].sort((a, b) =>
        a === "ALL" ? -1 : b === "ALL" ? 1 : classCounts[b] - classCounts[a],
      ),
    [classCounts],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return samples.filter((s) => {
      if (verdictFilter !== "ALL" && (s.verdict || "").toUpperCase() !== verdictFilter) return false;
      if (classFilter !== "ALL" && typeOf(s.file_type).short !== classFilter) return false;
      if (familyFilter && s.signature !== familyFilter) return false;
      if (countryFilter && s.origin_country !== countryFilter) return false;
      if (!q) return true;
      return (
        (s.filename ?? "").toLowerCase().includes(q) ||
        s.sha256.toLowerCase().includes(q) ||
        (s.signature ?? "").toLowerCase().includes(q) ||
        (s.file_type ?? "").toLowerCase().includes(q) ||
        (s.origin_country ?? "").toLowerCase().includes(q) ||
        s.tags.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [samples, query, verdictFilter, classFilter, familyFilter, countryFilter]);

  const visible = useMemo(
    () =>
      sortRows(filtered, sort, {
        filename: (s) => identity(s).primary,
        signature: (s) => s.signature ?? "",
        campaign: (s) => campaignOf(s).name,
        file_type: (s) => typeOf(s.file_type).short,
        seen: (s) => s.first_seen || s.last_seen || "",
        /* Unscored sorts last in both directions rather than posing as zero. */
        score: (s) => (hasScore(s.score) ? s.score : null),
        verdict: (s) => (s.verdict || "").toUpperCase(),
      }),
    [filtered, sort],
  );

  /* Grouping runs on the filtered set so it composes with search and chips. */
  const groups = useMemo(() => groupByCampaign(visible), [visible]);
  const multiGroups = useMemo(() => groups.filter((g) => g.items.length > 1), [groups]);
  const allOpen = multiGroups.length > 0 && multiGroups.every((g) => openGroups.has(g.key));

  const toggleGroup = useCallback((key: string) => {
    setOpenGroups((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }, []);

  const toggleAllGroups = () =>
    setOpenGroups(allOpen ? new Set() : new Set(multiGroups.map((g) => g.key)));

  const filtersActive =
    query !== "" ||
    verdictFilter !== "ALL" ||
    classFilter !== "ALL" ||
    familyFilter !== null ||
    countryFilter !== null;
  const clearFilters = () => {
    setQuery("");
    setVerdictFilter("ALL");
    setClassFilter("ALL");
    setFamilyFilter(null);
    setCountryFilter(null);
  };

  return (
    <div className="max-w-[1500px] space-y-7 p-5 sm:p-8">
      <PageHeader
        kicker="Threat Intelligence · MalwareBazaar"
        title="Live Malware Feed"
        desc="Recent samples from the MalwareBazaar community feed, grouped into campaigns so repeats collapse into one row. Rank families and origins, filter by artifact class, then import any sample to push it through the full 14-stage analysis pipeline."
        actions={
          canRefresh ? (
            <button className={btnPrimary} onClick={refresh} disabled={refreshing}>
              {refreshing ? "Fetching feed…" : "↻ Refresh feed"}
            </button>
          ) : undefined
        }
      />

      {keyConfigured === false && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/30 bg-amber-muted px-4 py-3 text-[13px] leading-relaxed text-amber-200">
          <span>
            <span className="font-bold text-amber">MalwareBazaar API key required.</span>{" "}
            Add your own key to browse the live feed and import samples — no global fallback.
          </span>
          <Link
            to="/settings"
            className="shrink-0 font-bold text-amber-100 underline decoration-amber-400/50 hover:text-white"
          >
            Add your malwarebazaar key →
          </Link>
        </div>
      )}

      {error && <ErrorText message={error} />}

      {/* ── Insight strip ── */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <StatCard label="Catalogued" value={samples.length} accent="via-accent/60 to-accent/10" />
        <StatCard label="Campaigns" value={stats.campaigns} accent="via-accent/60 to-accent/10" />
        <StatCard
          label="Attributed"
          value={stats.attributed}
          tone={stats.attributed ? "text-accent" : "text-ink-0"}
          accent="via-accent/60 to-accent/10"
        />
        <StatCard
          label="High triage"
          value={stats.hot}
          tone={stats.hot ? "text-red" : "text-ink-0"}
          accent="via-red/60 to-red/10"
        />
        <StatCard
          label="In platform"
          value={stats.inPlatform}
          tone={stats.inPlatform ? "text-green" : "text-ink-0"}
          accent="via-green/60 to-green/10"
        />
        <StatCard label="Artifact classes" value={stats.classes} accent="via-blue/60 to-blue/10" />
      </div>

      {/* ── Distributions ── */}
      <Card>
        <div className="grid gap-8 lg:grid-cols-2">
          <RankedPanel
            title="Families on this page"
            entries={topFamilies}
            active={familyFilter}
            onSelect={setFamilyFilter}
            emptyHint="No sample on this page carries a family attribution yet."
            tone="red"
          />
          <RankedPanel
            title="Origin countries"
            entries={topOrigins}
            active={countryFilter}
            onSelect={setCountryFilter}
            emptyHint="The provider did not report an origin for these samples."
            tone="accent"
          />
        </div>
        <p className="mt-5 border-t border-edge-1 pt-4 text-[11px] leading-relaxed text-ink-3">
          These {samples.length} samples collapse into{" "}
          <span className="font-semibold text-ink-1">{stats.campaigns}</span> campaigns — most rows are
          repeats of the same drop, which is why the catalogue groups them. The ring shows the{" "}
          <span className="font-semibold text-ink-1">provider&apos;s</span> tag-weighted triage score,
          not a verdict from this platform: MalwareBazaar scores 0 when a sample carries no family or
          campaign tag, so “No signal” is a common and honest reading rather than missing data.
          Import a sample to get this platform&apos;s own risk score from the 14-stage pipeline.
        </p>
      </Card>

      {/* ── Catalogue ── */}
      <Card
        pad={false}
        flush
        title={`Catalogue · ${data?.source ?? "feed"}`}
        right={
          <div className="flex flex-wrap items-center justify-end gap-3">
            <span className="hidden text-[11px] text-ink-3 sm:inline">
              {data?.requires_key ? "local corpus" : "live feed"}
            </span>
            {view === "gallery" && (
              <>
                <button
                  onClick={() => setGrouped((g) => !g)}
                  aria-pressed={grouped}
                  title="Collapse samples that share a campaign tag-set"
                  className={`rounded-md border px-2.5 py-1 text-[11px] font-semibold transition-colors ${
                    grouped
                      ? "border-accent/40 bg-accent-muted text-accent"
                      : "border-edge-2 text-ink-3 hover:text-ink-0"
                  }`}
                >
                  Campaigns
                </button>
                {grouped && multiGroups.length > 1 && (
                  <button
                    onClick={toggleAllGroups}
                    className="rounded-md border border-edge-2 px-2.5 py-1 text-[11px] font-semibold text-ink-3 transition-colors hover:text-ink-0"
                  >
                    {allOpen ? "Collapse all" : "Expand all"}
                  </button>
                )}
              </>
            )}
            <div
              className="flex rounded-lg border border-edge-2 p-0.5"
              role="group"
              aria-label="Choose catalogue layout"
            >
              {(
                [
                  ["gallery", "Gallery"],
                  ["table", "Table"],
                ] as const
              ).map(([v, label]) => (
                <button
                  key={v}
                  onClick={() => setView(v)}
                  aria-pressed={view === v}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-semibold transition-colors ${
                    view === v ? "bg-accent-muted text-accent" : "text-ink-3 hover:text-ink-0"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
        }
      >
        <TableToolbar>
          <SearchInput
            value={query}
            onChange={setQuery}
            placeholder="Search hash, family, tag, type or country…"
            label="Search the catalogue"
            className="w-full sm:w-80"
          />
          <FilterChips
            label="Filter by artifact class"
            options={classOptions}
            value={classFilter}
            onChange={setClassFilter}
            counts={classCounts}
          />
          {showVerdict && (
            <FilterChips
              label="Filter by verdict"
              options={verdictOptions}
              value={verdictFilter}
              onChange={setVerdictFilter}
              counts={verdictCounts}
            />
          )}
          <ResultCount shown={visible.length} total={samples.length} />
        </TableToolbar>

        {loading ? (
          <TableSkeleton rows={10} cols={6} label="Fetching malware feed…" />
        ) : samples.length === 0 ? (
          <div className="p-5">
            <EmptyState
              glyph="⚿"
              title="Feed is empty"
              hint="Add your MalwareBazaar API key in Settings to pull the live feed, then refresh."
            />
          </div>
        ) : visible.length === 0 ? (
          <div className="p-5">
            <EmptyState
              glyph="⌕"
              title="No samples match those filters"
              hint="Try another verdict, family or origin, or clear the search."
              action={
                <button onClick={clearFilters} className={btnGhost}>
                  Clear filters
                </button>
              }
            />
          </div>
        ) : view === "gallery" ? (
          grouped ? (
            <div className="space-y-2.5 p-4">
              {groups.map((g) => (
                <CampaignSection
                  key={g.key}
                  group={g}
                  open={openGroups.has(g.key)}
                  onToggle={() => toggleGroup(g.key)}
                  canImport={canImport}
                  onImported={load}
                />
              ))}
            </div>
          ) : (
            <div className="grid gap-3 p-4 sm:grid-cols-2 xl:grid-cols-3">
              {visible.map((s) => (
                <GalleryCard key={s.sha256} s={s} canImport={canImport} onImported={load} />
              ))}
            </div>
          )
        ) : (
          <div className="overflow-x-auto">
            <table className={tableCls}>
              <thead>
                <tr className="bg-surface-1/70">
                  <th className={`${thCls} w-8 pl-4`} aria-label="Expand row" />
                  <SortableTh label="Sample" sortKey="filename" sort={sort} onSort={toggleSort} />
                  <SortableTh label="Campaign" sortKey="campaign" sort={sort} onSort={toggleSort} />
                  <SortableTh label="Class" sortKey="file_type" sort={sort} onSort={toggleSort} />
                  <SortableTh label="First seen" sortKey="seen" sort={sort} onSort={toggleSort} />
                  <SortableTh label="Triage" sortKey="score" sort={sort} onSort={toggleSort} />
                  {showVerdict && (
                    <SortableTh label="Verdict" sortKey="verdict" sort={sort} onSort={toggleSort} />
                  )}
                  <th className={thCls}>Action</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((s) => {
                  const open = expanded === s.sha256;
                  const id = identity(s);
                  const camp = campaignOf(s);
                  const signalTags = splitTags(s.tags ?? []).signal;
                  return (
                    /* Two rows per sample need a keyed Fragment — a bare <>
                       cannot carry a key and React would warn on every row. */
                    <Fragment key={s.sha256}>
                      <tr className="transition-colors hover:bg-surface-3/40">
                        <td className={`${tdCls} w-8 py-3 pl-4 pr-0`}>
                          <button
                            onClick={() => setExpanded(open ? null : s.sha256)}
                            aria-expanded={open}
                            aria-label={open ? "Collapse sample details" : "Expand sample details"}
                            className="rounded p-1 text-ink-3 transition-colors hover:text-accent"
                          >
                            <svg
                              viewBox="0 0 16 16"
                              className={`h-3.5 w-3.5 transition-transform ${open ? "rotate-90" : ""}`}
                              fill="none"
                              stroke="currentColor"
                              strokeWidth="2"
                              strokeLinecap="round"
                              strokeLinejoin="round"
                            >
                              <path d="M6 4l4 4-4 4" />
                            </svg>
                          </button>
                        </td>
                        <td className={tdCls}>
                          <div className="flex items-start gap-2.5">
                            <TypeChip type={s.file_type} />
                            <div className="min-w-0 max-w-[280px]">
                              <div className="truncate text-[13px] font-semibold text-ink-0" title={id.primary}>
                                {id.primary}
                              </div>
                              {id.sub && (
                                <div
                                  className="hash-mono mt-0.5 truncate text-[10.5px] text-ink-3"
                                  title={id.sub}
                                >
                                  {id.sub}
                                </div>
                              )}
                              <div className="mt-1.5">
                                <CopyHash value={s.sha256} label="SHA256" />
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className={tdCls}>
                          <div className="flex max-w-[200px] flex-col items-start gap-1">
                            <span
                              className="w-full truncate text-[12px] font-medium text-ink-1"
                              title={camp.note}
                            >
                              {camp.name}
                            </span>
                            {s.signature && s.signature !== camp.name && (
                              <SigBadge signature={s.signature} compact />
                            )}
                            {signalTags.length > 0 && <Tags tags={signalTags} limit={3} />}
                          </div>
                        </td>
                        <td className={`${tdCls} text-xs text-ink-3`}>
                          <div className="text-ink-2">{typeOf(s.file_type).label}</div>
                          <div className="hash-mono mt-0.5 text-[11px]">
                            {fmtSize(s.file_size)} · {s.origin_country || "—"}
                          </div>
                        </td>
                        <td className={`${tdCls} hash-mono text-xs text-ink-3`}>{seenDate(s)}</td>
                        <td className={tdCls}>
                          <div className="w-36" title="Provider triage score">
                            <RiskMeter
                              score={hasScore(s.score) ? s.score : null}
                              level={triageTier(s.score)}
                              showTicks={false}
                            />
                          </div>
                        </td>
                        {showVerdict && (
                          <td className={tdCls}>
                            <VerdictBadge value={s.verdict} />
                            {s.imported && (
                              <div className="mt-1 text-[10px] font-bold uppercase tracking-wider text-green">
                                in platform
                              </div>
                            )}
                          </td>
                        )}
                        <td className={tdCls}>
                          {canImport && !s.imported ? (
                            <ImportButton sha256={s.sha256} onDone={load} />
                          ) : s.imported ? (
                            <span className="text-[11px] font-semibold text-green">✓ analyzed</span>
                          ) : (
                            <span className="text-[11px] text-ink-3">—</span>
                          )}
                        </td>
                      </tr>

                      {open && (
                        <tr className="bg-surface-1/40">
                          <td
                            colSpan={showVerdict ? 9 : 8}
                            className="border-t border-edge-1 px-5 py-4"
                          >
                            <div className="grid gap-x-10 gap-y-1 sm:grid-cols-2 lg:grid-cols-3">
                              <div>
                                <div className="mb-1.5 text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
                                  Hashes
                                </div>
                                <dl>
                                  <MetaRow label="MD5" value={s.md5} />
                                  <MetaRow label="SHA1" value={s.sha1} />
                                  <MetaRow label="SHA256" value={s.sha256} />
                                </dl>
                              </div>
                              <div>
                                <div className="mb-1.5 text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
                                  Similarity
                                </div>
                                <dl>
                                  <MetaRow label="imphash" value={s.imphash} />
                                  <MetaRow label="TLSH" value={s.tlsh} />
                                </dl>
                              </div>
                              <div>
                                <div className="mb-1.5 text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
                                  Provenance
                                </div>
                                <dl>
                                  <MetaRow label="Class" value={typeOf(s.file_type).label} />
                                  <MetaRow label="MIME" value={s.file_type} />
                                  <MetaRow label="Campaign" value={camp.note} />
                                  <MetaRow label="First seen" value={s.first_seen} />
                                  <MetaRow label="Origin" value={s.origin_country} />
                                  <MetaRow label="Fetched" value={s.fetched_at ?? ""} />
                                </dl>
                              </div>
                            </div>
                            {s.tags.length > 0 && (
                              <div className="mt-3 border-t border-edge-1 pt-3">
                                <div className="mb-1.5 text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
                                  All tags ({s.tags.length})
                                </div>
                                <Tags tags={s.tags} limit={40} includeNoise />
                              </div>
                            )}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {!loading && visible.length > 0 && data && (
          <Pagination
            page={data.page ?? page}
            totalPages={data.total_pages ?? 1}
            total={data.total ?? data.count ?? 0}
            pageSize={data.page_size ?? pageSize}
            onPage={setPage}
            onPageSize={(s) => {
              setPageSize(s);
              setPage(1);
            }}
          />
        )}
      </Card>

      {/* ── Hash utility ── */}
      <Card title="Investigate any hash">
        <div className="flex flex-wrap items-end gap-3">
          <div className="min-w-[320px] flex-1">
            <label className="mb-1 block text-xs font-semibold text-ink-2">
              SHA256, MD5 or SHA1
            </label>
            <HashLookup />
          </div>
        </div>
      </Card>

      <p className="text-[11px] leading-relaxed text-ink-3">
        Rankings, counters and filters describe the {samples.length} samples on this page — the feed
        is paged, so use the pager to reach older pulls. A campaign row groups samples that share the
        same signal tags, so it never spans more than one page.
        {filtersActive && " Clear the active filters to see the full page again."}
      </p>
    </div>
  );
}
