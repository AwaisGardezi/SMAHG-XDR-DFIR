import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import {
  btnPrimary,
  Card,
  ErrorText,
  EmptyState,
  PageHeader,
  Pagination,
  SortableTh,
  sortRows,
  TableSkeleton,
  useSort,
} from "../components";
import type { ThreatFoxIOC, ThreatFoxResponse } from "../types";

const THREAT_TONE: Record<string, string> = {
  "c2": "text-red border-red/40 bg-red-muted",
  "botnet_cc": "text-red border-red/40 bg-red-muted",
  "malware_download": "text-amber border-amber/40 bg-amber-muted",
  "payload_delivery": "text-amber border-amber/40 bg-amber-muted",
  "phishing": "text-amber border-amber/40 bg-amber-muted",
  "other": "text-ink-2 border-edge-2 bg-surface-3/40",
};

function threatTone(threat: string): string {
  const t = threat.toLowerCase();
  for (const [key, cls] of Object.entries(THREAT_TONE)) {
    if (t.includes(key)) return cls;
  }
  return THREAT_TONE.other;
}

function timeAgo(iso: string): string {
  if (!iso) return "—";
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return "—";
  const mins = Math.max(0, Math.round((Date.now() - then) / 60000));
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.round(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.round(hrs / 24)}d ago`;
}

function IOCTypeBadge({ value }: { value: string }) {
  const v = value.toLowerCase();
  let cls = "text-ink-2 border-edge-2 bg-surface-3/40";
  let label = "IOC";
  if (v.includes(":") && !v.includes("http")) {
    cls = "text-cyan-300 border-cyan-500/40 bg-cyan-500/10";
    label = "IP:Port";
  } else if (v.startsWith("http")) {
    cls = "text-amber border-amber/40 bg-amber-muted";
    label = "URL";
  } else if (v.includes(".") && !v.includes(" ")) {
    cls = "text-violet-300 border-violet-500/40 bg-violet-500/10";
    label = "Domain";
  } else if (/^[a-f0-9]{32,}$/i.test(v)) {
    cls = "text-red border-red/40 bg-red-muted";
    label = "Hash";
  }
  return (
    <span className={`inline-flex items-center rounded-md border px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider ${cls}`}>
      {label}
    </span>
  );
}

export default function ThreatFoxFeed() {
  const [data, setData] = useState<ThreatFoxResponse | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [days, setDaysRaw] = useState(1);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(100);
  const [searchTerm, setSearchTerm] = useState("");
  const [searchResults, setSearchResults] = useState<ThreatFoxIOC[] | null>(null);
  const [searching, setSearching] = useState(false);
  const [ingesting, setIngesting] = useState(false);
  const [keyConfigured, setKeyConfigured] = useState<boolean | null>(null);

  useEffect(() => {
    api
      .getAPIKeyStatus()
      .then((keys) => {
        setKeyConfigured(
          !!keys.find((k) => k.provider === "abusech")?.configured,
        );
      })
      .catch(() => setKeyConfigured(null));
  }, []);

  const load = useCallback(async () => {
    try {
      setError("");
      setSearchResults(null);
      const res = await api.threatfoxRecent(days, page, pageSize);
      setData(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load ThreatFox IOCs");
    } finally {
      setLoading(false);
    }
  }, [days, page, pageSize]);

  const setDays = useCallback((d: number) => {
    setDaysRaw(d);
    setPage(1);
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleSearch = useCallback(async () => {
    const q = searchTerm.trim();
    if (!q) return;
    setSearching(true);
    try {
      const res = await api.threatfoxSearch(q);
      setSearchResults(res.results);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Search failed");
    } finally {
      setSearching(false);
    }
  }, [searchTerm]);

  const handleIngest = useCallback(async () => {
    setIngesting(true);
    try {
      await api.threatfoxIngest(days);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Ingest failed");
    } finally {
      setIngesting(false);
    }
  }, [days, load]);

  const iocs = searchResults ?? data?.iocs ?? [];
  const { sort, toggle: toggleSort } = useSort();

  // Sorts the rows currently on screen; the IOC feed is paged server-side.
  const sortedIocs = useMemo(
    () =>
      sortRows(iocs, sort, {
        ioc: (i) => i.ioc,
        threat_type: (i) => i.threat_type,
        malware: (i) => i.malware_printable ?? i.malware ?? "",
        confidence: (i) => i.confidence,
        first_seen: (i) => i.first_seen,
      }),
    [iocs, sort],
  );

  const threatCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const ioc of data?.iocs ?? []) {
      const t = ioc.threat_type || "other";
      counts[t] = (counts[t] || 0) + 1;
    }
    return Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 8);
  }, [data]);

  return (
    <div className="p-5 sm:p-8 space-y-7 max-w-[1500px]">
      <PageHeader
        kicker="Threat Intelligence · abuse.ch"
        title="ThreatFox — IOC Exchange"
        desc="Real-time indicators of compromise (IOCs) from ThreatFox (abuse.ch). Tracks malware C2 servers, malicious URLs, and compromised hosts. Search IOCs, filter by days, and ingest into the platform database."
        actions={
          <div className="flex items-center gap-2">
            <button className={btnPrimary} onClick={load}>
              ↻ Refresh
            </button>
            <button
              className="rounded-lg border border-green/40 bg-green-muted px-4 py-2 text-xs font-semibold text-green transition hover:bg-emerald-500/20 disabled:opacity-50"
              onClick={handleIngest}
              disabled={ingesting}
            >
              {ingesting ? "Ingesting…" : "⬇ Ingest IOCs"}
            </button>
          </div>
        }
      />

      {/* API key required banner */}
      {keyConfigured === false && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/30 bg-amber-muted px-4 py-3 text-[13px] leading-relaxed text-amber-200">
          <span>
            <span className="font-bold text-amber">
              abuse.ch API key required.
            </span>{" "}
            Add your own key to browse ThreatFox IOCs and ingest them — no global fallback.
          </span>
          <Link
            to="/settings"
            className="shrink-0 font-bold text-amber-100 underline decoration-amber-400/50 hover:text-white"
          >
            Add your abuse.ch key →
          </Link>
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-4">
        <Card pad={false}>
          <div className="p-4">
            <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
              IOCs (last {days}d)
            </div>
            <div className="mt-1 text-[26px] font-extrabold text-soc-50 tabular-nums">
              {(data?.total ?? data?.count) ?? 0}
            </div>
          </div>
        </Card>
        <Card pad={false}>
          <div className="p-4">
            <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
              Unique threat types
            </div>
            <div className="mt-1 text-[26px] font-extrabold text-soc-50 tabular-nums">
              {threatCounts.length}
            </div>
          </div>
        </Card>
        <Card pad={false}>
          <div className="p-4">
            <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
              Showing
            </div>
            <div className="mt-1 text-[26px] font-extrabold text-soc-50 tabular-nums">
              {iocs.length}
            </div>
          </div>
        </Card>
        <Card pad={false}>
          <div className="p-4">
            <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
              Source
            </div>
            <div className="mt-1 text-[14px] font-bold text-emerald-400">ThreatFox</div>
          </div>
        </Card>
      </div>

      {error && <ErrorText message={error} />}

      {/* Search bar */}
      <Card title="Search IOCs">
        <div className="flex gap-2">
          <input
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && handleSearch()}
            placeholder="Search IP, domain, URL, or hash…"
            className="w-full rounded-lg border border-edge-2 bg-surface-1/70 px-3 py-2 font-mono text-sm text-ink-0 placeholder:text-ink-3 focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20"
          />
          <button
            className={btnPrimary}
            onClick={handleSearch}
            disabled={searching || !searchTerm.trim()}
          >
            {searching ? "Searching…" : "Search"}
          </button>
          {searchResults && (
            <button
              className="rounded-lg border border-edge-2 px-3 py-2 text-xs text-ink-2 hover:text-ink-0"
              onClick={() => {
                setSearchResults(null);
                setSearchTerm("");
              }}
            >
              Clear
            </button>
          )}
        </div>
      </Card>

      {/* Days filter + threat breakdown */}
      <div className="flex flex-wrap gap-4">
        <Card title="Time range" className="flex-1 min-w-[200px]">
          <div className="flex gap-2">
            {[1, 3, 7, 30].map((d) => (
              <button
                key={d}
                onClick={() => setDays(d)}
                className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
                  days === d
                    ? "border-accent/70 bg-accent/15 text-accent"
                    : "border-edge-2 text-ink-2 hover:border-edge-2"
                }`}
              >
                {d}d
              </button>
            ))}
          </div>
        </Card>
        {threatCounts.length > 0 && (
          <Card title="Threat types" className="flex-[2] min-w-[300px]">
            <div className="flex flex-wrap gap-2">
              {threatCounts.map(([threat, count]) => (
                <span
                  key={threat}
                  className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[10px] font-semibold ${threatTone(threat)}`}
                >
                  {threat}
                  <span className="opacity-60">×{count}</span>
                </span>
              ))}
            </div>
          </Card>
        )}
      </div>

      {loading ? (
        <TableSkeleton rows={10} cols={6} label="Fetching ThreatFox IOCs…" />
      ) : iocs.length === 0 ? (
        <EmptyState
          glyph="🛡"
          title="No IOCs found"
          hint="Add your abuse.ch API key in Settings (ThreatFox uses the same key as MalwareBazaar)."
        />
      ) : (
        <Card
          title={searchResults ? `Search results` : `IOCs — last ${days} day(s)`}
          right={
            <span className="text-[11px] text-ink-3">
              {iocs.length} shown / {(data?.total ?? data?.count) ?? 0} total
            </span>
          }
          flush
          pad={false}
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-edge-1 bg-surface-1/70">
                  <SortableTh label="IOC" sortKey="ioc" sort={sort} onSort={toggleSort} />
                  <th className="px-4 py-2.5 text-left text-[10px] font-bold uppercase tracking-[0.16em] text-ink-2 whitespace-nowrap">Type</th>
                  <SortableTh label="Threat" sortKey="threat_type" sort={sort} onSort={toggleSort} />
                  <SortableTh label="Malware" sortKey="malware" sort={sort} onSort={toggleSort} />
                  <SortableTh label="Confidence" sortKey="confidence" sort={sort} onSort={toggleSort} />
                  <th className="px-4 py-2.5 text-left text-[10px] font-bold uppercase tracking-[0.16em] text-ink-2 whitespace-nowrap">Tags</th>
                  <SortableTh label="First Seen" sortKey="first_seen" sort={sort} onSort={toggleSort} />
                  <th className="px-4 py-2.5 text-left text-[10px] font-bold uppercase tracking-[0.16em] text-ink-2 whitespace-nowrap">Ref</th>
                </tr>
              </thead>
              <tbody>
                {sortedIocs.map((ioc, idx) => (
                  <tr
                    key={`${ioc.ioc}-${idx}`}
                    className="border-b border-edge-1/50 transition-colors hover:bg-surface-3/40"
                  >
                    <td className="max-w-[300px] px-4 py-3">
                      <div className="hash-mono truncate text-[11px] font-semibold text-accent" title={ioc.ioc}>
                        {ioc.ioc}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <IOCTypeBadge value={ioc.ioc} />
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${threatTone(ioc.threat_type)}`}
                      >
                        {ioc.threat_type || "—"}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-[11px] text-ink-2">
                      {ioc.malware_printable || ioc.malware || "—"}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <div className="h-1.5 w-12 rounded-full bg-surface-3">
                          <div
                            className="h-full rounded-full bg-accent"
                            style={{ width: `${Math.min(100, ioc.confidence)}%` }}
                          />
                        </div>
                        <span className="text-[10px] text-ink-3">{ioc.confidence}%</span>
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap gap-1">
                        {(ioc.tags || []).slice(0, 3).map((t) => (
                          <span
                            key={t}
                            className="rounded-md border border-edge-2 px-1.5 py-0.5 text-[9px] text-ink-3"
                          >
                            {t}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-[11px] text-ink-3">
                      {timeAgo(ioc.first_seen)}
                    </td>
                    <td className="px-4 py-3">
                      {ioc.reference ? (
                        <a
                          href={ioc.reference}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-[11px] text-accent hover:underline"
                        >
                          link →
                        </a>
                      ) : (
                        <span className="text-ink-3">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {!searchResults && data && (
            <Pagination
              page={data.page ?? page}
              totalPages={data.total_pages ?? 1}
              total={data.total ?? data.count ?? iocs.length}
              pageSize={data.page_size ?? pageSize}
              onPage={setPage}
              onPageSize={(s) => {
                setPageSize(s);
                setPage(1);
              }}
            />
          )}
        </Card>
      )}
    </div>
  );
}
