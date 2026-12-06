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
import type { URLhausEntry, URLhausResponse } from "../types";

const STATUS_TONE: Record<string, string> = {
  online: "text-red border-red/40 bg-red-muted",
  offline: "text-ink-3 border-edge-2 bg-surface-3/40",
};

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

function DomainTag({ domain }: { domain: string }) {
  if (!domain) return null;
  return (
    <span className="hash-mono rounded-md border border-edge-2 bg-surface-3/60 px-2 py-0.5 text-[11px] text-ink-2">
      {domain}
    </span>
  );
}

function ThreatTags({ tags }: { tags: string[] }) {
  if (!tags.length) return null;
  return (
    <div className="flex flex-wrap gap-1">
      {tags.slice(0, 5).map((t) => (
        <span
          key={t}
          className="rounded-md border border-violet-500/30 bg-violet-500/10 px-1.5 py-0.5 text-[9px] font-semibold text-violet-300"
        >
          {t}
        </span>
      ))}
    </div>
  );
}

export default function URLhausFeed() {
  const [data, setData] = useState<URLhausResponse | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [filter, setFilterRaw] = useState<"all" | "online" | "offline">("all");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(100);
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
      const res = await api.urlhausRecent(page, pageSize, filter);
      setData(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load URLhaus feed");
    } finally {
      setLoading(false);
    }
  }, [page, pageSize, filter]);

  useEffect(() => {
    load();
  }, [load]);

  /* A cold feed answers `warming` and pulls the CSV on the server, so the first
     visit shows progress instead of blocking for the length of a provider round
     trip. Poll until the pull lands. */
  useEffect(() => {
    if (data?.status !== "warming") return;
    const delay = ((data as { retry_after_s?: number }).retry_after_s ?? 3) * 1000;
    const id = window.setTimeout(() => void load(), delay);
    return () => window.clearTimeout(id);
  }, [data, load]);

  const setFilter = useCallback((f: "all" | "online" | "offline") => {
    setFilterRaw(f);
    setPage(1);
  }, []);

  const entries = useMemo(() => data?.samples ?? [], [data]);
  const { sort, toggle: toggleSort } = useSort();

  // Sorting applies to the rows on the current page — the feed itself is
  // paged server-side, so a global sort would need a backend parameter.
  const sortedEntries = useMemo(
    () =>
      sortRows(entries, sort, {
        url: (e) => e.url,
        domain: (e) => e.domain,
        url_status: (e) => e.url_status,
        threat: (e) => e.threat,
        firstseen: (e) => e.firstseen,
        reporter: (e) => e.reporter,
      }),
    [entries, sort],
  );

  const onlineCount = data?.online_count ?? 0;
  const offlineCount = data?.offline_count ?? 0;

  return (
    <div className="p-5 sm:p-8 space-y-7 max-w-[1500px]">
      <PageHeader
        kicker="Threat Intelligence · abuse.ch"
        title="URLhaus — Malicious URL Feed"
        desc="Live stream of malicious URLs used for malware distribution and C2 communication, sourced from the URLhaus project (abuse.ch). Shows URL status, threat type, domain, tags, and first-seen timestamps."
        actions={
          <button className={btnPrimary} onClick={load}>
            ↻ Refresh
          </button>
        }
      />

      {/* API key required banner */}
      {keyConfigured === false && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/30 bg-amber-muted px-4 py-3 text-[13px] leading-relaxed text-amber-200">
          <span>
            <span className="font-bold text-amber">
              abuse.ch API key required.
            </span>{" "}
            Add your own key to view the live URLhaus feed — no global fallback.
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
              Total URLs
            </div>
            <div className="mt-1 text-[26px] font-extrabold text-soc-50 tabular-nums">
              {data?.raw_count ?? 0}
            </div>
          </div>
        </Card>
        <Card pad={false}>
          <div className="p-4">
            <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
              Online (active)
            </div>
            <div className="mt-1 text-[26px] font-extrabold text-red-400 tabular-nums">
              {onlineCount}
            </div>
          </div>
        </Card>
        <Card pad={false}>
          <div className="p-4">
            <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
              Offline
            </div>
            <div className="mt-1 text-[26px] font-extrabold text-ink-3 tabular-nums">
              {offlineCount}
            </div>
          </div>
        </Card>
        <Card pad={false}>
          <div className="p-4">
            <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
              Shown
            </div>
            <div className="mt-1 text-[26px] font-extrabold text-soc-50 tabular-nums">
              {entries.length}
            </div>
          </div>
        </Card>
      </div>

      {data?.status === "warming" && (
        <div className="flex items-center gap-3 rounded-xl border border-accent/30 bg-accent/5 px-4 py-3 text-[13px] text-ink-1">
          <span className="h-2 w-2 animate-pulse rounded-full bg-accent" />
          Pulling the URLhaus corpus in the background — the first load of a fresh
          deployment always takes one round trip. This page will fill in by itself.
        </div>
      )}

      {data?.status === "ok" && (data as { stale?: boolean }).stale && (
        <div className="flex items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-500/5 px-4 py-3 text-[13px] leading-relaxed text-amber-200/90">
          <span className="mt-0.5 text-base">⚠</span>
          <div>
            <span className="font-bold text-amber-200">Showing the last good pull.</span>{" "}
            URLhaus is currently unreachable, so these rows are cached rather than live
            ({(data as { cache_age_s?: number }).cache_age_s ?? 0}s old). Nothing here is
            fabricated — it is simply older than the freshness target.
          </div>
        </div>
      )}

      {data?.status === "error" && (
        <div className="flex items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-500/5 px-4 py-3 text-[13px] leading-relaxed text-amber-200/90">
          <span className="mt-0.5 text-base">⚠</span>
          <div>
            <span className="font-bold text-amber-200">URLhaus feed unavailable.</span>{" "}
            {data.error || "Check your abuse.ch API key configuration."}{" "}
            <a
              href="https://urlhaus-api.abuse.ch/"
              target="_blank"
              rel="noopener noreferrer"
              className="font-bold text-amber-100 underline decoration-amber-400/50 hover:text-white"
            >
              API docs →
            </a>
          </div>
        </div>
      )}

      {error && <ErrorText message={error} />}

      <div className="flex items-center gap-2">
        {(["all", "online", "offline"] as const).map((f) => (
          <button
            key={f}
            onClick={() => setFilter(f)}
            className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
              filter === f
                ? "border-accent/70 bg-accent/15 text-accent"
                : "border-edge-2 text-ink-2 hover:border-edge-2 hover:text-ink-0"
            }`}
          >
            {f.charAt(0).toUpperCase() + f.slice(1)}
            <span className="ml-1.5 opacity-60">
              {f === "all" ? entries.length : f === "online" ? onlineCount : offlineCount}
            </span>
          </button>
        ))}
      </div>

      {loading ? (
        <TableSkeleton rows={10} cols={6} label="Fetching URLhaus feed…" />
      ) : entries.length === 0 ? (
        <EmptyState
          glyph="🔗"
          title="No URLs found"
          hint="Add your abuse.ch API key in Settings (URLhaus uses the same key as MalwareBazaar)."
        />
      ) : (
        <Card
          title={`Malicious URLs · URLhaus`}
          right={
            <span className="text-[11px] text-ink-3">
              {entries.length} shown / {data?.raw_count ?? 0} total
            </span>
          }
          flush
          pad={false}
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-edge-1 bg-surface-1/70">
                  <SortableTh label="URL" sortKey="url" sort={sort} onSort={toggleSort} />
                  <SortableTh label="Domain" sortKey="domain" sort={sort} onSort={toggleSort} />
                  <SortableTh label="Status" sortKey="url_status" sort={sort} onSort={toggleSort} />
                  <SortableTh label="Threat" sortKey="threat" sort={sort} onSort={toggleSort} />
                  <th className="px-4 py-2.5 text-left text-[10px] font-bold uppercase tracking-[0.16em] text-ink-2 whitespace-nowrap">Tags</th>
                  <SortableTh label="First Seen" sortKey="firstseen" sort={sort} onSort={toggleSort} />
                  <SortableTh label="Reporter" sortKey="reporter" sort={sort} onSort={toggleSort} />
                </tr>
              </thead>
              <tbody>
                {sortedEntries.map((entry: URLhausEntry, idx: number) => (
                  <tr
                    key={`${entry.url}-${idx}`}
                    className="border-b border-edge-1/50 transition-colors hover:bg-surface-3/40"
                  >
                    <td className="max-w-[350px] px-4 py-3">
                      <a
                        href={entry.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="hash-mono truncate text-[11px] font-semibold text-accent hover:underline"
                        title={entry.url}
                      >
                        {entry.url.length > 60 ? entry.url.slice(0, 60) + "…" : entry.url}
                      </a>
                    </td>
                    <td className="px-4 py-3">
                      <DomainTag domain={entry.domain} />
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${
                          STATUS_TONE[entry.url_status] ?? STATUS_TONE.offline
                        }`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${
                            entry.url_status === "online" ? "bg-red-400 animate-pulse" : "bg-soc-500"
                          }`}
                        />
                        {entry.url_status}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-[11px] text-ink-2">
                      {entry.threat || "—"}
                    </td>
                    <td className="px-4 py-3">
                      <ThreatTags tags={entry.tags} />
                    </td>
                    <td className="px-4 py-3 text-[11px] text-ink-3">
                      {timeAgo(entry.firstseen)}
                    </td>
                    <td className="px-4 py-3 text-[11px] text-ink-3">
                      {entry.reporter || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {data && (
            <Pagination
              page={data.page ?? page}
              totalPages={data.total_pages ?? 1}
              total={data.total ?? data.raw_count ?? entries.length}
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
