import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, getUser } from "../api";
import { btnPrimary, Card, ErrorText, ListSkeleton, PageHeader } from "../components";
import type { NewsItem, NewsResponse, NewsStatus } from "../types";

const CATEGORY_TONE: Record<string, string> = {
  Malware: "text-red border-red/40 bg-red-muted",
  "Digital Forensics": "text-cyan-300 border-cyan-500/40 bg-cyan-500/10",
  "Threat Intelligence": "text-violet-300 border-violet-500/40 bg-violet-500/10",
  Vulnerability: "text-amber border-amber/40 bg-amber-muted",
  Breach: "text-amber border-amber/40 bg-amber-muted",
  Research: "text-green border-green/40 bg-green-muted",
  General: "text-ink-2 border-edge-2 bg-surface-3/40",
};

const SEV_TONE: Record<string, string> = {
  Critical: "text-red border-red-500/50 bg-red-muted",
  High: "text-amber border-orange-500/50 bg-amber-muted",
  Info: "text-ink-2 border-edge-2 bg-surface-3/40",
};

const CAN_REFRESH = ["THREAT_INTEL_ANALYST", "SOC_MANAGER", "SUPER_ADMIN"];
const POLL_INTERVAL = 60_000; // 60 seconds

/**
 * Thumbnails are fetched through the platform, not the browser.
 *
 * The console runs under `img-src 'self'`, so a publisher CDN URL is blocked
 * outright. Routing it through `/media/news-thumb` keeps the policy strict,
 * stops every feed publisher from learning the analyst's IP, and works on an
 * air-gapped network because the backend caches what it has already pulled.
 */
function thumbSrc(raw: string): string {
  return `/api/v1/media/news-thumb?url=${encodeURIComponent(raw)}`;
}

function timeAgo(iso: string | null): string {
  if (!iso) return "-";
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return "-";
  const mins = Math.max(0, Math.round((Date.now() - then) / 60000));
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.round(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.round(hrs / 24);
  return days === 1 ? "yesterday" : `${days}d ago`;
}

function prettyDate(iso: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
    return d.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
}

function SourceMark({ source }: { source: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-[0.18em] text-ink-2">
      <span className="h-1.5 w-1.5 rounded-full bg-accent" />
      {source.replace(/^www\./, "")}
    </span>
  );
}

function ArticleCard({ item, isNew }: { item: NewsItem; isNew: boolean }) {
  return (
    <article
      className={
        "group relative flex flex-col rounded-xl border bg-surface-1/60 p-5 transition hover:border-edge-2/80 hover:bg-surface-1 " +
        (isNew ? "border-accent/50 shadow-lg shadow-accent/10" : "border-edge-1")
      }
    >
      {isNew && (
        <span className="absolute top-3 right-3 z-10 rounded-md border border-accent/50 bg-accent/15 px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider text-accent">
          NEW
        </span>
      )}
      {item.image_url && (
        <div className="-mx-5 -mt-5 mb-4 h-36 overflow-hidden rounded-t-xl bg-surface-3/50">
          <img
            src={thumbSrc(item.image_url)}
            alt=""
            loading="lazy"
            className="h-full w-full object-cover transition duration-500 group-hover:scale-105"
            onError={(e) => {
              (e.currentTarget as HTMLImageElement).style.display = "none";
            }}
          />
        </div>
      )}
      <div className="flex items-start justify-between gap-3">
        <SourceMark source={item.source} />
        <div className="flex flex-wrap items-center gap-1.5">
          <span
            className={`rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${SEV_TONE[item.severity] ?? SEV_TONE.Info}`}
          >
            {item.severity}
          </span>
          <span
            className={`rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${CATEGORY_TONE[item.category] ?? CATEGORY_TONE.General}`}
          >
            {item.category}
          </span>
        </div>
      </div>
      <a
        href={item.url}
        target="_blank"
        rel="noopener noreferrer"
        className="mt-3 text-[15.5px] font-bold leading-snug text-soc-50 transition group-hover:text-accent"
      >
        {item.title}
      </a>
      {item.summary && (
        <p className="mt-2 line-clamp-3 text-[13px] leading-relaxed text-ink-3">
          {item.summary.replace(/<[^>]+>/g, "").slice(0, 320)}
        </p>
      )}
      {item.tags && item.tags.length > 0 && (
        <div className="mt-4 flex flex-wrap gap-1.5">
          {item.tags.slice(0, 5).map((tag) => (
            <span key={tag} className="rounded-md border border-edge-2 px-1.5 py-0.5 text-[9px] text-ink-3">
              #{tag}
            </span>
          ))}
        </div>
      )}
      <div className="mt-auto flex items-center justify-between border-t border-edge-1 pt-3 text-[11.5px] text-ink-3">
        <span>
          {item.author ? `${item.author} · ` : ""}
          {prettyDate(item.published_at) || timeAgo(item.created_at)}
        </span>
        <a
          href={item.url}
          target="_blank"
          rel="noopener noreferrer"
          className="font-semibold text-accent transition hover:text-accent-dim"
        >
                    Read →
        </a>
      </div>
    </article>
  );
}

export default function News() {
  const [data, setData] = useState<NewsResponse | null>(null);
  const [status, setStatus] = useState<NewsStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [notice, setNotice] = useState("");
  const [category, setCategory] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const seenIdsRef = useRef<Set<number>>(new Set());
  const [newIds, setNewIds] = useState<Set<number>>(new Set());

  const canRefresh = useMemo(() => {
    const role = getUser()?.role ?? "";
    return CAN_REFRESH.includes(role);
  }, []);

  const load = useCallback(async () => {
    try {
      setError("");
      const [res, st] = await Promise.all([
        api.news({ limit: 60, category: category ?? undefined }),
        api.newsStatus(),
      ]);
      setData(res);
      setStatus(st);
      const currentIds = new Set(res.items.map((i) => i.id));
      const newOnes = new Set<number>();
      for (const i of res.items) {
        if (!seenIdsRef.current.has(i.id)) newOnes.add(i.id);
      }
      setNewIds(newOnes);
      seenIdsRef.current = currentIds;
      setLastUpdated(new Date());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load news");
    } finally {
      setLoading(false);
    }
  }, [category]);

  useEffect(() => { setLoading(true); load(); }, [load]);
  useEffect(() => { const id = window.setInterval(load, POLL_INTERVAL); return () => window.clearInterval(id); }, [load]);

  const refresh = useCallback(async () => {
    if (refreshing) return;
    setRefreshing(true);
    setError("");
    setNotice("");
    try {
      const res = (await api.refreshNews()) as {
        added?: number;
        updated?: number;
        failed?: number;
        sources?: Record<string, { status: string }>;
      };
      await load();
      const sources = res.sources ?? {};
      const total = Object.keys(sources).length;
      const ok = Object.values(sources).filter((s) => s.status === "ok").length;
      setNotice(
        `Refreshed · ${res.added ?? 0} new, ${res.updated ?? 0} updated · ${ok}/${total} feeds reachable`,
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "Refresh failed");
    } finally {
      setRefreshing(false);
    }
  }, [load, refreshing]);

  const categories = useMemo(() => {
    const all = data?.categories ?? {};
    const keys = Object.keys(all).sort((a, b) => all[b] - all[a]);
    return keys.length ? keys : ["Malware", "Digital Forensics", "Threat Intelligence"];
  }, [data]);
  const items = useMemo(() => data?.items ?? [], [data]);

  const sourceStats = useMemo(() => {
    if (!status?.stats?.sources) return null;
    const ok = Object.values(status.stats.sources).filter((s) => s.status === "ok").length;
    return { ok, total: Object.keys(status.stats.sources).length };
    }, [status]);

  const timeRemaining = useMemo(() => {
    if (!lastUpdated) return null;
    const remaining = Math.max(0, POLL_INTERVAL - (Date.now() - lastUpdated.getTime()));
    return remaining === 0 ? "refreshing…" : `next refresh in ${Math.ceil(remaining / 1000)}s`;
  }, [lastUpdated]);

  return (
    <div className="p-5 sm:p-8 space-y-7 max-w-[1500px]">
      <PageHeader
        kicker="Threat Intelligence · Live Feed"
        title="Security News Desk"
        desc="Real articles from TheHackerNews, BleepingComputer, SANS ISC, Krebs, CrowdStrike, Unit42, Talos, Sophos, CISA & more — refreshed continuously, polled every 60s."
        actions={
          <>
            {sourceStats && (
              <span className="flex items-center gap-1.5 rounded-lg border border-edge-1 bg-surface-1/60 px-3 py-2 text-xs text-ink-3">
                <span className={"h-1.5 w-1.5 rounded-full " + (sourceStats.ok === sourceStats.total ? "bg-green" : "bg-amber")} />
                {sourceStats.ok}/{sourceStats.total} feeds live
              </span>
            )}
            {status?.last_refresh && (
              <span className="flex items-center gap-1.5 rounded-lg border border-edge-1 bg-surface-1/60 px-3 py-2 text-xs text-ink-3">
                <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-green" />
                Last refreshed {timeAgo(status.last_refresh)}
              </span>
            )}
            {timeRemaining && (
              <span className="rounded-lg border border-edge-1 bg-surface-1/60 px-3 py-2 text-xs text-ink-3">
                {timeRemaining}
              </span>
            )}
            {canRefresh && (
              <button
                className={btnPrimary}
                onClick={refresh}
                disabled={refreshing}
                aria-busy={refreshing}
                title="Pull the latest articles from every configured RSS source"
              >
                {refreshing ? "↻ Refreshing…" : "↻ Refresh feeds"}
              </button>
            )}
            {notice && (
              <span className="flex items-center gap-1.5 rounded-lg border border-edge-1 bg-surface-1/60 px-3 py-2 text-xs text-ink-3">
                <span className="h-1.5 w-1.5 rounded-full bg-green" />
                {notice}
              </span>
            )}
          </>
        }
      />

      <div className="flex flex-wrap items-center gap-2">
        <button
          onClick={() => setCategory(null)}
          className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
            category === null ? "border-accent/70 bg-accent/15 text-accent" : "border-edge-2 text-ink-2 hover:border-edge-2 hover:text-ink-0"
          }`}
        >
          All
          {data && <span className="ml-1.5 opacity-60">{data.count}</span>}
        </button>
        {categories.map((c) => (
          <button
            key={c}
            onClick={() => setCategory(c === category ? null : c)}
            className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
              category === c ? "border-accent/70 bg-accent/15 text-accent" : "border-edge-2 text-ink-2 hover:border-edge-2 hover:text-ink-0"
            }`}
          >
            {c}
            <span className="ml-1.5 opacity-60">{data?.categories?.[c] ?? 0}</span>
          </button>
        ))}
      </div>

      {error && <ErrorText message={error} />}

      {loading ? (
        <ListSkeleton rows={5} label="Fetching live security news…" />
      ) : items.length === 0 ? (
        <Card title="No stories yet">
          <div className="py-8 text-center text-sm text-ink-3">
            The news desk is empty — hit{" "}
            <span className="text-accent">Refresh feeds</span> to pull the
            latest stories from the {status?.feeds?.length ?? 5} configured RSS sources.
          </div>
        </Card>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {items.map((item) => (
            <ArticleCard key={item.id} item={item} isNew={newIds.has(item.id)} />
          ))}
        </div>
      )}
    </div>
  );
}
