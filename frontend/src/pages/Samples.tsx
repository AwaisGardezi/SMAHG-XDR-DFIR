import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api";
import {
  btnGhost,
  Card,
  EmptyState,
  ErrorText,
  FilterChips,
  PageHeader,
  pageCls,
  ResultCount,
  RiskMeter,
  SearchInput,
  SortableTh,
  sortRows,
  StatusBadge,
  TableToolbar,
  tdCls,
  thCls,
  useSort,
  VerdictBadge,
} from "../components";
import { useToast } from "../components/Toast";
import type { Sample } from "../types";

const STATUS_FILTERS = ["ALL", "SUBMITTED", "RUNNING", "COMPLETED", "FAILED"] as const;

function bytes(v: number): string {
  if (v >= 1024 * 1024) return `${(v / (1024 * 1024)).toFixed(1)} MB`;
  if (v >= 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${v} B`;
}

export default function Samples() {
  const [samples, setSamples] = useState<Sample[]>([]);
  const [error, setError] = useState("");
  const [uploading, setUploading] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [selectedName, setSelectedName] = useState("");
  const [sandboxBackend, setSandboxBackend] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("ALL");
  const { sort, toggle: toggleSort } = useSort();
  const fileRef = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();
  const toast = useToast();

  useEffect(() => {
    api
      .get<{ selected: string | null; enabled: boolean }>("/sandbox/status")
      .then((s) => setSandboxBackend(s.enabled ? s.selected : null))
      .catch(() => undefined);
  }, []);

  async function load() {
    try {
      setSamples(await api.get<Sample[]>("/samples?limit=100"));
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load samples");
    }
  }

  useEffect(() => {
    load();
    const id = setInterval(load, 5000);
    return () => clearInterval(id);
  }, []);

  async function doUpload(file?: File) {
    const target = file ?? fileRef.current?.files?.[0];
    if (!target) return;
    setUploading(true);
    setError("");
    try {
      const sample = await api.upload<Sample>("/samples", target);
      toast.success(
        "Sample accepted",
        `${target.name} — hashing now, then the 14-stage pipeline runs automatically.`,
      );
      navigate(`/samples/${sample.sample_id}`);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Upload failed";
      // Toast for immediate notice, inline banner for a persistent reference.
      setError(message);
      toast.error("Upload failed", message);
      setUploading(false);
    }
  }

  const anyRunning = samples.some((s) => s.status === "RUNNING" || s.status === "SUBMITTED");

  const statusCounts = useMemo(() => {
    const c: Record<string, number> = { ALL: samples.length };
    for (const s of samples) c[s.status] = (c[s.status] ?? 0) + 1;
    return c;
  }, [samples]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    const filtered = samples.filter((s) => {
      if (statusFilter !== "ALL" && s.status !== statusFilter) return false;
      if (!q) return true;
      return (
        s.sample_id.toLowerCase().includes(q) ||
        s.filename.toLowerCase().includes(q) ||
        s.sha256.toLowerCase().includes(q)
      );
    });
    return sortRows(filtered, sort, {
      sample_id: (s) => s.sample_id,
      filename: (s) => s.filename,
      size: (s) => s.size,
      status: (s) => s.status,
      verdict: (s) => s.verdict,
      risk: (s) => s.risk_score,
    });
  }, [samples, query, statusFilter, sort]);

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="Malware intake"
        title="Samples"
        desc={`${samples.length} submitted` + (anyRunning ? " — analysis in progress…" : "")}
        actions={
          <>
            {sandboxBackend && (
              <span className="flex items-center gap-1.5 rounded-full border border-sky-500/30 bg-blue-muted px-3 py-1.5 text-[11px] font-semibold text-blue">
                <span className="h-1.5 w-1.5 rounded-full bg-sky-400" />
                Sandbox · {sandboxBackend}
              </span>
            )}
            <span className="flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-green-muted px-3 py-1.5 text-[11px] font-semibold text-green">
              <span className={`h-1.5 w-1.5 rounded-full ${anyRunning ? "animate-pulse bg-sky-400" : "bg-green"}`} />
              {anyRunning ? "Queue live" : "Queue idle"}
            </span>
          </>
        }
      />

      {error && <ErrorText message={error} />}

      {/* intake */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragOver(true);
        }}
        onDragLeave={() => setDragOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragOver(false);
          const f = e.dataTransfer.files?.[0];
          if (f) void doUpload(f);
        }}
        className={`relative overflow-hidden rounded-xl border-2 border-dashed p-7 text-center transition ${
          dragOver ? "border-accent bg-accent/5" : "border-edge-2 bg-surface-1/40 hover:border-accent/50"
        }`}
      >
        <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-accent/60 to-transparent" />
        <div className="text-3xl text-accent/80">{uploading ? "⏳" : "⌬"}</div>
        <div className="mt-2 text-sm font-semibold text-ink-0">
          {uploading ? "Hashing & registering sample…" : selectedName || "Drop a suspect file here"}
        </div>
        <p className="mx-auto mt-1 max-w-md text-xs text-ink-2">
          PE · ELF · documents · scripts · archives — up to 100 MB. SHA-256 dedupe returns the
          existing sample when a file was already analyzed.
        </p>
        <div className="mt-4 flex flex-wrap items-center justify-center gap-3">
          <button
            onClick={() => fileRef.current?.click()}
            disabled={uploading}
            className="rounded-lg bg-gradient-to-r from-accent to-accent-hover px-5 py-2 text-sm font-semibold text-surface-0 transition hover:brightness-110 disabled:opacity-50"
          >
            Choose file
          </button>
          <input
            ref={fileRef}
            type="file"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) {
                setSelectedName(f.name);
                void doUpload(f);
              }
            }}
          />
          <span className="text-[11px] text-ink-3">
            Auto-navigates to the sample page when the pipeline starts.
          </span>
        </div>
      </div>

      {/* queue */}
      <Card
        title="Analysis queue"
        right={
          <span className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-ink-3">
            <span className={`h-1.5 w-1.5 rounded-full ${anyRunning ? "animate-pulse bg-sky-400" : "bg-slate-600"}`} />
            auto-refresh 5s
          </span>
        }
        pad={false}
      >
        <TableToolbar>
          <SearchInput
            value={query}
            onChange={setQuery}
            placeholder="Search id, filename or SHA-256…"
            label="Search samples"
            className="w-full sm:w-72"
          />
          <FilterChips
            label="Filter by analysis status"
            options={STATUS_FILTERS}
            value={statusFilter}
            onChange={setStatusFilter}
            counts={statusCounts}
          />
          <ResultCount shown={visible.length} total={samples.length} />
        </TableToolbar>

        {samples.length === 0 ? (
          <div className="p-5">
            <EmptyState glyph="⌬" title="Nothing submitted yet" hint="Upload a sample above to start the 14-stage analysis pipeline." />
          </div>
        ) : visible.length === 0 ? (
          <div className="p-5">
            <EmptyState
              glyph="⌕"
              title="No samples match those filters"
              hint="Try a different status, or search by id, filename or full SHA-256."
              action={
                <button
                  onClick={() => {
                    setQuery("");
                    setStatusFilter("ALL");
                  }}
                  className={btnGhost}
                >
                  Clear filters
                </button>
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] text-sm">
              <thead>
                <tr className="text-left">
                  <SortableTh label="Sample" sortKey="sample_id" sort={sort} onSort={toggleSort} className="pl-5" />
                  <SortableTh label="Filename" sortKey="filename" sort={sort} onSort={toggleSort} />
                  <SortableTh label="Size" sortKey="size" sort={sort} onSort={toggleSort} />
                  <th className={thCls}>SHA256</th>
                  <SortableTh label="Status" sortKey="status" sort={sort} onSort={toggleSort} />
                  <SortableTh label="Verdict" sortKey="verdict" sort={sort} onSort={toggleSort} />
                  <SortableTh label="Risk" sortKey="risk" sort={sort} onSort={toggleSort} align="right" className="pr-5" />
                </tr>
              </thead>
              <tbody>
                {visible.map((s) => (
                  <tr key={s.sample_id} className="transition-colors hover:bg-surface-3/30">
                    <td className={`${tdCls} pl-5`}>
                      <Link
                        to={`/samples/${s.sample_id}`}
                        className="hash-mono text-[13px] font-semibold text-accent hover:underline"
                      >
                        {s.sample_id}
                      </Link>
                    </td>
                    <td className={`${tdCls} max-w-[220px] truncate font-medium text-ink-0`} title={s.filename}>
                      {s.filename}
                    </td>
                    <td className={`${tdCls} hash-mono text-xs text-ink-3`}>{bytes(s.size)}</td>
                    <td className={tdCls}>
                      <code className="hash-mono text-xs text-ink-3">{s.sha256.slice(0, 18)}…</code>
                    </td>
                    <td className={tdCls}>
                      <StatusBadge value={s.status} />
                    </td>
                    <td className={tdCls}>
                      <VerdictBadge value={s.verdict} />
                    </td>
                    <td className={`${tdCls} pr-5`}>
                      {s.risk_score === null ? (
                        <span className="block text-right text-xs text-ink-3">—</span>
                      ) : (
                        <div className="ml-auto w-32">
                          <RiskMeter score={s.risk_score} level={s.risk_level ?? "Informational"} showTicks={false} />
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}