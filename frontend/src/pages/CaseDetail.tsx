import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api";
import {
  btnGhost,
  btnPrimary,
  Card,
  CopyHash,
  ErrorText,
  EmptyState,
  KV,
  PageHeader,
  pageCls,
  PanelSkeleton,
  SeverityBadge,
  StatusBadge,
  tdCls,
  thCls,
} from "../components";
import type { CaseDetail as Detail } from "../types";

function fmtSize(bytes: number) {
  if (bytes >= 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function fmtTs(ts?: string | null) {
  return (ts ?? "").slice(0, 19).replace("T", " ");
}

export default function CaseDetail() {
  const { number } = useParams<{ number: string }>();
  const [detail, setDetail] = useState<Detail | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [verifyResult, setVerifyResult] = useState<{
    verified: boolean;
    evidence_number: string;
    stored_sha256: string;
    computed_sha256: string | null;
  } | null>(null);
  const [note, setNote] = useState("");
  const [sampleRef, setSampleRef] = useState("");
  const evFileRef = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    if (!number) return;
    try {
      setDetail(await api.get<Detail>(`/cases/${number}`));
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load case");
    }
  }, [number]);

  useEffect(() => {
    load();
    const id = setInterval(load, 5000);
    return () => clearInterval(id);
  }, [load]);

  async function verify(evidenceNumber: string) {
    try {
      const res = await api.post<{
        verified: boolean;
        evidence_number: string;
        stored_sha256: string;
        computed_sha256: string | null;
      }>(`/evidence/${evidenceNumber}/verify`);
      setVerifyResult(res);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Verify failed");
    }
  }

  async function uploadEvidence() {
    const file = evFileRef.current?.files?.[0];
    if (!file || !number) return;
    try {
      await api.upload(`/cases/${number}/evidence`, file);
      if (evFileRef.current) evFileRef.current.value = "";
      setNotice("Evidence imported — integrity VERIFIED");
      setTimeout(() => setNotice(""), 4000);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed");
    }
  }

  async function addNote(e: React.FormEvent) {
    e.preventDefault();
    if (!note || !number) return;
    try {
      await api.post(`/timeline?case_number=${number}`, {
        event_type: "analyst_note",
        description: note,
        severity: "INFO",
      });
      setNote("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add note");
    }
  }

  async function attachSample() {
    if (!sampleRef || !number) return;
    try {
      await api.post(`/cases/${number}/samples`, { sample_id: sampleRef });
      setSampleRef("");
      setNotice("Sample attached");
      setTimeout(() => setNotice(""), 3000);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Attach failed");
    }
  }

  if (!detail)
    return error ? (
      <div className={pageCls}>
        <ErrorText message={error} />
      </div>
    ) : (
      <div className={pageCls}>
        <PanelSkeleton tiles={4} label="Loading investigation…" />
      </div>
    );

  const verifiedCount = detail.evidence.filter((e) => e.integrity_status === "VERIFIED").length;
  const statusTone =
    detail.status === "CLOSED"
      ? "border-slate-600 text-slate-300"
      : detail.status === "OPEN"
        ? "border-blue/40 text-blue"
        : "border-amber/40 text-amber";

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="DFIR / Investigation"
        title={detail.title}
        desc={detail.description || "Case workspace — evidence integrity, samples and the unified timeline."}
        actions={
          <>
            <span className={`rounded-lg border px-3 py-1.5 text-xs font-semibold ${statusTone}`}>{detail.status}</span>
            <SeverityBadge value={detail.severity} />
          </>
        }
      />

      {/* meta strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-xl border border-edge-1 bg-surface-1/60 p-3.5">
          <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">Case number</div>
          <div className="hash-mono mt-1 text-sm font-semibold text-accent">{detail.case_number}</div>
        </div>
        <div className="rounded-xl border border-edge-1 bg-surface-1/60 p-3.5">
          <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">Assigned</div>
          <div className="mt-1 text-sm font-medium text-ink-0">{detail.assigned_to || "Unassigned"}</div>
        </div>
        <div className="rounded-xl border border-edge-1 bg-surface-1/60 p-3.5">
          <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">Evidence</div>
          <div className="mt-1 text-sm font-medium text-ink-0">
            {detail.evidence.length}{" "}
            <span className="text-xs text-ink-3">
              · {verifiedCount}/{detail.evidence.length} verified
            </span>
          </div>
        </div>
        <div className="rounded-xl border border-edge-1 bg-surface-1/60 p-3.5">
          <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">Workload</div>
          <div className="mt-1 text-sm font-medium text-ink-0">
            {detail.samples.length} samples · {detail.timeline.length} events
          </div>
        </div>
      </div>

      {notice && (
        <div className="rounded-lg border border-emerald-500/30 bg-green-muted px-3.5 py-2.5 text-xs text-green">
          ✓ {notice}
        </div>
      )}
      {error && <ErrorText message={error} />}
      {verifyResult && (
        <div
          className={`flex items-start gap-2 rounded-lg border px-3.5 py-2.5 text-xs ${
            verifyResult.verified ? "border-green/40 text-green" : "border-red/40 text-red"
          }`}
        >
          <span aria-hidden>{verifyResult.verified ? "✓" : "✗"}</span>
          <span>
            <b className="hash-mono">{verifyResult.evidence_number}</b>: integrity{" "}
            {verifyResult.verified ? "VERIFIED" : "MISMATCH"} — stored{" "}
            <code className="hash-mono">{String(verifyResult.stored_sha256).slice(0, 12)}…</code> vs computed{" "}
            <code className="hash-mono">
              {verifyResult.computed_sha256 ? String(verifyResult.computed_sha256).slice(0, 12) + "…" : "n/a"}
            </code>
          </span>
        </div>
      )}

      <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-3">
        {/* evidence — chain of custody */}
        <Card
          title={`Evidence — Chain of Custody (${detail.evidence.length})`}
          className="xl:col-span-2"
          pad={false}
          right={
            <>
              <input ref={evFileRef} type="file" className="hidden" onChange={uploadEvidence} />
              <button onClick={() => evFileRef.current?.click()} className={btnGhost}>
                <span className="text-[13px]">⬆</span> Import evidence
              </button>
            </>
          }
        >
          {detail.evidence.length === 0 ? (
            <div className="p-5">
              <EmptyState
                glyph="⛁"
                title="No evidence on record"
                hint="Import a disk image, memory dump, PCAP or artifact — it is hashed on ingestion and every future action is audited against that hash."
                action={
                  <button onClick={() => evFileRef.current?.click()} className={btnPrimary}>
                    ⬆ Import first evidence
                  </button>
                }
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left">
                    <th className={`${thCls} pl-5`}>Evidence</th>
                    <th className={thCls}>File</th>
                    <th className={thCls}>SHA256</th>
                    <th className={thCls}>Size</th>
                    <th className={thCls}>Acquired by</th>
                    <th className={thCls}>Integrity</th>
                    <th className={`${thCls} pr-5 text-right`}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {detail.evidence.map((ev) => (
                    <tr key={ev.evidence_number} className="transition-colors hover:bg-surface-3/30">
                      <td className={`${tdCls} pl-5`}>
                        <span className="hash-mono text-[13px] font-semibold text-accent">{ev.evidence_number}</span>
                        <div className="mt-0.5 text-[10px] text-ink-3 hash-mono">{fmtTs(ev.acquired_at)}</div>
                      </td>
                      <td className={`${tdCls} max-w-[220px]`}>
                        <div className="truncate font-medium text-ink-0" title={ev.filename}>
                          {ev.filename}
                        </div>
                      </td>
                      <td className={tdCls}>
                        <code className="hash-mono text-xs text-ink-2">{ev.sha256.slice(0, 16)}…</code>
                      </td>
                      <td className={`${tdCls} hash-mono text-xs text-ink-2`}>{fmtSize(ev.size)}</td>
                      <td className={`${tdCls} text-xs text-ink-2`}>{ev.acquired_by}</td>
                      <td className={tdCls}>
                        <span
                          className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[10px] font-bold tracking-wider ${
                            ev.integrity_status === "VERIFIED"
                              ? "border-emerald-500/30 bg-green-muted text-green"
                              : "border-red-500/30 bg-red-muted text-red"
                          }`}
                        >
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${
                              ev.integrity_status === "VERIFIED" ? "bg-green" : "bg-red-400"
                            }`}
                          />
                          {ev.integrity_status}
                        </span>
                      </td>
                      <td className={`${tdCls} pr-5 text-right`}>
                        <button
                          onClick={() => verify(ev.evidence_number)}
                          className="rounded-md border border-edge-2 px-2.5 py-1 text-[11px] font-semibold text-ink-1 transition hover:border-accent/60 hover:text-ink-0"
                        >
                          Verify hash
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        {/* right rail: samples + case facts */}
        <div className="space-y-5">
          <Card title={`Attached samples (${detail.samples.length})`}>
            {detail.samples.length === 0 ? (
              <EmptyState
                glyph="▣"
                title="No samples attached"
                hint="Link a sample by its SMP identifier to pull its analysis into the case."
              />
            ) : (
              <div className="space-y-2.5">
                {detail.samples.map((s) => (
                  <div
                    key={s.sample_id}
                    className="group rounded-lg border border-edge-1 bg-surface-1/50 p-3 transition hover:border-accent/40"
                  >
                    <Link to={`/samples/${s.sample_id}`} className="hash-mono text-[13px] font-semibold text-accent hover:underline">
                      {s.sample_id}
                    </Link>
                    <div className="mt-1 flex items-center justify-between gap-2">
                      <span className="truncate text-xs text-ink-2">{s.filename}</span>
                      <span
                        className={`shrink-0 rounded px-1.5 py-0.5 text-[9.5px] font-bold uppercase tracking-wider ${
                          s.verdict === "MALICIOUS"
                            ? "bg-red-muted text-red"
                            : s.verdict === "SUSPICIOUS"
                              ? "bg-amber-muted text-amber"
                              : "bg-green-muted text-green"
                        }`}
                      >
                        {s.verdict}
                      </span>
                    </div>
                    {s.risk_score !== null && (
                      <div className="mt-1.5 text-[11px] text-ink-3">
                        Risk{" "}
                        <span className="hash-mono text-ink-1">
                          {s.risk_score.toFixed(1)}
                          <span className="text-ink-3">/100</span>
                        </span>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
            <div className="mt-4 border-t border-edge-1 pt-3.5">
              <div className="flex items-center gap-2">
                <input
                  value={sampleRef}
                  onChange={(e) => setSampleRef(e.target.value)}
                  placeholder="SMP-2026-…"
                  className="w-full rounded-lg border border-edge-2 bg-surface-1/70 px-3 py-1.5 text-xs hash-mono text-ink-0 placeholder:text-ink-3 focus:border-accent focus:outline-none"
                />
                <button onClick={attachSample} className={btnGhost}>
                  Attach
                </button>
              </div>
            </div>
          </Card>

          <Card title="Case facts">
            <KV k="Case number" v={<span className="hash-mono text-accent">{detail.case_number}</span>} mono />
            <KV k="Status" v={<StatusBadge value={detail.status} />} />
            <KV k="Severity" v={<SeverityBadge value={detail.severity} />} />
            <KV k="Assigned to" v={detail.assigned_to || "Unassigned"} />
            <KV k="Created" v={<span className="hash-mono text-xs text-ink-2">{fmtTs(detail.created_at)}</span>} />
            <KV k="Last update" v={<span className="hash-mono text-xs text-ink-2">{fmtTs(detail.updated_at)}</span>} />
            <div className="mt-2 border-t border-edge-1 pt-2.5">
              <CopyHash label="Case ref" value={detail.case_number} />
            </div>
          </Card>
        </div>
      </div>

      {/* unified timeline */}
      <Card title={`Unified Timeline (${detail.timeline.length})`} flush>
        <div className="border-b border-edge-1 p-5 pb-4">
          <form onSubmit={addNote} className="flex gap-2.5">
            <input
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Add an analyst note to the timeline…"
              className="flex-1 rounded-lg border border-edge-2 bg-surface-1/70 px-3.5 py-2 text-sm text-ink-0 placeholder:text-ink-3 focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20"
            />
            <button type="submit" className={btnPrimary}>
              Add note
            </button>
          </form>
        </div>
        <div className="max-h-[26rem] overflow-y-auto p-5">
          {detail.timeline.length === 0 ? (
            <EmptyState glyph="◷" title="Timeline is empty" hint="Analysis and evidence actions will appear here as events stream in." />
          ) : (
            <ol className="relative ml-1.5 space-y-4 border-l border-edge-1 pl-5">
              {detail.timeline.map((t, i) => {
                const sev =
                  t.severity === "CRITICAL" || t.severity === "HIGH"
                    ? "border-red-500/50"
                    : t.severity === "MEDIUM"
                      ? "border-amber-500/50"
                      : "border-blue/40";
                return (
                  <li key={t.id} className="relative">
                    <span
                      className={`absolute -left-[26px] top-1 h-2.5 w-2.5 rounded-full border-2 border-soc-950 bg-surface-3 ${sev} ${
                        i === 0 ? "ring-2 ring-accent/30" : ""
                      }`}
                    />
                    <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                      <span className="hash-mono text-[11px] text-ink-3">{fmtTs(t.timestamp)}</span>
                      <span className="rounded bg-surface-3/80 px-1.5 py-0.5 text-[9.5px] font-bold uppercase tracking-wider text-ink-3">
                        {t.event_type} · {t.source}
                      </span>
                    </div>
                    <div className="mt-0.5 text-sm text-ink-0">{t.description}</div>
                  </li>
                );
              })}
            </ol>
          )}
        </div>
      </Card>
    </div>
  );
}
