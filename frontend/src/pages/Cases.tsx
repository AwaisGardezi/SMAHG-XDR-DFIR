import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import {
  btnGhost,
  btnPrimary,
  Card,
  EmptyState,
  ErrorText,
  FilterChips,
  inputCls,
  labelCls,
  PageHeader,
  pageCls,
  ResultCount,
  SearchInput,
  selectCls,
  SeverityBadge,
  SortableTh,
  sortRows,
  StatusBadge,
  TableToolbar,
  tdCls,
  textareaCls,
  useSort,
} from "../components";
import { useToast } from "../components/Toast";
import type { Case } from "../types";

const SEVERITY_FILTERS = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;

/* Severity must sort by meaning, not alphabetically — LOW < MEDIUM < HIGH < CRITICAL. */
const SEVERITY_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

export default function Cases() {
  const [cases, setCases] = useState<Case[]>([]);
  const [error, setError] = useState("");
  const [title, setTitle] = useState("");
  const [severity, setSeverity] = useState("MEDIUM");
  const [description, setDescription] = useState("");
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const { sort, toggle: toggleSort } = useSort();
  const toast = useToast();

  async function load() {
    try {
      setCases(await api.get<Case[]>("/cases?limit=200"));
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load cases");
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const created = await api.post<Case>("/cases", { title, severity, description });
      toast.success(
        "Case created",
        `${created.case_number} — attach evidence and samples from the case page.`,
      );
      setTitle("");
      setDescription("");
      await load();
    } catch (err) {
      const message = err instanceof Error ? err.message : "Failed to create case";
      setError(message);
      toast.error("Could not create case", message);
    } finally {
      setBusy(false);
    }
  }

  const severityCounts = useMemo(() => {
    const c: Record<string, number> = { ALL: cases.length };
    for (const k of cases) c[k.severity] = (c[k.severity] ?? 0) + 1;
    return c;
  }, [cases]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    const filtered = cases.filter((c) => {
      if (severityFilter !== "ALL" && c.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        c.case_number.toLowerCase().includes(q) ||
        c.title.toLowerCase().includes(q) ||
        (c.assigned_to ?? "").toLowerCase().includes(q)
      );
    });
    return sortRows(filtered, sort, {
      case_number: (c) => c.case_number,
      title: (c) => c.title,
      severity: (c) => SEVERITY_RANK[c.severity] ?? 0,
      status: (c) => c.status,
      assigned_to: (c) => c.assigned_to ?? "",
      updated_at: (c) => c.updated_at ?? "",
    });
  }, [cases, query, severityFilter, sort]);

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="DFIR"
        title="Cases"
        desc="Investigations, evidence with chain of custody, and attached samples."
      />
      {error && <ErrorText message={error} />}

      <div className="grid grid-cols-1 items-start gap-5 lg:grid-cols-3">
        {/* composer */}
        <Card title="New case" className="lg:col-span-1">
          <form onSubmit={create} className="space-y-3.5">
            <label className={labelCls}>
              Title
              <input
                className={`${inputCls} mt-1.5`}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g. Suspected stealer — phishing delivery"
                required
              />
            </label>
            <label className={labelCls}>
              Severity
              <select
                className={`${selectCls} mt-1.5`}
                value={severity}
                onChange={(e) => setSeverity(e.target.value)}
              >
                <option value="LOW">LOW</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="HIGH">HIGH</option>
                <option value="CRITICAL">CRITICAL</option>
              </select>
            </label>
            <label className={labelCls}>
              Description
              <textarea
                className={`${textareaCls} mt-1.5 h-24 resize-none`}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Scope, hypothesis, affected endpoints…"
              />
            </label>
            <button type="submit" disabled={busy} className={`${btnPrimary} w-full justify-center`}>
              {busy ? "Creating…" : "Create case"}
            </button>
          </form>
        </Card>

        {/* list */}
        <Card
          title={`All cases (${visible.length})`}
          className="lg:col-span-2"
          right={
            <span className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-ink-3">
              <span className="h-1.5 w-1.5 rounded-full bg-sky-400" />
              {cases.filter((c) => c.status === "OPEN").length} open
            </span>
          }
          pad={false}
        >
          <TableToolbar>
            <SearchInput
              value={query}
              onChange={setQuery}
              placeholder="Search case no., title or assignee…"
              label="Search cases"
              className="w-full sm:w-64"
            />
            <FilterChips
              label="Filter by severity"
              options={SEVERITY_FILTERS}
              value={severityFilter}
              onChange={setSeverityFilter}
              counts={severityCounts}
            />
            <ResultCount shown={visible.length} total={cases.length} />
          </TableToolbar>

          {cases.length === 0 ? (
            <div className="p-5">
              <EmptyState
                glyph="▤"
                title="No cases yet"
                hint="Create the first investigation to attach evidence, samples and a timeline."
              />
            </div>
          ) : visible.length === 0 ? (
            <div className="p-5">
              <EmptyState
                glyph="⌕"
                title="No cases match those filters"
                hint="Try another severity, or search by case number, title or assignee."
                action={
                  <button
                    onClick={() => {
                      setQuery("");
                      setSeverityFilter("ALL");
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
              <table className="w-full min-w-[760px] text-sm">
                <thead>
                  <tr className="text-left">
                    <SortableTh label="Case" sortKey="case_number" sort={sort} onSort={toggleSort} className="pl-5" />
                    <SortableTh label="Title" sortKey="title" sort={sort} onSort={toggleSort} />
                    <SortableTh label="Severity" sortKey="severity" sort={sort} onSort={toggleSort} />
                    <SortableTh label="Status" sortKey="status" sort={sort} onSort={toggleSort} />
                    <SortableTh label="Assigned" sortKey="assigned_to" sort={sort} onSort={toggleSort} />
                    <SortableTh
                      label="Updated"
                      sortKey="updated_at"
                      sort={sort}
                      onSort={toggleSort}
                      align="right"
                      className="pr-5"
                    />
                  </tr>
                </thead>
                <tbody>
                  {visible.map((c) => (
                    <tr key={c.case_number} className="transition-colors hover:bg-surface-3/30">
                      <td className={`${tdCls} pl-5`}>
                        <Link
                          to={`/cases/${c.case_number}`}
                          className="hash-mono text-[13px] font-semibold text-accent hover:underline"
                        >
                          {c.case_number}
                        </Link>
                      </td>
                      <td className={`${tdCls} max-w-[300px] truncate font-medium text-ink-0`} title={c.title}>
                        <Link to={`/cases/${c.case_number}`} className="hover:text-accent">
                          {c.title}
                        </Link>
                      </td>
                      <td className={tdCls}>
                        <SeverityBadge value={c.severity} />
                      </td>
                      <td className={tdCls}>
                        <StatusBadge value={c.status} />
                      </td>
                      <td className={`${tdCls} text-ink-2`}>{c.assigned_to || "—"}</td>
                      <td className={`${tdCls} pr-5 text-right hash-mono text-xs text-ink-3`}>
                        {(c.updated_at ?? "").slice(0, 10)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}