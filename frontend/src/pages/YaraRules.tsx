import { useEffect, useState } from "react";
import { api } from "../api";
import {
  btnPrimary,
  Card,
  EmptyState,
  ErrorText,
  inputCls,
  labelCls,
  PageHeader,
  pageCls,
  PanelSkeleton,
  selectCls,
  SeverityBadge,
  tdCls,
  textareaCls,
  thCls,
} from "../components";
import type { YARARule } from "../types";

function engineCopy(rules: YARARule[]): string | null {
  if (rules.length === 0) return null;
  const c = rules[0].compile_status;
  if (c === "unchecked" || c === "unavailable")
    return "Engine unavailable on this host — rules stay managed and scanning degrades gracefully.";
  if (c === "compiled") return "Engine ready — rule set compiled.";
  return `Engine: ${c}.`;
}

export default function YaraRules() {
  const [rules, setRules] = useState<YARARule[]>([]);
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [family, setFamily] = useState("");
  const [severity, setSeverity] = useState("MEDIUM");
  const [content, setContent] = useState("");
  const [busy, setBusy] = useState(false);

  async function load() {
    try {
      setRules(await api.get<YARARule[]>("/yara/rules"));
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load rules");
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
      await api.post("/yara/rules", { name, family, severity, tags: [], content, description: "" });
      setName("");
      setFamily("");
      setContent("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create rule");
    } finally {
      setBusy(false);
    }
  }

  async function toggle(rule: YARARule) {
    try {
      await api.patch(`/yara/rules/${rule.id}`, { enabled: !rule.enabled });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to toggle rule");
    }
  }

  if (rules.length === 0 && !error)
    return (
      <div className={pageCls}>
        <PanelSkeleton tiles={4} label="Loading rule set…" />
      </div>
    );

  const enabledCount = rules.filter((r) => r.enabled).length;
  const engineNote = engineCopy(rules);

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="Detection-as-code"
        title="YARA Rule Manager"
        desc="Signature intelligence for the analysis pipeline. Rules live in rules/yara/ and this manager — every scan checks the enabled set."
        actions={
          <span className="flex items-center gap-2 rounded-lg border border-edge-2 bg-surface-1/60 px-3 py-1.5 text-xs text-ink-2">
            <span className={`h-1.5 w-1.5 rounded-full ${enabledCount > 0 ? "bg-green" : "bg-slate-500"}`} />
            {enabledCount}/{rules.length} rules enabled
          </span>
        }
      />

      {engineNote && (
        <div className="flex items-start gap-2.5 rounded-lg border border-edge-2/80 bg-surface-1/50 px-3.5 py-2.5 text-xs text-ink-2">
          <span aria-hidden className="mt-0.5 text-ink-3">
            ◆
          </span>
          {engineNote}
        </div>
      )}

      {error && <ErrorText message={error} />}

      <div className="grid grid-cols-1 items-start gap-5 lg:grid-cols-3">
        {/* composer */}
        <Card title="New rule" className="lg:col-span-1">
          <form onSubmit={create} className="space-y-3.5">
            <label className={labelCls}>
              Rule name
              <input
                className={`${inputCls} mt-1.5 hash-mono`}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. AgentTesla_Keylog_API"
                required
              />
            </label>
            <div className="grid grid-cols-2 gap-3">
              <label className={labelCls}>
                Family
                <input
                  className={`${inputCls} mt-1.5`}
                  value={family}
                  onChange={(e) => setFamily(e.target.value)}
                  placeholder="AgentTesla"
                />
              </label>
              <label className={labelCls}>
                Severity
                <select className={`${selectCls} mt-1.5`} value={severity} onChange={(e) => setSeverity(e.target.value)}>
                  <option>LOW</option>
                  <option>MEDIUM</option>
                  <option>HIGH</option>
                  <option>CRITICAL</option>
                </select>
              </label>
            </div>
            <label className={labelCls}>
              Rule body
              <textarea
                className={`${textareaCls} mt-1.5 h-44 resize-none font-mono text-xs leading-relaxed`}
                value={content}
                onChange={(e) => setContent(e.target.value)}
                placeholder={`rule Example {\n  meta:\n    severity = "HIGH"\n  strings:\n    $a = "payload" ascii\n  condition:\n    $a\n}`}
                spellCheck={false}
                required
              />
            </label>
            <button type="submit" disabled={busy} className={`${btnPrimary} w-full justify-center`}>
              {busy ? "Compiling & storing…" : "Add rule"}
            </button>
          </form>
        </Card>

        {/* rule list */}
        <Card title={`Rule set (${rules.length})`} className="lg:col-span-2" pad={false}>
          {rules.length === 0 ? (
            <div className="p-5">
              <EmptyState glyph="⚑" title="No rules yet" hint="Author the first signature above — it is compiled on scan and mapped to severity + family." />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left">
                    <th className={`${thCls} pl-5`}>Rule</th>
                    <th className={thCls}>Family</th>
                    <th className={thCls}>Severity</th>
                    <th className={thCls}>Tags</th>
                    <th className={thCls}>Compile</th>
                    <th className={`${thCls} pr-5 text-right`}>State</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((r) => {
                    const compiled = r.compile_status === "compiled";
                    const unchecked = r.compile_status !== "compiled" && r.compile_status !== "failed";
                    return (
                      <tr key={r.id} className="transition-colors hover:bg-surface-3/30">
                        <td className={`${tdCls} pl-5`}>
                          <div className="hash-mono text-[13px] font-semibold text-ink-0">{r.name}</div>
                          <div className="mt-0.5 text-[10px] text-ink-3">
                            {r.author || "team"} · v{r.version || "1"}
                          </div>
                        </td>
                        <td className={`${tdCls} text-ink-2`}>
                          {r.family || "—"}
                          {(r.label_source === "derived" || r.label_source === "mixed") && (
                            <span
                              className="ml-1.5 rounded bg-surface-3 px-1 py-px text-[9px] font-semibold uppercase tracking-wide text-ink-3"
                              title="This rule does not declare a family or severity, so both were inferred from its identifier, file path, description and metadata. Community signatures rarely declare them."
                            >
                              auto
                            </span>
                          )}
                        </td>
                        <td className={tdCls}>
                          <SeverityBadge value={r.severity} />
                        </td>
                        <td className={`${tdCls} text-xs text-ink-2`}>
                          {r.tags.length ? r.tags.slice(0, 4).join(" · ") : "—"}
                        </td>
                        <td className={tdCls}>
                          <span
                            className={`inline-flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider ${
                              compiled
                                ? "text-green"
                                : unchecked
                                  ? "text-slate-500"
                                  : "text-red"
                            }`}
                          >
                            <span
                              className={`h-1.5 w-1.5 rounded-full ${
                                compiled ? "bg-green" : unchecked ? "bg-slate-500" : "bg-red-400"
                              }`}
                            />
                            {r.compile_status}
                          </span>
                        </td>
                        <td className={`${tdCls} pr-5 text-right`}>
                          <button
                            onClick={() => toggle(r)}
                            className={`rounded-md border px-2.5 py-1 text-[10.5px] font-bold tracking-wider transition ${
                              r.enabled
                                ? "border-green/40 bg-green-muted text-green hover:bg-emerald-500/20"
                                : "border-edge-2 text-ink-3 hover:border-soc-500 hover:text-ink-1"
                            }`}
                          >
                            {r.enabled ? "ENABLED" : "DISABLED"}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
