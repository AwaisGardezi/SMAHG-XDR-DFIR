import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, getOrgId } from "../api";
import {
  btnGhost,
  btnPrimary,
  Card,
  EmptyState,
  ErrorText,
  PageHeader,
  pageCls,
  StatCard,
} from "../components";
import { useToast } from "../components/Toast";

interface OrgInfo {
  id: number;
  name: string;
  plan: string;
  quota_samples_per_day: number;
  quota_sandbox_runs_per_day: number;
  quota_storage_mb: number;
  usage_samples_today: number;
  usage_sandbox_today: number;
  members: number;
  role: string;
}

interface Invoice {
  id: number;
  amount: number;
  currency: string;
  status: string;
  created_at: string | null;
}

const PLAN_COPY: Record<string, string> = {
  free: "Evaluation tier — 10 samples and 5 detonations per month.",
  pro: "Single-analyst tier — 100 samples, 50 detonations, intelligence lookups on.",
  business: "SOC tier — 1 000 samples, 500 detonations, Windows sandbox, priority queue.",
  enterprise: "Unlimited samples, dedicated sandbox capacity, SSO and a contractual SLA.",
};

function Meter({ label, used, limit, tone }: { label: string; used: number; limit: number; tone: string }) {
  // The quota table uses -1 for "unlimited" (enterprise plans), so a negative
  // limit must render as ∞ rather than as a negative denominator.
  const unlimited = limit < 0;
  const pct = !unlimited && limit > 0 ? Math.min(100, (used / limit) * 100) : 0;
  return (
    <div>
      <div className="flex items-baseline justify-between">
        <span className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">{label}</span>
        <span className="font-mono text-xs text-ink-2">
          <span className="text-base font-bold text-ink-0 tabular-nums">{used}</span> / {unlimited ? "∞" : limit}
        </span>
      </div>
      <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-surface-3">
        <div className={`h-full rounded-full ${tone}`} style={{ width: `${unlimited ? 6 : pct}%` }} />
      </div>
      <div className="mt-1.5 text-[10px] text-ink-3">
        {unlimited ? "Unlimited on this plan" : `${Math.max(0, limit - used)} remaining this month`}
      </div>
    </div>
  );
}

export default function Billing() {
  const [org, setOrg] = useState<OrgInfo | null>(null);
  const [configured, setConfigured] = useState(true);
  const [invoices, setInvoices] = useState<Invoice[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const toast = useToast();

  useEffect(() => {
    void load();
  }, []);

  async function load() {
    setLoading(true);
    try {
      const [current, invoiceData] = await Promise.all([
        api.get<OrgInfo & { configured?: boolean }>("/saas/org/current"),
        api.get<{ invoices: Invoice[] }>("/saas/billing/invoices"),
      ]);
      setConfigured(current.configured !== false);
      setOrg(current.configured === false ? null : current);
      setInvoices(invoiceData.invoices ?? []);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load billing data");
    } finally {
      setLoading(false);
    }
  }

  async function upgrade(tier: string) {
    setBusy(true);
    try {
      const res = await api.post<{ status: string; checkout_url: string; message: string }>(
        "/saas/billing/checkout",
        { tier },
      );
      if (res.status === "applied_offline" || res.status === "not_configured") {
        // Honest: the plan moved, but no money did. Say which.
        toast.info(res.message);
        await load();
      } else if (res.checkout_url) {
        window.location.href = res.checkout_url;
        return;
      } else {
        toast.success(res.message || "Plan updated");
        await load();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Checkout failed");
    } finally {
      setBusy(false);
    }
  }

  if (loading) {
    return (
      <div className={pageCls}>
        <PageHeader kicker="Workspace" title="Billing & subscription" />
        <div className="grid gap-4 sm:grid-cols-3">
          {[0, 1, 2].map((i) => (
            <div key={i} className="h-24 animate-pulse rounded-xl border border-edge-1 bg-surface-1/60" />
          ))}
        </div>
      </div>
    );
  }

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="Workspace"
        title="Billing & subscription"
        desc="Plan entitlements, quota consumption for the active workspace, and the invoice ledger."
        actions={
          <>
            <Link to="/organizations" className={btnGhost}>
              Manage workspace
            </Link>
            <button className={btnPrimary} onClick={() => void load()}>
              Refresh
            </button>
          </>
        }
      />

      {error && <ErrorText message={error} />}

      {!configured && (
        <Card title="No workspace yet">
          <EmptyState
            title="This deployment has no organization"
            hint="Create a workspace to start metering samples and detonations against a plan."
            action={
              <Link to="/onboarding" className={btnPrimary}>
                Create workspace
              </Link>
            }
          />
        </Card>
      )}

      {org && (
        <>
          <div className="grid gap-4 sm:grid-cols-3">
            <StatCard label="Active plan" value={(org.plan || "free").toUpperCase()} tone="text-accent" />
            <StatCard label="Samples today" value={org.usage_samples_today} />
            <StatCard label="Detonations today" value={org.usage_sandbox_today} />
          </div>

          <Card
            title="Current plan"
            right={
              <span className="font-mono text-[11px] uppercase tracking-wider text-ink-3">
                {org.name} · {org.role}
              </span>
            }
          >
            <p className="mb-5 max-w-3xl text-sm text-ink-2">
              {PLAN_COPY[org.plan] ?? "Custom agreement — see your account manager for entitlement detail."}
            </p>
            <div className="grid gap-6 sm:grid-cols-2">
              <Meter
                label="Samples / month"
                used={org.usage_samples_today}
                limit={org.quota_samples_per_day}
                tone="bg-gradient-to-r from-accent to-accent-hover"
              />
              <Meter
                label="Detonations / month"
                used={org.usage_sandbox_today}
                limit={org.quota_sandbox_runs_per_day}
                tone="bg-gradient-to-r from-violet-500 to-fuchsia-500"
              />
            </div>
            <div className="mt-6 flex flex-wrap items-center gap-2.5 border-t border-edge-1 pt-5">
              <button className={btnPrimary} disabled={busy || org.plan === "enterprise"} onClick={() => void upgrade("pro")}>
                {busy ? "Working…" : "Upgrade to Pro"}
              </button>
              <button className={btnGhost} disabled={busy || org.plan === "enterprise"} onClick={() => void upgrade("business")}>
                Upgrade to Business
              </button>
              <span className="text-[11px] text-ink-3">
                Plans are assigned immediately in this deployment; a payment provider is optional.
              </span>
            </div>
          </Card>
        </>
      )}

      <Card title="Invoice ledger" flush>
        {invoices.length === 0 ? (
          <div className="p-5">
            <EmptyState
              title="No invoices issued"
              hint="Invoices appear here once a paid plan is active and the payment provider issues its first cycle."
            />
          </div>
        ) : (
          <table className="w-full border-separate border-spacing-0 text-sm">
            <thead>
              <tr>
                {["Date", "Amount", "Status"].map((h) => (
                  <th
                    key={h}
                    className="border-b border-edge-1 px-4 py-2.5 text-left text-[10px] font-bold uppercase tracking-[0.16em] text-ink-3"
                  >
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {invoices.map((inv) => (
                <tr key={inv.id} className="transition-colors hover:bg-surface-3/40">
                  <td className="border-t border-edge-1 px-4 py-3 font-mono text-xs text-ink-1">
                    {inv.created_at ? new Date(inv.created_at).toLocaleDateString() : "—"}
                  </td>
                  <td className="border-t border-edge-1 px-4 py-3 font-mono text-xs text-ink-0">
                    ${(inv.amount / 100).toFixed(2)} {inv.currency.toUpperCase()}
                  </td>
                  <td className="border-t border-edge-1 px-4 py-3">
                    <span
                      className={
                        "rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider " +
                        (inv.status === "paid"
                          ? "border-green/40 bg-green-muted text-green"
                          : inv.status === "pending"
                            ? "border-amber/40 bg-amber-muted text-amber"
                            : "border-edge-2 bg-surface-3/40 text-ink-2")
                      }
                    >
                      {inv.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <p className="text-[11px] text-ink-3">
        Workspace id in session: <span className="font-mono">{getOrgId() ?? "default"}</span>
      </p>
    </div>
  );
}
