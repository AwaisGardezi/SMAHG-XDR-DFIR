import { useEffect, useState } from "react";
import { api } from "../api";
import { Card, ErrorText, PageHeader, pageCls, PanelSkeleton, StatCard } from "../components";

interface PlatformStats {
  totals: { users: number; organizations: number; samples: number; cases: number; analyses: number; sandbox_runs: number };
  recent_30d: { samples: number; analyses: number };
  plan_distribution: Record<string, number>;
  monthly_revenue: number;
  system_health: { database: string; storage: string; sandbox: string };
}

interface OrgSummary { id: number; name: string; slug: string; plan_tier: string; is_active: boolean; member_count: number; }
interface UserSummary { id: number; username: string; email: string; full_name: string; role: string; is_active: boolean; }

export default function AdminDashboard() {
  const [stats, setStats] = useState<PlatformStats | null>(null);
  const [orgs, setOrgs] = useState<OrgSummary[]>([]);
  const [users, setUsers] = useState<UserSummary[]>([]);
  const [tab, setTab] = useState<"overview" | "organizations" | "users" | "billing">("overview");
  const [error, setError] = useState("");

  useEffect(() => {
    async function load() {
      try {
        const [s, o, u] = await Promise.all([
          api.get<PlatformStats>("/saas/admin/stats"),
          api.get<{ organizations: OrgSummary[] }>("/saas/admin/organizations"),
          api.get<{ users: UserSummary[] }>("/saas/admin/users"),
        ]);
        setStats(s); setOrgs(o.organizations); setUsers(u.users);
      } catch (err) { setError(err instanceof Error ? err.message : "Failed to load"); }
    }
    load();
  }, []);

  const header = (
    <PageHeader
      kicker="Platform Administration"
      title="Admin Panel"
      desc="Platform-wide oversight and management."
    />
  );

  if (error)
    return (
      <div className={pageCls}>
        {header}
        <ErrorText message={error} />
      </div>
    );
  if (!stats)
    return (
      <div className={pageCls}>
        {header}
        <PanelSkeleton tiles={4} label="Loading admin panel…" />
      </div>
    );

  return (
    <div className={pageCls}>
      <PageHeader kicker="Platform Administration" title="Admin Panel" desc="Platform-wide oversight and management." />
      <div className="flex gap-1 mb-5 border-b border-edge-1">
        {(["overview", "organizations", "users", "billing"] as const).map((t) => (
          <button key={t} onClick={() => setTab(t)} className={`px-4 py-2 text-sm font-medium border-b-2 ${tab === t ? "border-accent text-accent" : "border-transparent text-ink-3 hover:text-ink-1"}`}>
            {t.charAt(0).toUpperCase() + t.slice(1)}
          </button>
        ))}
      </div>
      {tab === "overview" && <OverviewTab stats={stats} />}
      {tab === "organizations" && <OrgsTab orgs={orgs} setOrgs={setOrgs} />}
      {tab === "users" && <UsersTab users={users} setUsers={setUsers} />}
      {tab === "billing" && <AdminBilling />}
    </div>
  );
}

function OverviewTab({ stats }: { stats: PlatformStats }) {
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <StatCard label="Users" value={stats.totals.users} />
        <StatCard label="Organizations" value={stats.totals.organizations} />
        <StatCard label="Samples" value={stats.totals.samples} />
        <StatCard label="Cases" value={stats.totals.cases} />
        <StatCard label="Analyses" value={stats.totals.analyses} />
        <StatCard label="Sandbox Runs" value={stats.totals.sandbox_runs} />
      </div>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Card title="30-Day Activity">
          <div className="space-y-3">
            <div className="flex justify-between"><span className="text-sm text-ink-3">New Samples</span><span className="text-sm font-bold text-ink-0">{stats.recent_30d.samples}</span></div>
            <div className="flex justify-between"><span className="text-sm text-ink-3">Analyses Run</span><span className="text-sm font-bold text-ink-0">{stats.recent_30d.analyses}</span></div>
          </div>
        </Card>
        <Card title="Plan Distribution">
          <div className="space-y-3">
            {Object.entries(stats.plan_distribution).map(([tier, count]) => (
              <div key={tier} className="flex justify-between"><span className="text-sm text-ink-3 capitalize">{tier}</span><span className="text-sm font-bold text-ink-0">{count}</span></div>
            ))}
          </div>
        </Card>
      </div>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Card title="Monthly Revenue"><div className="text-3xl font-bold text-green">${stats.monthly_revenue.toLocaleString()}/mo</div></Card>
        <Card title="System Health">
          <div className="space-y-2">
            {Object.entries(stats.system_health).map(([s, status]) => (
              <div key={s} className="flex items-center justify-between">
                <span className="text-sm text-ink-3 capitalize">{s}</span>
                <span className={`text-xs font-bold px-2 py-0.5 rounded-full ${status === "healthy" ? "bg-emerald-500/15 text-green" : "bg-red-500/15 text-red"}`}>{status}</span>
              </div>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}

function OrgsTab({ orgs, setOrgs }: { orgs: OrgSummary[]; setOrgs: any }) {
  return (
    <Card title="All Organizations" pad={false}>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left border-b border-edge-1">
              <th className="px-5 py-3 text-xs font-semibold text-ink-3">Name</th>
              <th className="px-5 py-3 text-xs font-semibold text-ink-3">Plan</th>
              <th className="px-5 py-3 text-xs font-semibold text-ink-3">Members</th>
              <th className="px-5 py-3 text-xs font-semibold text-ink-3">Status</th>
              <th className="px-5 py-3 text-xs font-semibold text-ink-3">Actions</th>
            </tr>
          </thead>
          <tbody>
            {orgs.map((org) => (
              <tr key={org.id} className="border-b border-edge-1/50 hover:bg-surface-3/20">
                <td className="px-5 py-3"><div className="font-medium text-ink-0">{org.name}</div><div className="text-xs text-ink-3">{org.slug}</div></td>
                <td className="px-5 py-3"><span className="text-xs font-bold uppercase tracking-wider text-ink-2">{org.plan_tier}</span></td>
                <td className="px-5 py-3 text-ink-2">{org.member_count}</td>
                <td className="px-5 py-3"><span className={`text-xs font-bold px-2 py-0.5 rounded-full ${org.is_active ? "bg-emerald-500/15 text-green" : "bg-red-500/15 text-red"}`}>{org.is_active ? "Active" : "Suspended"}</span></td>
                <td className="px-5 py-3">
                  <button onClick={async () => { await api.post(`/saas/admin/organizations/${org.id}/${org.is_active ? "suspend" : "activate"}`); setOrgs((prev: OrgSummary[]) => prev.map((o) => o.id === org.id ? { ...o, is_active: !o.is_active } : o)); }} className="text-xs text-accent hover:underline">
                    {org.is_active ? "Suspend" : "Activate"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function UsersTab({ users, setUsers }: { users: UserSummary[]; setUsers: any }) {
  return (
    <Card title="All Users" pad={false}>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left border-b border-edge-1">
              <th className="px-5 py-3 text-xs font-semibold text-ink-3">Username</th>
              <th className="px-5 py-3 text-xs font-semibold text-ink-3">Email</th>
              <th className="px-5 py-3 text-xs font-semibold text-ink-3">Role</th>
              <th className="px-5 py-3 text-xs font-semibold text-ink-3">Status</th>
              <th className="px-5 py-3 text-xs font-semibold text-ink-3">Actions</th>
            </tr>
          </thead>
          <tbody>
            {users.map((user) => (
              <tr key={user.id} className="border-b border-edge-1/50 hover:bg-surface-3/20">
                <td className="px-5 py-3"><div className="font-medium text-ink-0">{user.username}</div><div className="text-xs text-ink-3">{user.full_name}</div></td>
                <td className="px-5 py-3 text-ink-2">{user.email}</td>
                <td className="px-5 py-3"><span className="text-xs font-bold uppercase tracking-wider text-ink-2">{user.role}</span></td>
                <td className="px-5 py-3"><span className={`text-xs font-bold px-2 py-0.5 rounded-full ${user.is_active ? "bg-emerald-500/15 text-green" : "bg-red-500/15 text-red"}`}>{user.is_active ? "Active" : "Inactive"}</span></td>
                <td className="px-5 py-3">
                  {user.is_active && <button onClick={async () => { await api.post(`/saas/admin/users/${user.id}/deactivate`); setUsers((prev: UserSummary[]) => prev.map((u) => u.id === user.id ? { ...u, is_active: false } : u)); }} className="text-xs text-red-400 hover:underline">Deactivate</button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function AdminBilling() {
  const [billing, setBilling] = useState<any>(null);
  useEffect(() => { api.get("/saas/admin/billing").then(setBilling).catch(() => {}); }, []);
  if (!billing) return <PanelSkeleton tiles={3} label="Loading billing data…" />;
  return (
    <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
      <StatCard label="Total Revenue" value={`$${billing.total_revenue_usd}`} tone="text-green" />
      <StatCard label="Total Invoices" value={billing.total_invoices} />
      <StatCard label="Paid Invoices" value={billing.paid_invoices} tone="text-green" />
    </div>
  );
}


