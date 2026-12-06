import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, getOrgId, setOrgId } from "../api";
import {
  btnGhost,
  btnPrimary,
  Card,
  EmptyState,
  ErrorText,
  inputCls,
  labelCls,
  PageHeader,
  pageCls,
  selectCls,
} from "../components";
import { useToast } from "../components/Toast";

interface Organization {
  id: number;
  name: string;
  slug: string;
  plan: string;
  role: string;
  members: number;
  is_active: boolean;
}

export default function OrgSwitch() {
  const [orgs, setOrgs] = useState<Organization[]>([]);
  const [activeId, setActiveId] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState("MEMBER");
  const [inviteBusy, setInviteBusy] = useState(false);
  const [newName, setNewName] = useState("");
  const [createBusy, setCreateBusy] = useState(false);
  const toast = useToast();

  useEffect(() => {
    void load();
  }, []);

  async function load() {
    setLoading(true);
    try {
      const [list, current] = await Promise.all([
        api.get<{ organizations: Organization[] }>("/saas/org/list"),
        api.get<{ configured: boolean; id?: number }>("/saas/org/current"),
      ]);
      setOrgs(list.organizations ?? []);
      const stored = getOrgId();
      setActiveId(current.configured ? (stored ? Number(stored) : current.id ?? null) : null);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load workspaces");
    } finally {
      setLoading(false);
    }
  }

  async function switchOrg(orgId: number) {
    try {
      await api.post("/saas/org/switch", { organization_id: orgId });
      setOrgId(orgId);
      setActiveId(orgId);
      toast.success("Workspace switched", "Every scoped read now resolves to this tenant.");
      // A full reload is the honest reset: cached page state belongs to the
      // previous tenant and must not be reused.
      window.setTimeout(() => window.location.reload(), 400);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to switch workspace");
    }
  }

  async function inviteMember() {
    if (!inviteEmail) return;
    setInviteBusy(true);
    try {
      await api.post("/saas/org/invite", { email: inviteEmail, role: inviteRole });
      setInviteEmail("");
      toast.success("Invitation queued", `Sent to ${inviteEmail}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to send invitation");
    } finally {
      setInviteBusy(false);
    }
  }

  async function createOrg() {
    if (!newName.trim()) return;
    setCreateBusy(true);
    try {
      const created = await api.post<{ id: number; name: string }>("/saas/org/create", {
        name: newName.trim(),
        slug: newName.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-"),
      });
      setNewName("");
      toast.success("Workspace created", created.name);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create workspace");
    } finally {
      setCreateBusy(false);
    }
  }

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="Tenancy"
        title="Workspaces"
        desc="Each workspace is an isolated tenant: samples, cases, evidence and detonations never cross the boundary."
        actions={
          <Link to="/billing" className={btnGhost}>
            Billing
          </Link>
        }
      />

      {error && <ErrorText message={error} />}

      <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_360px]">
        <Card title="Your workspaces" flush>
          {loading ? (
            <div className="space-y-3 p-5">
              {[0, 1].map((i) => (
                <div key={i} className="h-16 animate-pulse rounded-lg border border-edge-1 bg-surface-2/60" />
              ))}
            </div>
          ) : orgs.length === 0 ? (
            <div className="p-5">
              <EmptyState
                title="No workspace yet"
                hint="Create one on the right, or ask an administrator to invite you."
              />
            </div>
          ) : (
            <ul className="divide-y divide-edge-1">
              {orgs.map((org) => {
                const active = org.id === activeId;
                return (
                  <li key={org.id}>
                    <button
                      onClick={() => !active && void switchOrg(org.id)}
                      className={
                        "flex w-full items-center justify-between gap-4 px-5 py-4 text-left transition-colors " +
                        (active ? "bg-accent/5" : "hover:bg-surface-3/40")
                      }
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="truncate text-sm font-semibold text-ink-0">{org.name}</span>
                          {active && (
                            <span className="rounded-md border border-accent/40 bg-accent/15 px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider text-accent">
                              Active
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-ink-3">
                          {org.slug} · {org.members} member{org.members === 1 ? "" : "s"}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-2">
                        <span className="rounded-md border border-edge-2 bg-surface-3/40 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-ink-2">
                          {org.plan}
                        </span>
                        <span className="text-[10px] uppercase tracking-wider text-ink-3">{org.role}</span>
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </Card>

        <div className="space-y-5">
          <Card title="Invite a teammate">
            <label className={labelCls} htmlFor="invite-email">
              Work email
            </label>
            <input
              id="invite-email"
              type="email"
              value={inviteEmail}
              onChange={(e) => setInviteEmail(e.target.value)}
              placeholder="analyst@company.com"
              className={`${inputCls} mt-1.5`}
            />
            <label className={`${labelCls} mt-3 block`} htmlFor="invite-role">
              Role
            </label>
            <select
              id="invite-role"
              value={inviteRole}
              onChange={(e) => setInviteRole(e.target.value)}
              className={`${selectCls} mt-1.5`}
            >
              <option value="VIEWER">Viewer — read-only</option>
              <option value="MALWARE_ANALYST">Malware analyst</option>
              <option value="DFIR_ANALYST">DFIR analyst</option>
              <option value="THREAT_INTEL_ANALYST">Threat-intel analyst</option>
              <option value="SOC_MANAGER">SOC manager</option>
            </select>
            <button
              onClick={() => void inviteMember()}
              disabled={inviteBusy || !inviteEmail}
              className={`${btnPrimary} mt-4 w-full justify-center`}
            >
              {inviteBusy ? "Sending…" : "Send invitation"}
            </button>
          </Card>

          <Card title="Create a workspace">
            <label className={labelCls} htmlFor="org-name">
              Workspace name
            </label>
            <input
              id="org-name"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="Acme SOC"
              className={`${inputCls} mt-1.5`}
            />
            <button
              onClick={() => void createOrg()}
              disabled={createBusy || !newName.trim()}
              className={`${btnGhost} mt-4 w-full justify-center`}
            >
              {createBusy ? "Creating…" : "Create workspace"}
            </button>
            <p className="mt-3 text-[11px] leading-relaxed text-ink-3">
              You become the owner. A new workspace starts on the evaluation plan with its own
              evidence store and audit trail.
            </p>
          </Card>
        </div>
      </div>
    </div>
  );
}
