import { useEffect, useMemo, useRef, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { clearSession, getUser } from "../api";
import { LogoLockup } from "./Logo";

/* ══════════════════════════════════════════════════════════════════════════
   Platform status — polled, drives the sidebar rail and the topbar pill.
   ══════════════════════════════════════════════════════════════════════════ */
type Status = {
  yara: boolean | null;
  sandbox: boolean | null;
  intel: boolean | null;
  urlhaus: boolean | null;
  sso: boolean | null;
  smtp: boolean | null;
};

function usePlatformStatus(): Status {
  const [st, setSt] = useState<Status>({
    yara: null,
    sandbox: null,
    intel: null,
    urlhaus: null,
    sso: null,
    smtp: null,
  });
  useEffect(() => {
    let live = true;
    async function load() {
      try {
        const [health, providers] = await Promise.all([
          fetch("/health").then((r) => r.json()),
          fetch("/api/v1/auth/providers").then((r) => r.json()),
        ]);
        if (!live) return;
        const f = health.features ?? {};
        setSt({
          yara: !!f.yara_engine,
          sandbox: !!f.sandbox,
          intel: f.malwarebazaar !== false,
          urlhaus: f.urlhaus !== false,
          sso: !!providers?.keycloak || !!providers?.google,
          smtp: !!f.smtp,
        });
      } catch {
        if (live)
          setSt({ yara: null, sandbox: null, intel: null, urlhaus: null, sso: null, smtp: null });
      }
    }
    load();
    const id = window.setInterval(load, 20000);
    return () => {
      live = false;
      window.clearInterval(id);
    };
  }, []);
  return st;
}

/* ══════════════════════════════════════════════════════════════════════════
   Icons — 24px outline set, drawn from path data so one component covers all.
   ══════════════════════════════════════════════════════════════════════════ */
const ICONS: Record<string, string> = {
  dashboard: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  samples: "M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2M7 8h10M7 12h10M7 16h6",
  cases: "M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z",
  yara: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM12 8v4M12 16h.01",
  news: "M4 22h16a2 2 0 0 0 2-2V4a2 2 0 0 0-2-2H8a2 2 0 0 0-2 2v16a2 2 0 0 1-4 0V7M14 7h4M14 11h4M14 15h4M6 7h2M6 11h2M6 15h2",
  feed: "M3 3v18h18M8 17v-5M12 17V8M16 17v-9M20 17V5",
  live: "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9",
  graph: "M5 6a2 2 0 1 0 0-4 2 2 0 0 0 0 4ZM19 22a2 2 0 1 0 0-4 2 2 0 0 0 0 4ZM7 5h6a4 4 0 0 1 4 4v9M5 8v8a4 4 0 0 0 4 4h8",
  hunt: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20ZM12 18a6 6 0 1 0 0-12 6 6 0 0 0 0 12ZM12 14a2 2 0 1 0 0-4 2 2 0 0 0 0 4ZM12 2v4M12 18v4M2 12h4M18 12h4",
  autopsy: "M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2M7 12h10M12 7v10",
  arena: "M12 2v3M12 19v3M2 12h3M19 12h3M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10ZM12 13a1 1 0 1 0 0-2 1 1 0 0 0 0 2",
  strata: "M4 6h16M4 12h16M4 18h10M4 6l8 6-8 6",
  consilium: "M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3zM12 12l8-4.5M12 12v9M12 12L4 7.5",
  veritas: "M9 12l2 2 4-4M12 3l8 4v10l-8 4-8-4V7l8-4z",
  brain: "M9 4a3 3 0 0 0-3 3 3 3 0 0 0-1 5.8A3 3 0 0 0 7 18a3 3 0 0 0 5 2.2V4.8A3 3 0 0 0 9 4ZM15 4a3 3 0 0 1 3 3 3 3 0 0 1 1 5.8A3 3 0 0 1 17 18a3 3 0 0 1-5 2.2",
  spark: "M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9zM19 15l.9 2.1L22 18l-2.1.9L19 21l-.9-2.1L16 18l2.1-.9z",
  admin: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM12 8v4M12 16h.01",
  pulse: "M3 12h4l3 8 4-16 3 8h4",
  settings: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68 1.65 1.65 0 0 0 10 3.17V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z",
  logout: "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9",
  search: "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16ZM21 21l-4.35-4.35",
  collapse: "M15 18l-6-6 6-6",
  chevron: "M9 18l6-6-6-6",
  check: "M20 6L9 17l-5-5",
};

function Icon({ name, className = "h-[18px] w-[18px]" }: { name: string; className?: string }) {
  const d = ICONS[name] ?? ICONS.dashboard;
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden
    >
      {d.split("M").filter(Boolean).map((seg, i) => (
        <path key={i} d={"M" + seg} />
      ))}
    </svg>
  );
}

/* ══════════════════════════════════════════════════════════════════════════
   Navigation — grouped by what the analyst is actually doing.
   ══════════════════════════════════════════════════════════════════════════ */
type NavItem = {
  to: string;
  label: string;
  icon: string;
  end: boolean;
  hint?: string;
  superAdminOnly?: boolean;
};

const NAV_GROUPS: { group: string; items: NavItem[] }[] = [
  {
    group: "Operate",
    items: [
      { to: "/", label: "Dashboard", icon: "dashboard", end: true, hint: "Posture & incidents" },
      { to: "/samples", label: "Samples", icon: "samples", end: false, hint: "Submit & triage" },
      { to: "/cases", label: "Cases", icon: "cases", end: false, hint: "Investigations" },
    ],
  },
  {
    group: "Investigate",
    items: [
      { to: "/autopsy", label: "Binary Autopsy", icon: "autopsy", end: false, hint: "Reverse anything" },
      { to: "/arena", label: "Evasion Arena", icon: "arena", end: false, hint: "Attack the verdict" },
      { to: "/strata", label: "STRATA Method", icon: "strata", end: false, hint: "How to open it" },
      { to: "/consilium", label: "Model Council", icon: "consilium", end: false, hint: "Why it decided" },
      { to: "/veritas", label: "Evidence Ledger", icon: "veritas", end: false, hint: "What it can prove" },
      { to: "/nexus", label: "Nexus Graph", icon: "graph", end: false, hint: "Evidence correlation" },
      { to: "/confidence", label: "Confidence Lab", icon: "spark", end: false, hint: "Evidence adjudication" },
      { to: "/sandbox/live", label: "Live Sandbox", icon: "live", end: false, hint: "Detonation console" },
      { to: "/malwaremind-lab", label: "MalwareMind Lab", icon: "hunt", end: false, hint: "Evidence-guided demo" },
      { to: "/sentinel", label: "Sentinel ML", icon: "brain", end: false, hint: "Model verdicts & attestation" },
      { to: "/retro-hunt", label: "Retro-Hunting", icon: "hunt", end: false, hint: "Hunt the corpus" },
      { to: "/yara", label: "Detection Rules", icon: "yara", end: false, hint: "YARA & signatures" },
    ],
  },
  {
    group: "Intelligence",
    items: [
      { to: "/threat-feed", label: "MalwareBazaar", icon: "feed", end: false },
      { to: "/urlhaus", label: "URLhaus", icon: "feed", end: false },
      { to: "/threatfox", label: "ThreatFox", icon: "feed", end: false },
      { to: "/news", label: "News Desk", icon: "news", end: false },
    ],
  },
  {
    group: "Platform",
    items: [
      { to: "/innovation", label: "Innovation Brief", icon: "spark", end: false, hint: "Why it's different" },
      { to: "/operations", label: "Operations", icon: "pulse", end: false, hint: "Readiness & SLOs" },
      { to: "/settings", label: "Settings", icon: "settings", end: false },
      { to: "/admin", label: "Admin Panel", icon: "admin", end: false, superAdminOnly: true },
    ],
  },
];

const FLAT_NAV: NavItem[] = NAV_GROUPS.flatMap((g) => g.items);

/* ══════════════════════════════════════════════════════════════════════════
   Intent-based prefetching.

   Each console view is a separate chunk, so a cold click costs a round trip.
   Warming the chunk on hover or focus means that by the time the analyst
   actually clicks — normally a few hundred milliseconds later — the module is
   already in memory. Nothing is fetched speculatively on load, so this does
   not undo the code splitting.
   ══════════════════════════════════════════════════════════════════════════ */
const ROUTE_CHUNKS: Record<string, () => Promise<unknown>> = {
  "/autopsy": () => import("../pages/Autopsy"),
  "/arena": () => import("../pages/Arena"),
  "/strata": () => import("../pages/Strata"),
  "/consilium": () => import("../pages/Consilium"),
  "/veritas": () => import("../pages/Veritas"),
  "/nexus": () => import("../pages/Nexus"),
  "/": () => import("../pages/Dashboard"),
  "/samples": () => import("../pages/Samples"),
  "/cases": () => import("../pages/Cases"),
  "/sandbox/live": () => import("../pages/LiveLab"),
  "/malwaremind-lab": () => import("../pages/MalwareMindLab"),
  "/confidence": () => import("../pages/ConfidenceLab"),
  "/sentinel": () => import("../pages/Sentinel"),
  "/retro-hunt": () => import("../pages/RetroHunt"),
  "/innovation": () => import("../pages/Innovation"),
  "/operations": () => import("../pages/Operations"),
  "/yara": () => import("../pages/YaraRules"),
  "/news": () => import("../pages/News"),
  "/threat-feed": () => import("../pages/ThreatFeed"),
  "/urlhaus": () => import("../pages/URLhausFeed"),
  "/threatfox": () => import("../pages/ThreatFoxFeed"),
  "/settings": () => import("../pages/Settings"),
  "/admin": () => import("../pages/AdminDashboard"),
};

const prefetched = new Set<string>();

function prefetchRoute(to: string) {
  if (prefetched.has(to)) return;
  const load = ROUTE_CHUNKS[to];
  if (!load) return;
  prefetched.add(to);
  // A failed prefetch is never an error — the real navigation will retry it.
  void load().catch(() => undefined);
}

/* Human-readable breadcrumbs for the topbar. */
const ROUTE_TITLES: Record<string, string> = {
  "/autopsy": "Binary Autopsy",
  "/arena": "Evasion Arena",
  "/strata": "STRATA Method",
  "/consilium": "Model Council",
  "/veritas": "Evidence Ledger",
  "/nexus": "Nexus Graph",
  "/": "Dashboard",
  "/samples": "Samples",
  "/cases": "Cases",
  "/yara": "Detection Rules",
  "/retro-hunt": "Retro-Hunting",
  "/sandbox/live": "Live Sandbox",
  "/malwaremind-lab": "MalwareMind Lab",
  "/confidence": "Confidence Lab",
  "/sentinel": "Sentinel ML",
  "/news": "News Desk",
  "/threat-feed": "MalwareBazaar",
  "/urlhaus": "URLhaus",
  "/threatfox": "ThreatFox",
  "/settings": "Settings",
  "/admin": "Admin Panel",
};

function crumbFor(pathname: string): { trail: string[]; title: string } {
  if (pathname.startsWith("/samples/")) return { trail: ["Samples"], title: "Sample investigation" };
  if (pathname.startsWith("/cases/")) return { trail: ["Cases"], title: "Case file" };
  const title = ROUTE_TITLES[pathname] ?? "SMAHG";
  const group = NAV_GROUPS.find((g) => g.items.some((i) => i.to === pathname))?.group;
  return { trail: group ? [group] : [], title };
}

/* ══════════════════════════════════════════════════════════════════════════
   Command palette (Ctrl/⌘ + K)
   ══════════════════════════════════════════════════════════════════════════ */
type Command = { label: string; to: string; icon: string; group: string; hint?: string };

const COMMANDS: Command[] = [
  ...FLAT_NAV.filter((n) => !n.superAdminOnly).map((n) => ({
    label: n.label,
    to: n.to,
    icon: n.icon,
    group: "Go to",
    hint: n.hint,
  })),
  { label: "Submit a sample", to: "/samples", icon: "samples", group: "Actions", hint: "Upload & analyze" },
  { label: "Open detonation console", to: "/sandbox/live", icon: "live", group: "Actions" },
  { label: "Run a retro-hunt", to: "/retro-hunt", icon: "hunt", group: "Actions" },
  { label: "Author a detection rule", to: "/yara", icon: "yara", group: "Actions" },
  { label: "Configure API keys", to: "/settings", icon: "settings", group: "Actions" },
];

function CommandPalette({ onClose }: { onClose: () => void }) {
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);
  const restoreRef = useRef<HTMLElement | null>(null);

  // Remember what had focus so closing the palette puts the user back where
  // they were, rather than dropping focus at the top of the document.
  useEffect(() => {
    restoreRef.current = document.activeElement as HTMLElement | null;
    inputRef.current?.focus();
    return () => restoreRef.current?.focus?.();
  }, []);

  const results = useMemo(() => {
    const needle = q.trim().toLowerCase();
    if (!needle) return COMMANDS;
    return COMMANDS.filter(
      (c) =>
        c.label.toLowerCase().includes(needle) ||
        c.group.toLowerCase().includes(needle) ||
        (c.hint ?? "").toLowerCase().includes(needle),
    );
  }, [q]);

  useEffect(() => setSel(0), [q]);

  const run = (c: Command | undefined) => {
    if (!c) return;
    onClose();
    navigate(c.to);
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setSel((s) => Math.min(s + 1, results.length - 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setSel((s) => Math.max(s - 1, 0));
    } else if (e.key === "Home") {
      e.preventDefault();
      setSel(0);
    } else if (e.key === "End") {
      e.preventDefault();
      setSel(results.length - 1);
    } else if (e.key === "Enter") {
      e.preventDefault();
      run(results[sel]);
    } else if (e.key === "Escape") {
      e.preventDefault();
      onClose();
    } else if (e.key === "Tab") {
      // Modal dialog: the search field is the only focusable control, so Tab
      // must not walk out into the page behind the scrim.
      e.preventDefault();
      inputRef.current?.focus();
    }
  };

  let lastGroup = "";

  return (
    <div
      className="fixed inset-0 z-[70] flex items-start justify-center bg-surface-0/70 p-4 pt-[12vh] backdrop-blur-sm"
      onClick={onClose}
      role="presentation"
    >
      <div
        ref={dialogRef}
        className="anim-fade-up w-full max-w-lg overflow-hidden rounded-xl border border-edge-2 bg-surface-2 shadow-2xl shadow-black/50"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        onKeyDown={onKeyDown}
      >
        <div className="flex items-center gap-3 border-b border-edge-1 px-4">
          <Icon name="search" className="h-4 w-4 shrink-0 text-ink-3" />
          <input
            ref={inputRef}
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search pages and actions…"
            aria-label="Search pages and actions"
            role="combobox"
            aria-expanded="true"
            aria-controls="palette-listbox"
            aria-autocomplete="list"
            aria-activedescendant={results.length ? `palette-opt-${sel}` : undefined}
            className="w-full bg-transparent py-3.5 text-sm text-ink-0 placeholder:text-ink-3 focus:outline-none"
          />
          <kbd className="hash-mono shrink-0 rounded border border-edge-2 px-1.5 py-0.5 text-[10px] text-ink-3">
            ESC
          </kbd>
        </div>

        <ul id="palette-listbox" className="max-h-80 overflow-y-auto p-2" role="listbox" aria-label="Commands">
          {results.length === 0 && (
            <li className="px-3 py-8 text-center text-xs text-ink-3" role="presentation">
              No matching command
            </li>
          )}
          {results.map((c, i) => {
            const header = c.group !== lastGroup ? c.group : null;
            lastGroup = c.group;
            return (
              <li key={`${c.group}-${c.label}`} role="presentation">
                {header && (
                  <div className="px-3 pb-1 pt-2.5 text-[9.5px] font-bold uppercase tracking-[0.2em] text-ink-3">
                    {header}
                  </div>
                )}
                {/* Not a <button>: keeping every option non-focusable lets the
                    combobox input own focus, so Tab and arrow keys behave. */}
                <div
                  id={`palette-opt-${i}`}
                  role="option"
                  aria-selected={i === sel}
                  onMouseEnter={() => {
                    setSel(i);
                    prefetchRoute(c.to);
                  }}
                  onClick={() => run(c)}
                  className={`flex w-full cursor-pointer items-center gap-3 rounded-lg px-3 py-2.5 text-left text-[13px] transition-colors ${
                    i === sel ? "bg-accent-muted text-accent" : "text-ink-1"
                  }`}
                >
                  <Icon name={c.icon} className="h-4 w-4 shrink-0 opacity-80" />
                  <span className="flex-1 truncate">{c.label}</span>
                  {c.hint && <span className="shrink-0 text-[10px] text-ink-3">{c.hint}</span>}
                  {i === sel && <Icon name="check" className="h-3.5 w-3.5 shrink-0" />}
                </div>
              </li>
            );
          })}
        </ul>
      </div>
    </div>
  );
}

/* ══════════════════════════════════════════════════════════════════════════
   Small pieces
   ══════════════════════════════════════════════════════════════════════════ */
function StatusChip({ label, ok }: { label: string; ok: boolean | null }) {
  return (
    <div className="flex items-center justify-between gap-2 text-[10px]">
      <span className="truncate text-ink-3">{label}</span>
      <span className="flex shrink-0 items-center gap-1.5">
        <span
          className={`h-1.5 w-1.5 rounded-full ${
            ok === null ? "bg-slate-600" : ok ? "bg-emerald-400" : "bg-amber-400"
          }`}
        />
        <span
          className={
            ok === null ? "text-slate-500" : ok ? "text-emerald-300/80" : "text-amber-300/80"
          }
        >
          {ok === null ? "…" : ok ? "live" : "off"}
        </span>
      </span>
    </div>
  );
}

function NavRow({ item, collapsed, onNavigate }: { item: NavItem; collapsed: boolean; onNavigate: () => void }) {
  return (
    <NavLink
      to={item.to}
      end={item.end}
      onClick={onNavigate}
      onMouseEnter={() => prefetchRoute(item.to)}
      onFocus={() => prefetchRoute(item.to)}
      title={collapsed ? item.label : undefined}
      className={({ isActive }) =>
        `group relative flex items-center gap-3 rounded-lg py-2 text-[13.5px] font-medium transition-colors ${
          collapsed ? "justify-center px-2" : "px-3"
        } ${isActive ? "bg-accent-muted text-accent" : "text-ink-2 hover:bg-surface-3 hover:text-ink-0"}`
      }
    >
      {({ isActive }) => (
        <>
          <span
            className={`absolute left-0 top-1/2 h-5 w-[3px] -translate-y-1/2 rounded-r-full bg-accent transition-opacity ${
              isActive ? "opacity-100" : "opacity-0"
            }`}
          />
          <span className={`shrink-0 ${isActive ? "text-accent" : "text-ink-3 group-hover:text-accent"}`}>
            <Icon name={item.icon} />
          </span>
          {!collapsed && <span className="truncate">{item.label}</span>}
        </>
      )}
    </NavLink>
  );
}

function UserCard({ onLogout, collapsed }: { onLogout: () => void; collapsed: boolean }) {
  const user = getUser();
  const [menu, setMenu] = useState(false);
  const initials = (user?.username || "?").slice(0, 2).toUpperCase();

  return (
    <div className="relative">
      <button
        onClick={() => setMenu((v) => !v)}
        aria-expanded={menu}
        aria-haspopup="menu"
        title={collapsed ? user?.username : undefined}
        className={`flex w-full items-center gap-2.5 rounded-lg border border-edge-1 bg-surface-2 px-2.5 py-2 text-left transition-colors hover:border-edge-2 ${
          collapsed ? "justify-center" : ""
        }`}
      >
        <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-accent to-indigo-500 text-[11px] font-extrabold text-surface-0">
          {initials}
        </span>
        {!collapsed && (
          <span className="min-w-0 flex-1 leading-tight">
            <span className="block truncate text-[13px] font-semibold text-ink-0">
              {user?.username}
            </span>
            <span className="block text-[9px] font-bold uppercase tracking-widest text-accent/80">
              {user?.role?.replace("_", " ")}
            </span>
          </span>
        )}
      </button>

      {menu && (
        <>
          <div className="fixed inset-0 z-10" onClick={() => setMenu(false)} aria-hidden />
          <div
            role="menu"
            className="absolute bottom-full left-0 z-20 mb-2 w-full min-w-[11rem] overflow-hidden rounded-lg border border-edge-2 bg-surface-3 py-1 shadow-xl shadow-black/40"
          >
            <div className="border-b border-edge-1 px-3 py-2">
              <div className="truncate text-[11px] font-semibold text-ink-0">{user?.username}</div>
              <div className="truncate text-[9.5px] uppercase tracking-wider text-ink-3">
                {user?.role}
              </div>
            </div>
            <button
              role="menuitem"
              onClick={() => {
                setMenu(false);
                clearSession();
                onLogout();
              }}
              className="flex w-full items-center gap-2 px-3 py-2 text-left text-[12.5px] text-ink-1 transition-colors hover:bg-red-muted hover:text-red"
            >
              <Icon name="logout" className="h-4 w-4" />
              Sign out
            </button>
          </div>
        </>
      )}
    </div>
  );
}

/* ══════════════════════════════════════════════════════════════════════════
   Shell
   ══════════════════════════════════════════════════════════════════════════ */
export default function Layout({ onLogout }: { onLogout: () => void }) {
  const navigate = useNavigate();
  const location = useLocation();
  const status = usePlatformStatus();
  const user = getUser();

  const mainRef = useRef<HTMLElement>(null);
  const [collapsed, setCollapsed] = useState(
    () => localStorage.getItem("smahg_sidebar_collapsed") === "1",
  );
  const [drawer, setDrawer] = useState(false);
  const [palette, setPalette] = useState(false);

  useEffect(() => {
    localStorage.setItem("smahg_sidebar_collapsed", collapsed ? "1" : "0");
  }, [collapsed]);

  // The scroll container lives on <main>, not the window — so React Router
  // does not reset it for us. Without this, opening a case from halfway down
  // the samples list lands you halfway down the case.
  useEffect(() => {
    mainRef.current?.scrollTo({ top: 0, left: 0 });
  }, [location.pathname]);

  // Close the mobile drawer whenever the route changes.
  useEffect(() => setDrawer(false), [location.pathname]);

  // Global Ctrl/⌘+K for the command palette.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((v) => !v);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const crumb = crumbFor(location.pathname);
  const degraded = Object.values(status).filter((v) => v === false).length;

  const groups = NAV_GROUPS.map((g) => ({
    ...g,
    items: g.items.filter((i) => !i.superAdminOnly || user?.role === "SUPER_ADMIN"),
  })).filter((g) => g.items.length > 0);

  const sidebar = (isCollapsed: boolean) => (
    <>
      <div className={`border-b border-edge-1 py-4 ${isCollapsed ? "px-3" : "px-4"}`}>
        <button
          onClick={() => navigate("/")}
          className="flex w-full items-center gap-2.5"
          aria-label="Go to dashboard"
        >
          <LogoLockup size={32} compact />
          {!isCollapsed && (
            <span className="text-left leading-none">
              <span className="block text-[15px] font-extrabold tracking-[0.12em] text-white">
                SMAHG
              </span>
              <span className="mt-1 block text-[9px] font-semibold uppercase tracking-[0.2em] text-accent">
                XDR · DFIR
              </span>
            </span>
          )}
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-2.5 py-3" aria-label="Main">
        {groups.map((g) => (
          <div key={g.group} className="mb-4">
            {!isCollapsed && (
              <div className="px-3 pb-1.5 text-[9px] font-bold uppercase tracking-[0.22em] text-ink-3">
                {g.group}
              </div>
            )}
            <div className="space-y-0.5">
              {g.items.map((item) => (
                <NavRow key={item.to} item={item} collapsed={isCollapsed} onNavigate={() => setDrawer(false)} />
              ))}
            </div>
          </div>
        ))}
      </nav>

      {!isCollapsed && (
        <div className="mx-2.5 mb-3 rounded-xl border border-edge-1 bg-surface-2 px-3.5 py-3">
          <div className="mb-2 flex items-center justify-between">
            <span className="text-[9px] font-bold uppercase tracking-[0.2em] text-ink-3">
              Platform status
            </span>
            <span
              className={`h-1.5 w-1.5 rounded-full ${degraded === 0 ? "bg-emerald-400" : "bg-amber-400"}`}
            />
          </div>
          <div className="space-y-1.5">
            <StatusChip label="YARA engine" ok={status.yara} />
            <StatusChip label="Sandbox" ok={status.sandbox} />
            <StatusChip label="Threat intel" ok={status.intel} />
            <StatusChip label="URLhaus" ok={status.urlhaus} />
            <StatusChip label="SSO (OIDC)" ok={status.sso} />
            <StatusChip label="Email (SMTP)" ok={status.smtp} />
          </div>
        </div>
      )}

      <div className="border-t border-edge-1 p-2.5">
        <UserCard onLogout={onLogout} collapsed={isCollapsed} />
      </div>
    </>
  );

  return (
    <div className="flex h-full bg-surface-0 text-ink-0">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-[80] focus:rounded-lg focus:bg-accent focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-surface-0"
      >
        Skip to content
      </a>

      {/* ── Desktop sidebar ── */}
      <aside
        className={`hidden shrink-0 flex-col border-r border-edge-1 bg-surface-1 transition-[width] duration-200 md:flex ${
          collapsed ? "w-[68px]" : "w-60"
        }`}
      >
        {sidebar(collapsed)}
      </aside>

      {/* ── Mobile drawer ── */}
      {drawer && (
        <div className="fixed inset-0 z-[60] md:hidden">
          <div
            className="absolute inset-0 bg-surface-0/70 backdrop-blur-sm"
            onClick={() => setDrawer(false)}
            aria-hidden
          />
          <aside className="relative flex h-full w-64 flex-col border-r border-edge-2 bg-surface-1">
            {sidebar(false)}
          </aside>
        </div>
      )}

      {/* ── Main column ── */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex shrink-0 items-center gap-3 border-b border-edge-1 bg-surface-1/80 px-3 py-2.5 backdrop-blur-xl sm:px-5">
          <button
            onClick={() => setDrawer(true)}
            aria-label="Open navigation"
            className="rounded-lg border border-edge-2 p-2 text-ink-1 md:hidden"
          >
            <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
              <path d="M3 6h18M3 12h18M3 18h18" />
            </svg>
          </button>

          <button
            onClick={() => setCollapsed((v) => !v)}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className="hidden rounded-lg p-2 text-ink-3 transition-colors hover:bg-surface-3 hover:text-ink-0 md:block"
          >
            <Icon name="collapse" className={`h-4 w-4 transition-transform ${collapsed ? "rotate-180" : ""}`} />
          </button>

          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5 text-[10px] uppercase tracking-[0.18em] text-ink-3">
              <span className="hidden sm:inline">SMAHG</span>
              {crumb.trail.map((t) => (
                <span key={t} className="hidden items-center gap-1.5 sm:flex">
                  <span aria-hidden>/</span>
                  <span>{t}</span>
                </span>
              ))}
            </div>
            <h1 className="truncate text-[15px] font-semibold text-ink-0">{crumb.title}</h1>
          </div>

          <button
            onClick={() => setPalette(true)}
            className="hidden items-center gap-2.5 rounded-lg border border-edge-2 bg-surface-2/60 px-3 py-1.5 text-left text-[12.5px] text-ink-3 transition-colors hover:border-edge-3 hover:text-ink-1 sm:flex"
          >
            <Icon name="search" className="h-3.5 w-3.5" />
            <span className="w-28 lg:w-40">Search or jump to…</span>
            <kbd className="hash-mono rounded border border-edge-2 px-1.5 py-0.5 text-[9.5px]">⌘K</kbd>
          </button>

          <button
            onClick={() => setPalette(true)}
            aria-label="Search"
            className="rounded-lg border border-edge-2 p-2 text-ink-2 sm:hidden"
          >
            <Icon name="search" className="h-4 w-4" />
          </button>

          <span
            title={
              degraded === 0
                ? "All integrations reporting live"
                : `${degraded} integration(s) degraded or offline`
            }
            className={`flex shrink-0 items-center gap-1.5 rounded-md border px-2 py-1 text-[10px] font-bold uppercase tracking-wider ${
              degraded === 0
                ? "border-emerald-500/30 bg-green-muted text-green"
                : "border-amber-500/30 bg-amber-muted text-amber"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                degraded === 0 ? "bg-green glow-dot" : "bg-amber animate-pulse-dot"
              }`}
            />
            <span className="hidden lg:inline">
              {degraded === 0 ? "operational" : `${degraded} degraded`}
            </span>
          </span>
        </header>

        <main ref={mainRef} id="main-content" className="relative flex-1 overflow-y-auto">
          <div className="relative z-10 min-h-full">
            <Outlet />
          </div>
        </main>
      </div>

      {palette && <CommandPalette onClose={() => setPalette(false)} />}
    </div>
  );
}
