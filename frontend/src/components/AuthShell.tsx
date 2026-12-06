import type { ReactNode } from "react";
import { AuroraField, Orb } from "./ThreeD";
import { LogoLockup } from "./Logo";

const PILLARS = [
  ["🦠", "Malware Analysis", "Static PE, strings, entropy, YARA"],
  ["🧪", "Interactive Sandbox", "Disposable VMs, full telemetry"],
  ["🛰", "Threat Intelligence", "VirusTotal · MalwareBazaar · MISP"],
  ["🔍", "Digital Forensics", "Memory, disk, registry, timeline"],
  ["🧬", "Malware DNA", "Similarity & family clustering"],
  ["🔎", "Evidence Explorer", "Correlated findings, full provenance"],
] as const;

export function AuthShell({
  title,
  subtitle,
  children,
  footer,
  panelNote,
}: {
  title: string;
  subtitle: string;
  children: ReactNode;
  footer?: ReactNode;
  panelNote?: string;
}) {
  return (
    <div className="min-h-full grid lg:grid-cols-[1.05fr_1fr] bg-surface-0 overflow-hidden">
      {/* ── Brand / intelligence panel ── */}
      <div className="grain relative hidden flex-col justify-between overflow-hidden border-r border-edge-1 p-10 lg:flex">
        <div className="absolute inset-0 bg-[radial-gradient(1200px_600px_at_20%_-10%,rgba(14,165,233,0.16),transparent_60%)]" />
        
        <AuroraField className="opacity-50" />
        <Orb className="-left-16 -top-20 h-72 w-72 bg-accent-dim/20" />
        <Orb className="bottom-0 right-0 h-96 w-96 bg-purple/12" />

        <div className="relative z-10">
          <LogoLockup size={44} light />
        </div>

        <div className="relative z-10 space-y-8">
          <div>
            <h1 className="text-3xl font-extrabold text-white leading-tight">
              One platform for the{" "}
              <span className="text-accent text-glow">whole attack.</span>
            </h1>
            <p className="mt-3 text-sm text-ink-2 max-w-md leading-relaxed">
              Collect, analyze, correlate, reconstruct and respond — from a single
              suspicious file to an enterprise-wide incident, every conclusion backed
              by evidence.
            </p>
          </div>
          <div className="grid grid-cols-2 gap-3 max-w-lg">
            {PILLARS.map(([g, label, sub]) => (
              <div
                key={label}
                className="glass glass-hover rounded-lg px-3 py-2.5 flex items-start gap-2.5"
              >
                <span className="text-base leading-none mt-0.5">{g}</span>
                <div className="min-w-0">
                  <div className="text-[12px] font-semibold text-ink-0">{label}</div>
                  <div className="text-[10px] text-ink-2 leading-snug">{sub}</div>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="relative z-10 text-[11px] text-ink-2">
          {panelNote ?? "SOC · Malware Lab · DFIR — enterprise grade"}
          <div className="mt-1 text-ink-3">
            TLS · OIDC / Keycloak SSO · RBAC · Audit · Chain of custody
          </div>
        </div>
      </div>

      {/* ── Form side ── */}
      <div className="relative flex items-center justify-center p-6 sm:p-10">
        <div className="absolute inset-0 bg-[radial-gradient(900px_500px_at_80%_-10%,rgba(14,165,233,0.12),transparent_60%)]" />
        

        <div className="relative z-10 w-full max-w-md anim-fade-up">
          <div className="lg:hidden mb-6 flex justify-center">
            <LogoLockup size={40} />
          </div>
          <div className="glass rounded-2xl p-7 sm:p-9">
            <h2 className="text-xl font-bold text-ink-0">{title}</h2>
            <p className="text-xs text-ink-2 mt-1.5 mb-6">{subtitle}</p>
            {children}
          </div>
          {footer && <div className="mt-5 text-center text-xs text-ink-2">{footer}</div>}
        </div>
      </div>
    </div>
  );
}

/* Shared labelled field */
export function Field({
  label,
  children,
}: {
  label: string;
  children: ReactNode;
}) {
  return (
    <label className="block text-xs text-ink-2">
      {label}
      <span className="mt-1.5 block">{children}</span>
    </label>
  );
}

export const inputCls =
  "w-full bg-surface-1/70 border border-edge-2/80 rounded-lg px-3.5 py-2.5 text-sm text-ink-0 " +
  "placeholder:text-ink-3 focus:outline-none focus:border-accent focus:ring-2 focus:ring-accent/25 transition";

export const primaryBtnCls =
  "w-full bg-gradient-to-r from-accent to-accent-hover hover:brightness-110 text-surface-0 font-semibold rounded-lg py-2.5 text-sm disabled:opacity-50 transition";

export const ghostBtnCls =
  "w-full bg-surface-3/60 border border-edge-2/80 hover:border-accent/60 rounded-lg py-2.5 text-sm text-ink-1 font-medium transition";