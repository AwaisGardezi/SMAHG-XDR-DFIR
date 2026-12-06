import { useState } from "react";
import { Link } from "react-router-dom";
import { api, setSession } from "../api";
import { AuthShell, Field, inputCls, primaryBtnCls } from "../components/AuthShell";
import { ErrorText } from "../components";

export default function Register({ onAuthed }: { onAuthed: () => void }) {
  const [form, setForm] = useState({
    username: "",
    fullName: "",
    email: "",
    password: "",
    confirm: "",
  });
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm((f) => ({ ...f, [k]: e.target.value }));

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setNotice("");
    if (form.password.length < 8) {
      setError("Password must be at least 8 characters.");
      return;
    }
    if (form.password !== form.confirm) {
      setError("Passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      const res = await api.register({
        username: form.username.trim(),
        email: form.email.trim(),
        full_name: form.fullName.trim(),
        password: form.password,
      });
      setSession(res.access_token, res.user);
      setNotice(
        form.email
          ? "Account created. A welcome email is on its way."
          : "Account created as VIEWER — ask an admin to assign your role.",
      );
      window.setTimeout(onAuthed, 700);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Registration failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthShell
      title="Create your analyst account"
      subtitle="Start a VIEWER session — role upgrades come from your SOC manager"
      footer={
        <>
          Already registered?{" "}
          <Link to="/login" className="text-accent hover:text-ink-0 font-semibold transition">
            Sign in
          </Link>
        </>
      }
    >
      {notice && (
        <div className="mb-3 text-xs text-green border border-emerald-500/30 bg-green-muted rounded-lg px-3 py-2">
          {notice}
        </div>
      )}
      {error && <ErrorText message={error} />}
      <form onSubmit={submit} className="space-y-3.5">
        <Field label="Username">
          <input
            className={inputCls}
            value={form.username}
            onChange={set("username")}
            autoComplete="username"
            placeholder="e.g. analyst.jane"
            required
            minLength={3}
            autoFocus
          />
        </Field>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
          <Field label="Full name (optional)">
            <input className={inputCls} value={form.fullName} onChange={set("fullName")} autoComplete="name" />
          </Field>
          <Field label="Work email">
            <input
              className={inputCls}
              type="email"
              value={form.email}
              onChange={set("email")}
              autoComplete="email"
              placeholder="you@team.example"
            />
          </Field>
        </div>
        <Field label="Password">
          <input
            className={inputCls}
            type="password"
            value={form.password}
            onChange={set("password")}
            autoComplete="new-password"
            placeholder="At least 8 characters"
            required
            minLength={8}
          />
        </Field>
        <Field label="Confirm password">
          <input
            className={inputCls}
            type="password"
            value={form.confirm}
            onChange={set("confirm")}
            autoComplete="new-password"
            required
            minLength={8}
          />
        </Field>
        <button type="submit" disabled={busy} className={primaryBtnCls}>
          {busy ? "Creating account…" : "Create account"}
        </button>
      </form>
      <p className="mt-4 text-[10px] text-ink-3 leading-relaxed">
        Roles: MALWARE_ANALYST, DFIR_ANALYST, THREAT_INTEL_ANALYST, SOC_MANAGER — self-registration
        always starts at VIEWER. SSO accounts are provisioned by Keycloak/Google.
      </p>
    </AuthShell>
  );
}