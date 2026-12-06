import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { AuthShell, Field, inputCls, primaryBtnCls } from "../components/AuthShell";
import { ErrorText } from "../components";

export default function ResetPassword() {
  const [params] = useSearchParams();
  const token = params.get("token") ?? "";
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    if (password.length < 8) {
      setError("Password must be at least 8 characters.");
      return;
    }
    if (password !== confirm) {
      setError("Passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      const res = await api.resetPassword(token, password);
      setDone(true);
      void res;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Reset failed");
    } finally {
      setBusy(false);
    }
  }

  if (!token) {
    return (
      <AuthShell
        title="Invalid reset link"
        subtitle="This page needs the token from your reset email"
        footer={
          <Link to="/forgot-password" className="text-accent hover:text-ink-0 font-semibold transition">
            Request a new link
          </Link>
        }
      >
        <p className="text-sm text-ink-2">
          Open the link exactly as it appears in the email you received, or request a fresh
          one.
        </p>
      </AuthShell>
    );
  }

  return (
    <AuthShell
      title="Choose a new password"
      subtitle="Single-use token verified on submit"
      footer={
        <Link to="/login" className="text-accent hover:text-ink-0 font-semibold transition">
          Back to sign in
        </Link>
      }
    >
      {done ? (
        <div className="rounded-xl border border-emerald-500/30 bg-green-muted p-5 text-center">
          <div className="text-2xl">✓</div>
          <div className="mt-2 text-sm font-semibold text-emerald-200">Password updated</div>
          <p className="mt-1 text-xs text-ink-2">Your session is ready — sign in below.</p>
          <Link
            to="/login"
            className="mt-4 inline-block bg-accent text-surface-0 font-semibold rounded-lg px-5 py-2 text-sm"
          >
            Sign in →
          </Link>
        </div>
      ) : (
        <>
          {error && <ErrorText message={error} />}
          <form onSubmit={submit} className="space-y-4">
            <Field label="New password">
              <input
                className={inputCls}
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="new-password"
                placeholder="At least 8 characters"
                required
                minLength={8}
                autoFocus
              />
            </Field>
            <Field label="Confirm new password">
              <input
                className={inputCls}
                type="password"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                autoComplete="new-password"
                required
                minLength={8}
              />
            </Field>
            <button type="submit" disabled={busy} className={primaryBtnCls}>
              {busy ? "Updating…" : "Update password"}
            </button>
          </form>
        </>
      )}
    </AuthShell>
  );
}