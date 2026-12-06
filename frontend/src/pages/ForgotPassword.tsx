import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { AuthShell, Field, inputCls, primaryBtnCls } from "../components/AuthShell";
import { ErrorText } from "../components";

export default function ForgotPassword() {
  const [email, setEmail] = useState("");
  const [done, setDone] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const res = await api.forgotPassword(email.trim());
      setDone(true);
      void res;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthShell
      title="Reset your password"
      subtitle="We’ll email you a secure, single-use link — valid for 10 minutes"
      footer={
        <>
          Remembered it?{" "}
          <Link to="/login" className="text-accent hover:text-ink-0 font-semibold transition">
            Back to sign in
          </Link>
        </>
      }
    >
      {done ? (
        <div className="rounded-xl border border-emerald-500/30 bg-green-muted p-5 text-center">
          <div className="text-2xl">📬</div>
          <div className="mt-2 text-sm font-semibold text-emerald-200">Check your inbox</div>
          <p className="mt-1 text-xs text-ink-2 leading-relaxed">
            If an account exists for <span className="text-ink-0">{email}</span>, a reset
            link has been sent. It expires in 10 minutes.
          </p>
          <Link to="/login" className="mt-4 inline-block text-xs text-accent hover:underline">
            Return to sign in →
          </Link>
        </div>
      ) : (
        <>
          {error && <ErrorText message={error} />}
          <form onSubmit={submit} className="space-y-4">
            <Field label="Account email">
              <input
                className={inputCls}
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                autoComplete="email"
                placeholder="you@team.example"
                required
                autoFocus
              />
            </Field>
            <button type="submit" disabled={busy} className={primaryBtnCls}>
              {busy ? "Sending…" : "Email reset link"}
            </button>
          </form>
          <p className="mt-4 text-[10px] text-ink-3 leading-relaxed">
            For privacy we reply identically whether or not the account exists. Reset links
            cannot be used by SSO accounts.
          </p>
        </>
      )}
    </AuthShell>
  );
}