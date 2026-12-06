import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, AuthProviders, consumeOAuthFragment, setSession } from "../api";
import { AuthShell, Field, inputCls, primaryBtnCls, ghostBtnCls } from "../components/AuthShell";
import { ErrorText } from "../components";

export default function Login({ onLogin }: { onLogin: () => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [providers, setProviders] = useState<AuthProviders | null>(null);

  useEffect(() => {
    if (consumeOAuthFragment()) {
      onLogin();
      return;
    }
    api
      .get<AuthProviders>("/auth/providers")
      .then(setProviders)
      .catch(() => setProviders({ local: true, keycloak: false, google: false }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const res = await api.login(username, password);
      setSession(res.access_token, res.user);
      onLogin();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setBusy(false);
    }
  }

  const hasSso = !!providers && (providers.keycloak || providers.google);

  return (
    <AuthShell
      title="Welcome back"
      subtitle="Sign in to the investigation console"
      footer={
        <>
          New to the platform?{" "}
          <Link to="/register" className="text-accent hover:text-ink-0 font-semibold transition">
            Create an account
          </Link>
        </>
      }
    >
      {error && <ErrorText message={error} />}
      <form onSubmit={submit} className="space-y-4">
        <Field label="Username or email">
          <input
            className={inputCls}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            autoFocus
          />
        </Field>
        <Field label="Password">
          <input
            type="password"
            className={inputCls}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
          />
        </Field>
        <div className="flex justify-end -mt-1">
          <Link
            to="/forgot-password"
            className="text-[11px] text-ink-2 hover:text-accent transition font-medium"
          >
            Forgot password?
          </Link>
        </div>
        <button type="submit" disabled={busy} className={primaryBtnCls}>
          {busy ? "Authenticating…" : "Sign in to console"}
        </button>
      </form>

      {providers && hasSso && (
        <div className="flex items-center gap-3 my-5">
          <div className="h-px flex-1 bg-soc-700" />
          <span className="text-[10px] uppercase tracking-widest text-ink-3">
            or continue with SSO
          </span>
          <div className="h-px flex-1 bg-soc-700" />
        </div>
      )}

      {providers && hasSso && (
        <div className="grid grid-cols-1 gap-2.5">
          {providers.keycloak && (
            <button type="button" onClick={() => api.loginWithKeycloak()} className={ghostBtnCls}>
              <span className="mr-2">🔐</span> Keycloak SSO
            </button>
          )}
          {providers.google && (
            <button type="button" onClick={() => api.loginWithGoogle()} className={ghostBtnCls}>
              <span className="mr-2 font-bold text-red-400">G</span> Google Workspace
            </button>
          )}
        </div>
      )}

      <div className="mt-5 border-t border-edge-2/70 pt-4 flex items-center justify-between text-[10px] text-ink-3">
        <span>TLS encrypted · OIDC ready</span>
        <span>v0.2 · SMAHG XDR-DFIR</span>
      </div>
    </AuthShell>
  );
}