import type {
  ArenaCertificateEnvelope,
  ArenaLedger,
  ArenaMutatorCatalog,
  ArenaRecentRow,
  ArenaReport,
  ArenaVerifyResult,
  AutopsyFormatMatrix,
  AutopsyRecentRow,
  AutopsyReport,
  BehaviorEvent,
  ConfidenceEnvelope,
  ConfidencePortfolio,
  CouncilScore,
  CouncilStatus,
  DetonateResponse,
  FalsifierReceipt,
  HuntFindingListResponse,
  NewsResponse,
  NewsStatus,
  RetroHuntDetail,
  RetroHuntListResponse,
  RetroIndex,
  RetroRunResult,
  RetroStatus,
  Sample,
  VeritasReport,
  VeritasSchema,
  VeritasVerify,
  SandboxHistoryDeleteResult,
  SandboxRun,
  SandboxRunsResponse,
  SandboxStatus,
  SentinelPredictionSummary,
  SentinelStatus,
  SentinelVerdict,
  StrataCatalog,
  StrataCoverage,
  StrataPlan,
  StrataPlaybook,
  SentinelVerification,
  ThreatFeedResponse,
  ThreatFoxIOC,
  ThreatFoxResponse,
  URLhausResponse,
  UserAPIKeyStatus,
} from "./types";

const TOKEN_KEY = "smahg_token";
const USER_KEY = "smahg_user";
const ORG_KEY = "smahg_org";

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

/**
 * The active organization, set by the workspace switcher.
 *
 * Sent as `X-Org-Id` on every request so one session can hold two tenants'
 * evidence without the analyst logging out — the server validates membership on
 * each call, so this is a preference, not an authorization claim.
 */
export function getOrgId(): string | null {
  return localStorage.getItem(ORG_KEY);
}

export function setOrgId(id: number | string | null) {
  if (id === null || id === "") localStorage.removeItem(ORG_KEY);
  else localStorage.setItem(ORG_KEY, String(id));
}

export function getUser(): { username: string; role: string } | null {
  const raw = localStorage.getItem(USER_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export function setSession(token: string, user: { username: string; role: string }) {
  localStorage.setItem(TOKEN_KEY, token);
  localStorage.setItem(USER_KEY, JSON.stringify(user));
}

export function clearSession() {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    ...(options.headers as Record<string, string> | undefined),
  };
  let body = options.body;
  if (body !== undefined && body !== null && !(body instanceof FormData) && typeof body !== "string") {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(body);
  }
  const token = getToken();
  if (token) headers["Authorization"] = `Bearer ${token}`;
  const orgId = getOrgId();
  if (orgId) headers["X-Org-Id"] = orgId;
  const resp = await fetch(`/api/v1${path}`, { ...options, headers, body });
  if (resp.status === 401) {
    clearSession();
    window.location.href = "/";
    throw new ApiError(401, "Session expired");
  }
  if (!resp.ok) {
    let detail: unknown = resp.statusText;
    try {
      const body = await resp.json();
      detail = body.detail ?? detail;
    } catch {
      /* keep statusText */
    }
    const message = Array.isArray(detail)
      ? detail.map((d) => (typeof d === "string" ? d : d.msg ?? JSON.stringify(d))).join("; ")
      : String(detail);
    throw new ApiError(resp.status, message);
  }
  if (resp.status === 204) return undefined as T;
  return (await resp.json()) as T;
}

export const api = {
  get: <T>(path: string) => request<T>(path),
  post: <T>(path: string, body?: unknown) =>
    request<T>(path, {
      method: "POST",
      body: body === undefined ? undefined : (body as BodyInit),
    }),
  patch: <T>(path: string, body: unknown) =>
    request<T>(path, { method: "PATCH", body: body as BodyInit }),
  upload: <T>(path: string, file: File) => {
    const form = new FormData();
    form.append("file", file);
    return request<T>(path, { method: "POST", body: form });
  },
  // ── Sentinel ML ─────────────────────────────────────────────────────────
  // `predict` scores a file and discards its bytes: only the digest, the
  // feature digest and the signed verdict are retained. `bundle` returns the
  // portable attestation an analyst can verify without this deployment.
  mlStatus: () => request<SentinelStatus>("/ml/status"),
  mlPredict: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return request<SentinelVerdict>("/ml/predict", { method: "POST", body: form });
  },
  mlPredictions: (limit = 10) =>
    request<{ predictions: SentinelPredictionSummary[] }>(`/ml/predictions?limit=${limit}`),
  mlPrediction: (predictionId: string) =>
    request<{ prediction: SentinelPredictionSummary; verification: SentinelVerification }>(
      `/ml/predictions/${predictionId}`,
    ),
  mlVerify: (predictionId: string) =>
    request<SentinelVerification>(`/ml/predictions/${predictionId}/verify`),
  mlBundle: (predictionId: string) =>
    request<Record<string, unknown>>(`/ml/predictions/${predictionId}/bundle`),
  login: (username: string, password: string) =>
    request<{ access_token: string; user: { username: string; role: string } }>(
      "/auth/login",
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ username, password }).toString(),
      },
    ),
  // SSO: the backend 302-redirects to the identity provider (Keycloak / Google)
  loginWithKeycloak: () => {
    window.location.href = "/api/v1/auth/oauth/keycloak";
  },
  loginWithGoogle: () => {
    window.location.href = "/api/v1/auth/oauth/google";
  },
  register: (payload: RegisterPayload) =>
    request<TokenResponse>("/auth/register", { method: "POST", body: payload as unknown as BodyInit }),
  forgotPassword: (email: string) =>
    request<{ message: string }>("/auth/forgot-password", {
      method: "POST",
      body: JSON.stringify({ email }),
    }),
  resetPassword: (token: string, newPassword: string) =>
    request<{ message: string }>("/auth/reset-password", {
      method: "POST",
      body: JSON.stringify({ token, new_password: newPassword }),
    }),
  // Threat intelligence news + malware feed
  news: (params?: { limit?: number; category?: string }) => {
    const q = new URLSearchParams();
    if (params?.limit) q.set("limit", String(params.limit));
    if (params?.category) q.set("category", params.category);
    const qs = q.toString();
    return request<NewsResponse>(`/news${qs ? `?${qs}` : ""}`);
  },
    refreshNews: () => request<Record<string, unknown>>("/news/refresh", { method: "POST" }),
    newsStatus: () => request<NewsStatus>("/news/status"),
  threatFeed: (params?: { limit?: number; refresh?: boolean; page?: number; page_size?: number }) => {
    const q = new URLSearchParams();
    if (params?.limit) q.set("limit", String(params.limit));
    if (params?.page) q.set("page", String(params.page));
    if (params?.page_size) q.set("page_size", String(params.page_size));
    if (params?.refresh) q.set("refresh", "true");
    const qs = q.toString();
    return request<ThreatFeedResponse>(`/malwarebazaar/recent${qs ? `?${qs}` : ""}`);
  },
  refreshThreatFeed: (limit = 50) =>
    request<ThreatFeedResponse>(
      `/malwarebazaar/recent/refresh?limit=${limit}`,
      { method: "POST" },
    ),
  importIntelSample: (sha256: string) =>
    request<Sample>(
      `/malwarebazaar/${sha256}/import`,
      { method: "POST" },
    ),
  // ── URLhaus (abuse.ch) ──────────────────────────────────────────────────
  urlhausRecent: (page = 1, pageSize = 100, status: string = "all") =>
    request<URLhausResponse>(
      `/urlhaus/recent?page=${page}&page_size=${pageSize}&status=${encodeURIComponent(status)}`,
    ),
  urlhausLookup: (url: string) =>
    request<{ status: string; url: string; data: Record<string, unknown> | null }>(
      `/urlhaus/lookup?url=${encodeURIComponent(url)}`,
    ),
  // ── ThreatFox (abuse.ch) ────────────────────────────────────────────────
  threatfoxRecent: (days = 1, page = 1, pageSize = 100) =>
    request<ThreatFoxResponse>(
      `/threatfox/recent?days=${days}&page=${page}&page_size=${pageSize}`,
    ),
  threatfoxSearch: (ioc: string) =>
    request<{ source: string; query: string; count: number; results: ThreatFoxIOC[] }>(
      `/threatfox/search?ioc=${encodeURIComponent(ioc)}`,
    ),
  threatfoxMalware: (family: string, limit = 50) =>
    request<{ source: string; malware_family: string; count: number; iocs: ThreatFoxIOC[] }>(
      `/threatfox/malware?family=${encodeURIComponent(family)}&limit=${limit}`,
    ),
  threatfoxIngest: (days = 1) =>
    request<{ fetched: number; new: number; updated: number; errors: number }>(
      `/threatfox/ingest?days=${days}`,
      { method: "POST" },
    ),
  samples: (limit = 20) => request<Sample[]>(`/samples?limit=${limit}`),
  // ── Sandbox / live lab ───────────────────────────────────────────────────
  sandboxStatus: () => request<SandboxStatus>("/sandbox/status"),
  sandboxRuns: (limit = 25) => request<SandboxRunsResponse>(`/sandbox/runs?limit=${limit}`),
  sandboxRunEvents: (runId: string) =>
    request<BehaviorEvent[]>(`/sandbox/runs/${runId}/events`),
  sandboxRunDetail: (runId: string) =>
    request<SandboxRun>(`/sandbox/runs/${runId}`),
  // Selective history retention: the analyst decides which finished runs to
  // keep; only the ids they choose are permanently removed.
  deleteSandboxRun: (runId: string) =>
    request<SandboxHistoryDeleteResult>(`/sandbox/runs/${runId}`, {
      method: "DELETE",
    }),
  deleteSandboxRuns: (runIds: string[]) =>
    request<SandboxHistoryDeleteResult>("/sandbox/runs/delete", {
      method: "POST",
      body: JSON.stringify({ run_ids: runIds }),
      headers: { "Content-Type": "application/json" },
    }),
  detonateSample: (sampleRef: string) =>
    request<DetonateResponse>(`/sandbox/detonate/${sampleRef}`, { method: "POST" }),
  promoteBaseline: (runId: string) =>
    request<{ scope_key: string; baseline: Record<string, unknown> }>(
      `/sandbox/runs/${runId}/baseline`,
      { method: "POST" },
    ),
  // Media URLs carry the JWT as `?token=` because <img>/<video> cannot set an
  // Authorization header — without this the endpoints 401 and nothing renders.
  sandboxScreenshotUrl: (runId: string, name: string) =>
    mediaUrl(`/sandbox/runs/${runId}/screenshots/${encodeURIComponent(name)}`),
  sandboxVideoUrl: (runId: string) => mediaUrl(`/sandbox/runs/${runId}/video`),
  sandboxEvidenceUrl: (runId: string) => mediaUrl(`/sandbox/runs/${runId}/evidence`),
  // The investigation report is a document, not a payload the SPA re-renders:
  // open it in a tab so an analyst can read and print it, and let `?token=`
  // authenticate the load.
  analysisReportUrl: (analysisId: string) =>
    mediaUrl(`/analyses/${analysisId}/report.html`),
  // The detailed PDF artefact written at the end of every analysis. Opened in a
  // tab, not fetched as JSON: the document is the deliverable.
  analysisReportPdfUrl: (analysisId: string) =>
    mediaUrl(`/analyses/${analysisId}/report.pdf`),
  sandboxFrames: (runId: string) =>
    request<{ count: number; frames: Array<{ name: string; size: number; mtime: number }> }>(
      `/sandbox/runs/${runId}/frames`,
    ),
  // ── Detection-as-code ───────────────────────────────────────────────────
  // `download` returns a filename -> content mapping (the flattened bundle);
  // without it the endpoint returns the bundle plus its `meta` manifest.
  sampleDetections: (sampleRef: string) =>
    request<{
      sigma: string;
      yara: string;
      suricata: string;
      meta: {
        sample_id: string;
        filename: string;
        techniques: string[];
        counts: Record<string, number>;
        sigma_validation: Array<Record<string, unknown>>;
      };
    }>(`/samples/${sampleRef}/detections`),
  sampleDetectionsBundle: (sampleRef: string) =>
    request<Record<string, string>>(`/samples/${sampleRef}/detections?download=true`),
  sandboxDesktop: (runId: string) =>
    request<{
      run_id: string;
      status: string;
      backend: string;
      vrde_enabled: boolean;
      vrde_port: number | null;
      vrde_host: string;
      latest_frame: string;
    }>(`/sandbox/runs/${runId}/desktop`),
  // ── API Key Settings ────────────────────────────────────────────────────
  getAPIKeyStatus: () =>
    request<UserAPIKeyStatus[]>("/settings/api-keys/status"),
  saveAPIKey: (provider: string, apiKey: string) =>
    request<{ status: string }>("/settings/api-keys", {
      method: "PUT",
      body: JSON.stringify({ provider, api_key: apiKey }),
      headers: { "Content-Type": "application/json" },
    }),
  deleteAPIKey: (provider: string) =>
    request<{ status: string }>(`/settings/api-keys/${provider}`, {
      method: "DELETE",
    }),
  // ── Retro-hunting ───────────────────────────────────────────────────────
  retroStatus: () => request<RetroStatus>("/retro/status"),
  retroIndex: () => request<RetroIndex>("/retro/index"),
  retroHunts: (limit = 50, status?: string) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (status) q.set("status", status);
    return request<RetroHuntListResponse>(`/retro/hunts?${q.toString()}`);
  },
  retroHunt: (huntRef: string) =>
    request<RetroHuntDetail>(`/retro/hunts/${encodeURIComponent(huntRef)}`),
  retroFindings: (params?: { limit?: number; kind?: string; severity?: string; sample_ref?: string }) => {
    const q = new URLSearchParams();
    if (params?.limit) q.set("limit", String(params.limit));
    if (params?.kind) q.set("kind", params.kind);
    if (params?.severity) q.set("severity", params.severity);
    if (params?.sample_ref) q.set("sample_ref", params.sample_ref);
    const qs = q.toString();
    return request<HuntFindingListResponse>(`/retro/findings${qs ? `?${qs}` : ""}`);
  },
  runRetroHunt: (payload: { kinds?: string[]; limit?: number; recheck_intel?: boolean } = {}) =>
    request<RetroRunResult>("/retro/hunt", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  // ── Confidence Envelope ─────────────────────────────────────────────────
  confidence: (analysisRef: string) =>
    request<ConfidenceEnvelope>(`/analyses/${encodeURIComponent(analysisRef)}/confidence`),
  confidencePortfolio: (limit = 20) =>
    request<ConfidencePortfolio>(`/confidence/portfolio?limit=${limit}`),
  // ── Polymorph / Universal Autopsy ───────────────────────────────────────
  autopsyFormats: () => request<AutopsyFormatMatrix>("/autopsy/formats"),
  autopsyScan: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return request<AutopsyReport>("/autopsy/scan", { method: "POST", body: form });
  },
  autopsyReport: (reportId: string) =>
    request<AutopsyReport>(`/autopsy/report/${encodeURIComponent(reportId)}`),
  autopsyRecent: (limit = 20) =>
    request<{ reports: AutopsyRecentRow[] }>(`/autopsy/recent?limit=${limit}`),
  autopsySample: (sampleRef: string) =>
    request<AutopsyReport>(`/autopsy/sample/${encodeURIComponent(sampleRef)}`, {
      method: "POST",
    }),
  // ── AEGIS / Adversarial Evasion Arena ───────────────────────────────────
  arenaMutators: () => request<ArenaMutatorCatalog>("/arena/mutators"),
  arenaStress: (
    file: File,
    opts: { seed?: number; maxSteps?: number; generations?: number } = {},
  ) => {
    const form = new FormData();
    form.append("file", file);
    form.append("seed", String(opts.seed ?? 1337));
    form.append("max_steps", String(opts.maxSteps ?? 18));
    form.append("generations", String(opts.generations ?? 2));
    return request<ArenaReport>("/arena/stress", { method: "POST", body: form });
  },
  arenaSample: (sampleRef: string, opts: { seed?: number; maxSteps?: number } = {}) => {
    const q = new URLSearchParams({
      seed: String(opts.seed ?? 1337),
      max_steps: String(opts.maxSteps ?? 18),
      generations: "2",
    });
    return request<ArenaReport>(
      `/arena/sample/${encodeURIComponent(sampleRef)}?${q.toString()}`,
      { method: "POST" },
    );
  },
  arenaReport: (runId: string) =>
    request<ArenaReport>(`/arena/report/${encodeURIComponent(runId)}`),
  arenaRecent: (limit = 12) =>
    request<{ runs: ArenaRecentRow[] }>(`/arena/recent?limit=${limit}`),
  arenaLedger: () => request<ArenaLedger>("/arena/ledger"),
  arenaVerify: (payload: Record<string, unknown>, envelope: ArenaCertificateEnvelope) =>
    request<ArenaVerifyResult>("/arena/verify", {
      method: "POST",
      body: JSON.stringify({ payload, envelope }),
    }),
  // ── STRATA / reverse-engineering method engine ──────────────────────────
  strataTargets: () => request<StrataCatalog>("/strata/targets"),
  strataCoverage: () => request<StrataCoverage>("/strata/coverage"),
  strataPlaybook: (targetId: string) =>
    request<StrataPlaybook>(`/strata/playbook/${encodeURIComponent(targetId)}`),
  strataPlan: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return request<StrataPlan>("/strata/plan", { method: "POST", body: form });
  },
  strataPlanSample: (sampleRef: string) =>
    request<StrataPlan>(`/strata/plan/sample/${encodeURIComponent(sampleRef)}`, {
      method: "POST",
    }),
  // ── CONSILIUM / model council + falsification ───────────────────────────
  councilStatus: () => request<CouncilStatus>("/council/status"),
  councilReport: () => request<CouncilStatus>("/council/report"),
  councilScore: (file: File, alpha = 0.05) => {
    const form = new FormData();
    form.append("file", file);
    return request<CouncilScore>(
      `/council/score?alpha=${alpha}&falsify=true`,
      { method: "POST", body: form },
    );
  },
  councilScoreSample: (sampleRef: string, alpha = 0.05) =>
    request<CouncilScore>(
      `/council/score/sample/${encodeURIComponent(sampleRef)}?alpha=${alpha}&falsify=true`,
      { method: "POST" },
    ),
  councilFalsify: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return request<FalsifierReceipt>("/council/falsify", { method: "POST", body: form });
  },
  // ── VERITAS / evidence-bound reporting ─────────────────────────────────
  veritasSchema: () => request<VeritasSchema>("/veritas/schema"),
  veritasBuild: (file: File, narrative = "") => {
    const form = new FormData();
    form.append("file", file);
    if (narrative) form.append("narrative", narrative);
    return request<VeritasReport>("/veritas/build", { method: "POST", body: form });
  },
  veritasVerify: (report: VeritasReport) =>
    request<VeritasVerify>("/veritas/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(report),
    }),
};

/** Build an authenticated media URL (`?token=`) for direct browser loading. */
export function mediaUrl(path: string): string {
  const token = getToken();
  const qs = token ? `?token=${encodeURIComponent(token)}` : "";
  return `/api/v1${path}${qs}`;
}

// Build the WebSocket URL for the live sandbox stream. Uses `ws://` in dev
// (http) and `wss://` in production (https) — hardcoding `wss` breaks on http.
// The stream is authenticated with the same JWT as the REST API, passed as a
// query parameter because the browser WebSocket API cannot set headers.
export function sandboxStreamUrl(
  runId: string,
  opts: { speed?: number; view?: "replay" | "live" } = {},
): string {
  const proto = window.location.protocol === "https:" ? "wss" : "ws";
  const speed = opts.speed ?? 1;
  const view = opts.view ?? "replay";
  const token = getToken();
  const auth = token ? `&token=${encodeURIComponent(token)}` : "";
  return `${proto}://${window.location.host}/api/v1/sandbox/runs/${runId}/stream?speed=${speed}&view=${view}${auth}`;
}

// Parse the `#oauth=token=..&user=..` fragment the backend redirects back with
// after a successful SSO login. Returns true when a session was restored.
export function consumeOAuthFragment(): boolean {
  const hash = window.location.hash;
  if (!hash || !hash.startsWith("#oauth=")) return false;
  try {
    const outer = new URLSearchParams(hash.slice(1));
    const inner = new URLSearchParams(outer.get("oauth") || "");
    const token = inner.get("token");
    const user = inner.get("user") ? JSON.parse(inner.get("user")!) : null;
    if (!token || !user?.username) return false;
    setSession(token, { username: user.username, role: user.role || "VIEWER" });
    window.history.replaceState(null, "", "/");
    return true;
  } catch {
    return false;
  }
}

export type AuthProviders = { local: boolean; keycloak: boolean; google: boolean };

export type AuthUser = { id?: number; username: string; email?: string; full_name?: string; role: string };

export type TokenResponse = { access_token: string; token_type: string; user: AuthUser };

export type RegisterPayload = {
  username: string;
  email: string;
  full_name: string;
  password: string;
};