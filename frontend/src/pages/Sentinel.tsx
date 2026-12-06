import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api";
import {
  btnGhost,
  btnPrimary,
  Card,
  EmptyState,
  ErrorText,
  PageHeader,
  pageCls,
  Spinner,
  StatCard,
} from "../components";
import { useToast } from "../components/Toast";
import type {
  SentinelConformal,
  SentinelPredictionSummary,
  SentinelStatus,
  SentinelVerdict,
  SentinelVerification,
} from "../types";

/* ── small helpers ──────────────────────────────────────────────────────── */
const number = (value: unknown): number | null =>
  typeof value === "number" && Number.isFinite(value) ? value : null;

const text = (value: unknown): string =>
  typeof value === "string" ? value : "";

const pct = (value: number | null, digits = 1): string =>
  value === null ? "—" : `${(value * 100).toFixed(digits)}%`;

const bytes = (value: number | undefined): string => {
  if (!value) return "—";
  if (value >= 1024 * 1024) return `${(value / 1024 / 1024).toFixed(1)} MB`;
  if (value >= 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${value} B`;
};

const TONE: Record<string, string> = {
  MALICIOUS: "text-red",
  SUSPICIOUS: "text-amber",
  UNCERTAIN: "text-sky-300",
  BENIGN: "text-green",
};

function CheckRow({ name, ok, detail }: { name: string; ok: boolean; detail?: string }) {
  return (
    <div className="flex items-start gap-3 border-t border-edge-1 py-2 first:border-t-0">
      <span
        className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full text-[10px] font-bold ${
          ok ? "bg-green-muted text-green" : "bg-red-muted text-red"
        }`}
        aria-hidden
      >
        {ok ? "✓" : "✕"}
      </span>
      <div className="min-w-0">
        <div className="font-mono text-[12px] text-ink-1">{name}</div>
        {detail && <div className="break-all text-[11px] text-ink-3">{detail}</div>}
      </div>
    </div>
  );
}

/* ── page ───────────────────────────────────────────────────────────────── */
export default function Sentinel() {
  const [status, setStatus] = useState<SentinelStatus | null>(null);
  const [statusError, setStatusError] = useState("");
  const [verdict, setVerdict] = useState<SentinelVerdict | null>(null);
  const [verification, setVerification] = useState<SentinelVerification | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [history, setHistory] = useState<SentinelPredictionSummary[]>([]);
  const [dragOver, setDragOver] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const toast = useToast();

  const loadStatus = useCallback(async () => {
    try {
      setStatus(await api.mlStatus());
      setStatusError("");
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : "Could not read model status");
    }
  }, []);

  const loadHistory = useCallback(async () => {
    try {
      const payload = await api.mlPredictions(8);
      setHistory(payload.predictions ?? []);
    } catch {
      // History is a convenience; a failure here must not block scoring.
      setHistory([]);
    }
  }, []);

  useEffect(() => {
    void loadStatus();
    void loadHistory();
  }, [loadStatus, loadHistory]);

  async function score(file: File) {
    setBusy(true);
    setError("");
    setVerdict(null);
    setVerification(null);
    try {
      const result = await api.mlPredict(file);
      setVerdict(result);
      toast.success(`Scored ${file.name} — ${result.verdict.label}`);
      void loadStatus();
      void loadHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scoring failed");
    } finally {
      setBusy(false);
    }
  }

  async function openPrediction(predictionId: string) {
    setError("");
    try {
      const payload = await api.mlPrediction(predictionId);
      setVerdict(fromStored(payload.prediction));
      setVerification(payload.verification);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load that verdict");
    }
  }

  async function verify() {
    if (!verdict?.prediction_id) return;
    try {
      const result = await api.mlVerify(verdict.prediction_id);
      setVerification(result);
      if (result.valid) {
        toast.success("Attestation verified");
      } else {
        toast.error("Attestation FAILED verification", result.reason);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Verification failed");
    }
  }

  async function downloadBundle() {
    if (!verdict?.prediction_id) return;
    try {
      const bundle = await api.mlBundle(verdict.prediction_id);
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `${verdict.prediction_id}.attestation.json`;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not download the bundle");
    }
  }

  const metrics = status?.metrics ?? {};
  const heldOut = metrics.held_out === true;
  const bands = status?.thresholds ?? {};
  const coverage = verdict?.coverage ?? {};
  const groups = verdict?.feature_groups ?? [];
  const maxContribution = Math.max(1e-9, ...groups.map((g) => Math.abs(g.contribution)));

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="Sentinel ML"
        title="Local model console"
        desc="A CPU-only EMBER-style classifier that runs on this host. Every verdict is explainable (per-feature contributions) and signed (Ed25519) — and the platform withholds a negative result when the model could not see most of the file."
        actions={
          <>
            <button className={btnGhost} onClick={() => void loadStatus()}>
              Refresh status
            </button>
            <button
              className={btnPrimary}
              onClick={() => inputRef.current?.click()}
              disabled={busy || !status?.available}
            >
              {busy ? "Scoring…" : "Score a PE file"}
            </button>
          </>
        }
      />

      {statusError && <ErrorText message={statusError} />}

      {status && !status.available && (
        <Card title="Model unavailable">
          <p className="text-sm text-ink-2">{status.reason}</p>
          <p className="mt-3 text-xs text-ink-3">
            The machine-learning stage is recorded as <span className="font-mono">SKIPPED</span> and
            the rest of the pipeline is unaffected. Install a model with{" "}
            <span className="font-mono">scripts/fetch_ember.py</span> (upstream) or{" "}
            <span className="font-mono">scripts/train_sentinel.py --install</span> (local), then
            reload.
          </p>
        </Card>
      )}

      {status?.available && (
        <div className="grid gap-5 lg:grid-cols-3">
          <Card title="Model" className="lg:col-span-2">
            <div className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
              <Fact label="Name" value={text(status.model.name) || "—"} />
              <Fact label="Version" value={text(status.model.version) || "—"} />
              <Fact label="Algorithm" value={text(status.model.algorithm) || "—"} />
              <Fact
                label="Features"
                value={`v${status.model.feature_version ?? "?"} · ${status.model.feature_count ?? "?"} dims`}
              />
              <Fact label="License" value={text(status.model.license) || "—"} />
              <Fact label="Source" value={text(status.model.source) || "—"} mono />
            </div>
            <div className="mt-4 border-t border-edge-1 pt-3">
              <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
                Model SHA-256
              </div>
              <div className="mt-1 break-all font-mono text-[11.5px] text-ink-2">
                {status.integrity.model_sha256 ?? "—"}
              </div>
            </div>
            {status.warnings.length > 0 && (
              <ul className="mt-4 space-y-1.5 rounded-lg border border-amber-500/30 bg-amber-muted px-4 py-3">
                {status.warnings.map((warning) => (
                  <li key={warning} className="text-[12px] text-amber">
                    {warning}
                  </li>
                ))}
              </ul>
            )}
          </Card>

          <Card title="Integrity">
            <div className="-mt-1">
              <CheckRow
                name="digest matches manifest"
                ok={Boolean(status.integrity.digest_matches)}
                detail={`declared ${(status.integrity.declared_sha256 ?? "").slice(0, 16)}…`}
              />
              <CheckRow
                name="manifest signature"
                ok={Boolean(status.integrity.signature_valid)}
                detail={`${status.attestation?.algorithm ?? "Ed25519"} key ${
                  status.integrity.signature_key_id ?? "—"
                }`}
              />
              <CheckRow
                name="trusted artefact"
                ok={Boolean(status.integrity.trusted)}
                detail={
                  status.integrity.trusted
                    ? "signature and digest agree"
                    : "not trusted — predictions refused"
                }
              />
            </div>
            <div className="mt-4 border-t border-edge-1 pt-3 text-[11px] leading-relaxed text-ink-3">
              The signature proves this installation imported and signs these exact bytes. It is not
              Elastic's signature, and it does not assert that the model is correct.
            </div>
          </Card>
        </div>
      )}

      {status?.available && (
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          {heldOut ? (
            <>
              <StatCard label="ROC AUC (held out)" value={number(metrics.roc_auc)?.toFixed(4) ?? "—"} />
              <StatCard label="Precision" value={pct(number(metrics.precision))} />
              <StatCard label="Recall" value={pct(number(metrics.recall))} />
              <StatCard label="F1" value={number(metrics.f1)?.toFixed(4) ?? "—"} />
            </>
          ) : (
            <>
              <StatCard label="Predictions" value={status.predictions ?? 0} />
              <StatCard label="Decision band" value={pct(bands.decision ?? null, 0)} />
              <StatCard label="Malicious band" value={pct(bands.malicious ?? null, 0)} />
              <StatCard label="Models" value={status.models_registered ?? 0} />
            </>
          )}
        </div>
      )}

      {status?.available && !heldOut && (
        <div className="rounded-xl border border-sky-500/25 bg-blue-muted px-5 py-4 text-[12px] leading-relaxed text-sky-200">
          <span className="font-semibold">Upstream benchmark model.</span> The manifest records no
          locally measured metrics, because the published EMBER test split ships without labels. Run{" "}
          <span className="font-mono">scripts/verify_sentinel.py --benchmark</span> to measure it on a
          balanced labelled sample, or{" "}
          <span className="font-mono">scripts/train_sentinel.py --install</span> to train and measure
          a model of your own.
        </div>
      )}

      <div
        onDragOver={(event) => {
          event.preventDefault();
          setDragOver(true);
        }}
        onDragLeave={() => setDragOver(false)}
        onDrop={(event) => {
          event.preventDefault();
          setDragOver(false);
          const file = event.dataTransfer.files?.[0];
          if (file) void score(file);
        }}
        className={`rounded-xl border border-dashed px-6 py-8 text-center transition-colors ${
          dragOver ? "border-accent bg-accent/5" : "border-edge-2/80"
        }`}
      >
        <input
          ref={inputRef}
          type="file"
          className="hidden"
          onChange={(event) => {
            const file = event.target.files?.[0];
            if (file) void score(file);
            event.target.value = "";
          }}
        />
        <div className="text-sm font-semibold text-ink-0">
          Drop a Windows PE here to score it
        </div>
        <div className="mt-1 text-xs text-ink-2">
          The file is read into memory and discarded. Only its SHA-256, feature digest and signed
          verdict are stored — never the bytes.
        </div>
        {busy && (
          <div className="mt-4">
            <Spinner label="Extracting EMBER features and scoring…" />
          </div>
        )}
      </div>

      {error && <ErrorText message={error} />}

      {history.length > 0 && (
        <Card title="Recent verdicts" right={<span className="text-[11px] text-ink-3">signed and stored</span>}>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-[10px] uppercase tracking-[0.16em] text-ink-3">
                  <th className="py-1.5 pr-4 font-semibold">Prediction</th>
                  <th className="py-1.5 pr-4 font-semibold">Sample</th>
                  <th className="py-1.5 pr-4 font-semibold">Verdict</th>
                  <th className="py-1.5 pr-4 font-semibold">Probability</th>
                  <th className="py-1.5 pr-4 font-semibold">Model</th>
                  <th className="py-1.5 font-semibold" />
                </tr>
              </thead>
              <tbody>
                {history.map((entry) => (
                  <tr
                    key={entry.prediction_id}
                    className="border-t border-edge-1 transition-colors hover:bg-surface-3/40"
                  >
                    <td className="py-2 pr-4 font-mono text-[11.5px] text-ink-1">
                      {entry.prediction_id}
                    </td>
                    <td className="py-2 pr-4 font-mono text-[11px] text-ink-3">
                      {entry.sample?.sha256?.slice(0, 16)}…
                    </td>
                    <td className={`py-2 pr-4 text-[12px] font-semibold ${TONE[entry.verdict.label] ?? ""}`}>
                      {entry.verdict.label}
                      {entry.verdict.coverage_withheld && (
                        <span className="ml-2 rounded bg-amber-muted px-1.5 py-0.5 text-[10px] text-amber">
                          withheld
                        </span>
                      )}
                    </td>
                    <td className="py-2 pr-4 font-mono text-[11.5px] text-ink-2">
                      {entry.verdict.calibrated_probability?.toFixed(4)}
                    </td>
                    <td className="py-2 pr-4 font-mono text-[11px] text-ink-3">
                      {entry.model?.version}
                    </td>
                    <td className="py-2 text-right">
                      <button
                        className="text-[11.5px] font-semibold text-accent hover:underline"
                        onClick={() => void openPrediction(entry.prediction_id)}
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {verdict && (
        <div className="grid gap-5 lg:grid-cols-3">
          <Card title="Verdict" className="lg:col-span-2">
            <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
              <div>
                <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
                  Label
                </div>
                <div className={`mt-1 display text-2xl font-bold ${TONE[verdict.verdict.label] ?? ""}`}>
                  {verdict.verdict.label}
                </div>
              </div>
              <div>
                <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
                  Calibrated probability
                </div>
                <div className="mt-1 font-mono text-2xl font-bold text-ink-0">
                  {verdict.probabilities.calibrated.toFixed(4)}
                </div>
              </div>
              <div>
                <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
                  Confidence
                </div>
                <div className="mt-1 font-mono text-2xl font-bold text-ink-0">
                  {verdict.verdict.confidence.toFixed(3)}
                </div>
              </div>
              <div>
                <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
                  Decision threshold
                </div>
                <div className="mt-1 font-mono text-2xl font-bold text-ink-0">
                  {verdict.verdict.threshold.toFixed(2)}
                </div>
              </div>
            </div>

            <div className="mt-5">
              <div className="flex justify-between text-[10px] font-semibold uppercase tracking-[0.16em] text-ink-3">
                <span>closed the file</span>
                <span>malicious</span>
              </div>
              <div className="relative mt-1.5 h-2.5 overflow-hidden rounded-full bg-surface-3">
                <div
                  className={`h-full rounded-full ${
                    verdict.verdict.label === "MALICIOUS"
                      ? "bg-red"
                      : verdict.verdict.label === "SUSPICIOUS"
                        ? "bg-amber"
                        : verdict.verdict.label === "UNCERTAIN"
                          ? "bg-sky-400"
                          : "bg-green"
                  }`}
                  style={{ width: `${Math.max(2, verdict.probabilities.calibrated * 100)}%` }}
                />
              </div>
              <div className="mt-1.5 text-[11px] text-ink-3">
                raw {verdict.probabilities.raw.toFixed(6)}
                {verdict.probabilities.calibration_applied ? " · isotonic calibration applied" : ""}
                {" · "}
                {verdict.verdict.confidence_basis}
              </div>
            </div>

            <ConformalBlock conformal={verdict.conformal} />

            {verdict.verdict.coverage_withheld && (
              <div className="mt-5 rounded-lg border border-amber-500/30 bg-amber-muted px-4 py-3 text-[12px] leading-relaxed text-amber">
                <div className="font-semibold">Negative verdict withheld</div>
                <p className="mt-1">{verdict.verdict.coverage_reason}</p>
              </div>
            )}

            {verdict.warnings.length > 0 && (
              <ul className="mt-4 space-y-1.5">
                {verdict.warnings.map((warning) => (
                  <li
                    key={warning}
                    className="rounded-lg border border-amber-500/25 bg-amber-muted px-4 py-2 text-[12px] text-amber"
                  >
                    {warning}
                  </li>
                ))}
              </ul>
            )}

            <div className="mt-5 grid gap-x-6 gap-y-3 border-t border-edge-1 pt-4 sm:grid-cols-2">
              <Fact label="File" value={verdict.sample.filename || "—"} />
              <Fact label="Size" value={bytes(verdict.sample.size)} />
              <Fact label="Sample SHA-256" value={verdict.sample.sha256} mono breakAll />
              <Fact label="Feature SHA-256" value={verdict.feature_sha256} mono breakAll />
            </div>
          </Card>

          <Card title="Feature coverage">
            <div className="text-[11px] leading-relaxed text-ink-2">
              EMBER features describe PE headers, sections, imports and data directories. Bytes after
              the last section are an overlay the model never sees.
            </div>
            <div className="mt-4 space-y-2">
              <Meter
                label="Described by PE structures"
                value={number(coverage.mapped_ratio)}
                tone={coverage.low_coverage ? "bg-amber" : "bg-green"}
              />
              <Meter
                label="Overlay (unscored)"
                value={number(coverage.overlay_ratio)}
                tone="bg-red"
              />
            </div>
            <div className="mt-4 space-y-1.5 border-t border-edge-1 pt-3 text-[11.5px] text-ink-2">
              <div className="flex justify-between">
                <span>Mapped bytes</span>
                <span className="font-mono">{bytes(coverage.mapped_bytes)}</span>
              </div>
              <div className="flex justify-between">
                <span>Overlay bytes</span>
                <span className="font-mono">{bytes(coverage.overlay_bytes)}</span>
              </div>
              <div className="flex justify-between">
                <span>Overlay entropy</span>
                <span className="font-mono">{coverage.overlay_entropy?.toFixed(2) ?? "—"}</span>
              </div>
            </div>
          </Card>
        </div>
      )}

      {verdict && verdict.fusion && (verdict.fusion.signals?.length ?? 0) > 0 && (
        <Card title="Fusion with deterministic evidence">
          <div className="flex flex-wrap items-center gap-3">
            <span className="rounded-md border border-edge-2 bg-surface-3 px-2.5 py-1 font-mono text-[11px] uppercase tracking-wider text-ink-1">
              {verdict.fusion.agreement ?? "not fused"}
            </span>
            {verdict.fusion.requires_review && (
              <span className="rounded-md border border-amber-500/30 bg-amber-muted px-2.5 py-1 text-[11px] font-semibold text-amber">
                analyst review required
              </span>
            )}
            <span className="text-[12px] text-ink-2">{verdict.fusion.summary}</span>
          </div>
          {verdict.fusion.signals && (
            <div className="mt-4 overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-[10px] uppercase tracking-[0.16em] text-ink-3">
                    <th className="py-1.5 pr-4 font-semibold">Signal</th>
                    <th className="py-1.5 pr-4 font-semibold">Positive</th>
                    <th className="py-1.5 font-semibold">Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {verdict.fusion.signals.map((signal) => (
                    <tr key={signal.name} className="border-t border-edge-1">
                      <td className="py-2 pr-4 font-mono text-[11.5px] text-ink-1">{signal.name}</td>
                      <td className="py-2 pr-4">
                        <span className={signal.positive ? "text-amber" : "text-ink-3"}>
                          {signal.positive ? "yes" : "no"}
                        </span>
                      </td>
                      <td className="py-2 text-[12px] text-ink-2">{signal.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="mt-3 text-[11px] text-ink-3">{verdict.fusion.note}</p>
        </Card>
      )}

      {verdict && groups.length > 0 && (
        <div className="grid gap-5 lg:grid-cols-2">
          <Card title="Why this score">
            <div className="space-y-2.5">
              {groups.map((group) => (
                <div key={group.name}>
                  <div className="flex items-baseline justify-between text-[12px]">
                    <span className="text-ink-1">{group.label || group.name}</span>
                    <span
                      className={`font-mono text-[11.5px] ${
                        group.contribution > 0 ? "text-red" : "text-green"
                      }`}
                    >
                      {group.contribution > 0 ? "+" : ""}
                      {group.contribution.toFixed(3)}
                    </span>
                  </div>
                  <div className="mt-1 flex h-1.5 overflow-hidden rounded-full bg-surface-3">
                    <div
                      className={`h-full ${group.contribution > 0 ? "bg-red" : "bg-green"}`}
                      style={{ width: `${(Math.abs(group.contribution) / maxContribution) * 100}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
            <p className="mt-4 text-[11px] text-ink-3">
              Contributions are in LightGBM log-odds space. Positive pushes toward malicious.
            </p>
          </Card>

          <Card title="Top contributing features">
            <div className="max-h-[320px] space-y-2 overflow-y-auto pr-1">
              {verdict.top_features.map((feature) => (
                <div
                  key={feature.index}
                  className="flex items-start justify-between gap-3 border-b border-edge-1 pb-2 last:border-b-0"
                >
                  <div className="min-w-0">
                    <div className="truncate text-[12px] text-ink-1">{feature.description}</div>
                    <div className="font-mono text-[10.5px] text-ink-3">
                      {feature.group} · value {feature.value.toFixed(3)}
                    </div>
                  </div>
                  <span
                    className={`shrink-0 font-mono text-[11.5px] ${
                      feature.contribution > 0 ? "text-red" : "text-green"
                    }`}
                  >
                    {feature.contribution > 0 ? "+" : ""}
                    {feature.contribution.toFixed(3)}
                  </span>
                </div>
              ))}
            </div>
          </Card>
        </div>
      )}

      {verdict && verdict.prediction_id && (
        <Card
          title="Signed attestation"
          right={
            <>
              <button className={btnGhost} onClick={() => void verify()}>
                Verify
              </button>
              <button className={btnGhost} onClick={() => void downloadBundle()}>
                Download bundle
              </button>
            </>
          }
        >
          <div className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
            <Fact label="Prediction ID" value={verdict.prediction_id} mono />
            <Fact label="Key ID" value={verdict.attestation?.key_id ?? "—"} mono />
            <Fact label="Payload SHA-256" value={verdict.attestation_sha256 ?? "—"} mono breakAll />
            <Fact label="Signed at" value={verdict.attestation?.signed_at ?? "—"} mono />
          </div>
          {verification && (
            <div className="mt-4 border-t border-edge-1 pt-3">
              <div
                className={`mb-2 text-[12px] font-semibold ${
                  verification.valid ? "text-green" : "text-red"
                }`}
              >
                {verification.valid
                  ? "All checks passed — this verdict is unmodified."
                  : `Verification failed: ${verification.reason}`}
              </div>
              <div className="-mt-1">
                {verification.checks.map((check) => (
                  <CheckRow
                    key={check.name}
                    name={check.name}
                    ok={check.ok}
                    detail={check.detail}
                  />
                ))}
              </div>
            </div>
          )}
          <p className="mt-3 text-[11px] leading-relaxed text-ink-3">
            Anyone holding the installation's public key can recompute the canonical payload digest
            and check the signature. It proves provenance and integrity — never correctness.
          </p>
        </Card>
      )}

      {!status?.available && !statusError && !status && (
        <EmptyState title="Reading model status…" hint="Contacting the local API." />
      )}
    </div>
  );
}

/* ── risk-controlled decision ───────────────────────────────────────────── */
const TRIAGE_TONE: Record<string, string> = {
  ESCALATE: "border-red-500/40 bg-red-muted text-red",
  CLEAR: "border-emerald-500/40 bg-green-muted text-green",
  REVIEW: "border-sky-500/30 bg-blue-muted text-sky-300",
};

function ConformalBlock({ conformal }: { conformal?: SentinelConformal }) {
  if (!conformal) return null;
  if (!conformal.available) {
    return (
      <div className="mt-5 rounded-lg border border-edge-1 bg-surface-3/30 px-4 py-3 text-[11.5px] leading-relaxed text-ink-3">
        <span className="font-semibold text-ink-2">No risk-controlled decision. </span>
        {conformal.reason}
      </div>
    );
  }
  const members = conformal.prediction_set ?? [];
  const triage = conformal.triage;
  const tone = TRIAGE_TONE[triage?.decision ?? "REVIEW"] ?? TRIAGE_TONE.REVIEW;
  return (
    <div className="mt-5 rounded-lg border border-edge-1 bg-surface-2/40 px-4 py-3">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">
          Prediction set · α={conformal.alpha}
        </div>
        <div className="flex items-center gap-1.5">
          {members.length === 0 ? (
            <span className="rounded-md border border-edge-2 px-2 py-0.5 font-mono text-[11px] text-ink-3">
              ∅ no label survives
            </span>
          ) : (
            members.map((label) => (
              <span
                key={label}
                className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                  label === "MALICIOUS"
                    ? "border-red-500/40 bg-red-muted text-red"
                    : "border-emerald-500/40 bg-green-muted text-green"
                }`}
              >
                {label}
              </span>
            ))
          )}
        </div>
        {triage && (
          <span className={`rounded-md border px-2 py-0.5 text-[11px] font-bold tracking-wide ${tone}`}>
            {triage.decision}
          </span>
        )}
        <span className="font-mono text-[11px] text-ink-3">
          ≥{Math.round((conformal.guarantee ?? 0) * 100)}% coverage
        </span>
      </div>
      {triage && (
        <p className="mt-2 text-[11.5px] leading-relaxed text-ink-2">
          {triage.reason}
        </p>
      )}
      <p className="mt-1.5 text-[10.5px] text-ink-3">{conformal.note}</p>
    </div>
  );
}

/* ── stored verdict → the same view model as a fresh score ──────────────── */
function fromStored(stored: SentinelPredictionSummary): SentinelVerdict {
  const bands = stored.verdict.bands ?? {};
  return {
    available: true,
    reason: "",
    sample: stored.sample,
    model: {
      name: stored.model.name,
      version: stored.model.version,
      algorithm: stored.model.algorithm ?? "LightGBM",
      sha256: stored.model.sha256,
      manifest_sha256: "",
      feature_version: stored.model.feature_version,
      feature_count: stored.model.feature_count ?? 0,
      signature_valid: stored.model.signature_valid,
      signature_key_id: stored.attestation?.envelope?.key_id ?? "",
      source: "",
      license: "",
    },
    coverage: stored.coverage ?? {},
    probabilities: {
      raw: stored.verdict.probability,
      calibrated: stored.verdict.calibrated_probability,
      calibration_applied: false,
    },
    verdict: {
      label: stored.verdict.label,
      is_malicious: stored.verdict.label === "MALICIOUS",
      threshold: stored.verdict.threshold,
      bands: {
        uncertain_low: bands.uncertain_low ?? 0.35,
        decision: bands.decision ?? 0.5,
        malicious: bands.malicious ?? 0.9,
      },
      confidence: stored.verdict.confidence,
      confidence_basis: "stored attested verdict",
      coverage_withheld: Boolean(stored.verdict.coverage_withheld),
      coverage_reason: stored.verdict.coverage_reason ?? "",
    },
    feature_sha256: stored.feature_sha256,
    feature_groups: stored.feature_groups ?? [],
    top_features: stored.top_features ?? [],
    fusion: stored.fusion,
    conformal: stored.conformal,
    warnings: stored.warnings ?? [],
    prediction_id: stored.prediction_id,
    attestation: stored.attestation?.envelope,
    attestation_sha256: stored.attestation?.payload_sha256,
  };
}

/* ── tiny presentational pieces ─────────────────────────────────────────── */
function Fact({
  label,
  value,
  mono = false,
  breakAll = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
  breakAll?: boolean;
}) {
  return (
    <div className="min-w-0">
      <div className="text-[10px] font-bold uppercase tracking-[0.18em] text-ink-3">{label}</div>
      <div
        className={`mt-0.5 text-[12.5px] text-ink-1 ${mono ? "font-mono" : ""} ${
          breakAll ? "break-all" : "truncate"
        }`}
        title={value}
      >
        {value}
      </div>
    </div>
  );
}

function Meter({ label, value, tone }: { label: string; value: number | null; tone: string }) {
  return (
    <div>
      <div className="flex justify-between text-[11.5px] text-ink-2">
        <span>{label}</span>
        <span className="font-mono">{pct(value)}</span>
      </div>
      <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-surface-3">
        <div
          className={`h-full ${tone}`}
          style={{ width: `${Math.min(100, Math.max(0, (value ?? 0) * 100))}%` }}
        />
      </div>
    </div>
  );
}
