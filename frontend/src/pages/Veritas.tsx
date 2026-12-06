import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api";
import {
  Card,
  EmptyState,
  ErrorText,
  PageHeader,
  Spinner,
  btnPrimary,
  pageCls,
} from "../components";
import { useToast } from "../components/Toast";
import type {
  VeritasAttestation,
  VeritasClaim,
  VeritasReport,
  VeritasSchema,
  VeritasVerify,
} from "../types";

/* ══════════════════════════════════════════════════════════════════════════
   VERITAS — evidence-bound reporting

   The report is where accuracy dies. A model gives structured facts; the
   narrative adds sentences, and one of them can be false while looking exactly
   like the others. VERITAS handles that as an integrity problem:

   · every observation is indexed with a SHA-256 digest;
   · every claim must bind to one of those observations;
   · a claim with no binding is STRUCK, never silently kept;
   · every claim is a Merkle leaf, and the root is Ed25519-signed.

   The line to land on stage: an AI report that cannot hallucinate, because it
   deletes every sentence it cannot prove — and lets you verify the deletion.
   ══════════════════════════════════════════════════════════════════════════ */

const TONE: Record<string, { badge: string; row: string; label: string }> = {
  supported: {
    badge: "border-green/40 bg-green-muted text-green",
    row: "border-edge-1 bg-surface-0/50",
    label: "proven",
  },
  partial: {
    badge: "border-blue/40 bg-blue-muted text-blue",
    row: "border-blue/25 bg-blue-muted/20",
    label: "weak link",
  },
  unsupported: {
    badge: "border-red/40 bg-red-muted text-red",
    row: "border-red/30 bg-red-muted/20",
    label: "struck",
  },
  context: {
    badge: "border-edge-2 bg-surface-2 text-ink-3",
    row: "border-edge-1 bg-surface-0/30",
    label: "context",
  },
};

function tone(kind: string) {
  return TONE[kind] ?? TONE.context;
}

const SAMPLE_NARRATIVE = [
  "The artefact is a Windows executable identified by its PE header.",
  "The six-classifier consensus returned a MALICIOUS verdict.",
  "This sample is conclusively an APT28 state-sponsored implant deployed in 2024.",
  "It was signed with a stolen certificate and contacted a command server in Moscow.",
].join("\n");

function short(value: string, head = 12, tail = 8) {
  if (!value) return "—";
  return value.length <= head + tail + 1 ? value : `${value.slice(0, head)}…${value.slice(-tail)}`;
}

/* ── support ring ────────────────────────────────────────────────────────── */
function CoverageRing({ ratio, total }: { ratio: number; total: number }) {
  const circumference = 2 * Math.PI * 44;
  const filled = Math.max(0, Math.min(1, ratio)) * circumference;
  return (
    <div className="relative h-[108px] w-[108px] shrink-0">
      <svg viewBox="0 0 108 108" className="h-full w-full -rotate-90">
        <circle cx="54" cy="54" r="44" fill="none" stroke="var(--color-surface-3)" strokeWidth="9" />
        <circle
          cx="54"
          cy="54"
          r="44"
          fill="none"
          stroke="var(--color-accent)"
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={`${filled} ${circumference}`}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-mono text-[17px] font-bold text-ink-0">
          {total ? `${Math.round(ratio * 100)}%` : "—"}
        </span>
        <span className="text-[9px] uppercase tracking-[0.14em] text-ink-3">provable</span>
      </div>
    </div>
  );
}

/* ── one claim ───────────────────────────────────────────────────────────── */
function ClaimRow({ claim, evidence }: { claim: VeritasClaim; evidence: Map<string, string> }) {
  const [open, setOpen] = useState(false);
  const t = tone(claim.support);
  const struck = claim.support === "unsupported";
  return (
    <div className={`rounded-lg border ${t.row} transition-colors`}>
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        className="flex w-full items-start gap-3 px-3 py-2.5 text-left"
      >
        <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center font-mono text-[10px] text-ink-3">
          {open ? "−" : "+"}
        </span>
        <span className="min-w-0 flex-1">
          <span
            className={`block text-[11.5px] leading-relaxed ${
              struck ? "text-ink-3 line-through decoration-red/70" : "text-ink-0"
            }`}
          >
            {claim.text}
          </span>
          <span className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[9px] text-ink-3">
            <span>{claim.kind_label}</span>
            <span className="text-edge-2">·</span>
            <span>source {claim.source}</span>
            <span className="text-edge-2">·</span>
            <span className="font-mono">{claim.id}</span>
          </span>
        </span>
        <span className={`shrink-0 rounded border px-1.5 py-0.5 text-[9px] font-bold uppercase ${t.badge}`}>
          {t.label}
        </span>
      </button>
      {open && (
        <div className="border-t border-edge-1 px-3 py-2.5">
          {claim.evidence.length === 0 ? (
            <div className="text-[10px] leading-relaxed text-ink-3">
              No observation could be bound to this sentence. It is excluded from the provable
              narrative and struck above — the platform does not leave it in as if it were fact.
            </div>
          ) : (
            <div className="space-y-1.5">
              {claim.evidence.map((ref) => (
                <div key={ref} className="flex items-start gap-2 font-mono text-[9.5px]">
                  <span className="shrink-0 text-accent">{ref}</span>
                  <span className="min-w-0 flex-1 truncate text-ink-3">
                    {evidence.get(ref) ?? "not indexed"}
                  </span>
                  <span
                    className="shrink-0 text-ink-3"
                    title={(evidence.get(`${ref}::sha`) as string) ?? ""}
                  >
                    {short((evidence.get(`${ref}::sha`) as string) ?? "", 8, 6)}
                  </span>
                </div>
              ))}
            </div>
          )}
          <div className="mt-2 border-t border-edge-1 pt-2 font-mono text-[9px] text-ink-3">
            leaf {short(claim.leaf_sha256, 16, 12)} · {claim.proof.length} Merkle proof step(s)
          </div>
        </div>
      )}
    </div>
  );
}

/* ── attestation panel ───────────────────────────────────────────────────── */
function AttestationPanel({
  attestation,
  root,
  verify,
  onVerify,
  busy,
}: {
  attestation: VeritasAttestation;
  root: string;
  verify: VeritasVerify | null;
  onVerify: () => void;
  busy: boolean;
}) {
  return (
    <Card
      title="Merkle root & attestation"
      right={
        <button
          type="button"
          onClick={onVerify}
          disabled={busy}
          className="rounded border border-accent/40 bg-accent-muted/30 px-2 py-1 text-[10px] font-bold uppercase tracking-[0.12em] text-accent disabled:opacity-50"
        >
          {busy ? "Verifying…" : "Verify ledger"}
        </button>
      }
    >
      <div className="space-y-2.5">
        <div className="rounded-lg border border-edge-1 bg-surface-0/60 px-3 py-2.5">
          <div className="text-[9px] font-bold uppercase tracking-[0.16em] text-ink-3">Merkle root</div>
          <div className="mt-1 break-all font-mono text-[10.5px] text-ink-0">{root}</div>
        </div>
        <div className="grid grid-cols-2 gap-2 text-[10px]">
          <div className="rounded border border-edge-1 px-2.5 py-2">
            <div className="text-[9px] uppercase tracking-[0.12em] text-ink-3">algorithm</div>
            <div className="mt-0.5 font-mono text-ink-1">{attestation.algorithm} · SHA-256</div>
          </div>
          <div className="rounded border border-edge-1 px-2.5 py-2">
            <div className="text-[9px] uppercase tracking-[0.12em] text-ink-3">key id</div>
            <div className="mt-0.5 font-mono text-ink-1">{attestation.key_id}</div>
          </div>
        </div>
        {verify && (
          <div
            className={`rounded-lg border px-3 py-2.5 text-[10.5px] leading-relaxed ${
              verify.valid
                ? "border-green/40 bg-green-muted text-green"
                : "border-red/40 bg-red-muted text-red"
            }`}
          >
            <span className="font-bold">{verify.valid ? "INTACT" : "REJECTED"}</span>
            <span className="text-ink-1"> — {verify.verdict}</span>
            <div className="mt-1.5 space-y-0.5">
              {verify.checks.map((check) => (
                <div key={check.name} className="flex items-center gap-1.5 font-mono text-[9px] text-ink-3">
                  <span className={check.ok ? "text-green" : "text-red"}>{check.ok ? "✓" : "✗"}</span>
                  <span>{check.name}</span>
                </div>
              ))}
            </div>
          </div>
        )}
        <p className="text-[9.5px] leading-relaxed text-ink-3">
          The signature binds the sample hash, every claim and the Merkle root. It proves the ledger
          was not changed after it was issued — never that a supported observation is correct.
        </p>
      </div>
    </Card>
  );
}

/* ── page ────────────────────────────────────────────────────────────────── */
export default function Veritas() {
  const toast = useToast();
  const inputRef = useRef<HTMLInputElement>(null);
  const [schema, setSchema] = useState<VeritasSchema | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [narrative, setNarrative] = useState("");
  const [report, setReport] = useState<VeritasReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [verify, setVerify] = useState<VeritasVerify | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    api
      .veritasSchema()
      .then((value) => {
        if (live) setSchema(value);
      })
      .catch(() => {
        if (live) setSchema(null);
      });
    return () => {
      live = false;
    };
  }, []);

  const run = useCallback(async () => {
    if (!file) return;
    setBusy(true);
    setError(null);
    setVerify(null);
    try {
      const result = await api.veritasBuild(file, narrative);
      setReport(result);
      toast.success(
        result.coverage.unsupported
          ? `${result.coverage.unsupported} unprovable claim(s) struck`
          : "Ledger built and signed",
      );
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not build the report");
    } finally {
      setBusy(false);
    }
  }, [file, narrative, toast]);

  const runVerify = useCallback(async () => {
    if (!report) return;
    setVerifyBusy(true);
    try {
      const result = await api.veritasVerify(report);
      setVerify(result);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not verify the ledger");
    } finally {
      setVerifyBusy(false);
    }
  }, [report]);

  const evidence = new Map<string, string>();
  for (const row of report?.evidence ?? []) {
    evidence.set(row.id, row.label);
    evidence.set(`${row.id}::sha`, row.sha256);
  }
  const claims = report?.claims ?? [];
  const struck = claims.filter((claim) => claim.support === "unsupported");
  const proven = claims.filter((claim) => claim.support === "supported" || claim.support === "partial");

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="VERITAS · evidence-bound reporting"
        title="A report that deletes its own hallucinations"
        desc="Every sentence must cite an observation. Anything it cannot prove is struck, and the surviving ledger is Merkle-attested so you can verify it without trusting us."
        actions={
          <span className="rounded-full border border-edge-2 bg-surface-1 px-3 py-1.5 font-mono text-[10px] text-ink-3">
            {schema?.engine ?? "smahg.veritas/v1"}
          </span>
        }
      />

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(360px,0.8fr)]">
        <Card title="Build a ledger">
          <div className="space-y-3">
            <div
              role="button"
              tabIndex={0}
              onClick={() => inputRef.current?.click()}
              onKeyDown={(event) => {
                if (event.key === "Enter" || event.key === " ") inputRef.current?.click();
              }}
              onDragOver={(event) => event.preventDefault()}
              onDrop={(event) => {
                event.preventDefault();
                const dropped = event.dataTransfer.files?.[0];
                if (dropped) setFile(dropped);
              }}
              className="cursor-pointer rounded-lg border border-dashed border-edge-2 bg-surface-0/40 px-4 py-5 text-center transition-colors hover:border-accent/60"
            >
              <div className="text-[11px] font-semibold text-ink-1">
                {file ? file.name : "Drop an artefact, or click to browse"}
              </div>
              <div className="mt-1 text-[9.5px] text-ink-3">
                {file
                  ? `${file.size.toLocaleString()} bytes · ready to audit`
                  : "A bounded autopsy runs locally; bytes never leave the host"}
              </div>
              <input
                ref={inputRef}
                type="file"
                className="hidden"
                onChange={(event) => setFile(event.target.files?.[0] ?? null)}
              />
            </div>

            <div>
              <div className="mb-1.5 flex items-baseline justify-between">
                <label htmlFor="veritas-narrative" className="text-[10px] font-bold uppercase tracking-[0.14em] text-ink-3">
                  Narrative to audit <span className="normal-case tracking-normal">(optional)</span>
                </label>
                <button
                  type="button"
                  onClick={() => setNarrative(SAMPLE_NARRATIVE)}
                  className="text-[9.5px] text-accent hover:underline"
                >
                  load an untrustworthy example
                </button>
              </div>
              <textarea
                id="veritas-narrative"
                value={narrative}
                onChange={(event) => setNarrative(event.target.value)}
                rows={5}
                placeholder="Paste an analyst or model conclusion. Each sentence will be bound to evidence or struck."
                className="w-full resize-y rounded-lg border border-edge-1 bg-surface-0/60 px-3 py-2 text-[11px] leading-relaxed text-ink-0 placeholder:text-ink-3 focus:border-accent focus:outline-none"
              />
              <p className="mt-1 text-[9px] leading-relaxed text-ink-3">
                Use <span className="font-mono text-accent">[ev:evidence.id]</span> to bind a sentence
                explicitly. Otherwise it needs two distinctive words shared with a real observation.
              </p>
            </div>

            {error && <ErrorText message={error} />}
            <button
              type="button"
              onClick={run}
              disabled={!file || busy}
              className={`${btnPrimary} w-full justify-center disabled:opacity-50`}
            >
              {busy ? <Spinner label="Building ledger…" /> : "Build evidence-bound report"}
            </button>
          </div>
        </Card>

        <Card title="What VERITAS enforces">
          <div className="space-y-2.5">
            {(schema?.support_states ?? []).map((state) => (
              <div key={state.id} className="flex items-start gap-2.5">
                <span className={`mt-1 h-2 w-2 shrink-0 rounded-full ${tone(state.id).badge.split(" ")[0]}`} />
                <div>
                  <div className="font-mono text-[10px] text-ink-0">{state.id}</div>
                  <div className="text-[10px] leading-relaxed text-ink-3">{state.meaning}</div>
                </div>
              </div>
            ))}
            {schema && (
              <div className="border-t border-edge-1 pt-2.5 text-[9.5px] leading-relaxed text-ink-3">
                {schema.binding_rule}
              </div>
            )}
          </div>
        </Card>
      </div>

      {report && (
        <>
          <div className="grid gap-4 xl:grid-cols-[minmax(0,1.6fr)_minmax(320px,0.7fr)]">
            <Card title="Claim ledger">
              <div className="flex items-center gap-4">
                <CoverageRing ratio={report.coverage.provable_ratio} total={report.coverage.factual_claims} />
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                    {[
                      ["proven", report.coverage.supported, "text-green"],
                      ["weak", report.coverage.partial, "text-blue"],
                      ["struck", report.coverage.unsupported, "text-red"],
                      ["context", report.coverage.context, "text-ink-2"],
                    ].map(([label, value, colour]) => (
                      <div key={label as string} className="rounded border border-edge-1 bg-surface-0/50 px-2 py-1.5">
                        <div className="text-[9px] uppercase tracking-[0.12em] text-ink-3">{label as string}</div>
                        <div className={`font-mono text-[14px] ${colour as string}`}>{value as number}</div>
                      </div>
                    ))}
                  </div>
                  <p className="text-[10px] leading-relaxed text-ink-3">
                    {struck.length
                      ? `${struck.length} sentence(s) had no evidence behind them and were struck from the provable narrative. They remain visible with a strikethrough so the omission is auditable.`
                      : "Every submitted sentence was bound to an observation. No claim had to be struck."}
                  </p>
                </div>
              </div>
            </Card>
            <AttestationPanel
              attestation={report.attestation}
              root={report.merkle.root}
              verify={verify}
              onVerify={runVerify}
              busy={verifyBusy}
            />
          </div>

          <Card
            title="Every sentence, with its receipt"
            right={
              <span className="font-mono text-[10px] text-ink-3">
                {proven.length} proven · {struck.length} struck · {report.evidence.length} evidence items
              </span>
            }
          >
            {claims.length === 0 ? (
              <EmptyState title="No claims" hint="The analysis produced nothing to bind." />
            ) : (
              <div className="space-y-1.5">
                {claims.map((claim) => (
                  <ClaimRow key={claim.id} claim={claim} evidence={evidence} />
                ))}
              </div>
            )}
            <p className="mt-3 border-t border-edge-1 pt-3 text-[9.5px] leading-relaxed text-ink-3">
              {report.claim}
            </p>
          </Card>
        </>
      )}

      {!report && !busy && (
        <Card title="The stage line">
          <p className="text-[12px] leading-relaxed text-ink-1">
            "A language model can write a perfect paragraph in which one sentence is false. Our
            platform refuses to ship that paragraph. Every claim points at a hashed observation;
            anything without one is struck in front of you; and the whole ledger is signed so you
            can prove we did not edit it after the fact."
          </p>
        </Card>
      )}
    </div>
  );
}
