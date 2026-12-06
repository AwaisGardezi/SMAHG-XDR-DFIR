# Sentinel — the local malware classifier

Sentinel is the platform's machine-learning stage. It is **local, CPU-only, free
and explainable**: no API key, no GPU, no network call, no hosted model. It was
built for three properties an exhibition audience can check in front of you:

1. **It explains itself.** Every verdict ships per-feature-group and
   per-feature contributions in LightGBM's log-odds space, so "why 0.93?" has an
   answer better than "the model said so".
2. **It is signed.** The model manifest and every verdict are signed with an
   Ed25519 key held by this installation, and the public key is served at
   `GET /api/v1/ml/public-key` so a third party can verify a verdict without
   access to this database.
3. **It knows what it did not see.** EMBER v2 features describe PE structures.
   When most of a file is an overlay the model never read, a *negative* verdict
   is withheld and reported as `UNCERTAIN` instead of `BENIGN`.

Open it in the console at **Investigate → Sentinel ML** (`/sentinel`), or use the
API directly.

---

## Where it sits in the pipeline

```
… BEHAVIOR_PROCESSING → ML_DETECTION → IOC_EXTRACTION → CORRELATION → …
```

`ML_DETECTION` writes its own stage row (`COMPLETED` / `SKIPPED` + reason) like
every other stage. The model is **one signal among several**:

| Signal | Weight in fusion |
| --- | --- |
| YARA rules | deterministic, authoritative |
| External intelligence | deterministic, authoritative |
| Sandbox behaviour | deterministic, authoritative |
| Static indicators | deterministic |
| **Sentinel probability** | statistical, never authoritative |

Fusion outcomes: `corroborated` (model + a detector agree), `model_only` (a lead,
not attribution), `conflict` (a detector fires while the model is negative — the
detector wins), `inconclusive` (grey zone or withheld), `consistent_negative`
(not proof of benign behaviour).

The risk adjustment is **bounded and one-directional**: at most
`ML_RISK_ADJUSTMENT_MAX` (default 6) points, and only when a confident model
raises a low deterministic score. A negative model result can never subtract a
point, because absence of evidence is not evidence of benign behaviour.

---

## Model provenance

| | Upstream benchmark | Local (trained here) |
| --- | --- | --- |
| Source | Elastic EMBER 2018 benchmark model, streamed from the published dataset and digest-verified | `scripts/train_sentinel.py` on the EMBER 2018 raw-feature corpus |
| Trees | 1,000 | 186 (early-stopped from 600 rounds) |
| File size | **121.4 MB** | **2.6 MB** |
| Resident memory | **+106 MB** | **+5 MB** |
| Cold load | 0.52 s | 0.02 s |
| Locally measured metrics | none — the published EMBER test split is unlabelled | **ROC AUC 0.9915 · precision 0.9601 · recall 0.9505 · F1 0.9553** on a 10% hold-out |

**The local model is the active artefact.** It is 47× smaller, loads in 20 ms
instead of half a second, carries locally measured metrics (`AUC 0.9915`, held
out) and — decisively for the triage story — carries a **conformal calibration
table**, which is what makes a decision rule with an error rate possible. The
upstream benchmark model is kept on disk at
`data/ml/alternatives/upstream-ember2018/` and can be restored by copying those
three files back into `data/ml/` and calling `POST /api/v1/ml/reload`.

Trade-off, measured and stated rather than hidden: the upstream model is more
specific on *benign installers* (0.005 vs 0.60 on `7z-installer.exe`), and the
local model is trained on a class-balanced sample, so its probabilities are not
prevalence-calibrated for a real endpoint population. That is exactly why the
verdict is a prediction **set** with a stated coverage, not a bare probability.

Both are installable in one command and both are signed by the same mechanism:

```bash
# upstream benchmark model (downloads 1.7 GB, verifies Elastic's digest)
.venv/Scripts/python.exe scripts/fetch_ember.py

# local model: sample the corpus, train on CPU, measure on a hold-out, install
.venv/Scripts/python.exe scripts/train_sentinel.py --dataset "%TEMP%/ember/ember_dataset_2018_2.tar.bz2" --max-samples 40000 --install
```

Training 40,000 balanced rows (20k benign / 20k malicious) took **13 minutes** on
this laptop: no GPU, ~1.2 GB peak during vectorisation, and the resulting model
is a 2.6 MB text file.

---

## Verifying it

```bash
.venv/Scripts/python.exe scripts/verify_sentinel.py
```

```
integrity            : PASS
  installed                PASS  sentinel.txt + manifest.json + manifest.sig present
  digest_matches_manifest  PASS  model c75738bf…, manifest c75738bf…
  manifest_signature       PASS  Ed25519 key 0a804c2a652f0a1b
  trusted                  PASS  signature and digest agree
  runtime_available        PASS  LightGBM present and model loadable
attestation          : PASS
  payload_sha256           PASS
  signature_verifies       PASS
  tamper_detected          PASS
  binds_sample             PASS
  binds_model              PASS
  binds_features           PASS
conformal (manifest) : PASS
  calibration present      PASS  split-conformal · score 1 - p(true label) · 3 level(s)
  configured level         PASS  alpha=0.05: measured coverage 0.9510 on 4,000 held-out rows
overall              : PASS
```

`--benchmark` adds a labelled measurement, `--compare PATH` scores a second model
on *the same rows*, and `--report PATH` writes a signed-off Markdown artefact.
The current output lives in [ML_VERIFICATION.md](ML_VERIFICATION.md).

### What the signature proves — and does not

The envelope binds the sample SHA-256, the model SHA-256, the feature-vector
digest, the probability and the fusion evidence to a canonical JSON payload:

```
payload_sha256 == sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")))
Ed25519.verify(public_key, canonical_payload, signature)
```

It proves **this installation produced this verdict from this sample with this
model, and that neither the row nor the exported bundle was edited afterwards**.
It proves nothing about whether the model is *correct*, and it is not a claim
that Elastic signed anything — the manifest records the upstream URL and digest,
and the installation signs the import.

Tampering is detected at three independent layers, all covered by
`backend/tests/test_ml.py`:

- editing the stored verdict breaks the payload digest and the signature;
- swapping `sentinel.txt` breaks the manifest's `model_sha256` and the model is
  **refused** (not silently used) unless `ML_ALLOW_UNSIGNED` is set;
- re-signing a forged payload with an attacker's own key fails the `key_id`
  check, because verification trusts the installation key, not the envelope's.

---

## The packed-stub blind spot (and the fix)

A real MalwareBazaar sample in this repository's storage is a **40 KB PE stub
carrying a 6.7 MB overlay** — the payload the analyst cares about is not in the
PE structures EMBER features look at. The upstream model scored it **0.076
("BENIGN") with 0.92 confidence**.

That is not a model bug, it is a feature-scope bug, and it is the single most
important honesty problem an ML stage in a malware platform has. The fix:

- extraction now reports `coverage`: bytes described by the PE layout, overlay
  bytes and overlay entropy;
- below `ML_MIN_COVERAGE` (default 0.5), a **negative** verdict is withheld:
  the label becomes `UNCERTAIN`, confidence is capped, the reason is stated in
  words an analyst can act on, and fusion reports `conflict` if a deterministic
  detector fired;
- a **positive** verdict is never withheld — refusing to flag a file would throw
  evidence away.

Same sample, after the fix:

```
label: UNCERTAIN | withheld: True
reason: the model scored only 0.6% of the file (6,747,889 bytes lie in an overlay
        it cannot read); a negative verdict is withheld
coverage: {'file_size': 6790385, 'mapped_ratio': 0.0063, 'overlay_entropy': 8.0}
fusion: conflict — deterministic evidence is positive while the model is not
```

This is the behaviour to demo: the ML stage says *"I did not see enough to clear
this file"*, and the deterministic layers carry the verdict.

---

## Risk-controlled triage (split conformal)

A probability is not a decision rule. Cutting at 0.5 is a convention with no
error control, and the question an analyst actually has is *how often is this
kind of statement wrong?* The platform answers it with split conformal
prediction (`backend/app/services/ml/conformal.py`):

1. Nonconformity score of the **true** label: `s = 1 - p(true label)`.
2. `q` = the `ceil((n+1)(1-alpha))/n` empirical quantile of those scores on a
   calibration split the model never trained on.
3. Prediction set `C(x) = { y : 1 - p(y|x) <= q }`, which satisfies
   `P(true label in C(x)) >= 1 - alpha` — distribution-free, finite-sample,
   assuming exchangeability between calibration and incoming files.

The verdict then carries three operationally different outcomes:

| Set | Triage | Meaning |
| --- | --- | --- |
| `{BENIGN}` | `CLEAR` | auto-close, with a stated error rate |
| `{MALICIOUS}` | `ESCALATE` | escalate to a malware analyst |
| both, or `∅` | `REVIEW` | the model cannot separate (or abstains); a human decides |

Both-labels and neither-label are **not** failures of the implementation: one is
the ambiguous region, the other is where the model's errors concentrate. Routing
both to a human is the only honest action, and the reason string says which one
happened. The whole block — set, `q`, `alpha`, coverage, triage decision — is
inside the Ed25519-signed payload, so a `CLEAR` cannot be lifted out of context.

A statistical guarantee about a file the model could not read is worthless, so
the coverage guard wins: when `coverage_withheld` is set, a `CLEAR` is rewritten
to `REVIEW` *before* it is signed.

### Measured coverage

Quantiles come from a 4,000-row calibration split; the numbers below are measured
on a **different** 4,000-row test split that the model neither fit nor calibrated
on (`scripts/verify_sentinel.py --benchmark` re-checks them and fails the run if
the enforced level misses):

| alpha | q | target | measured coverage | rows | met |
| --- | --- | --- | --- | --- | --- |
| 0.01 | 0.8986 | 0.99 | 0.9905 | 4,000 | yes |
| **0.05** (enforced) | **0.4545** | **0.95** | **0.9510** | **4,000** | **yes** |
| 0.10 | 0.2000 | 0.90 | 0.8878 | 4,000 | no |

`alpha=0.10` missed its target by 1.2 points on this split. That is finite-sample
noise on 4,000 rows, not a broken construction — and it is reported in
[ML_VERIFICATION.md](ML_VERIFICATION.md) rather than omitted, because a platform
that only publishes the levels that passed is not publishing a guarantee.

Operational mix when the sets are applied to 3,000 scored rows (EMBER training
shard, so in-distribution and optimistic by construction):

| alpha | live coverage | empty set | singleton | both labels | CLEAR | ESCALATE | REVIEW |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0.01 | 0.9883 | 0.0% | 87.4% | 12.6% | 42.1% | 45.3% | 12.6% |
| 0.05 | 0.9510 | 0.8% | 99.2% | 0.0% | 50.2% | 49.0% | 0.8% |
| 0.10 | 0.8843 | 10.1% | 89.9% | 0.0% | 44.1% | 45.8% | 10.1% |

At the enforced level 99.2% of files get a singleton and 0.8% need a human —
that ratio is the platform's automation claim, and it comes with the measured
95.1% coverage rather than a threshold someone picked.

### What the guarantee does not cover

- It is **marginal**: it holds on average over files drawn like the calibration
  corpus. It is not a per-file proof, and a single wrong `CLEAR` is not a
  contradiction of it.
- It requires **exchangeability**. The calibration corpus is 2018-era PE files;
  a 2026 packer is a distribution shift and the guarantee is void there, without
  any error being raised. Coverage gaps are silent by nature.
- It says nothing when the calibration table is missing — the verdict then
  reports `available: false` with a reason and routing falls back to `REVIEW`.

---

## Measured behaviour

### In-distribution benchmark (EMBER training rows)

| Model | Size | Trees | ROC AUC | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| Upstream | 121.4 MB | 1,000 | 1.0000 | 1.000 | 1.000 | 1.000 |
| Local (active) | 2.6 MB | 186 | 0.9916 | 0.949 | 0.960 | 0.954 |

**Read this carefully.** The upstream model was trained on these exact rows, so
its 1.0000 is memorisation, not skill. The local model's 0.9916 comes from rows
it never trained on, which is why its held-out number (0.9915) is the one quoted
in the manifest. The published EMBER test split ships **without labels**, so no
local tool can honestly produce an independent benchmark — this repository says
so instead of printing a number it cannot support.

### Independent files (not in any training set)

| File | Truth | Upstream | Local | PE coverage |
| --- | --- | --- | --- | --- |
| MalwareBazaar sample `a83232c4…` (2026) | malicious | 0.0764 | 0.3379 | 1% |
| `7z.exe` | benign | 0.0000 | 0.0329 | 100% |
| `Sysmon64.exe` | benign | 0.0000 | 0.0033 | 100% |
| `floss.exe` (PyInstaller) | benign | 0.0008 | 0.1998 | 1% |
| `UnRAR.exe` | benign | 0.0000 | 0.0026 | 65% |
| `7z-installer.exe` | benign | 0.0049 | **0.6018** | 2% |

Both models are decisive and correct on ordinary unpacked binaries (100%
coverage). On overlay-heavy files neither is reliable, which is exactly what the
coverage guard exists to say. The local model is noisier on installers (0.60
would be `SUSPICIOUS`); that is the price of the measured metrics and the
conformal table, and it is why the local model is installed with
`ML_CONFORMAL_ALPHA=0.05` rather than a bare 0.5 cut.

**The conclusion to take to an exhibition:** the limiting factor for modern,
packed malware is the feature set, not the model size. EMBER v2 describes
headers; modern droppers hide their payload. The platform's value is that it
*says so* and defers to YARA, sandbox telemetry and external intelligence.

---

## API

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/api/v1/ml/status` | model, integrity, metrics, thresholds, coverage settings |
| GET | `/api/v1/ml/public-key` | **unauthenticated** — a signature nobody can check is theatre |
| POST | `/api/v1/ml/predict` | multipart PE; bytes are discarded, verdict is signed |
| POST | `/api/v1/ml/samples/{ref}/predict` | score a corpus sample |
| GET | `/api/v1/ml/predictions` | recent verdicts (optionally by SHA-256) |
| GET | `/api/v1/ml/predictions/{id}/verify` | re-hash + re-verify the stored attestation |
| GET | `/api/v1/ml/predictions/{id}/bundle` | portable JSON: payload, signature, public key |
| POST | `/api/v1/ml/reload` | re-validate the artefact on disk (analyst/manager) |

Verification does not trust the `signature_valid` column: the payload is
re-canonicalised, re-hashed and the signature re-checked on every call, and the
row is compared against its own payload (sample digest, probabilities, model
version, installed model digest).

---

## Configuration

| Setting | Default | Meaning |
| --- | --- | --- |
| `ML_ENABLED` | `true` | draw the stage at all |
| `ML_MODEL_DIR` | `data/ml` | `sentinel.txt`, `manifest.json`, `manifest.sig` |
| `ML_KEY_DIR` | `data/ml/keys` | Ed25519 key pair (created on first use) |
| `ML_THRESHOLD` | `0.5` | decision boundary |
| `ML_MALICIOUS_THRESHOLD` | `0.9` | `MALICIOUS` band |
| `ML_MIN_COVERAGE` | `0.5` | below this, a negative verdict is withheld |
| `ML_CONFORMAL_ALPHA` | `0.05` | error rate of the prediction set; must exist in the manifest |
| `ML_RISK_ADJUSTMENT_MAX` | `6.0` | maximum risk points the model can add |
| `ML_MAX_SAMPLE_MB` | `32` | larger samples are skipped with a reason |
| `ML_ALLOW_UNSIGNED` | `false` | accept a model without a valid signature |

When the model is missing the stage is `SKIPPED` with an actionable reason and
the rest of the pipeline is unaffected — a missing model is not a negative
result, and the report says so.
