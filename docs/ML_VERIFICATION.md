# Sentinel ML verification

Generated 2026-11-27T09:58:35.637040+00:00 by `scripts/verify_sentinel.py`.

## 1. Model integrity

**Result: PASS**

| Check | Result | Detail |
| --- | --- | --- |
| installed | PASS | sentinel.txt + manifest.json + manifest.sig present |
| digest_matches_manifest | PASS | model c75738bf01d5b5b68e2d451f4fd62cb0033b980c479effff83751768726099ab, manifest c75738bf01d5b5b68e2d451f4fd62cb0033b980c479effff83751768726099ab |
| manifest_signature | PASS | Ed25519 key 0a804c2a652f0a1b |
| trusted | PASS | signature and digest agree |
| runtime_available | PASS | LightGBM present and model loadable |

| Property | Value |
| --- | --- |
| Name | sentinel-ember |
| Version | local-20261127-0944 |
| Algorithm | LightGBM |
| Features | v2 · 2381 dimensions |
| Source | `%TEMP%\ember\ember_dataset_2018_2.tar.bz2` (upstream EMBER archive) |
| License | MIT (EMBER dataset) |
| Model SHA-256 | `c75738bf01d5b5b68e2d451f4fd62cb0033b980c479effff83751768726099ab` |
| Signing key | `0a804c2a652f0a1b` |

**Locally measured (held-out split):** ROC AUC 0.99153 · average precision 0.990639 · precision 0.960101 · recall 0.9505 · F1 0.955276

_Measured on a random 10% hold-out of the sampled EMBER training corpus after isotonic calibration. The published EMBER test split is unlabeled and is not used._

## 2. Verdict attestation

**Result: PASS**

| Check | Result | Detail |
| --- | --- | --- |
| payload_sha256 | PASS | `d420c3cd118aa4c89c8fc440780db04625d4d30005168148f00f1e3744cb9e21` |
| signature_verifies | PASS | `key 0a804c2a652f0a1b` |
| tamper_detected | PASS | `flipping the verdict label invalidates the attestation` |
| binds_sample | PASS | `a947cc6561d1eb391d91d482809bbb10a4f39c057b4fcf84925f9571659192a9` |
| binds_model | PASS | `c75738bf01d5b5b68e2d451f4fd62cb0033b980c479effff83751768726099ab` |
| binds_features | PASS | `d8f94fb1bef09d060e350438ee7d6ceaafa326a82511590e6af811240963bd31` |

## 3. Runtime cost

| Property | Value |
| --- | --- |
| Trees | 186 |
| Model file | 2.6 MB |
| Cold load | 0.02 s |
| Resident memory after load | 193.0 MB (+6.0 MB) |

| File | Size | Latency | Verdict | Probability | PE coverage |
| --- | --- | --- | --- | --- | --- |
| 7z.exe | 576,000 B | 0.285 s | BENIGN | 0.0928 | 100.0% |
| Sysmon64.exe | 3,203,368 B | 0.172 s | BENIGN | 0.0135 | 99.7% |
| PsExec64.exe | 833,472 B | 0.082 s | BENIGN | 0.0144 | 98.8% |

## 4. Labelled benchmark

Balanced sample: 3,000 rows (1,500 benign / 1,500 malicious), threshold 0.5. Rows are drawn from the EMBER 2018 *training* shard, which both models learn from. Treat every number here as an in-distribution comparison, not an independent generalisation estimate. The published EMBER test split is unlabelled.

| Model | Size | Trees | ROC AUC | Avg precision | Precision | Recall | F1 | FPR | FNR | ECE | ms/file |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| installed | 2.58 MB | 186 | 0.991553 | 0.992079 | 0.948617 | 0.96 | 0.954274 | 0.052 | 0.04 | 0.014044 | 0.0 |

## 5. Conformal triage guarantee

**Result: PASS**

| Check | Result | Detail |
| --- | --- | --- |
| calibration present | PASS | split-conformal · score 1 - p(true label) · 3 level(s) |
| configured level | PASS | alpha=0.05: measured coverage 0.9510 on 4,000 held-out rows against a 0.95 target |

Claim: `P(true label in set) >= 1 - alpha (marginal, exchangeable)` in `calibrated` probability space.

| alpha | q | target | measured (held out) | rows | met | enforced |
| --- | --- | --- | --- | --- | --- | --- |
| 0.01 | 0.8986 | 0.99 | 0.9905 | 4,000 | PASS | FAIL |
| 0.05 | 0.4545 | 0.95 | 0.9510 | 4,000 | PASS | PASS |
| 0.10 | 0.2000 | 0.90 | 0.8878 | 4,000 | FAIL | FAIL |

Levels that did **not** reach their target on this split: alpha=0.10. Split conformal is a finite-sample statement: with 4,000 calibration rows a level can land a few tenths of a point short and still be a valid exchangeable procedure. Only the level the platform actually enforces must hold, and a shortfall at another level is reported here rather than hidden.

**Applied to 3,000 scored rows.** Rows are EMBER 2018 training-shard files this model fits on, so this coverage is optimistic by construction. It proves the installed artefact applies its quantiles and the triage policy routes as documented; the held-out numbers above are the evidence for the guarantee.

| alpha | live coverage | empty set | singleton | both labels | CLEAR | ESCALATE | REVIEW |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0.01 | 0.9883 | 0.0% | 87.4% | 12.6% | 42.1% | 45.3% | 12.6% |
| 0.05 | 0.9510 | 0.8% | 99.2% | 0.0% | 50.2% | 49.0% | 0.8% |
| 0.10 | 0.8843 | 10.1% | 89.9% | 0.0% | 44.1% | 45.8% | 10.1% |

The REVIEW rate is not monotone in alpha, and it should not be. A stricter level raises `q`, so both labels survive more often (ambiguous); a looser level lowers it, so neither survives more often (the model abstains). Both outcomes route to a human; only a singleton is automated.

## What this does and does not prove

- The Ed25519 signature proves **this installation produced this model and these verdicts from these bytes**. It says nothing about whether the model is right.
- A probability is one signal among deterministic ones (YARA, static indicators, sandbox behaviour, external intel). The platform never lets a negative model result clear positive deterministic evidence.
- EMBER features describe PE structures. Bytes in an overlay are not visible to the model, so the platform withholds a negative verdict when coverage is below the configured floor instead of calling the file benign.
- The risk numbers are **marginal**: the conformal guarantee is `P(true label in set) >= 1 - alpha` on average over files drawn like the calibration corpus, not a per-file proof, and it is void for a distribution the calibration set did not represent (2018-era PE files do not cover 2026 packers). Dragging a bad file out of the calibration distribution erodes it without any error being raised.
