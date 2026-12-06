:::meta
title: SMAHG XDR-DFIR
subtitle: Enterprise Malware Intelligence, Dynamic Analysis and Digital Forensics Platform
document: Project Manual
version: 0.1 · Edition 2026.12
author: Syed Muhammad Awais Haider Gardezi
repository: https://github.com/AwaisGardezi/SMAHG-XDR-DFIR
website: https://awaisgardezi.github.io/SMAHG-XDR-DFIR/
date: 6 December 2026
classification: Public — competition submission
context: Competition / exhibition submission
note: This manual describes the shipped v0.1 build. Every measured number is reproducible from the repository, and every limitation is stated rather than omitted.
:::

{{TOC}}

## 1. Overview

SMAHG XDR-DFIR is a self-hosted malware intelligence, analysis and digital
forensics platform. An analyst submits a suspicious file, hash, URL, case or
forensic artefact; the platform runs it through a real analysis state machine,
correlates every observation, reconstructs the attack with ATT&CK techniques and
produces an investigation that can be defended in front of a reviewer.

Most security tools stop at a verdict. This platform is built around a harder
question: **can the platform prove the verdict?** Five capabilities answer that
question from five different directions.

| Capability | Question it answers |
| --- | --- |
| **POLYMORPH** — universal binary autopsy | *What is this file, really?* |
| **AEGIS** — adversarial evasion arena | *Will that answer survive if the file changes?* |
| **STRATA** — reverse-engineering doctrine | *What do I do next, in what order, with which tool?* |
| **CONSILIUM** — calibrated model council | *Why should I believe the number?* |
| **VERITAS** — evidence-bound reporting | *Can I trust the words in the report?* |

The sixth, implicit capability is the one that makes the other five credible:
**the platform publishes what it cannot do.** Sandbox unavailability, model
abstention, unproven ensemble lift, parser denials and partial doctrine coverage
are surfaced as first-class states — never hidden behind a green tick.

### 1.1 Aims of the platform

1. Identify an artefact from its bytes rather than its filename.
2. Correlate heterogeneous evidence — static structure, rules, intelligence,
   detonation telemetry, network indicators, ML — into one investigation.
3. Score risk transparently, with every contribution and its reasons exposed.
4. Make every published claim cite a hashed observation, and strike the ones
   that cannot.
5. Quantify how fragile a verdict is under mutation, and say so plainly.
6. Run air-gapped: no CDN, no telemetry, no mandatory external service.

### 1.2 Who this manual is for

- **Evaluators and judges** — sections 1 to 5 and 20 give the argument and the
  shortest path to a demonstration.
- **Analysts** — sections 6 to 19 are task-oriented: submit, analyse,
  investigate, correlate, report.
- **Administrators** — sections 21 to 26 cover readiness, administration,
  security, configuration, the API and verification.
- **Developers** — appendices A to F give the repository map, scripts,
  measured test matrix and the delivery contract.

### 1.3 What the platform does not do

The platform does not execute samples unless a detonation backend is explicitly
configured; it does not claim real-world detection accuracy from a synthetic
corpus; and it does not prove that a supported observation is true. Section 27
lists every limitation in one place.

![Landing page of the shipped build, with the live subsystem strip and the platform entry points.](screenshots/22-landing.png)

## 2. System requirements

The platform was developed and verified on Windows with Python 3.11, and runs on
any host that satisfies the table below. The minimum profile is a normal analyst
laptop; the detonation profile needs substantially more.

| Item | Minimum | Recommended | Notes |
| --- | --- | --- | --- |
| Operating system | Windows 10, Ubuntu 22.04 | Windows 11, Ubuntu 24.04 | The one-click launcher is Windows-only |
| CPU | 2 cores | 4+ cores | Detonation needs 2 vCPU per concurrent run |
| RAM | 4 GB | 8 GB+ | A Windows guest needs ~4 GB on its own |
| Disk | 5 GB free | 20 GB+ | Sample store, model bundle, sandbox images |
| Python | 3.10 | 3.11 | 3.11 is the verified interpreter |
| Node.js | 20 | 20 LTS | Only to build or develop the frontend |
| Browser | Evergreen Chromium/Firefox | — | The console is a React SPA |

Optional components, each degrading gracefully when absent:

| Component | Enables | Behaviour when missing |
| --- | --- | --- |
| `yara-python` | Native YARA compilation and scanning | Engine reports unavailable; rules stay manageable |
| Docker / QEMU / VirtualBox | Live detonation | Sandbox stages are `SKIPPED`, `/operations` says so |
| Redis / Celery | Distributed background execution | Analyses run in-process |
| PostgreSQL | Concurrent multi-user writes | SQLite is used |
| SMTP | Password reset, invitations | Email features report unconfigured |
| MalwareBazaar / URLhaus / ThreatFox keys | Threat-intelligence enrichment | Connector records `unknown` and continues |

## 3. Installation and first run

### 3.1 One-click on Windows

1. Install Python 3.10+ and Node 20+.
2. Double-click `START_PLATFORM.bat`.
3. The launcher creates `.venv`, installs `backend/requirements.txt`, builds the
   frontend if needed, waits for `/health`, and opens
   <http://127.0.0.1:8000/>.

`STOP_PLATFORM.bat` stops the platform. The launcher writes its backend log to
`data/logs/backend.log`.

### 3.2 Manual installation

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r backend/requirements.txt
python -m uvicorn app.main:app --app-dir backend --port 8000
```

Run the backend with `--app-dir backend`, or from inside `backend/` as
`app.main:app`. Importing `backend.app.main` from the repository root is not
supported because the application uses absolute `app.*` imports.

### 3.3 Frontend development

```bash
cd frontend
npm install
npm run dev        # http://localhost:5173, proxies /api to :8000
npm run build      # production bundle, served by FastAPI at /
```

### 3.4 Container deployment

```bash
docker compose up --build
```

The compose file provides PostgreSQL, Redis and MinIO for a production-shaped
deployment:

```bash
export DATABASE_URL="postgresql+psycopg://smahg:smahg@localhost:5432/smahg"
```

### 3.5 First boot

On first start the application:

1. creates the SQLite database (`data/smahg.db`) and applies the schema;
2. seeds the bootstrap administrator from `BOOTSTRAP_ADMIN_USERNAME` and
   `BOOTSTRAP_ADMIN_PASSWORD`;
3. loads the bundled YARA rules from `rules/yara/` (59 rules on the verified
   build);
4. starts the analysis executor in the configured mode.

### 3.6 Credentials and escalation

The quickstart credentials are `admin` / `admin123`, and they are published in
this repository. They exist so a reviewer can boot with zero configuration. Set
`BOOTSTRAP_ADMIN_PASSWORD` and `JWT_SECRET` before the API answers on anything
other than `127.0.0.1`. The bootstrap account is created only when the user
table is empty, so changing the variable later does **not** rotate an existing
password.

:::pagebreak

## 4. Signing in, accounts and roles

### 4.1 Authentication paths

| Path | Use |
| --- | --- |
| Local password | Default. PBKDF2 hashing, JWT session, rate-limited login |
| Keycloak OIDC | Enterprise SSO; roles map 1:1 to platform roles |
| Google OAuth | Optional consumer sign-in |
| Email verification | New self-service accounts |
| Password reset | Single-use, 10-minute token, delivered by SMTP |

Login attempts are rate-limited, and registration creates a `VIEWER` account by
default. Sessions carry the role and the active organisation.

### 4.2 Roles

| Role | Intended holder | Typical capability |
| --- | --- | --- |
| `SUPER_ADMIN` | Platform owner | Everything, including the admin panel |
| `SOC_MANAGER` | Shift lead | Cases, assignment, reporting |
| `MALWARE_ANALYST` | Malware desk | Submit, analyse, author rules |
| `DFIR_ANALYST` | Incident response | Evidence, timelines, case files |
| `THREAT_INTEL_ANALYST` | Intelligence | Feeds, indicators, enrichment |
| `VIEWER` | Read-only stakeholder | Read results, no mutation |

### 4.3 Tenancy

Every sample, case, evidence object and detonation belongs to an organisation.
The active workspace is sent as `X-Org-Id`; membership is validated per request,
so a cross-tenant identifier is rejected at the query boundary rather than in the
interface.

![Workspaces: each workspace is an isolated tenant with its own evidence store and audit trail.](screenshots/19-workspaces.png)

## 5. Console tour

The console is a React single-page application with a grouped, collapsible
sidebar, a breadcrumb top bar, a command palette (`Ctrl/⌘ + K`) and a live
integration-status rail.

| Group | Pages |
| --- | --- |
| Operate | Dashboard, Samples, Cases |
| Investigate | Binary Autopsy, Evasion Arena, STRATA, Model Council, Evidence Ledger, Nexus Graph, Confidence Lab, Live Sandbox, MalwareMind Lab, Sentinel ML, Retro-Hunting, Detection Rules |
| Intelligence | MalwareBazaar, URLhaus, ThreatFox, News Desk |
| Platform | Innovation Brief, Operations, Settings, Admin Panel |

The command palette exposes actions as well as navigation: submit a sample, open
the detonation console, run a retro-hunt, author a rule, configure API keys.

## 6. Dashboard

The dashboard is the posture view: counts of samples, cases and analyses, open
incidents, the risk distribution across the corpus, and recent activity. It is
designed to answer "what needs attention now?" rather than to display every
number the platform knows.

![Posture dashboard with case and analysis counters, risk distribution and recent activity.](screenshots/01-dashboard.png)

What each block means:

- **Risk distribution** — counts by band (`Informational` to `Critical`), computed
  from stored risk scores, not from a second heuristic.
- **Incidents** — analyses whose verdict is high or critical and that are not yet
  attached to a closed case.
- **Recent analyses** — the newest state-machine runs with their current stage.

## 7. Samples and the analysis pipeline

### 7.1 Submitting a sample

Open **Samples → Submit**, drop a file (up to `MAX_UPLOAD_MB`, 100 MB by
default), and the platform hashes it (SHA-256, SHA-1, MD5), stores it in object
storage and starts an analysis. Duplicate submissions are detected by digest.

![Samples list with digests, verdicts and analysis state.](screenshots/03-samples.png)

### 7.2 The state machine

Every analysis is a sequence of recorded stages, not a spinner:

```
SUBMITTED → HASHING → INTELLIGENCE_LOOKUP → STATIC_ANALYSIS → YARA_ANALYSIS
→ SANDBOX_QUEUED → SANDBOX_RUNNING → BEHAVIOR_PROCESSING → ML_DETECTION
→ IOC_EXTRACTION → CORRELATION → ATT&CK_MAPPING → RISK_SCORING
→ REPORT_GENERATION → COMPLETED
```

Each stage writes a record with its status (`RUNNING`, `COMPLETED`, `SKIPPED`,
`FAILED`), a timestamp and a JSON detail. A stage that cannot run is `SKIPPED`
with a reason — never silently green.

### 7.3 Investigation view

The sample page gathers the verdict, the stage timeline, static structure,
strings, indicators, ATT&CK observations, YARA matches, the ML verdict, similar
samples and the structured report in one place.

![Sample investigation: verdict, timeline, indicators and evidence in one page.](screenshots/04-sample-investigation.png)

### 7.4 Resuming a failed analysis

`POST /api/v1/analyses/{ref}/resume` re-enters the pipeline for a `FAILED`
analysis **in place**, keeping its identifier. Resume clears exactly the derived
rows the pipeline regenerates and deliberately preserves analyst-authored
timeline notes and signed ML predictions — those record what a human concluded
and a re-run cannot recreate them.

## 8. POLYMORPH — universal binary autopsy

Polymorph starts before the pipeline does: it refuses to trust the filename.
Identification is magic-first — signature, then container members, then, only
when the bytes are genuinely ambiguous, the extension.

| Family | Formats | What is recovered |
| --- | --- | --- |
| Android | APK, AAB, raw DEX | Manifest, every DEX, signing certificates, packers, native ABIs, assets, embedded payloads |
| Java | JAR, CLASS | Constant pool, methods, manifest, bundled classes |
| Windows | PE, .NET | Headers, sections, imports/exports, Authenticode presence, .NET metadata |
| Unix / Apple | ELF, Mach-O | Architecture, interpreter, hardening, linked libraries, load commands |
| Documents | PDF, OOXML, OLE, RTF | JavaScript, launch actions, embedded files, macros, relationships |
| Scripts | PowerShell, JS, VBS, HTA, batch, shell, Python | Deobfuscated previews, encoded blobs, execution primitives |
| Archives | ZIP, TAR, gzip, XZ; RAR/7z detection | Bounded member inventory and one-level decompression |
| Anything else | Text, unknown binary | Entropy, printable ratio, strings, secrets, indicators |

### 8.1 Six classifiers, one adjudicated verdict

| Voter | Evidence it weighs |
| --- | --- |
| Structural | Container, packing and provenance findings |
| Capability | Observed behaviour primitives, not rule names |
| Indicator | Deployable infrastructure, DGA-shaped domains, credential material |
| Statistical | Entropy, packing markers, structural anomalies |
| Signature | YARA over the raw sample and decompressed members |
| ML | Sentinel model; abstains on non-PE formats |

The report publishes per-voter probability and confidence, agreement, coverage,
explicit disagreements and the reasons for the final band. A deterministic
critical-evidence floor means a hostile capability cannot be averaged away by a
benign model vote, and negative evidence never deletes positive evidence.

### 8.2 Limits

Static only — nothing is executed. YARA abstains rather than reporting a clean
scan it did not perform. Signing is parsed, not trust-validated. Member counts,
table sizes and wall time are bounded, and a report that hits a bound says
`expired: true` and marks itself partial.

## 9. AEGIS — adversarial evasion arena

AEGIS answers the question an adversary asks next:
*what happens to that answer when the file changes?* It runs the full Polymorph
pipeline once as a baseline,
generates a deterministic mutation plan and re-runs the entire pipeline on every
mutant.

| Family | Examples | Risk class |
| --- | --- | --- |
| Metadata / header | PE header stomping, timestamp rewrite | safe → structural |
| Container | Repackaging, recompression, overlay flooding | safe |
| Bytecode | DEX checksum wipe, manifest edits | safe |
| Obfuscation | String encryption, section padding | semantic |
| Delivery | Wrapper archives, renamed sections | safe |

The report publishes robustness over valid mutants, safe robustness restricted to
format-legal mutations, per-classifier survival, the winning evasion recipes
(mutator id and seed), an adversarial consensus weighted by observed survival,
and an Ed25519 certificate bound to the sample hash, seed and headline numbers.

![AEGIS report: grade A+, robustness, per-classifier survival and the signed certificate summary.](screenshots/31-arena-report.png)

Honesty invariants, enforced by tests:

1. A mutant that stops parsing is parser denial, excluded from the denominator.
2. A mutation that changes nothing is a no-op, not a trial.
3. An abstaining classifier is `unobserved`, never resilient.
4. The adversarial consensus cannot fall below the deterministic floor.

## 10. STRATA — the reverse-engineering method engine

Polymorph says what a file is; AEGIS says how fragile the answer is. STRATA
answers the question a junior analyst asks first: *what do I do next?*

Sixteen artefact classes across six ordered phases:

`frame → fingerprint → map → decompile → observe → prove`

| Phase | Question |
| --- | --- |
| Frame | What am I looking at, and what is the honest boundary? |
| Fingerprint | Which build, toolchain and compiler produced it? |
| Map | Where is the code, data and control flow? |
| Decompile | How do I get back to something a human can read? |
| Observe | What does it do when it runs — safely, in a cage? |
| Prove | What evidence would survive a reviewer who doubts me? |

Each of the 96 phases carries a toolchain, runnable commands, a look-for list, a
decision checkpoint, an evidence specification and the platform module that can
execute it. Coverage is published, not implied: **49 of 96 phases are
platform-executable**, the remainder name the external tool a human must drive.

![STRATA artefact-class picker: sixteen classes, each with an evidence-weighted route.](screenshots/23-strata-picker.png)

![STRATA playbook: six ordered phases with commands, look-for lists and evidence requirements.](screenshots/24-strata-playbook.png)

`GET /api/v1/strata/audit` must return zero defects; a test fails the build if a
class is missing a phase, a tool or an evidence specification.

## 11. CONSILIUM — the calibrated model council

A single "97 % malicious" is a claim with nothing behind it. CONSILIUM replaces
the single booster with five learners across three algorithm families and then
publishes the receipt.

| Learner | Family | Role |
| --- | --- | --- |
| LightGBM | Boosting | Incumbent baseline |
| XGBoost | Boosting | Regularised, different bias |
| HistGradientBoosting | Boosting | Third-party routine, graceful degradation |
| ExtraTrees | Bagging | Randomised splits over the full space |
| Logistic regression | Linear | Floor; if trees cannot beat it, complexity buys nothing |

The council measures itself rather than voting:

- **Diversity matrix** — pairwise disagreement on out-of-fold predictions.
- **Combiner choice** — a fitted stack is adopted only when its out-of-fold
  advantage survives a bootstrap interval excluding zero. It does not, so the
  honest answer is `weighted`.
- **Cross-fitted isotonic calibration** — every row is calibrated by a curve that
  never saw it. ECE falls from 0.0315 to 0.0206, and the 0.005 AUC cost is shown.
- **Shortcut audit** — the strongest single column is scored alone; none separates
  the corpus.
- **Split-conformal prediction sets** — the deployed object is a set, not a point.

Measured on the shipped synthetic-PE bundle:

| Metric | Value |
| --- | --- |
| Ensemble ROC AUC | 0.9027 |
| F1 | 0.8321 |
| Brier | 0.1234 |
| ECE (calibrated) | 0.0206 |
| Lift vs best member (0.9062) | −0.0034, CI [−0.0092, +0.0023] → no measurable lift |

![Model council roster with measured metrics, diversity and the no-measurable-lift receipt.](screenshots/25-consilium-roster.png)

### 11.1 The falsification receipt

Every score ships with a counterfactual:
*what would have to be false for this verdict to flip?* The platform ranks the
observations pushing toward the verdict,
neutralises them in contribution order and reports the minimal support set.

![A scored sample: calibrated probability, conformal set and the falsification receipt.](screenshots/26-consilium-scored.png)

## 12. Confidence Lab

The risk score answers *how dangerous is this?* The confidence envelope answers
the question that decides what an analyst does next: **how much of that score is
evidenced?**

| Output | What it says |
| --- | --- |
| Claims | Each hypothesis graded `CORROBORATED`, `SINGLE_SOURCE`, `CONTRADICTED` or `UNVERIFIED` |
| Contradictions | Seven named cross-source conflicts with the claim each undermines |
| Gaps | Missing evidence, ranked, each with impact and remediation |
| Counterfactual | The score recomputed with each contribution removed |
| Evidence band | The interval of scores the evidence supports, and verdict stability |

Seven pillars contribute: static structure, YARA, external intelligence,
detonation telemetry, network indicators, persistence artefacts and ML. Two
findings from the same pillar count once — two rules from one author are one
opinion, not two agreeing. Grades run from `A` (≥85, corroborated) to `D` (<55,
weak).

![Confidence Lab: claims, contradictions, gaps, counterfactual and evidence band.](screenshots/07-confidence-lab.png)

## 13. VERITAS — evidence-bound reporting

The weakest link is not the detector; it is the sentence written afterwards.
VERITAS treats that as an integrity problem:

- every observation is indexed with a canonical SHA-256 digest;
- derived claims are built deterministically, with no language model involved;
- a submitted narrative is split into sentences and bound by explicit
  `[ev:id]` markers or at least two distinctive shared tokens;
- a sentence with no binding is **struck** — kept visible with a red badge but
  excluded from `provable_ratio`;
- each claim becomes a Merkle leaf; the root and claim digest are signed with
  Ed25519, and every claim ships its sibling path.

![VERITAS ledger for a completed built report: claims, evidence digests and Merkle paths.](screenshots/29-veritas-ledger.png)

![Ledger verification returns INTACT, with the signed root and per-claim support states.](screenshots/30-veritas-verified.png)

The signature proves integrity and provenance — **never that a supported
observation is true**. The interface states this next to the badge.

## 14. Nexus — the threat knowledge graph

Nexus answers *what connects these findings?* It builds a live graph from
persisted rows: case → sample → analysis → detection → ATT&CK technique → YARA
rule → sandbox run → indicator. Shared indicators and shared techniques turn
separate analyses into one investigation.

- **No invented edges.** Every edge carries the stored relationship that produced
  it, and the inspector shows that provenance.
- **Bounded, and honest about it.** Each analysis contributes a bounded subset
  that reserves space for indicators shared with another analysis; the response
  reports `shown` versus `total` for every cut.
- **No graph library.** The force layout, pan/zoom, focus, layering, search and
  neighbourhood mode are a small deterministic SVG implementation.

![Nexus graph: samples, detections, techniques and shared indicators with provenance on every edge.](screenshots/06-nexus-graph.png)

## 15. Sentinel — the local malware classifier

Sentinel is a real trained model, not a mock: EMBER v2 features (2,381
dimensions) and a LightGBM booster running on the host — CPU only, no API key,
no GPU, no network call. The `ML_DETECTION` stage scores every sample, stores a
signed verdict and explains it in the report.

- **Explainable** — per-feature-group and per-feature contributions in log-odds.
- **Signed** — the manifest and every verdict are Ed25519-signed; the public key
  is served at `GET /api/v1/ml/public-key`.
- **Honest about its blind spot** — when the PE layout explains only a fraction of
  a file, a negative verdict is withheld and reported as `UNCERTAIN`.
- **A decision with an error rate** — split-conformal prediction produces
  `{BENIGN}`, `{MALICIOUS}` or a set requiring a human, with measured coverage
  0.9510 against a 0.95 target.
- **One signal among several** — the risk adjustment is capped at 6 points and can
  only raise a score; a negative model result never clears YARA, telemetry or
  intelligence.

![Sentinel ML console: integrity badges, measured metrics, prediction set and attestation verification.](screenshots/08-sentinel-ml.png)

## 16. Detonation sandbox

The sandbox turns static analysis into a disposable detonation lab. Every run
clones a pristine base VM, restores the clean snapshot, boots headless, pushes
the sample, runs the in-guest agent and collects process, file, network and
registry telemetry plus before/after desktop screenshots. The clone is then
powered off and deleted, so runs cannot contaminate each other.

| Backend | Isolation | Notes |
| --- | --- | --- |
| `vbox-win10` | VirtualBox clone + snapshot | Flagship; requires a provisioned Windows 10 base |
| `docker` | Network-isolated container | Works out of the box for Linux artefacts |
| `qemu` | KVM/QEMU VM | Requires a base image and SSH |
| `none` | — | Sandbox stages are `SKIPPED` and reported |

Archives are extracted and **every artefact is detonated separately**, with
per-file verdicts, events and screenshots.

![Live Sandbox console: clone lifecycle, streamed telemetry and per-artefact results.](screenshots/05-live-sandbox.png)

Preflight refuses to claim readiness when the base image, snapshot, SSH port or
host memory is not actually usable — a probe that cannot fail is not a probe.

## 17. Threat intelligence and the news desk

External enrichment is provider-normalised into the internal `intel_records`
schema (`provider / object_type / object_id / verdict / categories /
relationships / first_seen / last_seen / raw_reference`), cached for 24 hours and
queried on demand.

| Provider | Use |
| --- | --- |
| MalwareBazaar | Sample hits, family and signature metadata, YARA names |
| URLhaus | Malicious URL and payload delivery indicators |
| ThreatFox | IOC intelligence |
| VirusTotal | File hash enrichment where a key is configured |

Every call goes through a circuit breaker: bounded connect and read budgets, an
open circuit after three consecutive failures, a single probe after cooldown and
stale-while-error so the last good pull keeps being served, labelled `stale`.

![MalwareBazaar view: provider-normalised records, cached and offline-tolerant.](screenshots/14-malwarebazaar.png)

The News Desk aggregates security news through an SSRF-filtered, cached
thumbnail proxy; it never loads third-party scripts into the console.

## 18. Detection rules

The rule manager stores YARA rules as detection-as-code, seeded from
`rules/yara/` on first boot and versioned per rule.

| Action | Path |
| --- | --- |
| List and filter rules | `GET /api/v1/yara/rules` |
| Create a rule | `POST /api/v1/yara/rules` |
| Edit, enable or disable | `PATCH /api/v1/yara/rules/{id}` |
| Test against a file | Rule test endpoint in the console |

Sigma rules are supported for detection authoring and conversion, and the
built-in detection catalogue is YAML-backed. Without the native YARA library the
engine reports `engine_available: false` and scans are recorded gracefully —
rules remain manageable, and no clean result is invented.

![Detection Rules: rule inventory, enablement and authoring.](screenshots/11-detection-rules.png)

## 19. Cases, evidence and chain of custody

Cases group analyses, evidence and analyst notes into one investigation with an
owner, a severity and a status.

- Evidence is imported with a hash and **re-verified on access**; a mismatch
  raises a tamper flag instead of silently serving the file.
- The unified timeline merges analysis events and analyst notes.
- Case reports and exhibition dossiers can be exported as PDF.

![Case file: evidence with hash verification, timeline and linked analyses.](screenshots/13-case-file.png)

## 20. Innovation Brief and exhibition reporting

`/innovation` is the executive surface: a live 3D evidence sphere, the five
proofs with the numbers behind them, the differentiator matrix, the architecture,
the enterprise posture and the six-minute demo arc.

The exhibition dossier endpoints render per-analysis PDF packs:

| Route | Report |
| --- | --- |
| `/api/v1/exhibition/pdf/{ref}` | Combined dossier |
| `/api/v1/exhibition/pdf/static/{ref}` | Static analysis pack |
| `/api/v1/exhibition/pdf/dynamic/{ref}` | Detonation pack |
| `/api/v1/exhibition/pdf/ml/{ref}` | Model pack |

The brochure site (`site/`) is a dependency-free page carrying the same argument,
the console screenshots and the downloadable manual and deck.

## 21. Operations and readiness

`/operations` answers the operator's question: **can every subsystem do its job
right now?** Seven probes each return a status, a latency and a reason.

| Probe | Fails when |
| --- | --- |
| Database | `SELECT 1` does not answer |
| Object storage | The store is not writable, or free space is below 2 GB |
| YARA engine | The native library is missing (`DEGRADED`, not silent) |
| Detonation sandbox | Preflight fails: no backend, stale clone, held port, no RAM |
| Cache / broker | Redis unreachable (reported `optional`) |
| Sentinel ML | No trained model installed |
| External providers | A circuit breaker is open, with the retry countdown |

The board also reports 24-hour and 7-day success rates, mean and p95 time to
verdict, detonation success, and every `FAILED` analysis with a **Resume**
button.

![Operations: seven readiness probes, SLO metrics and failed analyses with resume actions.](screenshots/02-operations.png)

## 22. Administration

The admin panel is restricted to `SUPER_ADMIN` and provides platform oversight:
users, organisations, plan distribution, monthly revenue and system health.

| Area | Capability |
| --- | --- |
| Overview | Users, organisations, samples, cases, analyses, sandbox runs |
| Organisations | Tenant inventory and plan assignment |
| Users | Roles, verification state, membership |
| Billing | Plan and revenue view for the SaaS surface |

![Admin panel: platform-wide counters, plan distribution and system health.](screenshots/21-admin.png)

Workspaces are self-service: create a tenant, invite a teammate by email with a
role, and every object created there stays inside that tenant.

## 23. Security posture

The platform is hardened for evidence integrity, not yet for multi-tenant
internet exposure. `SECURITY.md` states this in full.

- **Demo credentials are public.** `admin` / `admin123` and a placeholder
  `JWT_SECRET` exist for zero-configuration review. Change both before the API
  answers on anything but loopback.
- **Detonation is the dangerous feature.** Everything else reads bytes. A
  misconfigured hypervisor defeats the isolation, so a detonation host belongs
  off the corporate LAN.
- **Signatures prove integrity, not truth.** Ed25519 over a canonical payload
  proves origin and non-modification.
- **Air-gapped by design.** No CDN, no telemetry, no external renderer, strict
  CSP; external providers are optional and circuit-broken.

Known v0.1 gaps: no MFA on local accounts (OIDC is the answer), no
application-level encryption at rest, SQLite by default, and an audit log that is
neither tamper-evident nor shipped to a SIEM.

## 24. Configuration reference

Configuration is environment-driven; `.env.example` documents every key.

| Key | Purpose | Default |
| --- | --- | --- |
| `DATABASE_URL` | SQLAlchemy URL | `sqlite:///./data/smahg.db` |
| `JWT_SECRET` | Session signing | placeholder — change |
| `JWT_EXPIRE_MINUTES` | Session lifetime | 480 |
| `BOOTSTRAP_ADMIN_USERNAME` | First administrator | `admin` |
| `BOOTSTRAP_ADMIN_PASSWORD` | First password | `admin123` — change |
| `BACKEND_URL` / `FRONTEND_URL` | Redirect URIs | localhost |
| `CORS_ORIGINS` | Allowed browser origins | localhost |
| `KEYCLOAK_*` | OIDC realm, client, server | disabled |
| `SMTP_*` | Mail delivery for reset and invites | disabled |
| `ANALYSIS_EXECUTION_MODE` | `auto`, `inprocess`, `celery` | `auto` |
| `SANDBOX_ENABLED` / `SANDBOX_BACKEND` | Detonation | enabled / `auto` |
| `SANDBOX_VM_*` | Base image, snapshot, SSH, RAM | unset |
| `MALWAREBAZAAR_API_KEY` | abuse.ch key, reused by URLhaus and ThreatFox | unset |
| `VIRUSTOTAL_API_KEY` | Hash enrichment | unset |

Relative paths in `.env` are anchored to the repository root, so the process can
be started from any directory.

![Settings: per-provider API keys, masked and stored encrypted at rest in the application database.](screenshots/20-settings.png)

## 25. API reference

All routes are under `/api/v1` and require a bearer token unless noted.

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/auth/login` | OAuth2 form login, rate-limited |
| GET | `/dashboard` | Counts, incidents, risk distribution |
| POST | `/samples` | Upload → hashing → analysis |
| GET | `/samples/{id}` | Full investigation payload |
| GET | `/samples/{id}/similar` | DNA similarity against the corpus |
| POST | `/samples/{id}/reanalyze` | Re-run the pipeline |
| GET | `/analyses` · `/analyses/{id}` | Analysis and stage records |
| POST | `/analyses/{ref}/resume` | Resume a failed analysis in place |
| GET | `/analyses/{ref}/confidence` | Evidence envelope |
| POST/GET | `/cases` · `/cases/{id}` | Case management |
| POST | `/cases/{n}/evidence` | Import hash-verified evidence |
| POST | `/evidence/{id}/verify` | Re-verify integrity |
| GET | `/timeline?case_number=` | Unified timeline |
| GET/POST/PATCH | `/yara/rules*` | Rule manager |
| GET | `/nexus/graph` | Provenance-aware evidence graph |
| GET | `/operations/readiness` | Subsystem probes and SLOs |
| POST | `/autopsy/scan` | Upload → identify → analyse → persist |
| GET | `/autopsy/report/{sha256}` | Replay a stored report |
| GET | `/autopsy/formats` | Format capability matrix |
| GET | `/arena/mutators` | Mutation catalogue |
| POST | `/arena/stress` | Baseline → mutate → re-analyse |
| POST | `/arena/verify` | Verify an exported certificate |
| GET | `/strata/targets` · `/strata/coverage` | Catalogue and honest coverage |
| POST | `/strata/plan` | Route a file to an artefact class |
| GET | `/council/status` | Roster, diversity, calibration, conformal |
| POST | `/council/score?alpha=0.05` | Votes → conformal set → falsification |
| GET | `/veritas/schema` | Claim kinds and support states |
| POST | `/veritas/build` | Upload → autopsy → signed ledger |
| POST | `/veritas/verify` | Verify an exported ledger |
| GET | `/ml/public-key` | Ed25519 public key for verification |
| GET | `/media/news-thumb` | SSRF-safe cached thumbnail proxy |

Interactive documentation is served at `/docs` and the schema at
`/openapi.json`. Restrict both to trusted networks on a shared deployment.

## 26. Verification and testing

| Check | Command | Expected |
| --- | --- | --- |
| Backend suite | `pytest backend/tests -q` | 893 passed, 41 skipped on a machine with optional assets |
| Frontend typecheck | `npx tsc --noEmit -p tsconfig.json` | clean |
| Frontend build | `npm run build` | clean, route-split chunks |
| Frontend tests | `npm test` | all pass |
| Health | `curl /health` | `status: ok` |
| STRATA doctrine | `GET /strata/audit` | zero defects |
| Council signature | `GET /council/status` | `available`, `signature_valid` |
| Arena certificate | `POST /arena/verify` | `valid: true` on an untouched payload |
| VERITAS ledger | `POST /veritas/verify` | `INTACT` |
| Package tree | `git ls-files | grep -c __init__.py` | equals the count on disk |

### 26.1 Clean-clone verification (6 December 2026)

A shallow clone of the published repository was installed and booted from
scratch on Windows, Python 3.11, with no runtime data present.

| Step | Result |
| --- | --- |
| `pip install -r backend/requirements.txt` | 181 packages, no errors |
| First boot | Schema created, admin seeded, 59 YARA rules loaded |
| `GET /health` | `status: ok` |
| Login + six authenticated endpoints | all `200` |
| `pytest -q` | 893 passed, 41 skipped, 19 failed |

The 19 failures are asset-dependent, not code defects: 13 need the optional
native YARA library or the git-ignored community corpus, 5 need the git-ignored
third-party binaries under `tools/`, and 1 is a strict timing assertion on a
loaded host. Two real defects were found and fixed by this test: every
`__init__.py` had been excluded by an unanchored ignore rule, so the published
tree could not import, and `PyYAML` was missing from `requirements.txt`.

### 26.2 Reproducing the submission artefacts

```bash
python scripts/build_manual_pdf.py      # this manual
python scripts/sync_site_assets.py      # site copies + reference check
python scripts/check_submission.py      # every published URL answers 200
python scripts/package_submission.py    # submission archive
```

## 27. Troubleshooting

| Symptom | Cause | Remedy |
| --- | --- | --- |
| `ModuleNotFoundError: No module named 'app'` | Backend started from the wrong directory | Use `--app-dir backend`, or run inside `backend/` |
| `ModuleNotFoundError: yaml` | Dependencies installed before PyYAML was declared | `pip install -r backend/requirements.txt` |
| Health shows `yara_engine: false` | `yara-python` not installed | `pip install yara-python` |
| `/operations` says `degraded` | A probe is genuinely failing; read the detail | Fix the named subsystem; Redis and sandbox are optional |
| Login rejected after upgrade | Account created before the verification gate | The bootstrap admin is repaired on boot |
| Sandbox run fails on SSH | Guest not booted, port held or too little RAM | Check preflight; 4 GB guest on an 8 GB host |
| Password reset email never arrives | SMTP unconfigured | Configure `SMTP_*` or use an administrator reset |
| Website 404 after publishing | Repository is private, so Pages is disabled | Make the repository public and re-run the workflow |

## 28. Limitations

1. **AEGIS mutants are not executed** — this measures static stability, not
   behaviour.
2. **A surviving verdict is more likely correct, not proven correct.**
3. **Certificates attest provenance and integrity**, not correctness.
4. **CONSILIUM's numbers come from a synthetic corpus** labelled by construction;
   they are calibration evidence, not real-world accuracy.
5. **The ensemble has no measurable lift** over its best member.
6. **STRATA automates 49 of 96 phases**; the rest name the external tool.
7. **VERITAS is deterministic token binding**, not semantic understanding.
8. **Live detonation needs a sandbox backend** that may be absent.
9. **The Ed25519 key is a file**, not an HSM; custody is a deployment concern.
10. **No MFA, no encryption at rest, SQLite by default** — see section 23.

## 29. Glossary

| Term | Meaning |
| --- | --- |
| **Artefact** | Any submitted file, image, module or evidence object |
| **Autopsy** | The universal, format-aware static analysis in Polymorph |
| **Conformal set** | A prediction set with a distribution-free coverage guarantee |
| **Counterfactual** | The score recomputed with one contribution removed |
| **Dossier** | The exportable PDF pack for an analysis |
| **Envelope** | The evidence-adjudication output (claims, gaps, band) |
| **Falsification receipt** | The ranked observations that would flip a verdict |
| **Mutation** | A deterministic transformation applied by AEGIS |
| **Pillar** | One independent evidence source in the confidence model |
| **Provenance** | The stored relationship that justifies an edge or a claim |
| **Robustness** | Share of valid mutants that keep the baseline verdict |
| **Stage** | One recorded step of the analysis state machine |

## Appendix A. Repository map

```
backend/
  app/
    main.py                 FastAPI application, routers, SPA mount
    routers/                samples, analyses, cases, autopsy, arena, strata,
                            council, veritas, nexus, operations, exhibition, ...
    services/
      autopsy/              identification, formats, PE/APK/ELF/Mach-O, arena
      strata/               doctrine (16×6) and evidence-weighted planner
      ml/                   council, falsifier, attestation, sentinel
      veritas/              evidence ledger, Merkle tree, claim binding
      analysis, risk, ioc, attck, yara, nexus, report, sandbox/
    models.py, schemas.py, database.py, config.py
  tests/                    42 test modules
frontend/src/
  pages/                    Dashboard, Samples, Autopsy, Arena, Strata,
                            Consilium, Veritas, Innovation, Cases, Admin, ...
  components/               Layout, Scene3D (software 3D), primitives
site/                       Self-contained brochure site (GitHub Pages)
docs/                       This manual, playbooks, readiness, verification
rules/yara/                 Detection rules
scripts/                    Training, fixtures, capture, submission tooling
```

## Appendix B. Operational scripts

| Script | Purpose |
| --- | --- |
| `scripts/build_manual_pdf.py` | This manual: HTML and PDF, contents with page numbers |
| `scripts/package_submission.py` | Submission archive with manifest and digests |
| `scripts/sync_site_assets.py` | Copies PDFs into `site/` and checks references |
| `scripts/check_submission.py` | Probes every public URL and the package tree |
| `scripts/train_sentinel.py` | Trains the local EMBER/LightGBM model |
| `scripts/verify_sentinel.py` | Integrity, signature, tamper and coverage checks |
| `scripts/train_council.py` | Builds the CONSILIUM bundle end to end |
| `scripts/capture_arena.py` | Captures the arena report screenshot |

## Appendix C. Submission deliverables

| Deliverable | Location |
| --- | --- |
| Repository | <https://github.com/AwaisGardezi/SMAHG-XDR-DFIR> |
| Website | <https://awaisgardezi.github.io/SMAHG-XDR-DFIR/> |
| Manual | `docs/PROJECT_MANUAL.md` · `.html` · `.pdf` |
| Exhibition deck | `docs/SMAHG_Exhibition_Deck.pptx` · `.pdf` (14 slides) |
| Judging pack | `site/assets/SMAHG-Project-Manual.pdf`, `SMAHG-Exhibition-Deck.pdf` |
| Archive | `submission/SMAHG-XDR-DFIR-Submission-v0.1.zip` |
| Security policy | `SECURITY.md` |
| Licence | `LICENSE` (MIT) |

## Appendix D. Exhibition demo arc

| Time | Route | Action | Line |
| --- | --- | --- | --- |
| 0:00 | `/innovation` | Let the evidence sphere rotate | "Every claim has a number or a signature behind it." |
| 0:45 | `/strata` | Pick Android, drop a file | "Six phases, sixteen classes, an honest automation split." |
| 1:30 | `/autopsy` | Drop an APK | "Magic-first, six classifiers, a floor that cannot be averaged away." |
| 2:45 | `/consilium` | Show the no-lift card, move α | "When the ensemble cannot prove lift, we refuse to claim it." |
| 4:15 | `/arena` | Seed 1337 → run | "We attack our own verdict and publish what broke." |
| 5:45 | `/veritas` | Build → verify ledger | "Anything it cannot cite is struck in public." |

## Appendix E. Document control

| Item | Value |
| --- | --- |
| Document | Project Manual, SMAHG XDR-DFIR v0.1 |
| Edition | 2026.12 |
| Author | Syed Muhammad Awais Haider Gardezi |
| Classification | Public — competition submission |
| Status | Current for the committed `master` tree |
| Sources of truth | Code, tests and `docs/` in the repository; this manual restates them |
| Change rule | Regenerate with `scripts/build_manual_pdf.py` after any code change |

## Appendix F. Credits and licence

Design, engineering, analysis engines, documentation and exhibition material:
**Syed Muhammad Awais Haider Gardezi**.

Third-party services are integrated through their public APIs and are optional at
runtime. No third-party catalogue, code or branding is redistributed in this
repository. Source is released under the MIT licence (`LICENSE`); the signature
keys, model bundles, sample corpus and third-party rule or binary caches are not
part of the licensed source tree.
