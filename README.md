# SMAHG XDR-DFIR

**Enterprise Malware Intelligence, Dynamic Analysis & Digital Forensics Platform** — v0.1

> Collect → Analyze → Correlate → Reconstruct → Explain → Detect → Respond

**Competition submission:** [Repository](https://github.com/AwaisGardezi/SMAHG-XDR-DFIR) · [Website](https://awaisgardezi.github.io/SMAHG-XDR-DFIR/) · [Project manual](docs/PROJECT_MANUAL.md) ([PDF](docs/PROJECT_MANUAL.pdf)) · [Exhibition deck](docs/SMAHG_Exhibition_Deck.pdf) · [Exhibition playbook](docs/AEGIS_EXHIBITION.md) · [Readiness assessment](docs/EXHIBITION_READINESS.md) · [Security posture](SECURITY.md)

**New here?** Open the **Innovation Brief** at `/innovation` — a single surface
with a live 3D evidence sphere, the five proofs, the differentiator matrix and
the six-minute demo arc. The full submission guide is in
[`docs/SUBMISSION.md`](docs/SUBMISSION.md).

## Screenshots

Captured from a live instance; the same images are on the
[brochure site](https://awaisgardezi.github.io/SMAHG-XDR-DFIR/).

| | |
| --- | --- |
| ![Landing page](docs/screenshots/22-landing.png) **Landing page** | ![Posture dashboard](docs/screenshots/01-dashboard.png) **Posture dashboard** |
| ![AEGIS arena report](docs/screenshots/31-arena-report.png) **AEGIS — evasion arena** | ![STRATA playbook](docs/screenshots/24-strata-playbook.png) **STRATA — six-phase playbook** |
| ![CONSILIUM roster](docs/screenshots/25-consilium-roster.png) **CONSILIUM — model council** | ![VERITAS ledger](docs/screenshots/30-veritas-verified.png) **VERITAS — verified ledger** |
| ![Nexus graph](docs/screenshots/06-nexus-graph.png) **Nexus — threat graph** | ![Sample investigation](docs/screenshots/04-sample-investigation.png) **Sample investigation** |

Every number on those screens comes from a stored run; the console states which
subsystems are unavailable instead of hiding them.

The platform ingests suspicious files, hashes, URLs, forensic evidence and
telemetry; runs automated analysis (static PE analysis, YARA, external threat
intelligence); reconstructs the attack (process/IOC/ATT&CK correlation);
scores risk transparently; and gives the analyst an evidence-backed
investigation — with a real analysis state machine instead of a fake
"scanning" spinner.

This repository implements **milestone v0.1** of the roadmap in `docs/ROADMAP.md`:

- React + TypeScript + Tailwind dashboard
- FastAPI backend (PostgreSQL-ready, SQLite by default)
- JWT authentication + RBAC (6 roles)
- Case management, evidence upload with **chain-of-custody hash verification**
- Sample upload, SHA256/SHA1/MD5 hashing, object storage (local FS, S3-ready)
- Own static PE analysis engine (headers, sections + entropy, imports, exports,
  resources, signatures, overlay, imphash, packer heuristics)
- Strings extraction & classification (URLs, IPs, domains, registry, base64…)
- YARA rule manager + scanner (degrades gracefully if `yara-python` is absent)
- **Polymorph — universal binary autopsy**: magic-first identification and
  deep APK/AAB/DEX, Java, PE, ELF, Mach-O, document, script and archive
  analysis, with a six-classifier consensus that publishes its disagreements
- **AEGIS — Adversarial Evasion Arena**: 22 deterministic mutation operators
  re-run the whole pipeline against the sample's own verdict, publishing
  robustness, per-classifier survival, the winning evasion recipes and an
  Ed25519-signed certificate
- **STRATA — reverse-engineering method engine**: a 16-class × 6-phase doctrine
  that routes any artefact to a concrete toolchain, commands, look-for list,
  decision checkpoint and evidence specification — and says honestly which
  phases the platform can execute and which need a human
- **CONSILIUM — calibrated model council**: five learners across three algorithm
  families, diversity and shortcut audits, cross-fitted isotonic calibration,
  distribution-free split-conformal prediction sets, and a falsification receipt
  that names what would have to be false for the verdict to flip
- **VERITAS — evidence-bound reporting**: every claim must cite a hashed
  observation, unprovable sentences are struck in public, and a Merkle root
  signed with Ed25519 makes the whole ledger tamper-evident
- **MalwareBazaar connector** with provider-normalized intel schema
  (signature/tags/imphash/TLSH/YARA names), cached, offline-tolerant
- IOC extraction, ATT&CK mapping, transparent risk scoring (0–100)
- **Nexus threat knowledge graph** — cases → samples → analyses → detections,
  ATT&CK techniques, YARA matches, indicators and sandbox runs, with stored
  provenance on every edge and explicit truncation instead of invented links
- Malware DNA feature vectors + multi-method sample similarity
- Unified per-case timeline (analysis events + analyst notes)
- Analysis state machine: SUBMITTED → … → COMPLETED, with per-stage records,
  SKIPPED sandbox stages in v0.1, RETRY/FAILED handling

---

## Quickstart

Prerequisites: Python 3.10+ (3.14 works), Node 20+.

**Windows, one click:** run `START_PLATFORM.bat`. It builds the frontend if
needed, waits for health and opens <http://127.0.0.1:8000/>.
`STOP_PLATFORM.bat` stops the platform.

Manual setup follows.

### 1. Backend

```bash
python -m venv .venv
# Windows:        .venv\Scripts\activate
# Linux/macOS:    source .venv/bin/activate
pip install -r backend/requirements.txt
```

> Note: `yara-python` is optional. If the wheel is unavailable on your
> platform the YARA engine reports `engine_available: false` and scans are
> recorded gracefully — rule management still works.

```bash
uvicorn backend.app.main:app --reload --port 8000
# or: cd backend && uvicorn app.main:app --reload --port 8000
```

On first boot the app creates its SQLite DB (`data/smahg.db`), seeds a
bootstrap admin and loads YARA rules from `rules/yara/`.

- API docs: http://localhost:8000/docs
- Login: `admin` / `admin123` — **demo credentials, published in this
  repository.** Set `BOOTSTRAP_ADMIN_PASSWORD` and `JWT_SECRET` before the
  platform answers on anything but loopback; see [`SECURITY.md`](SECURITY.md).

### 2. Frontend

```bash
cd frontend
npm install
npm run dev        # http://localhost:5173  (proxies /api to :8000)
```

### 3. Optional production-grade infra

```bash
docker compose up -d     # postgres + redis + minio
export DATABASE_URL="postgresql+psycopg://smahg:smahg@localhost:5432/smahg"
uvicorn backend.app.main:app --port 8000
```

### 4. Tests

```bash
cd backend && ../.venv/bin/python -m pytest -q    # Linux/macOS
cd backend && ..\.venv\Scripts\python.exe -m pytest -q   # Windows
```

The API test builds a synthetic PE32 and pushes it through the **entire
pipeline** end-to-end (upload → hashing → intel → static → YARA → IOCs →
correlation → ATT&CK → risk → report → DNA).

### 5. Windows 10 VM sandbox (vbox-win10 backend — live detonation)

Turns the platform from static analysis into a **live, disposable Windows 10
detonation lab** — like Any.run, but self-hosted and fully controllable:

> **Status on this machine: PROVISIONED & VERIFIED.** `smahg-win10-base` boots,
> accepts the SMAHG SSH key on `127.0.0.1:2222`, and detonations run
> end-to-end: per-process / per-file / per-network telemetry **plus before and
> after desktop screenshots** captured from the real interactive session. The
> in-guest agent is fired by a scheduled task whose trigger time is computed
> *inside the guest* (immune to host/guest clock skew) and launched via
> `schtasks /Run` in the logged-on desktop.

```powershell
# 1) Provision the base VM (one-time, unattended, ~20-40 min):
pwsh infrastructure\sandbox\setup-win10-vm.ps1 `
    -IsoPath "C:\path\to\Win10_22H2_x64.iso"

# 2) Verify the sandbox is green:
.venv\Scripts\python.exe scripts\check_sandbox.py
```

What the provisioner does automatically:

- creates the `smahg-win10-base` VirtualBox VM (4 GB RAM / 4 vCPU / 64 GB VDI)
- runs the **unattended Windows 10 Pro install** (answer file baked into a
  virtual DVD — no clicks, no keypress, no product key)
- at first logon installs **OpenSSH Server**, injects the SMAHG SSH key,
  disables the firewall, and enables **auto-logon** (needed so the detonation
  agent can screenshot the real interactive desktop)
- takes the `smahg-clean` snapshot — every detonation clones this pristine
  state and destroys the clone afterwards

How detonation works (the `vbox-win10` driver):

```
clone base VM -> restore snapshot -> boot headless -> push sample (scp)
-> run agent (scheduled task in the logged-on desktop)
-> collect: process tree, dropped files, network endpoints, registry
   persistence, before/after desktop screenshots
-> power off + delete clone (zero cross-run contamination)
```

`malware.zip` is unpacked on the host and **every artifact is detonated
separately** with per-file verdicts, events and screenshots — the console
shows `archive_extract` events followed by each artifact's own behavior.

`.env` keys: `SANDBOX_BACKEND` (**`vbox-win10`** = the flagship Windows
detonation; falls back to `docker` automatically whenever the Windows base VM
is not ready), `SANDBOX_VM_ISO`, `SANDBOX_VM_BASE_IMAGE`, `SANDBOX_VM_SSH_KEY`,
`SANDBOX_VM_GUEST_USER` / `SANDBOX_VM_GUEST_PASS`, `SANDBOX_VM_HOST_PORT=2222`,
`SANDBOX_VM_BOOT_MODE` (`headless`|`gui`), `SANDBOX_VM_CPUS`,
`SANDBOX_VM_MEMORY_MB`. On 8 GB hosts run the VM at **2 GB / 2 vCPU**
(`modifyvm smahg-win10-base --memory 2048 --cpus 2`); the driver's
availability check also refuses to claim "ready" unless the base disk really
holds an installed OS *and* the `smahg-clean` snapshot exists.

> Never detonate unknown samples on the host — everything executes inside
> the disposable clone; the base VM's snapshot is never modified.

---

## Architecture

```
Analyst → Web UI (React) → API (FastAPI) → PostgreSQL (or SQLite)
                                        ├── Object storage (local FS / MinIO)
                                        ├── Background analyzer (thread; Celery later)
                                        │     └── state machine per analysis
                                        ├── Static PE engine (pefile)
                                        ├── YARA engine (optional native lib)
                                        ├── MalwareBazaar connector (httpx, cached)
                                        └── Unified event model → timeline / IOCs
```

```
backend/app/
  main.py            # app, CORS, seeding
  config.py          # env-driven settings, offline by default
  database.py        # SQLAlchemy engine (SQLite default, Postgres-ready)
  models.py          # users/cases/evidence/samples/analyses/stages/intel/iocs…
  schemas.py         # Pydantic API schemas
  security.py        # PBKDF2 + JWT + RBAC dependencies
  routers/           # auth, dashboard, samples, analyses, cases, evidence,
                     # intelligence, yara_rules, timeline
  services/
    analyzer.py      # analysis state machine orchestrator
    pe_analysis.py   # static PE analysis engine
    strings.py       # ASCII/UTF-16 extraction + classification
    entropy.py       # Shannon entropy
    yara_engine.py   # optional YARA wrapper (graceful degradation)
    malwarebazaar.py # client → normalizer → cache → service
    ioc_extraction.py
    attck.py         # deterministic ATT&CK mapping (evidence-backed)
    risk.py          # transparent risk scoring
    dna.py           # malware DNA + multi-method similarity
    hashing.py / storage.py / audit.py / idgen.py
frontend/
  src/pages/         # Dashboard, Samples, SampleDetail, Cases, CaseDetail, YaraRules
                     # each route is code-split via React.lazy in src/App.tsx
rules/yara/          # detection-as-code rules (seeded into the rule manager)
docker-compose.yml   # optional infra: postgres + redis + minio
```

## Analysis state machine

```
SUBMITTED → HASHING → INTELLIGENCE_LOOKUP → STATIC_ANALYSIS → YARA_ANALYSIS →
SANDBOX_QUEUED → SANDBOX_RUNNING → BEHAVIOR_PROCESSING → ML_DETECTION →
IOC_EXTRACTION → CORRELATION → ATT&CK_MAPPING → RISK_SCORING →
REPORT_GENERATION → COMPLETED
```

Every stage writes its own record (`RUNNING / COMPLETED / SKIPPED / FAILED`)
with a JSON detail — the UI renders real progress. In v0.1 the sandbox stages
are `SKIPPED` (no sandbox configured — **never execute unknown malware on your
host**). Failures set the analysis to `FAILED` (or `RETRY` for transient
issues in the next milestone).

**Depth tools are bounded, and their gaps are visible.** CAPA and FLOSS run
concurrently inside `STATIC_ANALYSIS` with independent wall-clock budgets
(`CAPA_TIMEOUT_SECONDS`, `FLOSS_TIMEOUT_SECONDS`, default 90 s each). Both are
packaged launchers that spawn children, so `subprocess.run(timeout=…)` is not a
bound — it can block forever draining a pipe an orphaned grandchild still holds.
`services/tool_run.py` captures output to files and kills the process **tree**
on timeout, and the stage records `capa_reason` / `floss_reason`, so "killed at
the bound" and "not installed" are never confused in the console. Measured on a
576 KB installer: 93.7 s for both in parallel versus ~170 s sequentially.

## Risk model (transparent)

Static 10 · YARA 20 · External intel 15 · Behavior 25 · Persistence 10 ·
C2 15 · Credential 15 (max 110). v0.1 normalizes against the *attainable*
maximum (behavior is 0 without a sandbox) and exposes every contribution with
its reasons so analysts can see *why* a sample scored what it did:

`0–29 Informational · 30–49 Low · 50–69 Medium · 70–84 High · 85–100 Critical`

## Confidence Envelope (evidence adjudication)

The risk score answers *how dangerous is this?* The envelope answers the question
that decides what an analyst actually does next: **how much of that score is
evidenced?** Open **Investigate → Confidence Lab** (`/confidence`), or call
`GET /api/v1/analyses/{ref}/confidence`.

Five outputs, all deterministic — no model, no sampling, recomputable by hand
from the report:

| Output | What it says |
| --- | --- |
| **Claims** | Each material hypothesis graded by how many *independent* pillars support it: `CORROBORATED` (2+), `SINGLE_SOURCE`, `CONTRADICTED`, `UNVERIFIED` |
| **Contradictions** | Seven named cross-source conflicts (e.g. embedded C2 addresses with no observed network traffic) with the claim each undermines and the step that resolves it |
| **Gaps** | Missing evidence, ranked, each with an impact statement and a remediation |
| **Counterfactual** | The risk score recomputed with each contribution removed — names the load-bearing pillar and whether the verdict survives without it |
| **Evidence band** | The interval of risk scores the same evidence supports, and whether the verdict is stable across it |

Seven pillars: static structure, YARA, external intelligence, detonation
telemetry, network indicators, persistence artefacts, ML sentinel. Two findings
from the same pillar count once — two rules from one author are one opinion, not
two agreeing.

Grades: `A ≥85 corroborated · B ≥70 supported · C ≥55 provisional · D <55 weak`.

```
curl -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8000/api/v1/analyses/ANL-2026-000064/confidence
curl -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8000/api/v1/confidence/portfolio?limit=20
```

## Polymorph — Universal Binary Autopsy

Every other investigation surface assumes the sample is already a PE in a
completed pipeline. Polymorph starts earlier and refuses to trust the filename:

> **Open Investigate → Binary Autopsy (`/autopsy`), drop any file, and the bytes
> choose the analyser.**

Identification is magic-first: signature, then container members, then — only
when the bytes are genuinely ambiguous — the extension. A `.txt` that is really
an APK takes the full APK path; an executable renamed `.jpg` does not become an
image.

| Family | Formats | What is recovered |
| --- | --- | --- |
| Android | APK, AAB, raw DEX | Binary `AndroidManifest.xml` (package, SDKs, components, permissions), every DEX (version, checksum/signature validity, classes, methods, strings), v1 PKCS#7 + v2/v3 signing-block certificates, packers, native ABIs, assets, embedded payloads |
| Java | JAR, CLASS | Constant pool, this/super class, methods and fields, manifest, bundled classes |
| Windows | PE, .NET | Headers, sections, imports/exports, authenticode presence, .NET metadata marker |
| Unix / Apple | ELF, Mach-O | Architecture, bits, endianness, interpreter, segment/section hardening, linked libraries, load commands |
| Documents | PDF, OOXML, OLE, RTF | JavaScript, launch actions, embedded files, macros, external relationships, OLE streams, RTF objects |
| Scripts | PowerShell, JS, VBS, HTA, batch, shell, Python, … | Deobfuscated previews, encoded blobs, download/execution primitives |
| Archives | ZIP, TAR, gzip, XZ, and detection-only RAR/7z | Bounded member inventory and one-level decompression; RAR/7z are identified, hashed and explicitly reported as opaque because no reader is bundled |
| Anything else | Text, raw/unknown binary | Entropy, printable ratio, strings, secrets, indicators — still evidence, never a silent pass |

### Six classifiers, one adjudicated verdict

No single algorithm gets to decide. The consensus engine weighs six independent
voters by **confidence × weight**:

1. **Structural** — severity-weighted container, packing and provenance findings.
2. **Capability** — observed behaviour primitives (SMS interception, dynamic
   code loading, credential access, …), not rule names.
3. **Indicator** — deployable infrastructure, DGA-shaped domains, credential
   material and encoded blobs.
4. **Statistical** — entropy, packing markers and structural anomalies.
5. **Signature** — curated YARA over the raw sample *and* decompressed members.
6. **ML** — the existing Sentinel LightGBM model, which **abstains on non-PE
   formats** instead of guessing.

The report publishes what most tools hide: per-voter probability and confidence,
**agreement** and **coverage**, explicit disagreements (`Δ` between voters), and
the reasons for the final band. A deterministic floor means critical evidence is
never averaged away — if the analysers observe a hostile capability, a benign
model vote cannot clear it. Negative evidence never deletes positive evidence.

Indicators are filtered for deployability: `.0` network addresses, reserved
TLDs (`.example`, `.invalid`, `.test`, …), encoded blobs and low-scoring values
stay in the report under `iocs.filtered` with reasons, rather than being emitted
as blocklist infrastructure.

### Reports and API

Reports are atomic JSON documents keyed by the sample SHA-256 under
`DATA_DIR/autopsy/reports/`, with a bounded recent index. Reopening a report
replays stored evidence without re-reading the bytes; it is not a re-analysis.

| Method | Path | Notes |
|---|---|---|
| POST | `/api/v1/autopsy/scan` | multipart upload → identify → analyse → persist |
| GET | `/api/v1/autopsy/report/{sha256}` | stored report by digest |
| GET | `/api/v1/autopsy/recent?limit=20` | bounded recent index |
| POST | `/api/v1/autopsy/sample/{sample_ref}` | autopsy an already-stored platform sample |
| GET | `/api/v1/autopsy/formats` | capability matrix + limits |

APK/AAB findings resolve to **Mobile ATT&CK 19.2** from a generated local index;
desktop and document findings resolve to Enterprise ATT&CK. Unresolved IDs are
reported as unresolved, never invented into techniques.

### Limits, stated plainly

- **Static only.** Nothing is executed. Polymorph reads structure, code and
  strings; it does not observe runtime behaviour.
- **YARA is optional.** When `yara-python` is unavailable the signature voter
  **abstains** and the report says so. It never reports a clean YARA result it
  did not perform.
- **Signing is parsed, not trusted.** Certificate metadata and scheme presence
  are evidence; the analysis does not validate a public CA chain or prove the
  APK's signature is valid for installation.
- **The consensus score is triage, not accuracy.** It is agreement-gated and
  reproducible from the report; no new model was trained for this feature and no
  benchmark accuracy is claimed. A clean report means no hostile evidence was
  observed within the analysis budget — absence of evidence is not proof of
  safety.
- **Bounded by design.** Member counts, DEX tables, decompressed bytes and wall
  time are capped. When the budget expires the report says `expired: true` and
  marks the inspection partial instead of pretending it finished.

`backend/tests/test_autopsy.py` covers identification, consensus floors,
indicator filtering, report persistence, API contracts and malicious synthetic
APK/DEX fixtures.

## AEGIS — Adversarial Evasion Arena

Every other view answers *what is this file?* AEGIS answers the question an
adversary asks next: **what happens to that answer when the file changes?**

`POST /api/v1/arena/stress` takes any sample, runs the full Polymorph pipeline
once as a baseline, then generates a deterministic, family-balanced mutation
plan and re-runs the *entire* pipeline on every mutant. The report publishes:

- **robustness** — the share of mutants that stayed in the same verdict band,
  computed only over mutants that were still valid files;
- **safe robustness** — the same figure restricted to format-legal mutations, so
  repackaging evasion is separated from plain corruption;
- **per-classifier survival** — which of the six voters held, which collapsed,
  and which abstained (`unobserved` is never scored as a pass);
- **the evasion exhibit** — the exact mutation recipes (mutator id + seed) that
  defeated the platform, reproducible from the seed alone;
- **an adversarial consensus** — a seventh, self-calibrating classifier that
  weights each voter by its observed survival under mutation, while still
  respecting the deterministic critical floor;
- **an Ed25519 certificate** over the sample hash, seed, engine version and every
  headline number, verifiable at `POST /api/v1/arena/verify`.

Twenty-two mutators span five families — metadata/header, container/packaging,
byte-level polymorphism, code obfuscation and delivery wrappers — each declaring
a risk class: `safe` (format still parses), `structural` (the loader may reject
it) or `semantic` (behaviour may genuinely change).

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/arena/mutators` | mutation catalogue, families, risk classes, limits |
| POST | `/api/v1/arena/stress` | upload → mutate → re-analyse → persist |
| POST | `/api/v1/arena/sample/{sample_ref}` | stress an already-stored platform sample |
| GET | `/api/v1/arena/report/{run_id}` | persisted stress report |
| GET | `/api/v1/arena/recent?limit=20` | bounded arena history |
| GET | `/api/v1/arena/ledger` | reliability counts over persisted runs only |
| POST | `/api/v1/arena/verify` | verify an exported certificate |

The honesty rules are enforced by tests, not by copy: a mutant that stops
parsing is reported as **parser denial** and excluded from the denominator; a
mutation that changes nothing is a **no-op**, not a trial; and the adversarial
consensus can never fall below the baseline's deterministic floor.

> **Static only.** Mutants are never executed and never written to disk. AEGIS
> measures static detection stability — the half of the problem that still works
> on an air-gapped deployment — and says so in every report's `caveats`.
> A surviving verdict is *more likely* correct, not proven correct.

An EOCD-flooding regression surfaced while building this: a 256 KB overlay after
a ZIP's central directory used to hide a perfectly valid APK from the platform
entirely. `common.open_zip` now scans a 4 MB window, truncates the overlay, and
the analysis reports `structure.container_overlay` instead of silently returning
an unknown format.

`docs/AEGIS_EXHIBITION.md` is the three-minute stage script, demo runbook,
fallback table and judge Q&A. `backend/tests/test_arena.py` pins determinism,
format preservation, the scoring invariants, output safety and the API contract.

## STRATA — the reverse-engineering method engine

Polymorph tells you *what a file is*. AEGIS tells you *how fragile that answer
is*. STRATA answers the question a junior analyst actually asks first: **what do
I do next, in what order, with which tool, and how do I know I got it right?**

`/strata` is a 16-class × 6-phase doctrine, not a link list. Every artefact class
— Android package, iOS bundle, native PE, .NET, Electron, ELF, Mach-O, firmware,
kernel driver, document, script, network protocol, web application, container
image, ML model, game engine — carries the same six layers:

| Layer | Question it answers |
| --- | --- |
| **frame** | What am I actually looking at, and what is the honest boundary? |
| **fingerprint** | Which exact build, toolchain and compiler produced it? |
| **map** | Where is the code, data and control flow, concretely? |
| **decompile** | How do I get back to something a human can read? |
| **observe** | What does it do when it runs — safely, in a cage? |
| **prove** | What evidence would survive a reviewer who doubts me? |

Each layer ships the concrete toolchain, runnable commands, a *look-for* list
(specific strings, opcodes, section names, API sequences), a decision
checkpoint, an evidence specification and a link to the platform module that
executes it. `platform_executable` is declared per phase, so the platform never
pretends a human judgement is a button.

`POST /api/v1/strata/plan` runs a bounded Polymorph analysis and routes the file
to a class using evidence-weighted scoring — detected format, extension, byte
markers and filename hints — then pre-fills the fingerprint layer with what was
actually observed. When two classes tie, the response says it is a tie
(`ambiguous: true`) instead of picking one and sounding confident.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/strata/targets` | catalogue: 16 classes, 8 families, aliases |
| GET | `/api/v1/strata/coverage` | how much of the method the platform can execute |
| GET | `/api/v1/strata/audit` | doctrine self-check (must return zero defects) |
| GET | `/api/v1/strata/playbook/{target_id}` | full six-phase playbook |
| POST | `/api/v1/strata/plan` | upload → route → pre-filled playbook |
| POST | `/api/v1/strata/plan/sample/{sample_ref}` | plan for an already-stored sample |

Global coverage is reported honestly: roughly half of all 96 phases are
platform-executable today, the rest name the external tool a human must drive.
`audit_doctrine()` is a test-enforced invariant — a class missing the *prove*
layer, or a phase with neither a tool, an external command nor a module, fails
the build.

## CONSILIUM — the calibrated model council

The single-model question — "is this malware?" — has one failure mode that
matters at an exhibition: a confident number with nothing behind it. CONSILIUM
replaces the single booster with **five learners from three algorithm families**,
arbitrated and calibrated, and then publishes the receipt.

| Learner | Family | Why it is in the room |
| --- | --- | --- |
| LightGBM | boosting | leaf-wise growth, the incumbent baseline |
| XGBoost | boosting | depth-wise with regularised splits — a different bias |
| HistGradientBoosting | boosting | third-party routine, so the council degrades gracefully |
| ExtraTrees | bagging | randomised splits over the full feature space |
| Logistic | linear | a floor; if the council cannot beat it, the trees are memorising |

The council does not win by voting. It wins by **measuring itself**:

- **Diversity matrix** — pairwise disagreement on the out-of-fold predictions.
  Five models that agree on everything are one model with four decoys.
- **Combiner choice** — a fitted stack is adopted *only* when its out-of-fold
  advantage over a parameter-free weighted average survives a bootstrap interval
  that excludes zero. On the shipped council it does not, so the honest answer is
  `weighted`, and the report says "no measurable lift" rather than quoting the
  better number.
- **Cross-fitted isotonic calibration** — every row is calibrated by a curve that
  never saw it. ECE drops from 0.0315 to 0.0206; the 0.005 AUC cost from
  isotonic's flat regions is shown on the same card rather than hidden.
- **Shortcut audit** — the single strongest column is scored on its own. No
  feature separates the corpus, so the metrics describe learned structure rather
  than a giveaway.
- **Split-conformal prediction sets** — the deployed object is a *set*, not a
  point. At α = 0.05 the measured coverage is 0.955 against a 0.95 guarantee,
  and the council commits on 58 % of files. The abstentions are the price, and
  the UI shows that price per α.

The shipped council on the synthetic `synthetic-pe` corpus: ensemble ROC AUC
**0.9027**, F1 **0.832**, Brier **0.123**, best member XGBoost **0.9062**. The
provenance block states plainly that this measures whether the council learns the
feature space and is calibrated — it is **not** a malware-prevalence estimate and
must not be quoted as real-world accuracy.

### The falsification receipt

Every score ships with a counterfactual: *what would have to be false for this
verdict to flip?* `services/ml/falsifier.py` ranks the observations that push
toward the verdict, neutralises them one at a time in contribution order, and
reports the **support set** — the exact prefix that crosses the threshold.

- A verdict that flips is labelled *falsifiable*, with the minimal witness.
- A verdict that never flips is labelled *robust*, and the receipt says no single
  observation carries it.
- A feature already absent is skipped, because neutralising it changes nothing.
- A negative verdict reports *nothing to falsify* instead of inventing a
  counterfactual in the wrong direction.

That is the difference between "99 % malicious" and "99 % malicious, and here are
the twelve observations that, if absent, would make it benign."

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/council/status` | roster, metrics, diversity, calibration, conformal, provenance |
| GET | `/api/v1/council/status` | roster, diversity, calibration, conformal sets and provenance |
| POST | `/api/v1/council/score?alpha=0.05` | upload → votes → calibrated set → falsification receipt |
| POST | `/api/v1/council/score/sample/{sample_ref}` | score a stored sample |

Training is reproducible end-to-end: `scripts/train_council.py` builds the
corpus with a latent-intent model (so no single column separates the classes),
fits, cross-validates, calibrates, computes conformal quantiles and installs the
signed bundle into `data/ml/council/`.

## VERITAS — evidence-bound reporting

The weakest link in a malware platform is not the detector. It is the sentence
written after the detector finished. A language model, a template, or a tired
analyst can add one false sentence to ten true ones — and the false sentence
inherits all the confidence of the true ones.

VERITAS treats that as an integrity problem:

- every observation (sample hash, format, verdict, each finding and its evidence,
  IOC counts, council digest) is indexed with a canonical SHA-256 digest;
- derived claims are built deterministically from those fields, with no language
  model involved;
- a submitted narrative is split into sentences and bound by explicit
  `[ev:evidence.id]` markers or by at least two distinctive shared tokens;
- a sentence with no binding is **struck** — kept visible with a red badge, but
  excluded from `provable_ratio`; caveats are `context`, not fake facts;
- each claim becomes a SHA-256 Merkle leaf over its text, support state and
  evidence digests; the root and claim digest are signed with Ed25519, and every
  claim ships its sibling path for independent verification.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/veritas/schema` | claim kinds, support states, binding rule |
| POST | `/api/v1/veritas/build` | upload → autopsy → signed ledger |
| POST | `/api/v1/veritas/sample/{sample_ref}` | ledger for a stored sample |
| POST | `/api/v1/veritas/verify` | verify any exported ledger |

The signature proves integrity and provenance — never that a supported
observation is true. The UI says so, and `docs/VERITAS_EVIDENCE.md` walks through
a live example where two invented sentences are struck while the ledger still
verifies as INTACT.

## Nexus — threat knowledge graph

Other views answer *what does this analysis say?* Nexus answers *what connects
these findings?* Open **Investigate → Nexus Graph** (`/nexus`) to explore a
live graph built from persisted rows:

- case → sample → analysis → detection → ATT&CK technique → YARA rule → sandbox
  run → extracted indicator, plus shared indicators and shared techniques that
  turn separate analyses into one investigation.
- **No invented edges.** Every edge carries the stored relationship that
  produced it (`triggered detection`, `observed technique`, `matched rule`, …)
  and the inspector shows the exact provenance. Low-signal telemetry is drawn
  with a dashed edge, never presented as malicious infrastructure.
- **Bounded, and honest about it.** One PCAP can hold thousands of unscored
  indicators, so each analysis contributes a bounded subset that reserves space
  for indicators shared with another analysis and then orders the rest by
  score. The response reports `shown` vs `total` for every cut and the footer
  states the eligible total; omitted rows remain available from the sample
  record.
- **Built for the corpus you have.** `GET /api/v1/nexus/graph` reads the most
  recent completed analyses, deduplicates indicators across analyses, joins
  YARA rules by name, and folds duplicate detections into a match count. Tenant
  scoping comes from the same session-level filter as every other endpoint.
- **No graph library.** The force layout, pan/zoom, focus, layering, search and
  neighborhood mode are a small deterministic SVG implementation in
  `frontend/src/pages/Nexus.tsx`; the only dependencies are React and the
  platform's existing design system.

Query it directly:

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8000/api/v1/nexus/graph?max_analyses=40&iocs_per_analysis=12"
```

`backend/tests/test_nexus.py` pins the contract: every edge joins two real
nodes, filtered indicators never appear, unscored evidence is marked weak, and a
bounded response reports what it omitted.

## Sentinel — the local malware classifier

A real trained model, not a mock: EMBER v2 features (2 381 dimensions) plus a
LightGBM booster, both running **on this host** — CPU only, no API key, no GPU,
no network call. The `ML_DETECTION` stage scores every sample, stores a
**signed** verdict, and explains it in the report:

- **Explainable:** per-feature-group and per-feature contributions in log-odds
  space, so the report says *which* imports, sections or byte statistics drove
  the score.
- **Signed:** the manifest and every verdict are Ed25519-signed by this
  installation. Re-verification re-canonicalises and re-hashes the payload on
  every call, and the public key is served at `GET /api/v1/ml/public-key` for
  independent verification.
- **Honest about its blind spot:** EMBER features describe PE structures. When
  the PE layout explains only a fraction of a file (a 40 KB stub carrying a
  6.7 MB overlay, as one real MalwareBazaar sample in this corpus does), a
  *negative* verdict is **withheld** and reported as `UNCERTAIN` with the
  coverage numbers — never as `BENIGN`.
- **A decision with an error rate, not a threshold:** split-conformal prediction
  turns the score into a prediction set — `{BENIGN}` (auto-clear), `{MALICIOUS}`
  (escalate), or both/neither (route to a human) — with the guarantee
  `P(true label in set) >= 1 - alpha` measured at **0.9510 coverage for a 0.95
  target** on a split the model never trained or calibrated on. The set, the
  quantile and the triage decision are inside the signed payload, and the
  coverage guard rewrites a `CLEAR` to `REVIEW` when the model could not read
  most of the file.
- **One signal among several:** fusion can mark a model-only hit as a lead, a
  disagreement as `conflict`, and the risk adjustment is capped at 6 points and
  can only raise a score. A negative model result never clears YARA, sandbox
  telemetry or external intelligence.

```bash
# 1. train the active model (40k balanced EMBER rows, ~13 min CPU, 2.6 MB result)
.venv/Scripts/python.exe scripts/train_sentinel.py --max-samples 40000 --install

# 2. or restore the upstream EMBER benchmark model (1.7 GB download, digest-verified)
.venv/Scripts/python.exe scripts/fetch_ember.py

# 3. prove it: integrity, signature, attestation tamper test, memory, labelled
#    benchmark, and the conformal coverage check on a held-out split
.venv/Scripts/python.exe scripts/verify_sentinel.py --benchmark --report docs/ML_VERIFICATION.md
```

Open **Investigate → Sentinel ML** (`/sentinel`) for the model console: integrity
badges, measured metrics, drag-and-drop scoring, the explanation, the prediction
set with its triage decision, the coverage caveat, stored verdict history and
one-click attestation verification.

Full detail — corpus, measured numbers, the packed-stub case, configuration and
what a signature does *not* prove — is in [docs/ML_SENTINEL.md](docs/ML_SENTINEL.md);
the reproducible verification artefact is
[docs/ML_VERIFICATION.md](docs/ML_VERIFICATION.md).

## External intelligence (provider-normalized)

MalwareBazaar responses are normalized into the internal `intel_records`
schema (`provider / object_type / object_id / verdict / categories /
relationships / first_seen / last_seen / raw_reference`), cached for 24h, and
queried on demand:

- `GET /api/v1/intelligence/{sha256}` — cached records
- `GET|POST /api/v1/malwarebazaar/{sha256}` — lookup / forced refresh
- `GET /api/v1/virustotal/{sha256}` — explicit *not configured* placeholder
  (v0.2 connector drops into the same schema)

MalwareBazaar family/signature, MalwareBazaar YARA rule names, and your own
behavioral signatures are kept as separate concepts. If the provider is
unreachable (or no API key is set) the connector records a normalized
`unknown` verdict and the local pipeline continues — external APIs are never
mandatory.

## API surface (v0.1)

| Method | Path | Notes |
|---|---|---|
| POST | `/api/v1/auth/login` | OAuth2 form, rate-limited |
| GET | `/api/v1/dashboard` | counts, incidents, risk distribution |
| POST | `/api/v1/samples` | multipart upload → hashing → analysis |
| GET | `/api/v1/samples/{id}` | full investigation payload |
| GET | `/api/v1/samples/{id}/similar` | DNA similarity vs corpus |
| POST | `/api/v1/samples/{id}/reanalyze` | re-run pipeline |
| GET | `/api/v1/analyses` `/analyses/{id}` | analysis + stages |
| POST | `/api/v1/cases` · PATCH `/cases/{id}` | case management |
| POST | `/api/v1/cases/{n}/evidence` | import evidence (hash-verified) |
| POST | `/api/v1/evidence/{id}/verify` | re-verify integrity |
| GET | `/api/v1/timeline?case_number=` | unified timeline |
| GET/POST/PATCH | `/api/v1/yara/rules*` | rule manager |
| GET | `/api/v1/nexus/graph` | provenance-aware evidence graph (bounded, read-only) |
| GET | `/api/v1/operations/readiness` | live subsystem probes + outcome metrics |
| POST | `/api/v1/analyses/{ref}/resume` | re-run a FAILED analysis in place |
| POST | `/api/v1/autopsy/scan` | universal magic-first file autopsy → stored report |
| GET | `/api/v1/autopsy/report/{sha256}` | replay a stored autopsy report |
| GET | `/api/v1/autopsy/recent` | bounded recent autopsy index |
| POST | `/api/v1/autopsy/sample/{ref}` | autopsy an already-ingested sample |
| GET | `/api/v1/autopsy/formats` | format capability matrix |
| GET | `/api/v1/arena/mutators` · POST `/arena/stress` | evasion arena catalogue & run |
| POST | `/api/v1/arena/verify` | verify an exported AEGIS certificate |
| GET | `/api/v1/strata/targets` · `/strata/coverage` | method catalogue & honest coverage |
| POST | `/api/v1/strata/plan` | route a file to an artefact class → pre-filled playbook |
| GET | `/api/v1/council/status` | council roster, diversity, calibration, conformal |
| POST | `/api/v1/council/score?alpha=0.05` | votes → calibrated conformal set → falsification |
| POST | `/api/v1/veritas/build` · `/veritas/verify` | evidence-bound signed reporting ledger |
| GET | `/api/v1/media/news-thumb` | SSRF-safe, cached thumbnail proxy |

## Operational readiness — `/operations`

`/health` answers a liveness question for a load balancer. `/api/v1/operations/readiness`
answers the one an operator asks: **can every subsystem do its job right now?**

Seven probes, each returning a status, a latency and a reason:

| Probe | Fails when |
|---|---|
| Database | `SELECT 1` does not answer |
| Object storage | the sample store is not writable, or < 2 GB free |
| YARA engine | the native library is missing (degrades to `DEGRADED`, not silent) |
| Detonation sandbox | preflight fails: no backend, a stale clone still running, SSH port held, no RAM |
| Cache / broker | Redis unreachable (reported `optional` — the platform runs without it) |
| Sentinel ML | no trained model installed |
| External providers | a circuit breaker is open, with the retry countdown |

The board also reports outcome metrics (24 h and 7 d success rate, mean and p95 time to
verdict, detonation success) and lists every FAILED analysis with a **Resume** button.

Why this exists: the health payload used to report the sandbox as available while every
detonation failed on `ssh: connect … port 2222: Connection refused`, because it only proved
a base image existed on disk. A probe that cannot fail is not a probe.

### Provider resilience

Every external enrichment goes through `services/resilience.py`:

- **bounded calls** — a short connect budget separate from the read budget, so a dead
  provider cannot hold an HTTP worker (measured: 60 s → 0.15 s on the first response);
- **circuit breaker** — opens after 3 consecutive failures, admits one probe after a
  cooldown, and reports its state at `/operations`;
- **stale-while-error** — the last good pull keeps being served, labelled `stale` with its
  age, instead of blanking the screen.

### Resuming a failed analysis

`POST /api/v1/analyses/{ref}/resume` re-enters the pipeline for a FAILED analysis **in
place**, keeping its id. Resume clears exactly the derived rows the pipeline regenerates
(`static_results`, YARA matches, IOCs, detections, ATT&CK observations, behaviour events)
and deliberately preserves analyst-authored timeline notes and signed ML predictions —
those are evidence of what a human concluded, and no re-run can recreate them.


## Security posture (v0.1 → hardening)

- PBKDF2 password hashing, JWT sessions, RBAC (SUPER_ADMIN, SOC_MANAGER,
  MALWARE_ANALYST, DFIR_ANALYST, THREAT_INTEL_ANALYST, VIEWER)
- Upload validation (size limits), evidence integrity verification
- Audit log for sensitive actions (login, uploads, rule changes, case edits)
- Login rate limiting
- **Never execute samples on the host** — dynamic analysis belongs in
  disposable VMs (v0.3); v0.1 is static-only by design

Planned hardening: MFA/OIDC (Keycloak), tenant isolation, TLS termination,
S3 encryption, secrets management, sandbox network isolation.

## Identity, SSO & experience

- **Landing page** (`/`) — frosted nav with scroll-spy, rotating 3D architecture
  ring, specimen card, integration strip, numbered pipeline, bento capabilities,
  an RBAC access matrix and the author section. Edit `AUTHOR` in
  `frontend/src/pages/Landing.tsx`; the portrait is
  `frontend/public/author.jpg` (`author.webp` is served first to modern
  browsers).
- **Console shell** — grouped collapsible sidebar, breadcrumb topbar,
  `Ctrl/⌘+K` command palette and a live integration-status rail.
- **Design system** — tokens, depth strategy and component patterns live in
  `frontend/src/index.css` and the shared primitives in
  `frontend/src/components.tsx`; reuse those before adding new UI.
- **Auth pages** — `/login`, `/register` (self-service VIEWER accounts),
  `/forgot-password`, `/reset-password` (single-use, 10-minute tokens, emailed
  via SMTP; replies are enumeration-safe).
- **Real Keycloak SSO** — `docker compose up -d keycloak` imports realm `smahg`
  (users `soc-analyst` / `forensic-analyst` / `viewer`, see
  `infrastructure/keycloak/realm-export.json`). ID and access tokens are both
  verified against the realm JWKS; Keycloak roles map 1:1 to SMAHG RBAC roles.
- **Real SMTP** — `docker compose up -d mailhog` captures all platform email at
  `http://localhost:8025`. Google OAuth needs your own client ID/secret in `.env`.

## Roadmap

- **v0.1 (this)** — foundation: auth, cases, upload+hash, static PE analysis,
  strings/entropy/imports, YARA, MalwareBazaar, state machine, risk, DNA,
  timeline, evidence integrity
- **v0.2** — VirusTotal connector + intelligence fusion, IOC feeds. The
  sample ↔ indicator ↔ rule ↔ technique ↔ case graph already ships at `/nexus`
  (`GET /api/v1/nexus/graph`); larger corpora can later move the traversal to a
  dedicated store without changing the response contract.
- **v0.3** — isolated sandbox: VM snapshots, Windows/Linux agent telemetry,
  process/file/registry/network events → normalized event model, behavioral
  detection rules (e.g. PowerShell + download + temp file → "Suspicious
  Payload Retrieval")
- **v0.4** — attack-chain reconstruction, cross-endpoint correlation,
  clustering for unknown-malware detection (behavioral similarity, candidate
  family — never fake attribution)
- **v0.5+** — DFIR parsers (Volatility, registry, event logs, browser
  artifacts), evidence-grounded investigation workspace,
  enterprise: MFA, multi-tenancy, STIX/MISP, SIEM export, Prometheus/Grafana

See `docs/ROADMAP.md` for the full milestone detail.

## License

MIT — see [`LICENSE`](LICENSE). The signature keys, model bundles, sample corpus
and third-party rule/binary caches are not part of the licensed source tree.