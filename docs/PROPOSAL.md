# Project Proposal

| | |
|---|---|
| **Project Title** | SM AHG XDR-DFIR — An Integrated Malware Intelligence, Dynamic Analysis and Digital Forensics Platform |
| **Submitted by** | Syed Muhammad Awais Haider Gardezi |
| **Program** | BS Cyber Security — Bahauddin Zakariya University (BZU), Multan |
| **Internship** | THE ARZENS |
| **Supervisor** | *[supervisor name]* |
| **Date** | *[submission date]* |

---

## 1. Project Title

**SM AHG XDR-DFIR — An Integrated Malware Intelligence, Dynamic Analysis and Digital Forensics Platform**

A self-hosted, end-to-end malware investigation platform that takes a suspicious file as input and produces a defensible, evidence-backed report as output — performing static analysis, isolated dynamic detonation, threat-intelligence correlation, MITRE ATT&CK mapping, risk scoring and forensic reconstruction inside a single auditable case, without the sample ever leaving the operator's own infrastructure.

---

## 2. Problem Statement

Modern malware triage is bottlenecked not by a shortage of tools but by their **fragmentation**. Investigating one suspicious binary routinely requires a PE inspection utility, a YARA command line, a public sandbox, a threat-intelligence portal, an ATT&CK spreadsheet and a hand-written export script. Each tool has its own data model, none of them share a case file, and the analyst is left as the only integration layer — copying hashes, IPs and registry keys between windows. Three concrete failures follow from this.

**Findings are not reproducible.** When a verdict is assembled by hand across six tools, the reasoning behind it is not stored anywhere. A conclusion that cannot be recomputed from preserved evidence cannot be defended in a report, an audit, or a court. If the analyst cannot show *why* a sample scored 82/100, the score is an opinion, not a finding.

**The chain of custody breaks.** Evidence integrity depends on a continuous, verifiable record of who handled what and when. The moment a hash is retyped into another tool, that continuity is gone, and with it the forensic value of the entire investigation.

**Commercial platforms are opaque, and their samples leave the network.** VirusTotal, Any.run and Joe Sandbox are genuinely excellent, but their scoring is a black box, uploaded samples are transmitted to a third party, and the analytical depth sits behind a subscription. A university lab, an air-gapped network or a small security operations team frequently cannot audit the scoring logic — and often cannot legally upload the sample at all. Meanwhile the free and open-source alternatives are strong but single-purpose: static analysers do not execute, sandboxes do not reconstruct, and neither correlates findings into a case.

**There is therefore no single, transparent, offline-capable environment in which a sample can be collected, analysed, executed safely, correlated against intelligence, mapped to adversary technique, scored by an explainable formula, and exported into the formats a real SOC already consumes — with a chain of custody that survives the whole journey.** Building that environment is the purpose of this project.

---

## 3. Objectives

1. **Build one integrated investigation platform** in which a sample is collected, analysed, correlated, reconstructed, explained, detected against and responded to within a single case — eliminating manual hand-off between tools.
2. **Implement a deterministic static analysis engine** covering PE headers, sections with per-section entropy, imports/exports, resources, digital-signature presence, overlay, imphash and packer heuristics — with **no network dependency**, so analysis works offline.
3. **Integrate multi-layer detection**: a signature layer (YARA over a curated plus community rule corpus) and a behavioural layer (Sigma rules evaluated over a normalized telemetry event model).
4. **Provide an isolated, disposable detonation environment** that clones a base virtual machine, restores a known-clean snapshot, executes the sample, collects telemetry, and destroys the clone — with **baseline subtraction** so operating-system noise does not drown the sample's true behaviour.
5. **Normalize evidence from heterogeneous sources** (static analysis, behavioural telemetry, memory forensics, network capture, external intelligence) into one event model and one unified case timeline.
6. **Map all findings to MITRE ATT&CK** and produce a **transparent 0–100 risk score** whose every component can be listed and explained line by line.
7. **Enforce forensic discipline by construction**: hash-verified evidence import, chain-of-custody records, an immutable audit log, role-based access control, and an explicit rule that the system **never fabricates attribution**.
8. **Export findings into standards the industry actually consumes** — STIX 2.1, MISP 2.4, MITRE ATT&CK Navigator 4.5, CEF 0, Elastic ECS 9.5 and Splunk HEC — validated against each format's authoritative schema.
9. **Verify the platform by measurement, not assertion**: an automated test suite that exercises the real orchestration paths and asserts the invariants above, including the safety rules.

---

## 4. Proposed Solution / Methodology

### 4.1 Guiding approach

The platform is built **in layers, with something demonstrable at every stage**, rather than attempting the whole system at once. Three engineering principles run through the design:

- **Single responsibility per module.** Each service answers one question (extract strings, score IOCs, map techniques) and can be tested in isolation.
- **Everything derived is recomputable.** Detection rules, IOC rankings and ATT&CK mappings are treated as *derived data*: when a rule changes, every stored analysis is potentially stale, so the platform exposes a re-derivation path that recomputes findings from preserved evidence without re-running anything expensive.
- **Safety rules are encoded in the code, not the documentation.** The platform refuses to execute a sample on the host, refuses to invent an attribution, and refuses to let an analysis finish on a verdict when the evidence-gathering step failed.

### 4.2 Architecture

A three-tier, API-first architecture:

- **Presentation** — React 19 + TypeScript + Tailwind 4 single-page application (Vite build) providing the case workspace, analysis console, detonation lab, timeline and dashboards.
- **Application** — FastAPI (Python) exposing a versioned REST API under `/api/v1`, with JWT authentication, role-based access control across six roles, rate limiting, and an audit middleware that records every mutating action.
- **Data** — SQLAlchemy ORM over SQLite by default and PostgreSQL-ready for deployment, plus content-addressed object storage for sample and evidence bytes.

Long-running analysis is dispatched off the request path, and detonation backends are hidden behind a **driver registry**, so the orchestration logic is identical whether the backend is a real hypervisor or a test double. This is what allows the safety-critical path to be tested in continuous integration.

### 4.3 The analysis pipeline

Every sample passes through an explicit **14-stage state machine**, with a persisted per-stage record whose outcome is `COMPLETED`, `SKIPPED` (with a stated reason) or `FAILED`:

> `SUBMITTED → HASHING → INTELLIGENCE_LOOKUP → STATIC_ANALYSIS → YARA_ANALYSIS → SANDBOX_QUEUED → SANDBOX_RUNNING → BEHAVIOR_PROCESSING → IOC_EXTRACTION → CORRELATION → ATT&CK_MAPPING → RISK_SCORING → REPORT_GENERATION → COMPLETED`

The distinction between *skipped* and *failed* is deliberate and load-bearing: "zero detections" must never be ambiguous between "nothing was found" and "nothing was looked for".

### 4.4 Static analysis

A self-contained PE engine parses the DOS/PE headers, machine type and subsystem, every section with its own entropy value, the import and export tables, resources, the presence of a digital signature, any overlay appended past the last section, the import hash, and packer heuristics. A strings extractor recovers ASCII and UTF-16 strings and classifies them into URLs, IP addresses, domains, e-mail addresses, registry paths, PowerShell fragments and Base64 blobs. Because none of this requires network access, static analysis always produces a result.

### 4.5 Signature and behavioural detection

- **YARA** provides signature detection over a corpus of curated rules supplemented by a community rule set (1,208 community files plus 59 curated rules in the current build). Admission of a rule into the active set uses the scanner's own compile call, so a rule that is admitted cannot subsequently fail to fire.
- **Sigma** rules are evaluated over the normalized behavioural event model, allowing detection logic to be written once and applied to telemetry from any collection source.
- **Retro-hunting** addresses a subtle but real gap: a rule shipped *after* a sample was analysed has no path back to that sample. The platform therefore supports re-scanning stored bytes with the current rule set and reporting only the **delta** — matches that are genuinely new — so that yesterday's sample benefits from today's intelligence without re-executing anything.

### 4.6 Isolated detonation (never on the host)

Dynamic analysis runs exclusively inside disposable virtual machines. The flow is:

1. Clone the base Windows 10 virtual machine.
2. Restore the known-clean `smahg-clean` snapshot, guaranteeing a pristine starting state.
3. Boot the clone headless and wait for the guest agent to become reachable.
4. Transfer the sample into the guest.
5. Launch it via a scheduled task whose trigger time is computed **inside the guest**, immunising the run against host/guest clock skew, and started in the logged-on desktop session so that interactive malware behaves normally.
6. Collect the process tree, dropped files, network endpoints, registry persistence entries and before/after desktop screenshots.
7. Apply **baseline subtraction** — subtract a learned no-sample control profile, with frequency tolerance, so that a normally-benign action repeated by the malware still surfaces.
8. Power off and delete the clone.

An unreachable guest or a failed transfer is treated as a hard error rather than a silent success, because "COMPLETED with zero events" and "never actually ran" must never look the same in a report.

### 4.7 Correlation, scoring and explanation

Extracted indicators are scored for confidence and filtered against known-benign infrastructure, so that vendor telemetry does not masquerade as command-and-control. Behavioural findings are correlated with static findings and external intelligence. Risk is then computed from an **explicit, published weight table** — static 10, YARA 20, external intelligence 15, behaviour 25, persistence 10, C2 15, credential access 15 (maximum 110) — normalised against the maximum actually attainable for that sample, and banded as `0–29 Informational`, `30–49 Low`, `50–69 Medium`, `70–84 High`, `85–100 Critical`. Because the weights and the inputs are both stored, any score can be decomposed and defended.

### 4.8 Forensic depth

Memory forensics (Volatility 3) recovers injected and unbacked executable pages that never touch disk. Static capability detection (CAPA) and string deobfuscation (FLOSS) extract intent that a signature never sees. Network capture analysis extracts indicators from observed traffic and generates Suricata rules from the findings, turning an investigation directly into detection content. A malware "DNA" feature vector and multi-method similarity search support clustering of unknown samples into **candidate families — never fabricated attributions**.

### 4.9 Verification methodology

The proposal's credibility rests on the platform being *tested*, not merely built. The methodology therefore includes:

- An automated test suite (currently 660 tests) that exercises real orchestration paths rather than mocks of them.
- **Test doubles registered in the real registry**: the detonation path is driven through the genuine orchestration code using a fake backend, which is how the path is verified in continuous integration without a hypervisor.
- **Subprocess-level tests** for defects that an in-process assertion structurally cannot observe.
- **Schema-authority gates** for every export format, validating generated output against the format's own parser or published schema rather than against a hand-written expectation.

### 4.10 Current baseline

The proposal is not a plan written in the abstract. The foundation is already implemented and verified: the React/FastAPI stack, authentication with six-role RBAC and audit logging, case management with hash-verified evidence import, the static PE engine, the YARA manager and scanner, the MalwareBazaar intelligence connector with a provider-normalised schema, the 14-stage state machine, IOC extraction and scoring, ATT&CK mapping, transparent risk scoring, malware DNA and similarity, the unified case timeline, the dashboard, all six export formats, retro-hunting, the community rule corpus, baseline subtraction, Volatility 3 memory analysis, CAPA/FLOSS, Sigma behavioural rules, multi-tenancy, SSO and webhook/SMTP notification. What remains is the work described in the Timeline below.

---

## 5. Technologies & Tools to be Used

| Layer | Technologies |
|---|---|
| **Frontend** | React 19, TypeScript, Tailwind CSS 4, Vite, REST client integration |
| **Backend** | Python 3, FastAPI, Uvicorn, SQLAlchemy ORM, Pydantic schemas, APScheduler |
| **Data** | SQLite (development) / PostgreSQL (deployment), content-addressed local object storage, S3-compatible storage adapter |
| **Static analysis** | Custom PE parser, entropy analysis, `pefile`, `yara-x` (YARA engine), CAPA, FLOSS |
| **Detection** | YARA (curated + community corpus), Sigma behavioural rules, ATT&CK technique mapping |
| **Dynamic analysis** | VirtualBox (KVM/QEMU-compatible driver abstraction), Windows 10 guest with a clean snapshot, in-guest telemetry agent, Sysmon (planned), scheduled-task execution |
| **Forensics** | Volatility 3 (memory), registry and event-log parsing, PCAP capture with Scapy, Suricata rule generation |
| **Threat intelligence** | MalwareBazaar, ThreatFox, URLhaus, VirusTotal (planned), provider-normalised intel schema |
| **Exports & standards** | STIX 2.1, MISP 2.4, MITRE ATT&CK Navigator 4.5, CEF 0, Elastic ECS 9.5, Splunk HEC |
| **Security** | JWT authentication, six-role RBAC, Keycloak OIDC SSO, audit logging, login rate limiting, multi-tenancy isolation |
| **Quality & DevOps** | pytest, Pydantic validation, schema-authority export gates, Docker / Docker Compose, Makefile, Git |

---

## 6. Scope of the Project

### 6.1 In scope

- A self-hosted, offline-capable analysis platform covering the full investigation lifecycle: collection, static analysis, signature and behavioural detection, isolated detonation, memory and network forensics, intelligence correlation, ATT&CK mapping, explainable risk scoring, case management and standardised export.
- A disposable-VM detonation environment with clean-snapshot discipline and baseline subtraction.
- Forensic integrity features: hash verification, chain of custody, audit trail, RBAC and multi-tenancy.
- Standardised export to six industry formats, validated against their authoritative schemas.
- An automated verification suite covering the safety-critical and correctness-critical paths.

### 6.2 Explicitly out of scope

- **Writing a proprietary antivirus engine.** The platform orchestrates and correlates established engines; it does not attempt to replace them.
- **Executing samples on the host machine.** Dynamic analysis happens only inside disposable virtual machines.
- **Requiring external APIs.** Local analysis must always work with no connectivity; intelligence services are enrichment, never a prerequisite.
- **Using inference as the detector.** Interpretation is limited to *explaining* deterministic evidence with citations to real evidence identifiers; it never invents a finding, a hash or an attribution.
- **Fabricated attribution.** Unknown samples are reported as behavioural similarity to a **candidate family**; the platform never asserts a family it cannot evidence.
- **A production-scale distributed cluster.** The design is PostgreSQL- and container-ready, but large-scale distributed deployment is a later concern.

---

## 7. Expected Outcomes

1. **A working, self-hosted platform** that accepts a suspicious file and produces a complete, evidence-backed investigation report without transmitting the sample outside the operator's infrastructure.
2. **Reproducible, explainable verdicts.** Every risk score can be decomposed into its contributing findings and weights, and every finding can be traced back to the stored evidence that produced it.
3. **A maintained chain of custody** from import to export, with hashes, audit records and role-controlled access, making the output defensible in a report, an audit or a legal context.
4. **Multi-layer detection coverage** — static, signature, behavioural and memory — with a documented rule corpus and a retro-hunting path so that new intelligence applies to previously analysed samples.
5. **A safe dynamic analysis capability** that runs samples in disposable, baseline-subtracted virtual machines and cannot silently report a run that never happened.
6. **Interoperability with real security operations**: one-click export of a case into STIX 2.1, MISP 2.4, ATT&CK Navigator, CEF, Elastic ECS and Splunk HEC, each validated against its own schema.
7. **A verified implementation**, evidenced by an automated test suite exercising real orchestration paths and by documented, reproducible measurements rather than claims.
8. **A reusable engineering and security reference** — an open, documented design that a university lab or a small security team can deploy, study and extend.

---

## 8. Timeline / Work Plan

The work is organised into six phases. Each phase ends with a demonstrable increment rather than a partial subsystem, and each builds only on what the previous phase verified. *Indicative durations are given in weeks; the start date and total duration will align with the internship schedule.*

| Phase | Focus | Key deliverables | Duration |
|---|---|---|---|
| **P1 — Foundation & Static Analysis** *(complete)* | Platform skeleton, identity, case management, static engine | React/FastAPI stack, JWT + six-role RBAC, audit log, case management with chain-of-custody import, PE engine, strings classification, YARA manager, intelligence connector, 14-stage state machine, IOC extraction, ATT&CK mapping, risk scoring, malware DNA, unified timeline, dashboard | done |
| **P2 — Isolated Detonation Environment** | Safe dynamic execution with trustworthy signal | VM clone → clean snapshot → run → collect → destroy pipeline, in-guest telemetry agent, normalized event model, baseline subtraction, process tree, network graph, behavioural detection rules feeding the behaviour component of the risk score | 3–4 weeks |
| **P3 — High-Signal Telemetry & Live Experience** | Closing the signal-quality gap and making runs observable | Sysmon ingestion in the guest, live screen streaming, video-to-event synchronisation, interactive process tree, event stream at scale, batch detonation | 3–4 weeks |
| **P4 — Forensic Depth & Detection-as-Code** | Turning analysis into forensic and detection output | Volatility 3 memory forensics, full packet capture with network analysis, CAPA/FLOSS integration, Suricata rule generation, forensic artifact parsers, detection-as-code output | 3–4 weeks |
| **P5 — Attack Reconstruction & Intelligence Fusion** | From findings to an attack narrative | Attack-chain reconstruction (timeline + process tree + indicators → kill chain), cross-endpoint correlation and incident scope expansion, multi-provider intelligence fusion with disagreement reporting, sample↔domain↔IP↔family↔technique relationship graph, unknown-sample clustering into candidate families | 3–4 weeks |
| **P6 — Enterprise Hardening, Verification & Reporting** | Making it deployable, defensible and documented | Multi-provider fusion hardening, SSO/MFA, multi-tenancy verification, SIEM export validation, monitoring and metrics, full automated verification suite, performance measurement, project report and demonstration | 3 weeks |

### Milestones

- **M1** — Sample in, evidence-backed static report out, with an explainable score. *(reached)*
- **M2** — Sample detonated in a disposable VM; behaviour telemetry collected, baseline-subtracted and scored.
- **M3** — One case spans static, behavioural, memory and network evidence on a single correlated timeline.
- **M4** — A full attack chain reconstructed and exported into all six standard formats.
- **M5** — Platform verified end to end by an automated suite with documented measurements, and presented.

### Risks and mitigations

| Risk | Mitigation |
|---|---|
| Host hardware insufficient to run virtual machines (currently the binding constraint — the host has ~0.87 GB free RAM, while a Windows 10 guest needs ~2 GB) | Continue building and verifying against the driver registry with a test double; provision the guest once memory is available. The detonation path is already verified this way in continuous integration. |
| Analysis output dominated by operating-system noise | Baseline subtraction with a learned, per-snapshot control profile and frequency tolerance. |
| Over-reliance on external intelligence services | Local analysis always produces a result; intelligence is optional enrichment, and an outage is recorded as an error rather than as a changed verdict. |
| Findings silently going stale as rules evolve | Derived data is explicitly re-derivable, and staleness is tracked per analysis rather than per sample. |
| Over-claiming in the final report | Every performance and coverage figure in the documentation is measured and reproducible from the repository; claims are corrected when measurement disagrees. |

---

*This proposal describes original work. All analysis engines, modules, rules and measurements referenced are part of the author's own implementation and are documented in the project repository.*
