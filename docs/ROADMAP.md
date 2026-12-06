# SMAHG XDR-DFIR — Roadmap

Build in layers, demonstrate at every stage. Never build everything at once.

## v0.1 — Foundation + Static Analysis (✅ implemented in this repo)

- React dashboard, FastAPI backend, SQLite (PostgreSQL-ready), local object storage
- Authentication (JWT) + RBAC (6 roles), audit log, login rate limiting
- Case management, evidence import with chain-of-custody hash verification
- Sample upload → SHA256/SHA1/MD5 → analysis pipeline
- Static PE analysis: DOS/PE headers, machine/subsystem, sections + per-section
  entropy, imports/exports, resources, digital-signature presence, overlay,
  imphash, packer heuristics
- Strings extraction (ASCII/UTF-16) + classification (URLs, IPs, domains,
  e-mails, registry paths, PowerShell, base64)
- YARA rule manager + scanner (graceful when `yara-python` is missing)
- MalwareBazaar connector: client → normalizer → cache → service; provider-
  normalized intel schema; offline-tolerant
- Analysis state machine with per-stage records (COMPLETED/SKIPPED/FAILED)
- IOC extraction, ATT&CK mapping, transparent risk scoring
- Malware DNA feature vectors + multi-method similarity
- Unified timeline, dashboard

## v0.2 — Intelligence Fusion

- VirusTotal connector into the same `intel_records` schema
- Multiple-provider verdict fusion, confidence weighting
- IOC feeds (STIX/OpenIOC imports)
- **Shipped ahead of v0.2:** sample ↔ indicator ↔ rule ↔ technique ↔ case graph
  at `/nexus` (`GET /api/v1/nexus/graph`), built on PostgreSQL/SQLite
  relationships; a dedicated graph store can replace traversal later without
  changing the response contract

## v0.3 — Isolated Sandbox (never on the host)

- VM manager (KVM/QEMU or VirtualBox), clean-snapshot → run → collect → destroy
- Windows/Linux guest agent: process, file, registry, network, service,
  persistence monitors → **normalized event model**
- PCAP/Zeek/Suricata ingestion into the same event model
- Process tree, network graph, behavioral detection rules
  (e.g. PowerShell + network download + temp file → Suspicious Payload Retrieval)
- Behavior telemetry feeds risk scoring (activates the 25-point behavior bucket)

## v0.4 — Attack Reconstruction + Unknown Malware

- Attack-chain engine: timeline + process tree + IOCs → ATT&CK kill chain
- Cross-endpoint correlation, incident scope expansion
- Malware DNA clustering — unknown samples get *behavioral similarity /
  candidate family*, never fabricated attribution

## v0.5+ — DFIR, Evidence, Enterprise

- Forensic parsers via established tools: Volatility (memory), registry,
  event logs, prefetch/amcache/shimcache, LNK/jump lists, browser artifacts
- Forensic timeline fusion, artifact correlation
- Evidence-guided investigation workspace: consumes structured evidence
  (timeline, findings, IOCs, ATT&CK, intel) and answers what-happened /
  next-steps with citations to real event/evidence IDs — **never invents evidence**
- Enterprise: Keycloak OIDC + MFA, multi-tenancy, STIX/MISP, SIEM export,
  Prometheus/Grafana/OpenTelemetry, Celery + Redis queue, Kubernetes

## Explicity out of scope traps

- ❌ Writing our own AV engine — orchestrate established engines
- ❌ Cloning VirusTotal's UI — build an investigation workflow
- ❌ Inference as the malware detector — it interprets deterministic evidence
- ❌ Executing malware on the host — dynamic analysis lives in disposable VMs
- ❌ Making external APIs mandatory — local analysis always works offline