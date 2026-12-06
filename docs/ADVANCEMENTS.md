# SMAHG XDR-DFIR — Platform Advancements

A concrete, prioritized plan for pushing the platform past VirusTotal and
Any.run. `docs/ROADMAP.md` says *when* things land; this document says *what*
to build and *why it wins*, ordered by impact-per-unit-effort.

---

## 0. Ground truth: what the detonation audit actually exposed

These were found by reading the real failure chain, not by guessing. Each one
is fixed or listed as an open item, and each shapes the priorities below.

| # | Finding | Impact | Status |
|---|---------|--------|--------|
| 1 | AES-encrypted ZIPs silently yielded **zero** samples (stdlib `zipfile`, no password) → the `.zip` itself was "detonated" and cannot execute | The core "analysis never happens" bug | ✅ fixed (`archive.py` + `pyzipper`) |
| 2 | Archive total-size cap was `8 * 1024 * 1024` (8 MiB) despite a docstring promising 8 GiB | Any real malware pack was silently truncated | ✅ fixed (`sandbox_archive_max_total_mb`) |
| 3 | `scp` result discarded, so a sample that never reached the VM looked identical to success | "COMPLETED, 0 events" with no explanation | ✅ fixed (returncode checked, raises) |
| 4 | `--natpf1 "delete <name>"` fails on VirtualBox 7.x (needs **two** tokens) → the clone kept the base VM's `ssh` rule on host port 2222 → **two rules fought over the port** → guest SSH never answered → 360 s timeout → analysis never ran | Root cause of the "VM boots but nothing happens" symptom | ✅ fixed |
| 5 | `snapshot restore` always failed on a linked clone ("This machine does not have any snapshots") and the error was swallowed | Misleading logs; hid real state | ✅ fixed (guarded by `_has_snapshot`) |
| 6 | `controlvm … videocap*` options were removed in VirtualBox 7.x (now the `recording` command family) | Video recording silently produced nothing | ✅ fixed |
| 7 | A crashed run left the clone registered; `clonevm --name <same>` then failed forever | One bad run poisoned every later run | ✅ fixed (idempotent `_purge_vm`) |
| 8 | **No baseline subtraction.** Run 39 collected 44 events — TrustedInstaller, WinSxS, servicing noise — none of it the sample | Report is drowned in OS noise; analyst can't see the malware | ✅ fixed (`sandbox/baseline.py`, learned + seed profiles, UI + API) |

Finding #8 is the single biggest *remaining* threat to analysis quality, and it
is cheap to fix. Everything in Tier 1 is.

---

## Tier 1 — Signal quality (do these first)

The platform already collects a lot. These make what it collects *trustworthy*.

### 1.1 Baseline subtraction / behavioural diffing
**What.** Run a no-sample control detonation on the same snapshot, store the
resulting event set as the baseline, then subtract it from every real run
(by process image + event type + target, with frequency tolerance).
**Why it wins.** Any.run shows you a wall of events; a large fraction is
Windows doing Windows. Subtracting the baseline turns "44 events" into
"2 events that only happen because of the sample" — which is what an analyst
actually wants. This is the highest-value change available right now.
**Where.** New `sandbox/baseline.py`; `normalize()` in
`sandbox/__init__.py`; store per-snapshot baseline in the DB keyed by
`smahg-clean` snapshot UUID (invalidate when the snapshot changes).

**Implemented** (`sandbox/baseline.py`). Signature = event type + process image
+ normalized target (GUIDs/hex/run-specific numbers collapsed). A **learned**
baseline is built from any run via `POST /api/v1/sandbox/runs/{run_id}/baseline`
— the "Learn as baseline" button in the LiveLab console — and a conservative
**seed** profile removes obvious Windows servicing processes before any baseline
exists. Subtraction has frequency tolerance (`sandbox_baseline_tolerance`): it
only removes as many occurrences as the baseline held, so malware repeating a
normally-benign action still surfaces. Profiles are keyed by execution scope
(backend + base VM + image), so a re-image invalidates them automatically. The
run's `baseline` JSON column records suppressed vs. sample-attributable counts,
shown in the console and the detonation summary.

### 1.2 Sysmon in the guest
**What.** Install Sysmon with a SwiftOnSecurity-class config inside the
baseline snapshot; ingest its events alongside the PowerShell agent's.
**Why it wins.** Sysmon is the highest-signal, lowest-noise Windows telemetry
source, and its event IDs map almost 1:1 onto ATT&CK (1 process create,
3 network, 8 CreateRemoteThread, 11 file create, 12/13 registry). It gives you
process lineage, image hashes, and parent/child relationships that the current
agent approximates.
**Where.** `infrastructure/sandbox/setup-win10-vm.ps1`; add a collector that
parses `Microsoft-Windows-Sysmon/Operational` (EVTX) on collection.

### 1.3 Behavioural detection rules (Sigma)
**What.** Evaluate Sigma rules over the normalized event model, plus a handful
of hand-written high-precision heuristics.
**Why it wins.** Rules give you *named detections* with severity, not raw
events — "T1055 Process Injection (high confidence)" instead of a
`CreateRemoteThread` line. Sigma is a huge, community-maintained corpus you
inherit for free, and it makes the report read like an analyst wrote it.
**Heuristics worth hand-writing:** process injection; persistence
(Run keys / scheduled tasks / services / WMI subscriptions); defence evasion
(AMSI/ETW patching, RWX `VirtualProtect`, unhooking); credential access (LSASS
handle open); ransomware canary (deploy decoy files, alert on mass
rename/encrypt); PowerShell download-cradle; LOLBin abuse.
**Where.** `rules/sigma/`, new `services/behavior_rules.py`.

**Implemented** (`rules/sigma/`, `services/sigma_rules.py`). A Sigma-syntax loader
translates YAML rules into the *same* `DetectionRule` objects the hand-written
corpus uses, so they flow through one `evaluate()` and one detection schema — no
second engine to keep in sync. 13 rules ship, covering the heuristics listed
above: encoded PowerShell, download cradles, LOLBin proxy execution (rundll32,
certutil), Run keys / scheduled tasks / services / WMI subscriptions, LSASS
dumping, hive export, shadow-copy deletion, Defender tampering, ransomware
extensions.

Scope, stated honestly: this evaluates Sigma-*shaped* YAML over the **normalized**
event model, not raw Sysmon. Community rules are authored against Sysmon field
names and EventIDs, so `_FIELD_MAP` / `_EVENTID_MAP` translate only what we
actually capture (`Image` → `process`, `CommandLine` → `command_line`,
`TargetObject`/`TargetFilename` → `target`, EventID 1/3/11/13/22 → our event
types) and everything else is **reported** through `sigma_rules.diagnostics()`
rather than silently dropped. A rule that can never fire reads as coverage.
`Image` is matched basename-aware because the model stores `powershell.exe`,
never `C:\Windows\System32\powershell.exe` — a literal translation would have
made every community-style rule inert.

Two bugs this caught, both found by replaying the stored corpus rather than by
reading the code:
- the first LSASS rule matched `CommandLine|contains: 'lsass'`, so Windows
  starting its own `lsass.exe` reported **CRITICAL credential access on every
  boot**;
- `logsource.category` was registered as a selection, which only takes effect if
  the condition names it — the guard was dead. It is now ANDed onto the final
  predicate.

Running both engines also exposed overlapping findings, so `evaluate()` now
collapses detections that flag the same events for the same technique, recording
what folded into `merged_detections`. The docstring had promised this for a while
without implementing it.

Validation: `_sigma_probe.py` (synthetic malicious events → rules fire, benign
control stays quiet) and `_sigma_corpus_probe.py` (read-only replay of all 22
stored analyses → Sigma adds **zero** findings, i.e. no false positives on the
benign corpus).

### 1.4 IOC noise filtering and confidence scoring
**What.** Drop known-benign domains (Windows Update, telemetry, OCSP), and
score every IOC on *first-seen*, prevalence, and whether it appeared only
**after** the sample started.
**Why it wins.** A blocklist you can actually deploy. VT gives you indicators;
this gives you indicators *with a reason to trust them*.
**Where.** `services/ioc_extraction.py`, new `services/ioc_scoring.py`.

---

## Tier 2 — Depth that genuinely beats VirusTotal / Any.run

VT is a *detection aggregator*; Any.run is a *single-run sandbox*. The way to
beat both is to go **deeper on one sample** than either does.

### 2.1 Memory forensics (Volatility 3) — the biggest differentiator
**What.** Capture RAM from the guest before teardown; run Volatility 3 plugins:
`windows.pslist`, `windows.pstree`, `windows.malfind`, `windows.netscan`,
`windows.cmdline`, `windows.dlllist`, `windows.handles`, `windows.svcscan`.
**Why it wins.** `malfind` finds **injected code and unbacked executable
pages** — process hollowing, reflective DLL injection, shellcode. Behavioural
telemetry can only tell you a thread was created; memory tells you *what code
is actually running*. VT does not expose this at all, and Any.run does not give
you the memory image. This is the single strongest technical differentiator
available.
**Where.** `_capture_memory()` in `windows_driver.py` (VM dump or
`winpmem`/DumpIt in-guest); new `services/memory_analysis.py`.

### 2.2 Full packet capture + real network analysis
**What.** Capture on the host-side NAT adapter (`dumpcap`/`tcpdump`), then run
**Zeek** and **Suricata** over the pcap.
**Why it wins.** You get DNS queries, TLS **SNI**, **JA3/JA3S** fingerprints,
HTTP objects, and Suricata's ET rules — plus **C2 beaconing detection** via
jitter/periodicity analysis. JA3 + beacon periodicity + ET signatures is a
strictly richer network story than "it made these connections".
**Where.** host-side capture in the driver; `services/pcap_analysis.py`;
network IOCs feed the existing event model.

### 2.3 Emulation pre-pass (Speakeasy / Qiling)
**What.** Run the sample in a fast user-mode emulator *before* the VM.
**Why it wins.** Two reasons: (a) it yields API-call traces and often unpacks
the real payload in seconds instead of minutes; (b) it tells you **whether a
VM run is even needed**, so trivial samples don't burn 6 minutes of VM time.
This is a latency *and* depth win at once.
**Where.** new `sandbox/emulation.py`, registered as a pre-stage.

### 2.4 CAPA + FLOSS
**What.** CAPA for capability detection; FLOSS for deobfuscated strings.
**Why it wins.** CAPA names *behaviours* ("encrypt data using AES", "create
process", "persist via Run key") in human terms and maps to ATT&CK and MBC.
FLOSS recovers strings the sample deliberately hid. Both are drop-in CLI tools
with JSON output — very high value per line of integration code.
**Where.** `services/static_analysis.py` (or a new `services/capa.py`).

### 2.5 Anti-evasion hardening
**What.** Malware checks whether it is in a sandbox. Counter it:
- **Spoof the tells:** VirtualBox registry keys, MAC OUI `08:00:27`,
  `VBoxService.exe`, `VBOX HARDDISK` disk serial, `vboxmouse.sys`.
- **Realistic hardware:** plausible CPU count, RAM, disk size, uptime.
- **Fake a human:** jiggle the mouse, open documents, seed browser history.
- **Randomise identity:** hostname, username, domain per run.
- **Fast-forward sleeps:** hook `NtDelayExecution` / `QueryPerformanceCounter`
  so a 10-minute sleep doesn't waste 10 minutes.
- **Launch realistically:** a custom loader instead of `Start-Process`.
**Why it wins.** This is where naive sandboxes get zero events and a "benign"
verdict. Any.run is good at this; matching it is table stakes for credible
verdicts.
**Where.** `setup-win10-vm.ps1` (image prep) + `_detonate_unit()` (loader).

### 2.6 Multi-engine intelligence fusion with disagreement reporting
**What.** Add VirusTotal v3, OTX, MISP, and code-signing/certificate lookups
to the existing MalwareBazaar connector — then **fuse** them: weight each
engine by historical reliability, and when engines disagree, say so explicitly
and explain which evidence wins.
**Why it wins.** You stop being a VT *client* and become a VT *adjudicator*.
"VT: 12/72 detections — but behavioural evidence shows process injection,
persistence and C2 beaconing, so this is malicious despite the low ratio" is a
genuinely better answer than either tool gives alone.
**Where.** extend the existing `intel_records` schema + normalizer pattern.

### 2.7 Static depth beyond `pefile`
**What.** YARA-X, .NET decompilation (`dnlib`/ILSpy) for the huge .NET malware
population, Go/Rust symbol recovery, generic + UPX unpacking, embedded-PE
extraction from resources (droppers), import reconstruction from memory,
stolen-certificate detection.
**Why it wins.** Packed/dropper/.NET samples are exactly where VT's static
engines are weakest.
**Where.** `services/static_analysis.py` + `rules/yara/`.

### 2.8 Family clustering and attribution discipline
**What.** `ssdeep`/`tlsh` fuzzy hashing, `imphash`/rich-header clustering,
code-section similarity, campaign linkage.
**Why it wins.** You already have a DNA/similarity endpoint — extending it to
**automatic family clustering** means an unknown sample arrives with
"behaviourally ~91% similar to family X", stated as *similarity*, never as
fabricated attribution. Honest and useful.

---

## Tier 3 — Live experience

The user asked for the whole process to be live-displayed, video download, and
screenshots. Those are now wired; these are the upgrades that make it feel
like a real product.

### 3.1 True live screen streaming (noVNC) — and interactive control
**What.** VirtualBox has a built-in VRDE/VNC server
(`modifyvm --vrde on --vrdeport 5900`). Bridge it to the browser with
`websockify` + **noVNC**.
**Why it wins.** Current screenshots are 1 frame / 5 s. noVNC gives a real
20–30 fps live desktop — **and** input, so an analyst can pause the run, kill a
process, or take manual control. That is Any.run's headline interactive mode,
and VRDE gives it to you almost for free.
**Where.** driver sets up VRDE; backend proxies the WS; frontend embeds noVNC.

### 3.2 Video ↔ event synchronisation
**What.** Make the recorded video scrub-able *against the event timeline*:
click a video timestamp → jump to the events at that moment; click an event →
seek the video.
**Why it wins.** This is the feature that makes a recording actually
investigable instead of a novelty download. Neither VT nor Any.run ties them
together this tightly.

### 3.3 Interactive process tree with per-process lanes
**What.** Parent→child process tree; click a node (`svchost.exe PID 3120`) to
filter its network + file + registry events.
**Why it wins.** The single most-used visualisation in every good sandbox
report. Lineage is how you spot "Word → cmd → powershell → rundll32".

### 3.4 Event stream UX at scale
**What.** Virtualised list (windowing), filter chips by type/severity/process,
full-text search, "follow this process", severity heatmap, live ATT&CK
narration as inferences are made (not only at the end).
**Why it wins.** 100k events must scroll smoothly and be searchable, or the
data is unusable.

### 3.5 Batch detonation wall
**What.** When a ZIP yields N files, show N tiles each with its own progress
and verdict.
**Why it wins.** Directly serves the "analyse the whole ZIP" workflow — a
30-file archive becomes watchable instead of opaque.

---

## Tier 4 — DFIR depth and ecosystem

### 4.1 Full forensic artifact collection
Windows Event Logs (Security 4688/4624, Sysmon), registry hives (live +
offline parse), MFT/USN journal, prefetch, amcache, shimcache, scheduled tasks,
services, WMI subscriptions, LNK/jump lists, browser artifacts — plus an
artifact explorer UI. Turns "sandbox" into "forensic platform".

### 4.2 Detection-as-code output
Auto-generate **Sigma + YARA + Suricata** rules from the observed behaviour,
with a "test it against this sample" loop.
**Why it wins.** This is the killer feature. The platform doesn't just say
*this is malware* — it hands the analyst the detections to deploy. Neither VT
nor Any.run does this.

**Implemented** (`services/detections.py`, `GET /api/v1/samples/{ref}/detections`,
"Export detections" on the sample page). Sigma comes from the detections
`behavior_rules.evaluate()` produced, YARA from the unfiltered domain/URL/IP
indicators, Suricata from the network IOCs; filtered (vendor/noise) indicators
are never promoted to a deployed rule, and empty evidence yields empty output
rather than a fabricated rule.

**The "test it against this sample" loop is not a promise — it is a gate.**
Every generated Sigma rule is round-tripped back through the same engine that
will read it (`validate_sigma` → `sigma_rules.translate_text`): it is emitted
only if the engine parses it, it fires on the behaviour it was derived from,
**and** it stays quiet on the rest of the run. Anything that fails is dropped
and reported in `meta.sigma_validation` with a reason. An analyst who deploys a
detection and finds it dead — or noisy — is worse off than one who got nothing.

The module existed but was unreachable (no imports, no endpoint, no tests)
despite this doc calling it the killer feature, and it carried two defects that
the validation now makes impossible to ship:
- the rule text was assembled by string concatenation, so a detection named
  `"Process Injection: T1055"` produced YAML that would not parse **at all**;
- the `CommandLine` condition was set to the *entire* observed command line —
  sample-specific path, base64 blob and arguments included — so the rule matched
  exactly one invocation. Conditions now carry only tokens present in every
  positive event and absent from every negative, preferring switches (`-enc`,
  `/create`) over payload, because payload matching is YARA's job.

**A generated rule describes the behaviour, not the run.** The first working
version still mined the evidence, so replaying it against a real analysis
(run 39) produced rules that were deployable in name only: `EXEC_POWERSHELL_ENCODED`
and `EXEC_POWERSHELL_DOWNLOAD` emitted **byte-identical** conditions — two
different detections collapsed into one rule under two titles — and the Run-key
rule shipped with the probe's own value name in its condition
(`TargetObject|contains: …\Run\SMAHGProbe = C:\smahg\probe.cmd`).

The fix is that the primary path is now a **reverse translation of the
detection's own predicate** (`_selection_from_rule`, the inverse of the
Sigma→DSL map in `sigma_rules`), with evidence mining kept only as the fallback
for detections that have no rule behind them (a correlation, or a refinement
that lives in `evaluate()` rather than in the spec). The same run now emits:

| | before | after |
|---|---|---|
| encoded PowerShell | `CommandLine\|contains\|all: [-command, -noprofile, -timeoutsec, -uri, -usebasicparsing]` | `CommandLine\|re: (-enc(odedcommand)?\b\|-e\b\|frombase64string\|…)` |
| download cradle | *identical to the above* | `CommandLine\|re: (downloadstring\|downloadfile\|invoke-webrequest\|…)` |
| Run key | `TargetObject\|contains: …\Run\SMAHGProbe = C:\smahg\probe.cmd` | `TargetObject\|re: (currentversion\\+run\|…\|\\+startup)` |

Three further consequences fell out of that:
- **`Image|re` was broken in the forward translator.** `_basename_condition`
  treats a backslash as a path separator and escapes its value, so
  `Image|re: 'powershell|pwsh'` was silently rewritten into `process ==
  'powershell|pwsh'` — a rule that can never fire while reading as coverage.
  It is handled before the path logic now.
- **Identical selections are folded**, not shipped twice, and the fold is
  reported (`sigma_merged`) rather than dropped.
- **A rule is narrowed to the observable subset, and says so.** A detection
  covering `file_opened | file_written` cannot be expressed as a whole — Sysmon
  has no file-read event — so the emitted rule uses EventID 11 and carries a
  note recording what was left out. Withholding entirely, as it first did, threw
  away a rule that is correct for everything the target telemetry can see.

Withheld rules also now explain *which* failure it was — unobservable by the
target telemetry, or provable only with false positives — because "1 withheld"
is not actionable on its own.

Scope, stated honestly: rules are derived from the **normalized** event model,
so the generated Sigma is only as expressive as what we capture (the same
`_FIELD_MAP`/`_EVENTID_MAP` limits as §1.3). Detection that needs a field we do
not record yields *no* rule rather than a broken one. YARA matches the sample's
network indicators, not its byte-level strings.

### 4.2b Re-deriving stale findings — the cost of a rule change
Detections, IOC scores and ATT&CK observations are **derived data**: a function of
the rule set, the scorer and the mapping table, not of the sample. Change any of
them and every stored analysis is stale. The alternative to recomputing is
re-detonating every sample in a VM, which costs minutes each — so re-deriving is
what makes shipping a rule update cheap.

**The two halves have different requirements, and conflating them was a real
bug.** Detections need stored telemetry; IOC ranking needs nothing but the row.
`rederive_findings` bailed out entirely when an analysis had no recorded run,
returning `{"ok": False, "reason": "no sandbox run recorded"}`. On this corpus
that refused **10 analyses holding 50 indicators**, leaving them unscored
permanently — which is precisely how `filtered` came to be missing on 168 of 211
rows, and how the STIX export (§4.3) ended up shipping `*.microsoft.com` as
malicious intel. The export's noise filter was working around a data defect that
the recovery path could have fixed all along.

Three fixes:

- **IOC ranking runs unconditionally.** Detections are skipped when there is no
  telemetry, and `detections_skipped` carries the reason — so a caller can tell
  *"the rules found nothing"* from *"there was no telemetry to evaluate"*.
  Reporting `detections: 0` for both was the same silent-inertness class this
  whole tier keeps running into.
- **Staleness is per *analysis*, not per *sample*.** `POST /samples/{ref}/rederive`
  rederived only the newest analysis and returned a success that looked complete;
  samples here hold up to ten analyses, so nine stayed stale behind a green
  response. It now covers all of them and reports the count.
- **`POST /samples/rederive-all?limit=`** exists for the situation the invariant
  actually describes — one scorer change that makes *every* analysis stale at
  once. Without it that operation had no API surface at all, and the corpus
  drifts out of step with the code until someone writes a one-off script.

Result on the live corpus: **211 of 211 IOCs scored, 58 filtered, 0 unscored**
(was 43 scored / 168 unscored). Re-running the export probe afterwards shows
`X-SMAHG-Excluded-Filtered: 58` and `-Excluded-Noise: 0` — the same 58 exclusions
as before, but now taken from the stored verdict rather than from the export
compensating for missing data. The safety net is redundant, which is what a
safety net should be.

**The ATT&CK mapping is derived data too — the third half nobody counted.** The
mapping table is a function of the ATT&CK release in the same way the rule set is
a function of the detection language. ATT&CK 19 removed the `Defense Evasion`
tactic, which left **every stored observation filed under it** naming a tactic
that does not exist. `rederive_findings` recomputed detections and IOC scores and
left the observations untouched — so the API and the UI served the retired
tactic while the Navigator export (§4.3) quietly repaired it on the way out.
Repairing the export and not the data is the wrong way round: the export was
papering over a defect the recovery path exists to fix.

The replay works because everything `map_findings` reads is persisted — the
static report, the YARA matches, the extracted indicators and the run's behaviour
events. The intel record is read through the provider cache, so a replay stays
offline. But the halves differ again, and here the difference is a **data-loss
risk** rather than a nuisance: without behaviour events, replaying the mapping
would reproduce only the static/YARA/IOC-derived techniques and silently **erase
everything the run contributed**. So the mode is reported instead of assumed:

- **a run exists** — `attck_mode: "replayed"`. The observation set is recomputed
  from stored inputs; the result is a function of the current mapping table.
- **no run** — `attck_mode: "labels-only"`. The technique set is left exactly as
  recorded and only the reference labels (name, tactic) are corrected from the
  release. The rows are evidence; only their labels are not.

This is the same shape as the detections decision one paragraph up, arrived at
the same way: ask what the operation actually depends on, rather than treating
"can't do all of it" as "do nothing".

### 4.3 Standardised exports
STIX 2.1 bundle, ATT&CK Navigator layer JSON, MISP event, CEF/syslog, Splunk HEC
and Elastic ECS — **all six implemented**. Meet the ecosystem where it is.

**STIX 2.1 export — implemented** (`services/stix_export.py`,
`routers/stix_export.py`, `GET /api/v1/stix/export`,
`GET /api/v1/stix/taxii/objects`). Sharing a bundle is a privileged action, so
VIEWER is excluded from the role gate.

**The guarantee is enforced, not asserted.** An indicator bundle is not a report
a human reads — it is ingested by a SOAR playbook and acted on. A bundle a
strict consumer rejects takes the whole export with it, and a wrong indicator
generates false positives in someone else's environment. So every object is
round-tripped through a real STIX parser before it is emitted, and anything that
fails is dropped and reported instead of shipped. This is the same gate §4.2
applies to Sigma rules, for the same reason.

**The exporter was live, untested, and demonstrably broken.** Validating a real
bundle with `stix2` — rather than reading the code — found eight defects. Before
and after, on the same corpus:

| | before | after |
|---|---|---|
| Objects in the bundle | 275 | 47 |
| Objects a strict parser rejects | 18 | **0** |
| Distinct object ids | 6 (63 objects) | 47 (1:1) |
| Filtered (benign) IOCs shipped as `malicious-activity` | 13 of 13 | **0** (58 excluded) |
| Whole-bundle `stix2.parse()` | rejected | **accepted** |

What the validation caught:

- **A Bundle carries no `spec_version`.** The old code declared `"2.1"`, which
  the spec rejects; the "obvious" fix of `"2.0"` is *also* rejected, because a
  2.0 bundle may not contain the 2.1 objects it exists to carry. Either way the
  *entire* bundle is invalid, so a strict consumer discards every indicator in
  it. The canonical form omits the property.
- **A bundle id must be a UUIDv4** — the library rejects the deterministic v5 id
  helper used everywhere else.
- **Pattern string literals were not escaped.** `\` and `'` are the two
  characters the pattern grammar gives meaning to, and Windows paths and registry
  keys are full of the first — so 18 of 275 objects were unparseable, and they
  were precisely the DFIR-relevant ones.
- **63 `attack-pattern` objects shared 6 ids** (one id appeared 19 times).
- **Filtered IOCs were exported as intel** — every vendor/noise indicator,
  including `login.live.com`. The verdict also belongs to the *indicator*, not
  the row: `login.live.com` is filtered in one analysis and not another, so
  excluding only the filtered row still shipped it.
- **Non-addressable types were emitted as `[indicator:pattern = '...']`** — a
  self-referential pattern naming no observable.
- **`hash_md5` was labelled `SHA-256`.**
- **YARA matches shipped `[file:hashes.'SHA-256' = 'UNKNOWN']` at confidence 85** —
  a placeholder presented as high-confidence intel. The rule source is in the
  database and STIX 2.1 supports `pattern_type: "yara"`, so the real rule ships.

**Then the harder question: valid is not the same as true.** With the parser
satisfied, the bundle still shipped `slscr.update.microsoft.com`, `bad.example.com`,
`6.0.0.0` and `10.0.2.2:11398` as indicators. Chasing that exposed one root cause
and three separate lies:

- **The stored verdict is not the whole story.** `filtered` is only written once
  an analysis has been *scored*, and **168 of 211** corpus rows predate that
  column — so they were never judged, and shipped while the scorer that would
  have refused them sat one module away. The export now *calls*
  `ioc_scoring.score_iocs` per value instead of trusting the column, and reports
  those exclusions under a separate `X-SMAHG-Excluded-Noise` header so the gap
  stays visible instead of being papered over. (A first attempt re-derived the
  vendor-domain test from `is_benign_domain`; it caught the vendor hosts and
  missed placeholders and reserved addresses entirely. Asking beats copying.)
- **Values that are not what their type claims.** `payload.exe`, `stage1.sh`,
  `socket.socket`, `s.connect`, `calc.pdb` and `readme.txtpk` were all stored as
  `domain` IOCs — the extraction regex accepts anything shaped like `\w+\.\w{2,}`
  — and shipped as `domain-name` observables for hosts that do not exist. The
  extractor's file-extension *denylist* could never be complete, so it was
  inverted into `ioc_scoring.is_plausible_domain`: a 2-letter final label is
  accepted as a ccTLD, a 3+ letter one must be a known generic TLD, and a
  collision between the two lists is now a test failure (`.com` was briefly in
  the file list, which rejected the most common TLD in existence).
- **`_is_public_ip` hard-coded `ip.version == 4`,** so **every IPv6 indicator was
  silently non-public** — while `ioc_pattern` builds `ipv6-addr` patterns for
  exactly those values. The two modules disagreed about whether IPv6 indicators
  exist. `is_global` is the correct test and covers both families.
- **`network_endpoint` was never scored as a host.** The scorer only looked at
  `ip`/`domain`/`url`, so the sandbox's own NAT gateway (`10.0.2.2:11398`) shipped
  as a `network-traffic` indicator.

**Known gap, deliberately not guessed at:** the strings extractor reads PE
version resources as `ip` values, so `6.0.0.0` and `5.1.0.0` still ship as
`ipv4-addr`. They are globally-scoped addresses as far as the scorer can tell,
and separating them from a real address needs evidence of the value's origin —
not a new heuristic on its shape.

**The safety net has since gone quiet — which is the point.** Once §4.2b made
re-derivation rescore every row, `X-SMAHG-Excluded-Noise` fell to **0**: the same
58 exclusions now come from the stored verdict rather than from re-asking the
scorer. It stays in place regardless, because a dormant guard and a deleted guard
look identical right up until the corpus is stale again.

**Also fixed while here:** the login rate limiter was one per-IP bucket shared by
`/login`, `/register`, `/forgot-password` and `/reset-password`, so the *lowest*
limit governed all of them — three password-recovery requests locked out `/login`
for every account behind that IP for a minute. Keys are now scoped per endpoint,
which also makes `limit=3` mean three forgot-password requests. It surfaced as a
test failure (the suite shares one 60-second window), so the suite now resets the
budget per test and the limiter has deliberate coverage.

**ATT&CK Navigator layer export — implemented**
(`services/navigator_export.py`, `services/attack_index.py`,
`infrastructure/build_attack_index.py`, `routers/navigator_export.py`,
`GET /api/v1/navigator/export`, `GET /api/v1/navigator/index`). Same role gate as
STIX.

**There is no schema to validate against, and the official parser is not a gate.**
The STIX export could round-trip every object through a strict parser; the layer
format has no JSON Schema at all (the spec is prose —
`layers/spec/v4.5/layerformat.md`) and MITRE's own parser,
`mitreattack.navlayers.Layer`, **never raises**. `Layer._build` catches every
exception, prints via `handler()` — which is a bare `print` — sets
`self.__layer = None` and returns normally. `try/except Layer(...)` therefore
catches nothing, and a naive gate would have stamped *invalid* on every layer it
was handed. The only reliable signal is `to_dict() is None`, and the reason is
only available as captured stdout.

**Probing it first (`_nav_gate_probe.py`) was the whole design input.** It is a
type checker, not a semantic validator:

| | caught | accepted anyway |
|---|---|---|
| missing `name` / `domain`, invalid `domain` | ✅ | |
| malformed `techniqueID` (`1059`) | ✅ | |
| non-integer `score`, unknown property, bad `sorting` | ✅ | |
| gradient `maxValue <= minValue`, single-colour gradient | ✅ | |
| **`tactic` as a display name (`"Command and Control"`)** | | ❌ |
| **`tactic` the technique does not have** | | ❌ |
| **`techniqueID: "T9999"` — does not exist** | | ❌ |
| **`score` outside the gradient range, non-hex `color`** | | ❌ |
| **duplicate `(techniqueID, tactic)`** | | ❌ |

Every row in the right-hand column produces a layer that loads, looks plausible
and is wrong. So the semantic checks are ours, made against the ATT&CK release
itself, and the parser is used only for what it is genuinely good at.

**The bug that was waiting: our stored `tactic` is a display name.** The layer
format requires the shortname (`command-and-control`); our rows hold
`"Command and Control"`. Emitted as-is the technique renders under *no* tactic
row — a blank that looks like "no activity". `attack_index.tactic_shortname()`
translates, and `validate_layer` is deliberately **strict on output** while
`build_layer` stays lenient on input. That asymmetry was not the first design:
the validator originally normalised the value too, and called a layer containing
`"Execution"` valid. A test caught it — the value normalises, but the Navigator
resolves nothing but the exact shortname.

**Then the reference data disagreed with us, badly.** Building the index from the
ATT&CK release (rather than trusting our table) showed **`Defense Evasion` no
longer exists**: ATT&CK 19 split it into `Stealth` and `Defense Impairment`.
Auditing `services/attck.py` against the release found **8 of 28 entries** filed
under the removed tactic and **5 wrong names** — including `T1059.004` labelled
"JavaScript" when it is "Unix Shell", and `T1036.004` labelled "Masquerade as a
System File" when it is "Masquerade Task or Service".

The fix removes the drift class rather than correcting the literals:
`ATTACK_TECHNIQUES` no longer stores names or tactics at all. It keeps only
`MAPPED_TECHNIQUES` — the technique IDs each signal implies — and derives
everything else from the release, so the table cannot disagree with ATT&CK again.
`GET /api/v1/navigator/index` returns the audit, and two tests fail if the
mapping drifts. Two further defects fell out of the same table: `registry_run`
appeared **twice** in `_TAG_MAP` (a duplicate dict key is silently discarded, so
the first was dead), and `_FAMILY_MAP`'s `"nanoCore"` key was mixed-case while
the lookup lowercases — so NanoCore never mapped to anything.

**Two data-shape bugs, both silent.** `attack_observations.evidence` is JSON
*text*, so iterating it walked its characters and produced comments reading
`Evidence: [; "; r; e`. And `source` can be a comma-joined pair
(`'behavior, ioc'`), which as one token rendered `Detected by: behavior,
behavior, ioc, ioc`. Neither is visible without looking at the output.

**Sub-techniques needed a decision.** A scored subtechnique is invisible in the
Navigator unless its parent is present and expanded. Where we scored a
subtechnique but never observed its parent, the parent is added **unscored** (no
`score`, so no gradient colour) with `showSubtechniques: true`, and reported in
`X-SMAHG-Parents-Added` — an invented score would be worse than a missing row.

| | value |
|---|---|
| ATT&CK release pinned | 19.2 (858 techniques, 15 tactics) |
| Layer format / Navigator declared | 4.5 / 5.3.2 |
| Mapped techniques audited | 28 → **28/28** agree with the release |
| Corpus export | 64 observations → 7 entries, 57 merged, 2 tactic corrections |
| Served layer re-parsed from the bytes | **accepted** |

**Known gaps, deliberately left:**

- A technique with several tactics is shown under its first in kill-chain order
  only; the layer format allows one entry per tactic, and we emit one.
- `ATTACK_VERSION` is pinned in code. A new ATT&CK release means re-running
  `infrastructure/build_attack_index.py` and bumping the constant — nothing
  detects that a newer release exists.

*(The stale-stored-observation gap this section originally listed is closed —
see §4.2b.)*

**MISP event export — implemented** (`services/misp_export.py`,
`routers/misp_export.py`, `GET /api/v1/misp/export`, `GET /api/v1/misp/index`).
Format 2.4, behind the same `EXPORT_ROLES` gate as the other two exports.

**The lesson from the Navigator carried over, and paid off differently.** The
Navigator had *no* real gate, so we had to build one. MISP looked like the
opposite case — `pymisp` ships a JSON Schema — so the first move was to find out
whether the library ever uses it. It does not.

Probing `pymisp 2.5.34.4` (`_misp_gate_probe.py`, `_misp_construct_probe.py`,
`_misp_roundtrip_probe.py`) turned up three gates of very different quality, and
one parameter that is not a gate at all:

| gate | what it is | real? | the trap |
|---|---|---|---|
| `MISPAttribute(strict=True)` | construction | **yes** | `strict=False` (the default, and what `MISPEvent` uses internally) **silently replaces** a category the type is not legal in with the type's sane default — `sha256` filed under `Network activity` is quietly re-filed as `Payload delivery` and the caller never learns |
| `AttributeValidationTool.validate` | value format | **yes** | returns `True` **or an error string** — both truthy, so `if validate(...)` never closes; and its default branch is `return value`, so an *unknown* type returns the value itself and reads as valid. `is True` is the only correct predicate |
| `data/schema.json` | document shape | **yes** — but nothing runs it | `MISPEvent(strict_validation=True)` assigns `self.__schema_file` and **that attribute is never read anywhere in the package**; the event-level parse is lenient regardless, because `add_attribute` builds its `MISPAttribute` with the default `strict=False` |

So the schema is a real gate that the consumer never closes, and this module runs
it itself — with `Draft4Validator`, explicitly, because the schema declares
`http://json-schema.org/draft-04/schema#` and auto-detection from an `http` URI
is how a validator ends up applying 2026-12 keywords to a draft-04 document.
`schema-lax.json` is not used: diffing the two shows the lax variant exists only
to drop `additionalProperties` and `required`, i.e. exactly the shape checking
this export needs.

**A fourth trap, found by trying to serialise rather than by reading:**
`MISPEvent.to_dict()` is **not JSON-serialisable** — it returns live
`MISPAttribute` / `MISPTag` / `MISPOrganisation` objects, so `json.dumps` raises
and `default=str` yields object reprs. The event document is therefore assembled
here and pymisp is used as a gate rather than as a serialiser.

**The schema's holes are the reason this module checks anything at all.** It has
no `required` on the event or the attribute, no `pattern` on any `uuid` (so
`"not-a-uuid"` passes), no `enum` on `type`/`category`, and no range on
`distribution`. `validate_event` closes each of those, and reports the three
gates separately — `schema`, `construction`, `value` — so a caller reading only
`X-SMAHG-Validated` can still tell which layer was unavailable.

**Mapping is audited against the vocabulary, not typed from memory.** Every entry
in `TYPE_MAP` is checked against `describeTypes.json` — the type must exist, the
category must exist, and the type must be legal in that category — with
`mapping_audit()` on `GET /misp/index` and a test that asserts the audit is
clean. Same discipline as §4.3's ATT&CK table, same reason: a mapping table that
can drift silently will. Two entries deliberately differ from their type's sane
default category (`file_path` → *Artifacts dropped*, `registry_path` →
*Persistence mechanism*), which is precisely why gate A must run strict.

Decisions worth recording:

- **ATT&CK techniques become tags, not `Galaxy` objects.** A galaxy carries
  cluster UUIDs, and those identify clusters in the official `misp-galaxy`
  repository. Inventing our own would produce a galaxy that loads, looks right
  and correlates with nothing. A tag in the cluster's own `tag_name` format
  (`misp-galaxy:mitre-attack-pattern="T1059.001 - PowerShell"`) is what MISP's
  galaxy generates anyway, and the instance resolves it against its own data.
  The name comes from the ATT&CK release, never from the stored row.
- **`to_ids` is decided by the scorer, bounded by the release.** The release wins
  when a type is not IDS-actionable (`text` has `to_ids: 0`); otherwise the IOC
  score decides against a 0.6 floor. A row that was never scored gets `False` and
  is counted in `X-SMAHG-Unscored` — unjudged is not benign, but it has not
  earned an alert.
- **A file path becomes a `filename` with the path in the comment.** `filename`
  is a name; emitting `C:\Users\Public\payload.exe` as the value would produce an
  attribute that matches nothing, since MISP correlates on exact value.
- **`command` becomes `text`/`Other` with `to_ids: False`.** `describeTypes.json`
  has no command-line type. Calling it `pattern-in-memory` would claim it is
  something it is not.

Results, live against the corpus (served bytes re-validated independently by
`_misp_live_probe.py`):

| | whole corpus | one sample |
|---|---|---|
| Attributes emitted | 53 | 4 |
| Excluded — judged benign | 58 | 0 |
| Excluded — scorer refuses, never judged | 0 | 0 |
| Merged duplicates | 80 | 0 |
| Skipped (no MISP mapping / no rule source) | 20 | 0 |
| Flagged `to_ids` | 30 | 4 |
| ATT&CK techniques tagged | 11 | 0 |
| All three gates | ran, **clean** | ran, **clean** |

The 58 excluded-benign figure matches the STIX export's, because both call
`ioc_scoring.refuses` — which is the point of that helper. It was promoted out of
`stix_export` into `ioc_scoring` in this pass so the two exporters cannot drift
into disagreeing about what noise is.

**Known gap, deliberately not guessed at.** The shipped schema is for format 2.4,
which **predates MISP objects** — `Object` is not in `defs.event` and
`additionalProperties: false` rejects it, so a `file` object would fail the
strict gate. Validating one properly needs a second gate (the per-object
`definition.json` files `pymisp` also ships), so this exporter emits attributes
only. `api_usage` and `encoded_blob` also have no MISP equivalent and are
reported as skipped rather than dressed up as `text` — visible on
`GET /api/v1/misp/index` under `corpus_coverage.unmapped`, so the gap cannot go
unnoticed.

*(Found while building this: `ioc_scoring` reported a value that is not a domain
at all — `not a domain at all!!` — with the reason "known-benign domain
(vendor/update/CRL infrastructure)". `is_benign_domain` short-circuits to `True`
on a missing dot, so two different things produced one reason. The verdict is
correct and was left exactly as it was; only the explanation was corrected, since
that string is what an analyst reads to audit a false positive.)*

**CEF / syslog export — implemented** (`services/cef_export.py`,
`routers/cef_export.py`, `tests/test_cef_export.py`, 120 tests;
`GET /api/v1/cef/export`, `GET /api/v1/cef/index`). Same role gate as STIX. This
is the fourth export format and the first whose consumer is **not** a threat-intel
platform: STIX, MISP and the Navigator all hand *indicators* to something that
correlates them; CEF hands **events** to a SIEM that puts them on a timeline next
to its own logs. So the record shape is deliberately not the other exporters':
**detections are the alerts** (a named behavioural finding carries the severity
and the technique — exactly what a SOC triages), while **indicators are context,
not alerts** — an indicator has a score, not a severity, and inventing one would
put a number on the wire nobody computed, so indicator records carry the spec's
own `Unknown` severity string and the score in a labelled custom field.

**Probing the consumer first paid off unusually well, because the consumer does
not exist.** There is **no CEF parser in any library** — `cefevent`'s public API
is `build_cef` / `load` / `set_field` / `set_prefix`, a *writer*. Nothing in the
Python ecosystem reads a CEF line, so the authority is the published grammar and
the gate had to be written rather than imported (`_cef_gate_probe.py`,
`_cef_roundtrip_probe.py`):

- **Neither reference implementation is correct.** Mozilla's `cef` 0.5 escapes
  `[|\\\r\n]` in the header but only `[\\=]` in the extension, so its extension
  rule misses CR/LF entirely. `cefevent` 0.5.6 escapes only `\\` and `|` in the
  header, so a newline in the event name ships **raw** — the record splits across
  two lines and a collector reads a truncated header plus a garbage line.
  Demonstrated, not assumed. The union of what each gets right is what is
  implemented.
- **The dictionary is keyed by short name.** `cefevent.extensions
  .extension_dictionary` has 121 entries under names like `cat`, `cn1`, `c6a1` —
  and `cat`'s `full_name` is `deviceEventCategory`. An earlier probe looked those
  up by long name, found nothing, and concluded four spec fields were absent. Two
  of them were present all along. `field_audit` now checks both spellings.
- **Spaces in an extension value are legal and not escaped.** The CEF
  Implementation Standard says so explicitly; the obvious instinct — to escape a
  space because pairs are space-separated — is wrong. Escaping `=` is what
  removes the ambiguity, since every `=` inside a value becomes `\=` and any
  *unescaped* `=` is therefore a real pair boundary, which `parse_extension`
  relies on.

**Four gates, all run before a byte is served:** grammar (`parse_line` splits on
unescaped delimiters, one record per line), round-trip
(`build_line(parse_line(line)) == line`, byte for byte), field dictionary
(names, data types, declared lengths against the shipped dictionary), and
semantics (severity bands, `csN`/`c6aN` label pairing, IPv4-vs-IPv6 field
choice). A file that fails validation is **not served at all** — 500 with the
problems listed — because a record a collector mis-reads is worse than no export.
The `X-SMAHG-*` headers report what was left out, so a shorter file is never
mistaken for a complete one.

**Indicators go through the same noise predicate as STIX and MISP**
(`ioc_scoring.refuses`), so the excluded-benign count cannot drift between
exporters. An additional honesty header, `X-SMAHG-Invalid-Values`, is kept apart
from `X-SMAHG-Skipped`: the latter means "no CEF field for this type" (needs a
mapping), the former means the value is not what its type claims (needs the
extractor to stop producing it).

**Live** (`_cef_live_probe.py`, served bytes re-parsed): whole corpus → **147
records, 44,163 bytes**, all four gates clean. Tests **268 → 388 passed**.

**Elastic ECS and Splunk HEC — implemented** (`services/ecs_index.py`,
`services/elastic_export.py`, `services/splunk_export.py`,
`routers/{elastic,splunk}_export.py`, `GET /api/v1/elastic/export`,
`GET /api/v1/elastic/index`, `GET /api/v1/splunk/export`,
`GET /api/v1/splunk/index`).

The two are built as one thing with two transports rather than as two exporters:
**the document is ECS, the envelope is the transport.** Splunk's HEC is not a
document model, so `splunk_export` wraps the document `elastic_export` builds
instead of reimplementing the filtering, merging, folding and ATT&CK resolution.
Two SIEMs that disagree about what a finding *is* is a defect — the same argument
that already puts `ioc_scoring.refuses` behind all four indicator exporters.

Probing the consumer first, again
---------------------------------
Both consumers were probed before anything was designed, and they turned out to
be opposites:

* **ECS has a real machine-readable authority.** `elastic/ecs` publishes
  `generated/ecs/ecs_flat.yml` — 2614 fields, each with its type, level,
  allowed values and `ignore_above` — and `infrastructure/build_ecs_index.py`
  distils it into `data/ecs_9.5.0.json` with a sha256 provenance block, exactly
  as `build_attack_index.py` does for ATT&CK. Nothing in the exporter is
  hand-typed.
* **HEC has no schema anywhere.** `splunk-sdk-python` is a *client* — it can post
  to a collector but validates nothing offline — and the endpoint contract is
  published as prose. So HEC is the CEF situation: the gate is written rather
  than imported. The difference is that the HEC contract is short enough to state
  completely.

There is also **no offline validator for an ECS document**: `elasticsearch` is a
client, not a schema checker, and the only thing that truly answers "is this
valid ECS?" is a running cluster — which rejects or silently mangles rather than
reporting. That is precisely why the schema had to become the gate.

Four ECS rules lose data silently
---------------------------------
None of these is visible in the JSON that was sent, and none produces an error:

| Rule | What goes wrong |
|---|---|
| `required` | ECS marks exactly two fields required (`@timestamp`, `ecs.version`); read from the schema, not restated |
| `ignore_above` | a `keyword` value longer than its declared limit is **stored but not indexed** — present in `_source`, invisible to search, aggregation and detection rules |
| `allowed` / `expected` | `event.category`, `event.kind`, `event.type`, `event.outcome` and `threat.indicator.type` are closed vocabularies; a value outside one is a mapping violation and the dashboards keyed on it stop matching |
| `expected_event_types` | the schema states which `event.type` belongs with which `event.category`, and the pairing is **not uniform** — `malware` sanctions only `info`, `threat` only `indicator`, and `registry` sanctions no `info` at all |

Every category/type pair the exporter emits is *taken from* that table and
re-checked by the gate, so the pairing is derived rather than guessed. The gate
also refuses `event.kind: signal`, which ECS reserves in its own words:
*"data ingestion pipelines must not populate `event.kind` with the value
signal."* And `data_stream.*` are `constant_keyword`, so they are pinned and
checked for uniformity — a second value is an ingest failure, not a bad document.

`ignore_above` is **reported, not enforced**: `X-SMAHG-Unindexed-Values` carries
the count. Refusing the export over it would be a worse trade than shipping it
and saying so, and truncating to fit would put a value on the wire that was never
observed — which a forensic platform must not do.

How a finding becomes a document
--------------------------------
The schema's own definitions decided each mapping rather than taste: a detection
is `alert` under `intrusion_detection` (*"IDS/IPS systems and functions, both
network and host-based"*), a YARA match is `alert` under `malware` (*"malware
detections from EDR/EPP systems"*), an indicator is `enrichment` under `threat` +
`indicator` (*"collecting IOCs from a threat intelligence provider with the
intent to use those values to enrich other events"* — the schema's own worked
example), and an ATT&CK observation no detection covers is `event` under
`intrusion_detection` + `info`. Indicators live in `threat.indicator.*`, whose
`expected_values` are the STIX observable types.

The HEC envelope adds only `time`, `source` and `sourcetype`, and its `time` is
derived from the document's own `@timestamp` so the two cannot describe different
moments. Three omissions are deliberate and documented: **`index`** (which index
data lands in is the token owner's decision), **`host`** (Splunk's `host` is the
host that generated the event, and no `Analysis` records which sandbox ran a
sample — a value would have to be invented), and **`fields`** (the documented
constraint is that `fields` needs `sourcetype`; every value is already inside the
event object, where `sourcetype: _json` extracts it).

The millisecond trap
--------------------
`time` is epoch **seconds**. A millisecond value is a perfectly valid JSON number,
so nothing rejects it — Splunk indexes the event roughly 56,000 years from now,
where no time-bounded search will ever find it. This is HEC's version of CEF's
`rt`, and the gate refuses anything at or above `10**12`, which is the boundary
between the two units. Measured live: **185 events, no value at or above the
threshold**.

Two real bugs found on the way
------------------------------
* **`ioc_scoring.is_benign_host` called every IPv6 literal benign.** It routed
  through `is_benign_domain`, which answers `True` for any value without a dot —
  deliberate for the `domain` type, where a dotless value is an extractor false
  positive. But an address literal has no dot either, so
  `is_benign_host("2606:4700::1")` was `True`. Two consequences, both silent:
  every IPv6 `network_endpoint` was filtered as "known-benign infrastructure"
  (with a reason string that sent an analyst looking for a vendor that does not
  exist), and `behavior_rules._is_benign_beacon_target` returned `True` for
  `[2606:4700::1]:8443` — so **a C2 beacon to an IPv6 address was suppressed as
  vendor traffic**. IPv4 literals escaped only by containing a dot. Fixed by
  refusing address literals in `is_benign_host` (routability is the right
  question for an address, and `_is_public_ip` already answers it); a dotless
  *hostname* is still benign, which the STIX exporter's own test pins.
* **`.gitignore` line `data/` silently excluded the vendored reference data.**
  Unanchored, the pattern matches *any* directory called `data` at any depth —
  including `backend/app/data/`, which holds the ATT&CK and ECS indexes the
  Navigator and Elastic exporters validate against. On a fresh clone those files
  are simply absent, and both loaders degrade to "unknown" rather than failing,
  so the loss is invisible. Anchored to `/data/` and `/storage/`.

Live
----
Whole corpus, both endpoints, served bytes re-parsed
(`_live_export_probe.py`):

| | Elastic ECS | Splunk HEC |
|---|---|---|
| Rows | 185 documents | 185 envelopes |
| Detections / indicators / YARA / observations | 94 / 61 / 30 / 94 | 94 / 61 / 30 / 94 |
| Excluded as already-benign | 58 | 58 |
| Merged duplicates | 92 | 92 |
| Folded observations | 4 | 4 |
| Invalid values | **0** | **0** |
| Gate layers | required / fields / vocabulary / types — **all clean** | envelope / time / size / payload — **all clean** |
| Unindexed values | 0 | — |
| `X-SMAHG-Validated` | `true` | `true` |

Corpus coverage: 9 stored indicator types, 6 mapped to `threat.indicator.*`, 3
filed in `labels` (ECS has no field meaning what a command line is), **0
unmapped**. `threat.tactic.id` is derived from the ATT&CK release's own
`external_references` (`TA0006`, not a hand-typed map), which required carrying
`external_id` through `build_attack_index.py`.

Tests **388 → 632 passed**.

### 4.4 Case management and reporting
Sample → case: assign, note, override verdict, tag, link related samples,
audit trail. One-click PDF with executive summary, risk breakdown, MITRE map,
IOC tables, behaviour narrative, screenshots + video, and a hash/timestamp
block for chain of custody.

### 4.5 Retro-hunting
Keep the corpus and automatically re-run new YARA/Sigma rules over historical
samples, alerting on new hits. Re-check IOCs against refreshed intel.

**Implemented** (`services/retro_hunt.py`, `routers/retro_hunt.py`,
`models.RetroHunt`/`HuntFinding`, `GET/POST /api/v1/retro/*`, `pages/RetroHunt.tsx`).

**The gap is narrow and total.** §4.2b made re-derivation cheap, but
`rederive_findings` is explicit that it "never re-runs YARA" — it replays
telemetry the analysis already holds. So a YARA rule shipped *after* a sample was
analysed has **no path to that sample at all**: the only code that scans bytes is
the analysis pipeline, and that ran once, at intake. Retro-hunting is that path.
It is not a nicer re-derive; it is the operation re-derive structurally cannot be.

**A hunt's product is a delta, not a refresh.** The novelty bar is the whole
design. A hunt that re-reported every stored match would bury the one new rule
beneath the corpus's entire history, so each detector emits a finding only when
the *current* rule set sees something the stored records did not:

- **yara** — re-scan every stored sample's bytes with the enabled rules. A match
  whose rule has no stored `YARAMatch` for that sample is novel; it is persisted
  onto the sample's **latest analysis** (where the UI and every export read
  matches from, and required because `YARAMatch.analysis_id` is NOT NULL) and
  reported. This is the headline gap-bridge.
- **sigma** — replay each run's stored telemetry through the current behaviour
  rules and report detections that would fire now but are not stored. It does
  **not** rewrite `Detection` rows: `rederive` owns that, and two operations
  silently disagreeing about the detection set is worse than either. The finding
  names the analysis; re-derive is the fix.
- **intel** — re-check stored sample hashes against refreshed intelligence and
  report verdict changes. Bounded and **opt-in**: the route strips `intel` unless
  `recheck_intel` is set, so an automatic hunt and a manual one that omits the
  flag behave identically and neither reaches the network by accident. Only an
  **upgrade** is a finding — a malicious→unknown transition is almost always the
  provider failing to answer, and a hunt that alerted on it would cry wolf on
  every provider hiccup. A response carrying `data.error` is skipped outright.

**Idempotency is enforced by the same bar.** Re-running a hunt after its findings
are persisted yields nothing new, because the persisted `YARAMatch` is precisely
what removes the novelty. Without that, every sweep would re-report every rule
that has ever matched anything.

**Offline-safety is stated, never implied.** A detector that cannot run reports
itself `unavailable` with the reason (no engine, no provider key) rather than
returning zero, so "found nothing" is never confused with "could not ask" — the
same silent-inertness class this tier keeps running into.

**Automation:** `POST /retro/hunt` runs synchronously for an operator;
`_hunt_after_rule_change` fires a background hunt whenever `seed_rules()` adds or
updates a rule; `_start_retro_hunt_scheduler` runs one on the configured interval
(`retro_hunt_interval_minutes`, default 360). Both automatic paths exclude intel.
A completed hunt is the **first real producer** of the webhook events
(`retro_hunt.completed`, `alert.yara_match`) that were defined but never called.

RBAC is `HUNT_ROLES` (the four analyst/manager roles; VIEWER excluded because a
hunt is expensive and reads the whole corpus, not because the output is secret).

**Two latent platform bugs surfaced while building this — both pre-existing, neither
in the new feature.**

1. **The platform was silently storing zero YARA matches, everywhere.** `yara-x`
   1.20 removed `Match.matched_data`, which `scan_file` read unconditionally, so
   *every rule scan raised* — caught by the per-rule `except` and logged as a
   warning nobody read. The stage reported `matches: 0` and the corpus had **0
   `YARAMatch` rows for 20 samples**. Fixed by reading the bytes once and slicing
   `data[offset:offset+length]`, with `matched_data` kept as a fallback for older
   versions; `_meta_dict` normalizes metadata, which is a sequence of pairs in
   1.20, not a mapping.
2. **Every YARA match was mis-attributed.** `scan_file` reports the rule's
   *internal identifier* (`Suspicious_Powershell_Obfuscation`), but both callers
   looked the stored rule up by its **DB name** (`suspicious_powershell`). The
   lookup missed on every shipped rule, so `rule_id` was NULL and `family`
   defaulted to `""` and `severity` to `"MEDIUM"` — and that defaulted severity is
   exactly what `risk.py` scores, so a CRITICAL rule contributed the *least*.
   Fixed by carrying the caller's compile key through the match as
   `source_rule`; a regression test pins it.

**Live verification** (`_retro_live_probe.py`): the served API agrees with an
independent recomputation of the yara delta over the real corpus —
`HUNT-2026-000001` found exactly the 1 novel `(sample, rule)` pair
(`59c7dc83ce10` / `Suspicious_Powershell_Obfuscation`) that a separate scan
computed, persisted it with its stored rule's `HIGH`/family/`rule_id`, and a
second hunt found **0** new findings. Backend suite: **405 passed**.

---

### 4.6 Community signature corpus — and labelling what it detects

The curated rule set was 59 hand-written files. A platform that claims to detect
"all kinds of malware" cannot rest on 59 files, so the corpus is now fed from the
two community repositories: **Neo23x0/signature-base** and **YARA-Rules/rules**.

**Ingestion** (`services/yara_updater.py`, `scripts/update_yara_rules.py`). One
codeload tarball per repository rather than ~1200 raw fetches. Each candidate file
is admitted by **the same compile call the scanner makes** (`yara_engine.check_source`
→ `yara_x.compile`), because a rule admitted by a *different* compile call lands
reporting `compiled` and never fires. Measured: **1244 in scope, 1208 kept (97.1%),
36 refused, 11.0 MB, ~20 s.** Every one of the 12 `E043 include file not found`
refusals is an `*_index.yar` aggregator — a manifest of includes with no detection
logic — which is why `Compiler.add_include_dir()` is deliberately unused.
`POST /yara/rules/update` (503 when offline, 422 on an unknown source), `POST
/yara/rules/sync`, `GET /yara/rules/summary`; `--dry-run` performs the real
admission check and writes nothing.

**The rules detected; the platform could not say what it had found.** Ingesting
the corpora verbatim left **1196 of 1268 rules (94%) with no family** and **1211
(95%) at the default `MEDIUM`** — because these corpora carry `description`,
`author`, `date` and hashes but almost never `family` or `severity`. Every
community detection therefore arrived unclassified, with a severity that meant
"nobody said". `services/yara_metadata.py` closes that from evidence that actually
exists, with an explicit precedence order:

* **Family** — declared `family` > `maltype` > the rule's own identifier > its file
  path > its description > neutral default. The corpora are systematic:
  `WEBSHELL_` 11, `APT_` 115, `MAL_` 117, `SUSP_` 71, `HKTL_` 27, `EXPL_` 25, and
  paths like `webshells/`, `cve_rules/`, `maldocs/`, `packers/`.
* **Severity** — declared `severity` > the more severe of (the author's own
  `score`, the category). 430 of 1208 rules carry a `score`; it can raise a
  severity but never lower it below what the category implies, and a declared
  severity always wins.
* **The policy is not invented.** It is read off the 59 curated rules, which
  already encode the house convention: a rule named after a specific high-impact
  family is CRITICAL (mimikatz, lockbit, qakbot, redline), a capability or
  technique is HIGH (webshell, loader, cryptominer, injection), a nuisance
  category is MEDIUM (adware, packed, phishing).
* **A derived label is never mistakable for a declared one.** `YARARule.label_source`
  records `declared` / `derived` / `mixed` / `default`, because `severity: HIGH`
  meaning two different things is the same defect class as `detections: 0` meaning
  two different things. `GET /yara/rules/summary` reports `by_label_source` and
  `unclassified`.

**Result on the live corpus:** unclassified **1196 → 0**; severity **41/16/1211 →
304/560/403**; provenance `declared 58, derived 1193, mixed 14, default 2`.

**A relabel is not a signature change.** The sync's staleness test originally
looked only at content, so a classifier improvement could never reach rules whose
bytes had not changed — the 1208 rules ingested before the classifier existed
would have needed the corpus deleted and re-ingested. It now treats the labels as
part of the row, and counts a label-only change as `relabelled`, **not** `updated`.
That distinction is load-bearing: the startup hunt gate keys on `added + updated`,
so folding relabels into `updated` would make every re-sync re-scan the whole
corpus to find exactly nothing.

**The corpus made the scan cost scale with the corpus, not the sample.** `scan_file`
built one `yara_x.Scanner` per rule file and traversed the sample once per file —
nothing at 13 rules, **1267 passes** at corpus scale (measured 1.44 s for a 2 MB
sample). `CompiledSet` compiles every file into one `Rules` and scans once:
**0.071 s, a 20× improvement**, with attribution preserved exactly by giving each
file its own namespace and mapping it back to the caller's own DB label. The
per-file loop is retained as the fallback and the combined artifact is built *in
addition*, from files that already compiled, then verified against
`compiler.ignored_rules()` — if the single-pass build silently dropped a rule, the
optimisation stands down, because a missing detection is invisible whereas a slower
scan is merely slower.

**Cold compile is paid at boot, not by the first user.** Compiling 1267 files costs
**15.6 s** (plus 7.7 s to build the single-pass artifact) and the cache makes every
later call 0.013 s. Without a warm-up that ~23 s landed on whoever submitted the
first sample after a deploy, indistinguishable from a hang. `_warm_yara_cache_async`
pays it on a daemon thread at startup, using the *same* loader the analyzer uses —
`enabled_rule_payloads`, one definition for four call sites, because the cache is
keyed on a fingerprint of the loaded set and four slightly different queries would
mean four cache keys and no hits for anyone.

**Three real product bugs surfaced while doing this**, all in shared code:

1. **A NULL `organization_id` is not "unknown", it is invisible.** Reads are
   filtered at the session, so an unattributed row is hidden from *every*
   authenticated caller. The analyzer runs on a worker thread, where `ContextVar`s
   set by the request are absent — so every sample, detection and indicator it
   produced was written and then never shown. Fixed at write time
   (`tenancy.set_default_organization` + a `before_flush` fallback).
2. **A rule name could be *exchanged* between two rows in one flush**, violating
   the UNIQUE index depending on statement order — reachable whenever a corpus
   reorganisation renames two files after each other's rules. `_assign_names` now
   never takes a name another row is giving up in the same batch.
3. **The sync read its collision check through the tenant filter**, so a rule with
   a NULL organization was invisible to the very sync trying to avoid clashing
   with it. `yara_rules.name` is table-unique; the check must see every row.

---

## Tier 5 — Engineering, scale, hardening

| Area | Change | Why |
|------|--------|-----|
| Queue | Celery/RQ + Redis instead of in-process threads | Horizontal scale, retries, priority, per-host VM pools |
| Latency | **Warm VM pool** — N pre-booted clones ready | Detonation starts in seconds, not after a Windows boot |
| Storage | PostgreSQL + Alembic; partition the event table; samples/screenshots/video on S3/MinIO | The event table grows fastest; SQLite won't hold |
| Containment | INetSim/FakeNet for C2 emulation; default-deny egress; encryption at rest | Let samples reveal full behaviour **without** real egress |
| Observability | OpenTelemetry traces per analysis, queue-depth/duration/failure metrics, stuck-run alerts | You can't fix what you can't see |
| Platform security | MFA, API keys, secrets management, dependency scanning; separate control plane from detonation plane | The platform handles live malware |
| Testing | ~~Split `test_full_analysis_pipeline` into mocked unit tests + a `-m sandbox` integration suite~~ — **the mocked half is done** (§5.2) | The detonation path now runs in CI via a fake driver in the real registry; only the real `VBoxManage`/`ssh`/`docker` argv still needs the binaries |
| Extensibility | Plugin registry for collectors (Volatility, CAPA) and drivers (KVM, cloud) | Grow without touching core |

### 5.1 The model registry — the schema depended on import order

Found while re-running the suite after the ECS/HEC work, by running **one test file on
its own**:

```
$ pytest tests/test_services.py -q
7 failed, 66 passed
E  sqlalchemy.exc.NoReferencedTableError: Foreign key associated with column
   'cases.organization_id' could not find table 'organizations'
```

Nothing in `test_services.py` concerns tenancy — it tests hashing, entropy, string
classification and the detection rules. In a full run the same file passed. That is the
tell: **whether a file passed depended on which other files pytest had collected.**

The mechanism. `Base.metadata.create_all()` creates the tables that are in
`Base.metadata` *at the moment it is called*, and SQLAlchemy resolves a foreign key by
looking its target up in the same place. `models.Case` and `tenancy.TenantMixin` both
carry an FK to `organizations`, which `models_saas` declares and `models` never imports.
So a model module that was never imported does not merely go missing — anything pointing
at one of its tables makes `create_all` die naming a table the caller never mentioned.
`test_services.py` is a pure unit file, so it never imports `app.main`, so `models_saas`
was never imported; the full run imported `app.main` from an earlier file and inherited a
complete registry for the rest of the process.

This had already been found **once, one layer up**. `tenancy._load_model_graph()` exists
precisely to fix it, and its docstring quotes the same `NoReferencedTableError`. But it
was applied at the **read** path — `tenant_models()` preloads the graph before reading
the registry — and `create_all()` never goes through `tenant_models()`. The hole was
closed for reads and left open for schema creation.

Measuring the blast radius showed the application was in the same position:

```
$ python -c "from app import models, models_webhooks, tenancy; ..."
after main.py-style imports, organizations mapped: False
```

`main.py`'s own module-level imports leave `organizations` unmapped. Startup worked only
because the router import block further down pulls in `routers/saas.py`, which imports
`models_saas`. **Reordering that import block would have broken boot.** The
`migrate_sqlite()` drift check iterates the same metadata and `continue`s on a table that
was never created, so an incomplete registry also made that check silently weaker — it
would have skipped the very tables most likely to have drifted.

Fix, at the source rather than in the caller:

- `database.MODEL_MODULES` is the **one** list of model modules; `register_models()`
  imports them (and deliberately does *not* swallow an ImportError — suppressing it
  restores exactly the misleading error the function exists to prevent).
- `database.create_schema()` = register + `create_all`; `main.lifespan` calls it.
- `tenancy._load_model_graph()` now delegates to `register_models()` instead of keeping a
  second list — which also fixes a latent omission, since its own tuple was missing
  `models_webhooks` (whose `Webhook` also points at `organizations`).
- `conftest.py` gains a session-scoped autouse fixture calling `register_models()`, so no
  test file's result depends on collection order.

Verification: `pytest tests/test_services.py` alone → **73 passed**. `register_models()`
takes the metadata from 25 tables to 33 with every FK resolvable. Four tests in
`test_tenancy_invariants.py` pin it, including a **subprocess** test — an in-process
assertion cannot see this bug, because by then `app.main` has always already been
imported — plus a structural test that `MODEL_MODULES` covers every `models*.py` on disk
and a source assertion that `main.py` never calls `Base.metadata.create_all` directly.

### 5.2 The detonation path, tested without a hypervisor

**The gap.** `test_api.py::test_full_analysis_pipeline` does run the whole pipeline, but
`conftest.py` pins `SANDBOX_ENABLED=false`, so its three sandbox stages come out
`SKIPPED` and nothing in the suite ever reaches `sandbox_service.detonate()` — the layer
that owns the hypervisor conversation, live event streaming, baseline subtraction, and
the translation of raw telemetry into detections. On a host that cannot boot a guest,
`detections: 0` there means "nothing ran", not "nothing found".

Two recorded claims about that test turned out to be wrong, and measuring settled both:
it **passes** on this host in **82 s** (not "~6 minutes"), and it **needs no
hypervisor** — it is slow, not privileged.

**The approach.** A deterministic `FakeDriver` implements `SandboxDriver` — including the
optional `on_event` / `on_phase` sinks — and is registered in the **real** registry, with
`sandbox_backend` pointed at it. `sandbox_backend` is set explicitly rather than relying
on registry order: on a host with VirtualBox installed the real Windows driver reports
itself available, and auto-selection would try to boot a guest. The real orchestration
then runs end to end: `create_run` → `detonate` → `LiveRecorder` → `normalize` →
`behavior_rules`. Nothing is mocked except the environment the driver would have talked
to, so a regression in the orchestration itself still fails.

`tests/test_sandbox_pipeline.py`, **21 tests**: availability and selection; the contract
the analyzer promises the driver (sample bytes, filename, MIME, timeout, isolation); the
live property; single-persistence; the batch path; telemetry → named detections with
techniques; a clean run producing none; the three stages completing rather than skipping;
the skip-with-reason path; a failed detonation failing the analysis *and* blaming
`SANDBOX_RUNNING`; a zero-event run not being a failure; the recorded result and counters;
and the clock (below).

**Two real bugs, both found by this harness.**

1. **The event's own clock was discarded on persistence.** `BehaviorEvent.timestamp` was
   written as `_now()` in both persistence paths, stamping every event with the instant it
   was inserted. A streaming driver hides this — events arrive as they occur, so arrival
   time approximates event time — but a driver that returns its telemetry in one batch at
   the end puts every event in the same millisecond. That silently disables every
   detection with a time dimension: `NETWORK_BEACONING` requires a mean gap of ≥5 s
   between callbacks to one target and could therefore never fire for a batch driver.
   `behavior_rules._epoch` documents the same failure from the other side — it was taught
   to read this ISO string because reading only `ts_epoch` returned 0.0 for every event
   the real pipeline produces — but the field it reads was itself being filled with
   insertion time, so the time dimension stayed decorative. Fixed with `_event_time()`,
   which accepts the shapes `_epoch` does (numeric epoch, ISO string) and falls back to
   now rather than raising.
2. **The documented sample-bytes fallback was unreachable.** `detonate()` falls back to
   the in-memory bytes "covers in-memory fixtures", but `Sample.storage_path` defaults to
   `""` and `storage.path_of("")` returns the storage *root* — a directory, which
   `exists()` reports as true. The guard therefore never fired and the driver was handed a
   directory to detonate, failing inside the driver with an error naming neither the
   sample nor the cause. Fixed by testing `is_file()`.

Both were found because the fake driver is *deterministic and fast*: the beacon test could
be written at all, and the fallback case could be reached at all.

---

## Recommended next three moves

1. ~~**Baseline subtraction (#1.1)**~~ — **done.** Noise removed from stored
   records and counters; learn a profile per VM scope from the console.
2. **CAPA + FLOSS + Sysmon (#2.4, #1.2)** — CAPA and FLOSS are **done**.
   **Sysmon is still outstanding** and is the highest-value remaining item: it
   needs a working VM to re-image the baseline snapshot, so it is blocked on the
   host-RAM constraint, not on effort.
3. ~~**Memory forensics (#2.1)**~~ — **done.** Volatility 3 (`malfind` finds
   injected/unbacked pages).

Then: ~~PCAP + Zeek/Suricata (#2.2)~~ — pcap capture, scapy IOC extraction and
Suricata **rule generation** (§4.2 detection-as-code) are **done**, but the
Zeek/Suricata **engines that parse a pcap** are not — ~~Sigma behaviour rules
(#1.3)~~ — **done** — and ~~standardised exports (#4.3)~~ — **done**, all six
formats including Splunk HEC and Elastic ECS.

Remaining, in order of value:

1. **Sysmon in the guest (#1.2)** — still the highest-value unbuilt item, and
   still blocked on host RAM (re-measured: 7.53 GB total, **0.87 GB free**; a
   Windows 10 guest needs ~2 GB) rather than on effort. It needs a working VM to
   re-image the baseline snapshot. `tools/Sysmon64.exe` and
   `tools/sysmonconfig.xml` are already present, so only the guest is missing.
2. **noVNC live view with video↔event sync (#3.1, #3.2)** — needs a working VM
   to verify, so it shares the constraint above.
3. **Zeek/Suricata engines over the captured pcap (#2.2)** — neither binary is
   present, so this is a new dependency rather than an integration.
4. ~~**A `-m sandbox` integration suite**~~ — **the coverage half is done**
   (§5.2): the detonation path now runs in CI through a fake driver in the real
   registry, and it found two real bugs. What remains is only the *integration*
   half — exercising the real `VBoxManage`/`ssh`/`docker` argv — which still
   needs the binaries. Note the corrected facts: `test_full_analysis_pipeline`
   passes on this host in **82 s** and needs **no hypervisor**; it is deselected
   for duration, not privilege.

---

## 5.3 The end-of-analysis report — the platform's missing output artefact

`REPORT_GENERATION` existed as a stage and computed `analysis.summary`: a
verdict, a score, a family list and up to four finding strings. What it did
**not** do was produce a *document*. There was no route anywhere in the API that
returned a report, and nothing an analyst could read, print or attach to a case.
The pipeline finished and the evidence sat in eleven tables with no artefact
tying it together.

### What was built

- **`services/report.py`** — `build()` assembles a report model from the stored
  rows (sample, static result, YARA matches, intel, detections, ATT&CK
  observations, IOCs, sandbox run + behaviour events, timeline, stage records),
  and `render_html()` / `render_markdown()` turn it into a document. Thirteen
  sections: identification, risk, static, signatures, intelligence, dynamic
  analysis, detections, ATT&CK, IOCs, timeline, provenance, integrity,
  methodology and limitations.
- **`GET /api/v1/analyses/{ref}/report`** (JSON), **`/report.html`** and
  **`/report.md`**. The HTML route authenticates through `get_media_user`, so it
  accepts `?token=` and opens directly in a browser tab — the document is the
  deliverable, not a payload the SPA re-renders.
- **The pipeline writes the artefact.** `_run_stage_report` now renders the HTML
  to `data/reports/<analysis_id>.html` and records `report_path`,
  `report_bytes` and `report_sha256` in the stage detail. Best-effort by design:
  the document is re-renderable from stored evidence, so a write failure is
  logged and recorded, never allowed to fail an analysis whose findings are
  already persisted.
- **Frontend**: an "Investigation report" action on the sample page.

### The design decision that shaped it

**The report is rendered on demand, not served from a frozen copy.** Findings
on this platform are *derived* data (§ the re-derivation invariant): a rule
change makes every stored analysis stale, and `rederive` exists to refresh them.
A cached document would keep describing findings that no longer exist — the
exact failure mode `rederive` was built to prevent. Rendering from stored rows
means the report follows a re-derivation automatically, and the on-disk file is
a convenience, not the source of truth. The integrity section says so in the
document itself, so nobody mistakes it for a sealed artefact.

### Three properties the report is built to state explicitly

1. **Zero is never ambiguous.** A run that never happened and a run that found
   nothing both produce `detections: 0`. The dynamic section says which: with no
   run it prints the pipeline's own recorded reason and warns that the
   behavioural score is *not* evidence of benign behaviour; with a run that
   produced telemetry it states the opposite — a genuine negative. Tests pin
   both wordings and assert they never appear together.
2. **"Not evaluated" is not zero.** A component missing from a stored breakdown
   renders as *not evaluated*, not as 0 points, because those are different
   claims about a sample. A guard test asserts `RISK_COMPONENTS` covers exactly
   the keys `risk.compute` emits, so a component added to the scorer cannot be
   silently absent from the document that explains the score.
3. **Attribution stays a candidate.** A family renders with the wording
   *candidate* and the sentence "not an asserted attribution", matching the
   project's discipline that the platform never claims a family it cannot
   evidence.

### A real bug the renderer exposed on real data

Rendering the three newest stored analyses showed `verdict: PENDING / risk None`
for `ANL-2026-000041` — whose `risk_breakdown` held a computed **7.3**. The
builder read `samples.verdict` / `samples.risk_score` first; those columns are a
denormalised copy that had lagged behind the analysis. A report that hides a
real score behind a stale null is worse than no report. Fixed by making the
per-analysis breakdown authoritative and the sample columns the fallback, with a
test (`test_a_computed_score_outranks_a_stale_sample_column`) pinning it.

### Verified

`tests/test_report.py` — 18 tests: rendering for an evidence-free analysis,
section completeness in both formats, evidence reaching the page, the
no-telemetry / genuine-negative distinction, unevaluated components, the
scorer/report component guard, stale-column precedence, HTML escaping of
attacker-controlled text, legacy JSON-string columns, all three endpoints, the
`has_report` advertisement, 404s and 401s, and one integration test that drives
the real pipeline and asserts the artefact exists on disk with a matching size
and digest. Live against real stored rows: 21–22 KB HTML / 11–12 KB Markdown per
analysis, with the skipped-sandbox reason read from the pipeline's own stage
detail.

Running these tests for the first time — they were written but never executed —
found two more real defects, both fixed:

* **The artefact's integrity record was false.** `_run_stage_report` measured
  `report_bytes` / `report_sha256` from the rendered *string*, then wrote it with
  `Path.write_text()`. Text mode applies universal-newline translation, so on
  Windows every `\n` became `\r\n`: the file on disk was longer, and hashed
  differently, from the digest the stage detail published. The platform was
  advertising a hash the evidence did not have. Now the encoded payload is hashed
  *and* written as bytes (`write_bytes`), so the record describes the file, and
  the integration test asserts both the size and the digest against the artefact.
* **`SECTION_TITLES` mixed the two formats.** The shared list carried the
  HTML-escaped `MITRE ATT&amp;CK mapping`, so the Markdown test demanded an HTML
  entity in a Markdown document. The list now holds the human-readable titles;
  the HTML test compares against the escaped form (a bare `&` in HTML is the
  start of an entity) and the Markdown test asserts `&amp;` is absent.

## 5.4 A run that outlives its worker — the orphaned-detection defect

`detonate()` writes `RUNNING` first and the terminal status last, so every guard
between the two is load-bearing — and **every one of them was `except
Exception`**. A `BaseException` therefore passed through all of them, killed the
worker thread, and left the `SandboxRun` row at `RUNNING` with
`finished_at=None` and no error. Nothing revisited it: `recover_stale()` only
runs at startup, so the run read `RUNNING` until the next restart. The platform
was misreporting its own state, and the analyst had no way to tell a live
detonation from an abandoned one.

### How it was found, and what the cause actually was

`SBX-2026-000074` reported `status=RUNNING`, `vm_name=""`, `duration_ms=None`
while the clone VM had already been purged and a 1.2 GB `memory.dmp` written.
The evidence chain:

1. `py-spy dump --pid <backend>` listed five threads and **none of them the
   detonation worker** — so the thread had exited, not wedged.
2. The run directory held only `artifacts/`, `capture.pcap` and `memory.dmp` —
   no `agent.ps1`, no frames, no `evidence.json` — so it died before guest
   preparation, while the teardown in `detonate()`'s `finally` still ran.
3. `backend_err.log` was modified at the exact minute the run died and carried
   `[safe-delete][SAFE_DELETE_BULK_GUARD_ERROR] ... timed out after 10 seconds`.
4. `PYTHONPATH` in the launching shell pointed at the tool shim directory, whose
   `sitecustomize.py` (line 826) does `raise SystemExit(1)` when its
   deletion-guard helper exceeds its 10 s budget.

So a Python `unlink()` inside the detonation path raised `SystemExit` — a
`BaseException` — and `except Exception` could not see it. The hook is an
artifact of the backend being launched from a sandboxed shell; the *platform*
defect it exposed is that a worker could die without finalising its run.

### The repair — two independent layers

* **The worker always finalises.** `_run_detonation_background` catches
  `BaseException`, records the exception *type* (a bare "background detonation
  error" would not distinguish a hook's `SystemExit` from a driver bug) and
  stamps `finished_at`. `analyzer.run()` does the same, so an analysis can no
  longer be left `RUNNING` with no report.
* **A sweep finds what the handler cannot.** `register_worker` /
  `unregister_worker` record which thread owns a run, and
  `sandbox.reconcile_abandoned()` fails any `RUNNING` run that no live worker can
  still be advancing — a worker known to have exited, a registered worker that is
  no longer alive, or (for a multi-worker deployment, where this process has no
  record of another worker's run) a run past a generous ceiling. `main.py` runs
  it every 30 s (`sandbox_reconcile_seconds`), because startup recovery cannot
  help a worker that dies later.

The deliberate subtlety: absence of a local record is **not** evidence of
abandonment, or one worker could destroy another's live detonation. And a run
that finishes after being failed by the ceiling overwrites the verdict, so a slow
run self-corrects rather than being permanently mislabelled.

### Verified

`tests/test_run_lifecycle.py` — 11 tests: a `SystemExit` from the driver still
fails and time-stamps the run and names the type; the ordinary `Exception` path
still works; the registry is released even when the worker dies; a run whose
worker exited is failed with a reason; a run with a live worker is left alone; a
wedged worker is failed once past the ceiling; a run owned by another process is
not failed early; bookkeeping is forgotten once a run is terminal; a completed
run survives the most aggressive sweep; and the ceiling clears a real
detonation's cost (≥900 s against a 224 s healthy run plus a 1 GB dump).

## 5.5 The report's last two defects, and a false-positive generator verified end to end

The report artefact from the first end-to-end run was **not clean**, and finding
out why took three separate instruments — each of which first reported a defect
that turned out to be in the instrument.

### The SNI extractor was inventing indicators

`_extract_sni` found the first `\x00\x00` anywhere in a ClientHello, sliced 300
bytes from it, accepted the result if it merely contained a dot, and decoded with
`errors="ignore"` — which removes nothing, because C0 control bytes are valid
ASCII. On one live capture that produced **354 `domain` indicators of random
bytes at confidence 0.85** — *higher* than genuine DNS at 0.75 — which reached
the report and every STIX/MISP/ECS export. An indicator that matches nothing,
addressed at a name that does not exist, published as malicious activity.

The parser now walks the TLS record → handshake → ClientHello → extensions
structurally, decodes the name strictly (`raw.decode("ascii")`), and refuses
anything failing `is_plausible_domain`. **Verified against the real captures**,
not just synthetic fixtures:

| capture | before | after |
| --- | --- | --- |
| `SBX-2026-000076` (54 MB) | 354 random-byte domains | **100 domains, 0 with control bytes** |
| `SBX-2026-000075` (60 MB) | — | 100 domains, 0 with control bytes |

The 29 `pcap_tls_sni` values it now yields are all genuine — `go.microsoft.com`,
`scripts.clarity.ms`, `cdn.onenote.net`, `login.live.com`, `www.bing.com`. So the
stricter parser kept the real signal *and* dropped the noise; it is not
over-filtering. The only two "implausible" survivors across both captures are
`res.public.onecdn.static.microsoft` and `_googlecast._tcp.local` — real
hostnames whose TLDs the heuristic conservatively declines.

### The already-stored rows needed re-scoring, not just the extractor fixed

Fixing an extractor does nothing for rows already in the database. 283 such
`pcap_tls_sni` rows sat in `ANL-2026-000050` with `filtered=0`. `ioc_scoring`
gained the branch that filters a `domain` whose *shape* is wrong even when it is
not on the benign denylist, and `POST /samples/SMP-2026-000013/rederive`
re-scored the history: **1 247 indicators, 1 223 filtered**, all 283 now carrying
`reasons: ["value is not a domain name (extractor false positive)"]`. This is
what the derived-data invariant is *for* — a scorer change is retroactive only if
you run the rederive.

### The sanitiser was correct and still produced a broken-looking document

`_text()` replaced each control character with U+FFFD. That satisfied the
invariant — no control bytes reach the document — but a report listing 283
rejected byte-blobs rendered **5 974 consecutive U+FFFD**. The one thing a
filtered-indicator list exists to show is *what was rejected*, and tofu boxes
show nothing. `_text()` now emits a visible `\xNN` escape instead:

```
domain | \x16|F\x17\x16^\x120qS\x0bC\x0b\x0f^aP6[\x18.x$ n%5 q\x10TI]}z\x0e=M\x0erp\x1ed~j|@ | pcap_tls_sni | 0.48 | 0.48 | yes
```

Exact, legible, and still free of control bytes. Live: **0 NUL bytes, 0 control
characters, 0 U+FFFD in both HTML and Markdown.**

### Two instruments that lied first

Both are worth recording, because each would have sent the work in the wrong
direction:

* **A byte-level control-character scan reports every em dash as corruption.**
  The first run flagged `0x80/0x94/0x93/0x97` in a report that was in fact clean
  — those are UTF-8 *continuation* bytes (`E2 80 94` is `—`). The check must
  decode first and scan characters, which is also why the original NUL defect was
  real: a literal NUL survives decoding.
* **Mis-reading a table's column alignment invents a defect.** The report's IOC
  columns are Type, Value, **Source, Score, Confidence, Filtered**. Reading
  `behavior / 0.95 / 0.8 / no` as the garbage row's own fields made it look as
  though the fix had not applied — those cells belonged to the preceding
  `network_endpoint` row, and the garbage row correctly read
  `pcap_tls_sni / 0.48 / 0.48 / yes`. Read the `<thead>`, not the diff.

### Verified

`_report_render_probe.py` (new) asserts a fresh render is free of control
characters in both formats, that the sections are intact, and that the served
document matches the artefact on disk. `tsc --noEmit` is clean on the frontend,
and the report link the SPA builds (`mediaUrl` → `?token=`) returns **200 with a
token and 401 without**, so the "Investigation report" anchor opens a real
document in a tab rather than a 401.

## 5.6 One number meaning two things — `refuses()` and the export boundary

Adding the scorer rule that filters a wrong-shaped `domain` (§5.5) broke **four
exporter tests**, and the way they broke is the interesting part. They had
nothing to do with the report.

`ioc_scoring.refuses()` exists so exporters do not each restate the scorer's
noise rules: it runs `score_iocs` on a single value and reports whether the
scorer would have filtered it. But the new rule made `refuses()` answer *two*
different questions — "is this value noise?" and "is this value of the type it
claims?" — and the exporters had already assigned those two answers to different
counters, with docstrings saying exactly why:

> `skipped_types` means "add a mapping"; `invalid_values` means "stop the
> extractor producing this". Collapsing them would make a single number mean two
> different things — the defect class this codebase keeps closing.

So the rule silently relabelled every wrong-shaped value as a *format
limitation*. `test_cef_export.py` and `test_stix_export.py` caught it as
`invalid_values == {}` where they expected `{"domain": 1}` and `{"domain": 6}`.

### The repair, and the second defect it exposed

`score_iocs` now records **why** it filtered — a `not_its_type` flag, set only on
the two shape branches — and `refuses()` returns the noise verdict alone. The
shape question stays with each exporter's own value gate, which is where it
already lived: CEF's `_indicator_record` and Elastic's `_indicator_document`
return `None` for a value they cannot state truthfully.

Fixing `refuses()` then broke **MISP differently and worse**: it returned `HTTP
500 generated MISP event failed validation`. MISP was the one exporter with *no*
value gate — `refuses()` was its only guard — so `this is not a domain` reached
pymisp, whose validator rejects the **whole event** over a single bad attribute.
One unrepresentable row turned a 200 into a 500.

The builder now runs `_value_error` — MISP's own validator, the same call
`validate_event` makes later — as a gate, and counts what it drops in
`invalid_values` (`X-SMAHG-Invalid-Values`), kept out of `X-SMAHG-Skipped` for
the reason above. Because it is the same call the post-hoc validation makes,
anything excluded here is exactly what would have failed there: **no value that
survives validation is lost.**

One assertion was then wrong rather than the code: `test_export_reports_what_it_left_out`
asserted `X-SMAHG-Excluded-Noise >= 2`, which was only ever satisfied *because*
the wrong-shaped value was being swept into the noise bucket. It now asserts
`== 1` (the one genuinely benign host) plus `X-SMAHG-Invalid-Values == 1` —
tighter than before, and each number now means one thing.

This is the second time the full suite has paid for itself in a single session:
neither defect was visible from the report, the exports, or the UI.

## 5.7 Three fixed timeouts that turned a slow guest into a failed analysis

A live acceptance run failed `SANDBOX_RUNNING` with:

```
sandbox detonation failed: TimeoutExpired: Command '[... ssh ... powershell.exe
-EncodedCommand <hardening script>]' timed out after 180 seconds
```

The detonation itself was fine — the same host had just produced runs with 5
processes and 21 network events. **The analysis was aborted by a setup step, not
by the sample.** Run `SBX-2026-000078` recorded `procs=0, net=0` after 558 s:
it never reached the sample at all.

The cause was the host, and the host was measurable: 7 710 MB total with ~700 MB
free, because the user's own applications and the backend's warm YARA cache hold
the rest. A 2048 MB guest on 700 MB of free RAM pages constantly, so stopping
Windows Update's servicing stack — five `Stop-Service` calls plus a dozen
registry writes — took longer than 180 s.

Three defects, all in the same family: **a fixed timeout on an operation whose
real cost depends on how loaded the host is.**

1. **`_harden_guest` capped the hardening script at 180 s.** Now
   `sandbox_guest_setup_timeout_seconds` (600 s), applied to both the hardening
   and anti-evasion scripts. Generous on purpose, for the same reason
   `sandbox_vm_boot_wait_seconds` is: it bounds a *wedged* guest, not a slow one.
2. **`_scp_cmd` hard-coded `timeout=90` and silently dropped its callers'
   arguments.** `_prepare_guest` asks for 60 s and 120 s; both got 90. The
   parameter is now honoured.
3. **A timeout skipped the documented fallback.** `subprocess.run(..., timeout=)`
   *raises*; it does not return a failed `CompletedProcess`. So `_push_file`'s
   base64 fallback — documented as the recovery path when scp cannot transfer —
   was reachable only on a non-zero exit, never on the timeout that a paging
   guest actually produces. The transfer was reported as a hard failure and took
   the run with it. It now falls through to the fallback.

### What was deliberately *not* changed

A hardening failure stays **fatal**. It would have been easy to make
`_harden_guest` swallow the timeout and carry on, and its docstring claimed
"best effort, never raises" — but an unhardened guest can have the sample
quarantined between transfer and launch, which yields an empty report that reads
as a benign file. The platform's rule is that an inert container must never
score BENIGN, so the docstring was corrected to match the behaviour rather than
the behaviour weakened to match the docstring. Only the *budget* was wrong.

Likewise the memory ceiling: the preflight's commit-headroom override let this
run start with 700 MB free. That override is an operator's deliberate call about
a host they know (`.env` sets it), and the honest fix is more host RAM or a
smaller guest — not a platform that silently pretends 700 MB can back 2 048 MB.

### The sweep's ceiling was also too tight, and a healthy run proved it

`SBX-2026-000077` **completed successfully** — 5 processes, 21 network events —
in **917 s**. The reconciler (§5.4) failed it as abandoned at 900 s, and the run
then overwrote the verdict at 917 s. The self-correction worked exactly as
designed, but for 17 seconds the platform reported a live detonation as
abandoned: the precise mislabelling the sweep exists to prevent.

`run_ceiling_seconds()` was `boot + budget * 3 + 300` = 900 s, a multiple of an
execution budget that no longer describes the real cost. Measured healthy runs on
this host: **224 s, 418 s, 706 s, 917 s** — and they grew as the host filled.
The ceiling is now 1 800 s, twice the worst observed. The test that pinned it
(`assert ceiling >= 900`) could not have caught this; it now asserts against the
measured worst case instead of a formula.

## 5.8 The same timeout defect one layer down, and a path that never resolved

§5.7 fixed the timeouts that *ran a script*. The next acceptance run
(`ANL-2026-000052`) failed on a timeout that *moved a file*:

```
SANDBOX_RUNNING: sandbox detonation failed: TimeoutExpired: Command '[... ssh ...
powershell.exe -NoProfile -NonInteractive -Command "[IO.File]::WriteAllBytes(
'C:\smahg\7z\7z.exe',[Convert]::FromBase64String([IO.File]::ReadAllText(
'C:\smahg\payload.b64')))"']' timed out after 60 seconds
```

768 KB of base64 into a guest that is paging, with Defender's real-time scanner
in the path because the decode *writes an executable to disk*. The same family as
§5.7 — a fixed constant on an operation whose cost depends on host load — but
reaching it exposed three further defects.

### The per-step caps could not bound the phase

Raising each constant is not a fix on its own. A paging guest can exceed a
generous constant on hardening, and again on anti-evasion, and again on each of
seven transfers; the *sum* is what leaves a healthy run looking abandoned to
`reconcile_abandoned()` (§5.4). And a ceiling computed from per-step caps has to
enumerate how many steps the driver happens to make today, which is a number that
changes whenever the code does.

So guest preparation now has two levels: a per-step cap
(`sandbox_guest_setup_timeout_seconds`, 600 s — one script *or* one transfer) and
a phase budget (`sandbox_guest_prep_budget_seconds`, 1 800 s). Each step asks for
its cap and receives whatever is left of the phase. `run_ceiling_seconds()` then
names the phase as one term instead of multiplying, and an exhausted budget
returns a token second rather than zero or a negative — `subprocess.run(timeout=0)`
raises immediately and a negative value raises `ValueError`, which would replace a
visible timeout with a type error.

### A push cost its budget once per attempt

`_push_file` passes its `timeout` to `scp`, and — when `scp` times out — to the
base64 fallback *again*. Three attempts at the caller's number is three times what
the caller budgeted, which made the caller's number, and the ceiling derived from
it, meaningless. The fallback now gets what is **left**: a push costs its budget
once.

`_push_file_via_base64` had the mirror-image defect: its staging `scp` call
omitted `timeout` entirely and silently took the 90 s default, so the two halves of
one logical transfer were bounded by two unrelated constants. That is the exact
dropped-argument bug `_scp_cmd`'s own docstring documents from the last round —
written down, and then repeated one function away.

### Preparation was idempotent in intent only

`_prepare_guest` was documented as idempotent, and `_deploy_agent` calls it a
second time. Only the `mkdir` was. Every run therefore pushed ~3.2 MB of tools
into the guest **twice**, and on a paging guest each push pays a failing `scp`
*and* a base64 retry — minutes of work already finished. It now probes once for
all the files it wants and skips the ones present. A probe that cannot answer
falls back to re-pushing: reading an unreachable guest as "already has it" would
skip a tool that is genuinely needed and fail the extraction later, far from the
cause.

### The reason the guest was paging in the first place

Not a misconfiguration. `SANDBOX_VM_MEMORY_MB=2048` matches the `smahg-clean`
snapshot exactly, and the driver's raise-to-4 GB path correctly declines when the
host cannot spare it. The **host** is the binding constraint: 7 710 MB total,
~700–1 200 MB free with the user's own applications open, against a 2 GB guest
plus VirtualBox's overhead. The honest statement is that a detonation on this
machine needs the host to itself, not that the platform is broken.

### The UnRAR that had never been pushed

While writing the test that pinned the new push budget, `UnRAR.exe` was absent
from the list of pushed tools. The cause was not in the sandbox at all.

`config.py` gives `sandbox_winrar_dir` an **absolute** default built from
`REPO_ROOT`. `.env` overrode it with `tools/winrar` — relative — and the value was
used verbatim, so `Path("tools/winrar").exists()` resolved against the process's
working directory. The server is launched from `backend/`, where `tools/winrar`
does not exist.

The failure is invisible by construction. The only consumer is an
`if path.exists():` guard around the push, so the branch was skipped: no error, no
warning, and password-protected RAR archives were simply never extracted inside
the VM. An analyst would have seen a report that reads like a container that would
not open.

Three call sites had already worked this out by hand — `_ssh_key_args()`, and two
base-image lookups, each doing `if not p.is_absolute(): p = REPO_ROOT / p`.
`sandbox_winrar_dir` was the copy nobody remembered. One `field_validator("*")`
now anchors every relative path setting to `REPO_ROOT`, which makes those three
guards redundant (left in place as no-ops rather than deleted, so a future change
to the validator still fails safe) and means a new path setting cannot
reintroduce the bug.

Two of the path settings are typed `str` because callers test them for emptiness
(`if not settings.sandbox_vm_base_image:`) and `Path("")` is `Path(".")`, which is
**truthy** — coercing them to `Path` would invert the meaning of that check. They
are resolved by name instead.

Pinned by `test_config_paths.py` and `test_guest_prep_budget.py` (20 tests, no
hypervisor): the budget arithmetic, the whole-push bound, the forwarded timeout,
idempotent preparation, and the resolution of every shipped path setting to a file
that exists.

## 5.9 "SSH did not come up in time" meant two different things

With the preparation defects fixed, the next acceptance run
(`SBX-2026-000081`) got past cloning, snapshot restore, network wiring and the
memory preflight, and then spent the entire boot wait before reporting

```
TimeoutError: Windows guest SSH did not come up in time
duration_ms: 429142
```

That message is the codebase's own canonical example of an opaque error — §5.2
and `_configure_resources` both cite it as the thing that "looks unrelated to the
real cause". It was still ambiguous, and the run proved how:

`VBoxManage list runningvms` was **empty for the whole 429 s**. The guest was not
booting slowly; it was not there. On a host that cannot back the guest's RAM,
VirtualBox accepts `startvm`, aborts the VM a moment later, and `startvm` still
exits 0. `_boot` treated exit 0 as proof of a guest, and `_wait_guest` then
waited 420 s for an sshd that had no machine to run on.

This is the defect class this file keeps closing: **one message standing for two
different facts.** An operator who reads "SSH did not come up in time" reaches
for a longer `sandbox_vm_boot_wait_seconds` — a setting that was never the
problem, and raising it would have cost seven more minutes per attempt to learn
the same nothing.

Two changes, both cheap:

* `_boot` samples `VMState` immediately after `startvm`. A VM in a terminal state
  (`aborted`, `poweroff`, `gurumeditation`, `saved`) raises at once, naming the
  state and the likely cause. A state that *cannot be read* is not a verdict —
  `_vm_state` returns `None` and the run proceeds to the normal boot wait, because
  a failed measurement must never fail a run.
* `_wait_guest` samples `VMState` every 30 s while waiting. A dead VM now fails in
  about half a minute instead of seven. A VM that is genuinely `running` is still
  waited for in full, and the timeout message now says so: *"The VM is still
  running, so this is a slow boot rather than a dead one."*

`_wait_guest` takes `vm_name` as an optional argument, so a caller that cannot
supply one keeps the old behaviour rather than getting a false verdict.

Pinned by `test_guest_boot_diagnosis.py` (12 tests, stub VM controller, no
hypervisor): state parsing, a failed query never condemning a run, the
periodic-sampling rate, and that the two failure modes produce two different
messages.

### What this does *not* fix

The detonation still fails on this host, and it should. Free RAM was ~950 MB
against a 2 048 MB guest plus VirtualBox's overhead; `_preflight_host_memory`
took the `sandbox_host_memory_allow_commit_override` path that `.env` opts into,
which is an operator's deliberate decision about a host they know. The platform
now says *why* in half a minute. Making a detonation actually complete needs the
host to itself — or more RAM — not another timeout.

## 5.10 The PDF deliverable, explicit analysis modes, and a smaller resident set

Three requests, one theme: the platform must produce a trustworthy answer *in
every configuration* — with or without a hypervisor, with or without internet —
and must say which configuration it ran under.

### A detailed PDF report, with no new dependency

`REPORT_GENERATION` wrote standalone HTML and Markdown. Neither is the artefact
an analyst hands to a customer: HTML needs a browser and Markdown needs a viewer,
and both are trivially edited. `services/report_pdf.py` adds a self-contained PDF,
rendered from the *same* model (`report.build()`) so the HTML and the PDF cannot
describe two slightly different analyses.

The generator is pure Python on purpose. `reportlab`, `weasyprint` and a headless
browser were each rejected because they add a native dependency or an external
process that is not guaranteed to exist on the customer's host — and the
air-gapped deployment is exactly the one that most needs a report. The writer
implements enough of PDF 1.4 (catalog, page tree, base-14 fonts with WinAnsi
encoding, uncompressed content streams) to lay out headings, key/value panels,
tables and bullets across pages.

It pins its own classic bug: **the cross-reference offsets are parsed in the test
and checked against the object headers they point at.** A wrong xref offset is
the defect that makes every visible byte correct and the document still open
blank — the hand-rolled-writer equivalent of the `report_bytes`/`write_text`
integrity lie fixed in §5.3. Every value passes through `_to_latin1`, which
strips control bytes and maps punctuation WinAnsi has no glyph for, so a report
that once carried 1 962 NUL bytes cannot carry one here.

The artefact is written next to the HTML, its size and SHA256 are recorded on the
stage (the same integrity rule as the HTML), and `GET
/api/v1/analyses/{ref}/report.pdf` serves it through `get_media_user` so a
browser can open it with `?token=`. `report_pdf_url` joins `report_url` in the
analysis detail, and the sample-detail console grows a "Download PDF" action.

### Static / dynamic and online / offline are now explicit

The pipeline always ran static analysis and, when a backend existed, dynamic
analysis too — but which half actually ran was an emergent property of the host.
Three settings make it an operator's choice and, more importantly, make the
*reason* for a skipped half visible:

* `analysis_static_enabled` / `analysis_dynamic_enabled` — disabling either marks
  its stages `SKIPPED` with a reason. "Dynamic analysis disabled by
  configuration" and "no sandbox backend available" are different facts and now
  read differently. Disabling both fails the analysis rather than completing it
  on an empty evidence set, which could otherwise score BENIGN.
* `intel_online_enabled=False` is the air-gapped mode. `malwarebazaar.lookup`
  gains `offline=`: it still serves the cache but makes no request, and — the
  subtle half — **writes no row.** Persisting an "offline" unknown would poison
  the cache, so the next run would read it back as a genuine cache hit and never
  ask the provider even once connectivity returned. The intelligence stage is
  `SKIPPED` with "offline mode: external intelligence lookup skipped", so
  `unknown` never reads as "the provider had nothing".

Pinned by `test_analysis_modes.py`: offline never calls the provider and persists
nothing, offline still serves a cached record, and each disabled mode skips its
stages with a reason.

### Smaller resident set

The host's RAM is the binding constraint on this machine (§5.2, §5.7), so the
pipeline now releases what it does not need:

* **PCAP parsing streams.** `rdpcap()` materialised every packet object for the
  whole capture before the loop ran; VirtualBox NIC tracing routinely produces
  54 MB captures that balloon to several hundred MB once parsed. `PcapReader`
  yields one packet at a time, with a `finally` that closes the handle (on
  Windows an unclosed handle keeps the capture file locked).
* **The sample buffer is dropped before detonation.** A sample over
  `analysis_max_sample_inmemory_mb` (default 64) is re-read for IOC extraction
  instead of being held across the guest boot — the guest is the memory-hungry
  half, and the stored file, not the buffer, is its real source.

`test_report.py` grows six PDF tests (well-formed document, section parity with
the other renderers, the no-detonation reason, parenthesis/backslash escaping,
the xref check, and the endpoint + advertised URL).

## 5.11 The memory guard was right — the override defeated it

Two detonations of the same sample, back to back, on the same code:

| | `SBX-2026-000087` | `SBX-2026-000088` |
|---|---|---|
| path | `POST /sandbox/detonate` | analysis pipeline |
| host free RAM at boot | ~2 600 MB | **~620 MB** |
| outcome | **COMPLETED** — 123 events, 16 procs, 32 net | **FAILED** |
| duration | 668 s | 14 min of retries, then dead |

`088`'s own `vbox.log` — copied into the run directory by the `_capture_hypervisor_log`
hook added in §5.9, which is the only reason this was diagnosable — carries the
cause: `GIM: HyperV: Guest indicates a fatal condition! P0=0xa`, i.e. a guest
bugcheck (`IRQL_NOT_LESS_OR_EQUAL`), followed by an ACPI reset and two
`vmmDevHeartbeatFlatlinedTimer: Guest seems to be unresponsive` warnings. The
guest thrashed, sshd died mid-agent-phase, and every subsequent SSH call aborted.

**Nothing was wrong with the guard.** `_preflight_host_memory` computes
`required = max(sandbox_host_memory_min_free_mb, guest_mb × ratio)` = `max(512,
2048 × 0.5)` = **1024 MB**, and refuses below it. `088` booted with 620 MB free
because `.env` set `SANDBOX_HOST_MEMORY_ALLOW_COMMIT_OVERRIDE=true`, and the
override's test is `commit >= guest + floor` = `3072 MB` — which the host's
4 877 MB of commit headroom cleared comfortably. The guest was then backed by the
page file, which is the one thing the floor exists to prevent.

The `.env` comment justifying the override was **stale**: it argued about a *1 GB*
guest against a *512 MB* floor, but `SANDBOX_VM_MEMORY_MB` is 2048, so the floor
is 1024 MB and the trade is a different one. Setting it back to `false` is the
whole fix. The refusal now reads, in one line and instantly:

> `insufficient host RAM: only 623 MB of host RAM is free (of 7710 MB) but
> smahg-win-SBX-… needs 2048 MB (SANDBOX_VM_MEMORY_MB).`

That is strictly better than the same run failing fourteen minutes later with
`kex_exchange_identification: … Software caused connection abort`, which names
the symptom and not the cause. `/sandbox/status` agrees, because
`host_memory_status()` evaluates the same predicate: `commit_override: false`,
`sufficient: false`.

**Do not "fix" this by lowering `SANDBOX_VM_MEMORY_MB`.** The `.env` comment
directly above it records that running the clone *below* its `smahg-clean`
snapshot size (2048 MB) is what broke two earlier attempts: the resize makes the
guest page so hard that a file push misses its timeout and the run dies naming
the push. Matching the snapshot avoids the resize entirely.

### What this does *not* fix — an open tension worth stating

On this 7.7 GB host the pipeline's own footprint and the sandbox floor pull
against each other:

* the sandbox floor wants **1024 MB free** to boot a 2048 MB guest;
* an analysis in flight holds its own working set — a 146 MB `capture.pcap`
  parsed into evidence is the large one, and the server was measured at
  **1 468 MB RSS** during/just after a run.

Measured properly, the **warmed YARA cache is not the big one**: a freshly
started server with all 1266 rules compiled reports **289 MB RSS**. An earlier
draft of this section blamed the ruleset for the whole 1 468 MB, which was the
same mistake this document keeps recording — reading a number without checking
what it measured. `_release_host_memory_for_guest` is therefore a *modest*,
correct measure (it frees what it can, when the host is genuinely short) and not
the explanation for the host being tight. The real explanation is the analysis's
own working set plus the IDE.

So whether an analysis can detonate here is decided by which side of 1024 MB the
host happens to be on. That is a *capacity* fact about the machine, not a defect
— but it means "run the analysis" is not deterministic here, and a future fix
should target the analysis working set (stream the PCAP evidence, release it
before the sandbox stage) rather than tune the floor.

### A smaller one: `file_event_count: 0` is scoped

The in-guest agent computes file events as a **before/after diff of `$baseDirs`
(depth 3) plus the startup/persistence folders** — not a system-wide file-write
audit. So `file_event_count: 0` means "nothing new appeared in the watched scope",
which is narrower than "the sample wrote no files". Sysmon is collected separately
(3.2 MB of EVTX in this run) and holds the wider truth. The number is honest but
under-labelled; the run detail should name the scope beside it.
