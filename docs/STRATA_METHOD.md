# STRATA — the reverse-engineering method engine

> Polymorph answers *what is this file*. AEGIS answers *how stable is that
> answer*. STRATA answers the question in between, the one a new analyst asks
> first: **what do I do next?**

---

## 1. Why a method engine, and not another scanner

Every reverse-engineering platform eventually hits the same wall. The scanner
returns a format, a few findings and a verdict — and then stops. The analyst is
left holding an artefact with no ordered procedure, no proof obligation, and no
way to know whether they finished.

Tool lists do not fix that either. A link catalogue tells you `jadx` exists. It
does not tell you that for *this* APK, after `jadx`, the layer you must inspect
before running anything is the native `.so` under `lib/arm64-v8a/`, because the
DEX is a thin loader. That judgement is the product.

STRATA encodes the judgement: **16 artefact classes × 6 phases**, with concrete
toolchains, runnable commands, a *look-for* list, a decision checkpoint, an
evidence specification, and an honest declaration of whether the platform can
execute the phase or a human must.

---

## 2. The six phases

The order is deliberate and does not change between classes — only the
instruments do.

| # | Phase | Question | Failure mode if skipped |
| --- | --- | --- | --- |
| 1 | **frame** | What am I actually looking at? What is the honest boundary of what I can conclude? | You analyse the wrapper and never reach the payload |
| 2 | **fingerprint** | Which build, toolchain, compiler, framework produced it? | Every later conclusion is attributed to the wrong layer |
| 3 | **map** | Where is code, data, control flow, and what talks to what? | You read a decoy function and call it the entry point |
| 4 | **decompile** | How do I get back to something a human can read? | You reason about bytes when a symbol table exists |
| 5 | **observe** | What does it actually do when it runs — safely? | You static-analyse a stager and never see the payload |
| 6 | **prove** | What evidence survives a reviewer who doubts me? | The work is real but inadmissible |

**frame** is the phase most platforms omit and the one that saves the most time.
Half of real incidents are a loader inside a loader; naming which layer you hold
before you start is what stops a week of wasted effort.

**prove** is the only phase with no tool and no module, and the doctrine audit
enforces that it carries an evidence specification instead — because proof is a
human judgement, and pretending otherwise is how a platform starts lying.

---

## 3. The sixteen classes

| Family | Classes |
| --- | --- |
| Mobile | `android_apk`, `ios_ipa` |
| Windows | `native_pe`, `dotnet`, `driver` |
| Unix | `linux_elf`, `container_image` |
| Apple | `macho` |
| Embedded | `firmware`, `protocol` |
| Web | `electron`, `script`, `web_app` |
| Data | `document`, `ml_model` |
| Game | `game_engine` |

Each class carries `why` (why it matters), `pitfalls` (the specific traps that
cost analysts days) and `deliverable` (what "done" looks like). Selected
pitfalls, to show the granularity:

- **`android_apk`** — reading the manifest before merging split APKs means you
  miss components entirely, and trusting `jadx` output on obfuscated code
  without checking the smali is how a decoy function becomes "the entry point".
- **`firmware`** — flashing a modified image to a device you cannot recover, and
  declaring a blob encrypted when it is only compressed, are the two ways this
  class ruins a week.
- **`ml_model`** — unpickling an untrusted model is running attacker code, and
  confusing a graph's stated purpose with its actual behaviour is how a backdoored
  model passes review.
- **`driver`** — loading an unknown driver on a production machine, and assuming
  an IOCTL is exploitable without checking the probe routine and the caller's
  privilege, are the two classic mistakes.

---

## 4. Routing — evidence-weighted, and honest about ties

`POST /api/v1/strata/plan` does not ask the user to classify the file. It routes
with weighted evidence:

| Signal | Weight | Example |
| --- | --- | --- |
| byte markers | 5.0 | `dex\n035` at offset 0, Electron `resources/app.asar` |
| detected format (Polymorph) | 4.0 | `apk`, `pe`, `elf` |
| extension | 2.0 | `.apk`, `.dylib`, `.img` |
| filename hints | 1.5 | `boot.img`, `driver.sys`, `mod.jar` |

Markers outrank format detection on purpose: an Electron app *is* a PE to any
magic-first scanner, and the marker is what separates them. When the top two
classes tie, the response sets `ambiguous: true` and offers both — it does not
pick one and sound confident. Verified live: a ZIP-signed `boot.img` routes to
`firmware` at confidence 1.0 (`detected format is archive`, `extension .img`),
with `electron`, `container_image` and `game_engine` offered as the tie-breakers
below it, each carrying the reason it scored.

The planner then runs a bounded Polymorph analysis (`budget_seconds=8`,
YARA and ML off so routing stays fast) and **pre-fills the fingerprint phase**
with what was actually observed: detected format, verdict band, score, finding
count and the top findings. Routing without observation would be a suggestion;
routing *with* observation is a starting point a human can check.

---

## 5. Coverage — the number that keeps us honest

`GET /api/v1/strata/coverage` reports, per phase and globally, how many layers
the platform can execute itself versus how many need an external tool driven by
a person.

```
per class (android_apk):  5 executable, 0 external, 1 manual  → 0.833
global:                  96 phases, 49 executable, 5 external → 0.51
```

`android_apk` is the strongest class: `frame`, `fingerprint`, `map`, `observe`
and `prove` are all platform-backed, and only `decompile` is `manual` — because
reading decompiled code is the analyst's judgement, not a button.

Roughly half. Publishing that number is the point: a method engine that claims
100 % automation is a method engine that has quietly replaced "verify this
manually" with a green tick.

---

## 6. The doctrine audit

`GET /api/v1/strata/audit` and `backend/tests/test_strata.py` enforce
invariants that stop the knowledge base from decaying:

- every class has all six phases, in order;
- every phase has at least one of: a tool, an executable module, or an
  explicitly external command — *except* `prove`, which must carry an evidence
  specification instead;
- no class is missing a `deliverable` or `pitfalls`;
- no text in the doctrine references any third-party catalogue, repo, handle or
  URL from which the method was studied.

The audit currently returns `defects: []`. If it ever returns a defect, the test
suite fails — the knowledge base is treated as code, not as prose.

---

## 7. Using it on stage

The `/strata` page has three states and each one is a talking point:

1. **The picker** — 16 classes grouped by family, searchable. Point at the count
   and the coverage table: *"this is a method library, not a link list — and it
   tells you which half of it we automate."*
2. **The playbook** — the stratigraphic column, six layers, each with its
   commands, look-for list, checkpoint and evidence spec. Pick `native_pe` or
   `android_apk`. The column is the product.
3. **The plan** — drop any file. Watch it route, watch the confidence and the
   reasons, watch the fingerprint layer fill itself with a real verdict and real
   findings.

The strongest line available on stage:

> *"Any tool can tell you this is an APK. This tells you that the forty-kilobyte
> DEX with no imports is a loader, that the payload is in `assets/`, that you
> should not run it until the native library is mapped, and exactly what
> evidence you need to write down so nobody can argue with you later."*

---

## 8. API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/strata/targets` | catalogue: classes, families, aliases, signatures |
| GET | `/api/v1/strata/coverage` | per-class and global platform coverage |
| GET | `/api/v1/strata/audit` | doctrine self-check |
| GET | `/api/v1/strata/playbook/{target_id}` | full playbook for one class |
| POST | `/api/v1/strata/plan` | upload → route → pre-filled playbook |
| POST | `/api/v1/strata/plan/sample/{sample_ref}` | plan for a stored sample |

All write routes are audit-logged and role-gated; the planner runs in a
threadpool so a slow analysis never blocks the event loop.

---

## 9. Files

| Path | Role |
| --- | --- |
| `backend/app/services/strata/doctrine.py` | the knowledge base: phases, families, 16 classes |
| `backend/app/services/strata/planner.py` | routing, playbook assembly, coverage, audit |
| `backend/app/routers/strata.py` | API surface |
| `frontend/src/pages/Strata.tsx` | picker, stratigraphic column, plan view |
| `backend/tests/test_strata.py` | routing determinism, doctrine invariants, API contract |
