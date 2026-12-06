# SMAHG XDR-DFIR — Exhibition readiness assessment

**Verdict: GO for a static-analysis exhibition. CONDITIONAL for a demo that
promises live detonation.** All five flagship features are built, wired, tested
and screenshot-verified. The only material gap is the sandbox backend, and the
platform reports that gap itself on `/operations`.

Assessed 2026-12-06 against the running platform at `http://127.0.0.1:8000/`.

---

## 1. Scorecard

| Area | Status | Evidence |
| --- | --- | --- |
| Flagship features | **READY** | 5 live routes: `/autopsy`, `/arena`, `/strata`, `/consilium`, `/veritas` |
| Backend API | **READY** | All feature routers registered; auth, RBAC, audit on every write |
| Frontend build | **READY** | `tsc --noEmit` clean; `vite build` clean; 5 feature chunks lazily loaded |
| Automated tests | **READY** | 42 test modules; five new modules green — AEGIS 11, STRATA 21, council 21, falsifier 11, VERITAS 16 |
| Demo data | **READY** | Synthetic PE corpus generator, synthetic APK fixtures, signed council bundle installed |
| Screenshots | **READY** | 33 captured pages including all five flagship features |
| Stage script | **READY** | `docs/AEGIS_EXHIBITION.md` — scripts, Q&A, 14 slides, booth card |
| Honest limitation docs | **READY** | `docs/CONSILIUM_ACCURACY.md`, `STRATA_METHOD.md`, `VERITAS_EVIDENCE.md` |
| Health endpoint | **READY** | `GET /health` → `status: ok`, database ok, 1268 YARA rules |
| Live detonation | **NOT READY** | `/operations` → `degraded`: no sandbox backend available |
| Caching / queue / object store | **OPTIONAL** | Redis, Celery, S3 unavailable; in-process/local fallbacks in use |
| Source-name hygiene | **READY** | Full scan for third-party catalogue name/handle/URL: zero hits |

---

## 2. The five things to show, in order

Each one answers the question the previous one raises. This is the entire
narrative; do not add a sixth feature on stage.

| # | Route | Question | 60-second action |
| --- | --- | --- | --- |
| 1 | `/strata` | What do I do with this artefact? | Pick **Android app**, show the six layers; then drop a file and show evidence-weighted routing with runner-up candidates |
| 2 | `/autopsy` | What is it? | Drop an APK; show magic-first identification, six-classifier consensus and the deterministic floor chip |
| 3 | `/consilium` | Why believe the number? | Show the amber **no measurable lift** card, ECE 0.0315 → 0.0206, then score a PE at α = 0.01 and show conformal abstention |
| 4 | `/arena` | Will the answer survive change? | Keep seed 1337, press **Run**; show grade ring, per-classifier survival, then Verify the signed certificate |
| 5 | `/veritas` | Can I trust the words? | Load the untrustworthy example, rebuild: two sentences struck, then Verify ledger → INTACT |

**The one-line arc:**

> "Method, identification, calibration, adversarial survival and evidence-bound
> language — and every headline number is either measured in front of you or
> signed."

---

## 3. Pre-flight (10 minutes before, not on stage)

```bash
# 1. Start the platform
START_PLATFORM.bat

# 2. Health — expect status ok
curl -s http://127.0.0.1:8000/health

# 3. Operations — expect "degraded" for sandbox ONLY; do not hide it
curl -s -H "Authorization: Bearer $TOKEN" \
     http://127.0.0.1:8000/api/v1/operations/readiness

# 4. Every flagship API surface responds
for p in autopsy/formats arena/mutators strata/targets council/status veritas/schema; do
  curl -s -o /dev/null -w "$p %{http_code}\n" \
    -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:8000/api/v1/$p"
done

# 5. Council bundle is signed and loadable
curl -s -H "Authorization: Bearer $TOKEN" \
     http://127.0.0.1:8000/api/v1/council/status | \
     python -c "import sys,json;d=json.load(sys.stdin);print(d['available'],d['signature_valid'])"
```

If step 5 prints `False`, do **not** present CONSILIUM numbers. Reinstall with
`scripts/train_council.py --samples 1200 --folds 4 --install`.

---

## 4. Failure modes to rehearse

| If this happens | Say / do this |
| --- | --- |
| Arena run exceeds the time budget | The report shows `expired: true` and labels itself partial. Say: "a bounded measurement that says it is partial beats an unbounded one that silently finishes late." |
| A classifier shows `unobserved` (APK + PE model) | "The PE model abstains on an APK. We do not score an abstention as a win." |
| CONSILIUM abstains at α = 0.01 | That is the feature. Move the slider to 0.05 and show the commit rate rising from 26 % to 58 %. |
| The lift card says "no measurable lift" | Do not explain it away. It is the strongest credibility moment in the whole demo. |
| YARA has no rules loaded | Every consensus reports the signature classifier as abstaining; show the honest `unobserved` state. |
| Sandbox unavailable on `/operations` | "This host has no detonation backend. Everything I am showing you is static and works air-gapped — which is the point." |
| External intel provider closed | The UI already marks it closed. Do not claim live feed coverage. |
| A judge asks for real-world accuracy | "We do not claim it. The corpus is synthetic and labelled by construction. What we claim is calibration and coverage on that corpus." |

---

## 5. What we will not claim on stage

Print this and keep it next to the keyboard:

1. Not that AEGIS mutants are executed — they are static transformations.
2. Not that a surviving verdict is *correct* — only that it is stable under the
   tested mutations.
3. Not that CONSILIUM beats a single model — the bootstrap interval includes
   zero and the UI says so.
4. Not that the council's 0.9027 AUC is real-world detection accuracy.
5. Not that STRATA automates all of reverse engineering — 51 % of its phases are
   platform-executable; the rest need a human.
6. Not that VERITAS detects every lie — a false sentence sharing two distinctive
   words binds as `partial`, and the rule is published.
7. Not that Ed25519 proves correctness — it proves integrity and provenance.

Every one of those refusals is implemented as a test or a UI string. That is
what makes the claims we *do* make defensible.

---

## 6. Remaining gaps and their impact

| Gap | Impact on exhibition | Mitigation |
| --- | --- | --- |
| No sandbox backend (docker unreachable, qemu missing, VBox image not provisioned) | Cannot demo live detonation | Do not schedule a behavioural-detonation slot. Static features are the show. `/operations` discloses it. |
| Redis / Celery / S3 unavailable | Queue and cache fallbacks in use | Invisible at demo scale. Do not claim HA or multi-node operation. |
| Disk 9.9 % free (47 GB) | No impact for a short demo | Clear scratch data before the event if it drops further. |
| Several external news RSS feeds return 404/403 | News desk looks stale | Do not make external feeds part of the main arc. |
| Council trained on synthetic PE corpus | Cannot quote production accuracy | Say so; show the provenance block on `/consilium`. |
| Private Ed25519 key is a file, not an HSM | Not an exhibition concern | State it if asked about key custody. |

---

## 7. Go / no-go checklist

Tick all before the doors open:

- [ ] `GET /health` → `status: ok`
- [ ] Login works with the event credentials; RBAC role is the intended one
- [ ] `/strata` picks an Android class and routes a dropped file
- [ ] `/autopsy` returns a consensus with a visible floor chip
- [ ] `/consilium` status `available: true`, `signature_valid: true`
- [ ] `/consilium` scores a PE at α = 0.01 and 0.05 without error
- [ ] `/arena` completes a stress run within budget and the certificate verifies
- [ ] `/veritas` strikes both invented sentences and Verify ledger → INTACT
- [ ] `/operations` is reviewed and the sandbox gap is acknowledged, not hidden
- [ ] The 14-slide deck and booth card are on the presentation machine
- [ ] Speaker has rehearsed the seven "will not claim" lines

**All checked → GO.**

---

## 8. Bottom line

The platform is exhibition-ready for a **static-analysis, evidence-integrity**
story. It is not a sandbox product on this host, and it does not pretend to be.
The five features form one continuous argument that a judge can attack and the
platform can answer with a measurement, a citation or a signature. That is a
stronger position than a longer feature list with weaker proofs.
