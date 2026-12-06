# SMAHG Exhibition Playbook — AEGIS, STRATA & CONSILIUM

**Three features that make SMAHG XDR-DFIR impossible to dismiss as "another
malware scanner".**

Everything below is real. Every number on screen comes from a persisted run;
nothing is staged, pre-baked or animated for the audience. The playbook exists
so the demo lands in three minutes, survives a hostile question, and still holds
up when a judge asks you to run it again with a different sample.

---

## AEGIS · 0. The fifteen-second version

> "Every security product gives you a verdict on one file. We give you the
> verdict **and its survival rate under attack**. AEGIS takes your sample,
> generates twenty-two kinds of real malware mutation — repackaging, header
> stomping, DEX checksum wipes, string obfuscation — re-runs the entire analysis
> pipeline on every mutant, and shows you exactly which of our six classifiers
> held, which collapsed, and which mutation defeated us. Then it signs the
> result so you can verify we didn't edit it afterwards."

That is the whole pitch. The rest of this document is choreography.

---

## AEGIS · 1. The gap you are filling

| What every other platform shows | What AEGIS adds |
| --- | --- |
| One verdict on one artefact | The verdict **plus** its stability across a mutation cloud |
| "Our model is 97% accurate" — an unverifiable claim on an unseen dataset | "On this sample, 8 of 8 format-legal mutations kept the verdict" — a reproducible measurement |
| A confidence number | Per-classifier survival, with the fragile one named |
| Packer evasion discussed in a whitepaper | Packer evasion executed live, with the winning recipe printed |
| A PDF report anyone can edit | An Ed25519-signed certificate bound to the sample hash and the seed |
| Sandbox-only behavioural truth | Static truth that still holds when the sandbox is unavailable |

The last row matters commercially: a self-hosted DFIR platform often runs where
detonation is impossible (air-gapped, regulated, no nested virtualisation).
AEGIS measures detection quality **without needing to execute anything**.

---

## AEGIS · 2. The claim, in one sentence

> **A verdict is only worth what it survives.**

Say it once, slowly, before you touch the keyboard. Then prove it.

---

## AEGIS · 3. Stage script — three minutes

Timing assumes a 3:00 slot with the app already open on `/arena`.

### 0:00 – 0:25 · Frame the problem (no screen yet)

> "A malware analyst's job is not to identify a file. It is to be right about a
> family that ships a new build every four hours. So here is the question I want
> you to hold onto: when a file changes, does your verdict change with it?
>
> Most platforms cannot answer that, because they only ever see one file. Ours
> can, because we attack it."

### 0:25 – 0:45 · Show the empty arena

Point at the header, then the catalogue chip.

> "Twenty-two mutation operators, grouped into five families: metadata and
> header edits, container repackaging, byte-level polymorphism, code
> obfuscation, and delivery wrappers. Every one of them is something a real
> builder does — not a fuzzer's random byte flip."

### 0:45 – 1:00 · Baseline

Drop the sample on the page and press **Run adversarial stress test**.

> "First, one clean pass. This is the ordinary Polymorph analysis: magic-first
> identification, the deep format analyser, indicators, YARA, and six
> independent classifiers. Baseline: **MALICIOUS, 95 out of 100** — and note the
> `floor 0.95` chip. That number is not a model average; it is deterministic
> critical evidence. Remember that, it becomes the punchline."

### 1:00 – 1:35 · The attack

While the ticker runs:

> "Now the arena attacks its own answer. It is not guessing: every mutant is
> generated from a seed, so this exact table can be reproduced by anyone in the
> room. And every mutant is a real, format-legal edit — an APK that has been
> recompressed and re-padded still installs. That is what makes this an evasion
> test and not a corruption test."

### 1:35 – 2:05 · Read the result

Point at the grade ring, then the four tiles.

> "Grade **A+**, robustness **100**. Eight valid mutants, eight preserved, zero
> hard evasions, zero parser denials. The `format-legal` tile is the one I care
> about: on mutations the format permits, survival is total."

Then the matrix.

> "Per classifier: structural, capability, indicator, statistical, signature —
> all resilient. The model row says `unobserved`, because the PE model abstains
> on an APK, and we do not score an abstention as a win. That row is the
> difference between a measurement and a marketing slide."

### 2:05 – 2:30 · The interesting part

Point at the adversarial consensus panel.

> "Then we re-adjudicate the whole thing. Each classifier's median under
> mutation becomes its weight — a classifier that collapsed loses influence, one
> that held keeps it. That is a seventh classifier, and it calibrates itself
> against evidence instead of a hand-tuned weight table. Result: still
> MALICIOUS, and the deterministic floor held. **The reason mutation cannot
> suppress this verdict is that the verdict was never a model average to begin
> with.**"

### 2:30 – 2:50 · Proof, not promise

Scroll to the certificate, press **Verify signature**.

> "Green. Ed25519, bound to the sample hash, the seed and every number you just
> saw. If I change one field and re-verify, it fails — try it. This is what
> makes the demo auditable after the demo."

### 2:50 – 3:00 · Close

> "Any scanner can tell you what a file is. We tell you how much of that answer
> survives an adversary — and we sign it. That is the difference between a
> detection and a defensible detection."

Stop talking. Let the screen sit on the grade ring.

---

## AEGIS · 4. Live demo runbook

### Pre-flight (do this 10 minutes before, not on stage)

```bash
# 1. Platform up, frontend built
START_PLATFORM.bat

# 2. Confirm the arena routes are live
curl -s http://127.0.0.1:8000/health
# → {"status":"ok",...}

# 3. Confirm YARA is loaded (the signature row is only interesting with rules)
#    /health or the Operations page shows the rule count.

# 4. Pre-warm the page: open /arena, log in, run ONE stress test, then reset.
#    The first request pays YARA cache warm-up (~15 s on 1,200+ rules).
#    Never let the audience watch that.
```

Stage settings:

| Setting | Value | Why |
| --- | --- | --- |
| Seed | `1337` | Reproducible; say it out loud so the audience can re-run |
| Trials | `12`–`18` | 18 for depth, 12 if the slot is tight |
| Generations | `2 · stacked` | Shows composition, not just single edits |
| Browser zoom | 110–125% | The grade ring and matrix must read from the back row |
| Sample | a real Android banker or RAT APK, 1–10 MB | Produces capability findings, a floor, and interesting signature rows |

### The click path

1. `/arena` — pause 3 seconds on the header. Let them read "Prove the verdict
   survives an attack".
2. Drag the sample onto the drop zone (drag, don't browse — it looks decisive).
3. Say the seed out loud. Press **Run adversarial stress test**.
4. While it runs, narrate the mutation families; do **not** narrate the spinner.
5. Results: grade ring → tiles → matrix → adversarial consensus → certificate.
6. Press **Verify signature** last. It is the closing beat.

### What you should see, and what it means

| Observation | Say this |
| --- | --- |
| Robustness 95–100, grade A/A+ | "The verdict is a property of the behaviour, not of the bytes." |
| Robustness 60–85, grade B/C | "Repackaging dents it. Here is the exact mutation that did — that is a rule gap we can close." |
| A red trial card | "That is a reproducible adversarial test case. Export the seed, hand it to the detection team." |
| `Parser denials: 2` | "Two mutants stopped being valid files. We count those as damage, not as evasion — otherwise the score would be a lie." |
| `Signature / YARA` row low | "Plaintext signatures are the cheapest thing to break. This is why the capability voter exists." |
| `unobserved` row | "That classifier abstained. An abstention is not a pass." |

### Failure fallbacks

| If this happens | Do this |
| --- | --- |
| Run takes > 60 s | Keep talking about the mutation families; the ticker shows progress. Never apologise for compute. |
| Sample is BENIGN and everything stays BENIGN | "This is the other half of the value: a benign file that stays benign under mutation is a *stable* false-positive-free verdict. Same machinery, opposite conclusion." |
| Zero trials executed | The format has no mutator yet — say so, then demo with the APK. The report states the reason; read it out. |
| Network is down | Nothing here needs the internet. That is the point — say it. |
| YARA unavailable | The signature row reads `unobserved` and the report says why. Turn it into the honesty talking point. |

---

## AEGIS · 5. Judge Q&A

**Q: Isn't 100% robustness suspicious?**
A: It is the expected result when the verdict is driven by a deterministic
capability floor rather than a model. Two things keep it honest: the tile
labelled *format-legal* is reported separately from the overall score, and
`parser denials` are excluded from the denominator rather than scored as wins.
On samples without critical capabilities you will see B and C grades — that is
where the interesting failures live.

**Q: How is this different from a fuzzer?**
A: A fuzzer looks for crashes. Every mutator here is a documented malware
technique with a declared risk class: `safe` means the format still parses,
`structural` means the loader may reject it, `semantic` means behaviour may
actually change. We score evasion only on mutants that remained valid files, and
we label semantic mutations as hypotheses. That is a measurement design, not
random mutation.

**Q: You only measure static detection. Isn't behavioural detection the real
thing?**
A: Yes, and we say so in the report's caveats. But a sandbox cannot run inside
this request, cannot run on an air-gapped deployment, and cannot run per mutant
at this price. Static stability is the half we can measure honestly, and it is
the half that decides whether an analyst is paged. The two are complementary,
not competing.

**Q: Is the accuracy real, or is it trained on your own test set?**
A: We do not claim a dataset accuracy number anywhere in this feature. We claim
a *per-sample, reproducible* stability measurement: same sample + same seed →
byte-identical mutants → identical table. Anyone can re-run it and check. That
is a stronger claim than a percentage on an unseen corpus, because it is
falsifiable in the room.

**Q: Could an attacker use this to evade you?**
A: They already do — that is the premise. The arena does not reveal a new
evasion; it reveals which known evasions work against *this* configuration, so
the detection team can close them. The mutations are standard, published
techniques; the value is the measurement, not the trick.

**Q: What stops the report from being edited?**
A: An Ed25519 signature over a canonical payload containing the sample SHA-256,
the seed, the engine version and every headline number. The public key is bound
to the installation. Press *Verify* — it is one click, and a tampered payload
fails.

**Q: Does this scale to enterprise volume?**
A: A run is bounded: max 24 trials, a hard time budget, and the plan shrinks
automatically above 24 MB so a request never hangs. It runs in the threadpool,
is audited like every other action, and reports are persisted by deterministic
run id. In production you would queue it — the engine is a pure function, which
is exactly what a worker needs.

**Q: Which classifier is the weak link?**
A: The matrix answers that per sample. Across samples, plaintext signatures
collapse first, which is why capability and structural evidence carry the floor.

**Q: What is genuinely new here — not in the literature, in the product?**
A: The combination: mutation operators with declared risk classes, evasion
scored only on valid mutants, per-classifier survival, a self-calibrating
adversarial consensus that still respects deterministic floors, and a signed
certificate. Each piece exists somewhere; the adjudication discipline does not.

**Q: Can I try it with my own file?**
A: Yes — drop it here. It is analysed in memory, never executed, and never
written to disk.

---

## AEGIS · 6. Under the demo

```
sample bytes
    │
    ├─ baseline: Polymorph pipeline ─────────────► verdict, score, 6 voter probabilities
    │
    ├─ plan(fmt, seed)                           deterministic, family-balanced
    │     gen 1: single mutators (round-robin across families)
    │     gen 2: curated stacked pairs (cross-family)
    │
    ├─ for each step: mutate → analyse → compare
    │     preserved?   same verdict band
    │     evaded?      lower band   (hard evasion)
    │     escalated?   higher band  (false-positive amplification)
    │     broken?      format changed / fatal parser error → parser denial, excluded
    │
    ├─ metrics
    │     robustness          preserved / valid
    │     safe_robustness     preserved / valid where risk == "safe"
    │     detector survival   |Δp| ≤ 0.20 per classifier
    │     adversarial consensus  median-under-mutation, weighted by survival, floored
    │
    └─ certificate: Ed25519 over the canonical payload
```

**Determinism.** A 64-bit xorshift generator seeded from `seed + mutator id`.
No `random`, no clock, no OS entropy. `python`'s `random.shuffle` has changed
implementation between releases; a demo you cannot reproduce is a story, not
evidence.

**Honesty invariants** (each one is a test in `backend/tests/test_arena.py`):

1. A mutant that stops parsing is *never* counted as a successful evasion.
2. A mutation that changes nothing is reported as a no-op, not as a trial.
3. An abstaining classifier is `unobserved`, never scored as resilient.
4. The adversarial consensus cannot fall below the deterministic floor.
5. The certificate verifies only against this installation's key.
6. No raw bytes, private parser state or unbounded arrays leave the engine.

---

## AEGIS · 7. Accuracy, measured rather than claimed

The platform does not print "97% accurate". It prints things you can check:

| Metric | Definition | Why it is defensible |
| --- | --- | --- |
| `robustness` | preserved ÷ valid mutants | Denominator excludes corrupted mutants |
| `safe_robustness` | preserved ÷ valid `safe` mutants | Isolates format-legal evasion from damage |
| `detector survival` | share of mutants within ±0.20 of baseline | Per-classifier, not a single blended number |
| `parser denial rate` | mutants that stopped parsing | Reported as a defect, never as a win |
| `signature hits lost` | baseline rule hits minus mutant hits | Directly actionable for the rule team |
| `adversarial consensus Δ` | stability-weighted re-adjudication | Self-calibrating, floor-respecting |

If a judge wants a dataset accuracy figure, the honest answer is: *that is a
different measurement, and we would rather show you one we can reproduce in
front of you than one you have to take on trust.*

---

## AEGIS · 8. What we will not claim

Say these out loud before a judge finds them. It buys enormous credibility.

- Mutants are not executed. This is static stability, not behavioural truth.
- A surviving verdict is *more likely* correct, not proven correct.
- Semantic mutations can genuinely change behaviour; a shift there is a
  hypothesis, not proof of evasion.
- The certificate attests provenance and integrity, never correctness.
- Robustness is per-sample and per-seed. It is not a benchmark score.

---

## AEGIS · 9. Slide outline (8 slides, if you need one)

1. **A verdict is only worth what it survives.** (black slide, one line)
2. The gap: everyone shows one verdict on one file. Table from §1.
3. AEGIS in one diagram: baseline → mutate → re-analyse → adjudicate → sign.
4. The mutation catalogue: 22 operators, 5 families, 3 risk classes.
5. The honesty rules: parser denial ≠ evasion; abstention ≠ pass; floor ≠ average.
6. Live: grade ring + survival matrix (screenshot from your own run).
7. The certificate: one click, verifiable, bound to hash + seed.
8. "Any scanner tells you what a file is. We tell you what the answer survives."

---

## AEGIS · 10. Handout / booth card

> **AEGIS — Adversarial Evasion Arena**
> Upload a sample. We attack our own verdict with 22 real mutation techniques,
> re-run the full pipeline on every mutant, and publish which classifiers held.
> Every run is deterministic from a seed, bounded in time, and signed with
> Ed25519. No sandbox required — this works air-gapped.
>
> *Try it: drop an APK, keep seed 1337, press Run.*

---

## AEGIS · 11. Where it lives in the product

| Surface | Path |
| --- | --- |
| UI | `/arena` — "Evasion Arena" in the Investigate group |
| API | `POST /api/v1/arena/stress`, `POST /api/v1/arena/sample/{ref}` |
| Catalogue | `GET /api/v1/arena/mutators` |
| History | `GET /api/v1/arena/recent`, `GET /api/v1/arena/report/{run_id}` |
| Ledger | `GET /api/v1/arena/ledger` (counts over persisted runs only) |
| Verify | `POST /api/v1/arena/verify` |
| Engine | `backend/app/services/autopsy/evasion.py`, `arena.py` |
| Tests | `backend/tests/test_arena.py` |

---
---

# STRATA — the reverse-engineering method engine

## STRATA · The fifteen-second version

> "Ask any tool what an APK is and it will say 'ZIP with a DEX'. Ask it what to
> do next and it goes quiet. STRATA is our answer: sixteen artefact classes,
> six ordered phases, and for each one the exact commands, the things to look
> for, the checkpoint you must pass, and the evidence you must write down. It
> even tells you which half of that method we automate and which half still
> needs a human — because pretending otherwise is how tools start lying."

## STRATA · Stage script — two minutes

Timing assumes the app is open on `/strata`.

### 0:00 – 0:25 · Set up the problem

> "A scanner output is not a workflow. An analyst who is new to a firmware
> image, an iOS bundle or a .NET assembly has no idea which of twenty tools to
> reach for first — or, more importantly, when they are allowed to stop and
> write the report."

### 0:25 – 0:55 · The stratigraphic column

Open **Android app** in the picker; the six-layer column appears.

> "Frame, fingerprint, map, decompile, observe, prove. The order never changes
> across all sixteen classes; only the instruments do. Frame is the one nobody
> includes — it is where you decide whether you are looking at a wrapper or a
> payload. Prove is the one nobody can automate: it is the evidence a reviewer
> needs, and we say so instead of putting a fake green tick on it."

Point at the amber decision checkpoint.

> "Every layer ends with a checkpoint — a pass/fail question. If it fails, the
> doctrine tells you what you are missing before you waste a day on the wrong
> layer."

### 0:55 – 1:30 · Live routing

Press **Plan from a file**, drop any sample.

> "I don't tell it what I have. It detects format, checks byte markers,
> extension and filename, and routes. Here it chose *Windows executable* with
> 100% confidence and shows me its reasons — and notice the other candidates
> are still on screen with their scores, so I can see what it rejected and why.
> When two classes tie, it says so."

Point at the observation lines under Fingerprint.

> "It then runs a bounded analysis and pre-fills the fingerprint layer with the
> real verdict, real size and real findings. That is a starting point I can
> check, not a generic checklist."

### 1:30 – 2:00 · The credibility line

Point at the platform-coverage bar.

> "Fifty-one percent. Just over half of these ninety-six phases can be executed
> by this platform; the rest need an external tool driven by a person. We print
> that number on the page. A tool that claims a hundred percent here is a tool
> that replaced 'verify manually' with a green tick."

## STRATA · Judge Q&A

| Question | Answer |
| --- | --- |
| "Is this just a link list?" | No. Links tell you a tool exists. We encode the *order*, the checkpoint, the look-for list and the deliverable — and mark which phases are human. |
| "Why sixteen classes?" | Those are the classes an analyst actually meets. The doctrine is a data structure with a test-enforced audit, so adding a class means adding all six phases with tools and evidence. |
| "Can the platform do all of it?" | No. 51% of the 96 phases are executable here. The rest name the external tool and what evidence to bring back. That limitation is a feature. |
| "How do I know the doctrine is complete?" | `GET /strata/audit` and a pytest check. Missing phase, no tool/module, or missing evidence spec → the suite fails. It currently returns zero defects. |
| "Does routing ever guess?" | It can be uncertain. Ties are reported as `ambiguous`, low confidence is shown, and the runner-up classes stay visible with their reasons. |

## STRATA · Where it lives

| Surface | Path |
| --- | --- |
| UI | `/strata` — "STRATA Method" in the Investigate group |
| API | `GET /strata/targets`, `/strata/coverage`, `/strata/audit`, `/strata/playbook/{id}` |
| Plan | `POST /strata/plan`, `/strata/plan/sample/{ref}` |
| Doctrine | `backend/app/services/strata/doctrine.py` |
| Planner | `backend/app/services/strata/planner.py` |
| Tests | `backend/tests/test_strata.py` |
| Long form | `docs/STRATA_METHOD.md` |

---
---

# CONSILIUM — the calibrated model council

## CONSILIUM · The fifteen-second version

> "A single model gives you a confident number and no way to challenge it. We
> put five learners from three algorithm families in a room, measure how much
> they actually disagree, calibrate the combined probability so it means what
> it says, and return a prediction *set* with a mathematical coverage guarantee
> — plus a receipt naming exactly which observations would have to be absent
> for the verdict to flip. And when the ensemble cannot prove it beats its best
> member, we say so instead of quoting the prettier number."

## CONSILIUM · Stage script — three minutes

Timing assumes the app is open on `/consilium`.

### 0:00 – 0:30 · Frame the problem

> "There are three failure modes in a model verdict: it is uncalibrated, its
> errors are correlated, and it can never decline to answer. Every '97%
> accurate' slide hides all three."

### 0:30 – 1:00 · The council and the heatmap

Point at the roster, then the diversity matrix.

> "Five learners: LightGBM, XGBoost, sklearn's histogram booster, ExtraTrees,
> and a plain logistic regression as the floor. If the trees cannot beat a
> linear model on these features, they are memorising the corpus. Here is the
> pairwise disagreement heatmap. Models that always agree are one opinion
> wearing several names, and the weighting discounts them."

### 1:00 – 1:30 · The line that wins the room

Point at the **Ensemble lift — measured, not assumed** card.

> "The fitted stack scores 0.9038 against the weighted average's 0.9081 — it
> is actually worse, so we do not adopt it. And against the best single member,
> XGBoost at 0.9062, the bootstrap interval for the difference runs from minus
> 0.0092 to plus 0.0023: it includes zero. So we deploy the weighted average and
> print 'no measurable lift'. We are not claiming to be more accurate than our
> best member; we are claiming to be more stable and better calibrated. That
> sentence is why you can trust the rest of the number."

Point at calibration.

> "Expected calibration error drops from 0.0315 to 0.0206 using isotonic
> regression fitted cross-fold — no row is calibrated by a curve that saw it.
> It costs us 0.005 of AUC because flat regions create ties, and that is a trade
> we show on screen rather than hide. The probability now means what it says."

### 1:30 – 2:15 · Conformal — the answer that can abstain

Scrub the alpha selector from 0.10 to 0.01.

> "The output is not a label; it is a set. At ninety percent confidence it
> commits on eighty-two percent of files. At ninety-nine percent it commits on
> only twenty-six percent — and abstains on the rest. Measured coverage is
> 99.2% against a 99% guarantee. There is no distribution assumption here; it
> is a finite-sample guarantee. The price of confidence is now a number the
> operator chooses, instead of a threshold someone hid in a config."

### 2:15 – 2:50 · The falsification receipt

Drop the malicious sample. Scroll to the receipt.

> "Look at the last line of the decision: 'falsifiable — neutralising twelve
> observations drops the score from 0.990 to 0.387'. It names the features, in
> order, with the score after each one is removed. This is the difference
> between 'ninety-nine percent malicious' and 'ninety-nine percent malicious,
> and here are the twelve things that would have to be false for me to change
> my mind.'"

Point at the benign sample result if time allows.

> "On a benign verdict it says 'nothing to falsify' — it does not manufacture a
> counterfactual in the wrong direction."

### 2:50 – 3:00 · Close

> "Five opinions. One measurement. A probability that means what it says. A
> guarantee we can state. And a receipt that tells you what would change our
> mind."

## CONSILIUM · Judge Q&A

| Question | Answer |
| --- | --- |
| "Is XGBoost actually installed?" | Yes. It is one of five learners. If any learner is unavailable, the roster reports it with a reason and the council fits the rest — no silent substitution. |
| "Why include logistic regression?" | It is the floor. If the trees cannot beat it, the extra complexity buys nothing. Keeping it visible makes that comparison auditable. |
| "What accuracy do you claim?" | On the synthetic `synthetic-pe` corpus the ensemble ROC AUC is 0.9027, F1 0.832, ECE 0.021. We explicitly do **not** claim real-world detection accuracy: the corpus is labelled by construction. |
| "How do we know there is no leakage?" | Shortcut audit: the strongest single column reaches 0.7922 AUC, so no feature solves the task alone. The corpus generator adds deliberate cross-over between classes. |
| "What if the conformal set is empty?" | It abstains and says `empty`. We never silently convert an empty set into a label. |
| "Is the falsification receipt a proof?" | It is the model's own counterfactual, ranked by its own contributions. It reports what would change the verdict — not a claim that the model is wrong. |

## CONSILIUM · Where it lives

| Surface | Path |
| --- | --- |
| UI | `/consilium` — "Model Council" in the Investigate group |
| API | `GET /council/status`, `POST /council/score?alpha=...` |
| Training | `scripts/train_council.py` |
| Council | `backend/app/services/ml/council.py` |
| Falsifier | `backend/app/services/ml/falsifier.py` |
| Tests | `backend/tests/test_council.py`, `backend/tests/test_falsifier.py` |
| Long form | `docs/CONSILIUM_ACCURACY.md` |

---

# VERITAS — the report that deletes its own hallucinations

## VERITAS · The fifteen-second version

> "An analyzer produces facts. What people read is a paragraph — and that is
> where accuracy dies. One false sentence in a true report inherits all the
> credibility of the true ones. VERITAS gives every sentence an evidence id and
> a hash. If it cannot find one, it strikes the sentence in front of you. Then
> it signs the whole ledger so nobody — including us — can put the sentence
> back."

## VERITAS · Stage script — ninety seconds

Timing assumes the app is open on `/veritas`.

### 0:00 – 0:20 · Set up the failure mode

> "Ask a language model to summarize an analysis and it will produce a fluent
> paragraph. If one sentence in it is invented, the paragraph is still fluent.
> Confidence scores do not help — the lie borrows their confidence."

### 0:20 – 0:50 · A clean report

Drop a file, leave the narrative empty, press **Build evidence-bound report**.

> "Every sentence here came from a structured field: the SHA-256, the format,
> the six-classifier consensus, each finding and its individual evidence. There
> is no language model in this path. Provable ratio: one hundred percent,
> because every claim names the observation behind it."

### 0:50 – 1:15 · The untrustworthy paragraph

Press **load an untrustworthy example**, rebuild.

> "Now here is a paragraph that sounds exactly like an analyst's conclusion.
> Two of its sentences are invented — APT28, Moscow, a stolen certificate. Watch
> what happens: they turn red, get struck through, and are excluded from the
> provable ratio. The platform does not silently keep them and does not silently
> delete them. It shows you the censorship."

### 1:15 – 1:30 · Prove the deletion

Press **Verify ledger**.

> "INTACT. Payload hash, key id, Ed25519 signature and a Merkle path for every
> sentence — including the ones we struck. If I edited a struck sentence and
> re-exported the report, this check would fail. That is how you know the
> deletion was part of the original decision, not something I did to you after
> the fact."

## VERITAS · Judge Q&A

| Question | Answer |
| --- | --- |
| "Is this keyword matching?" | It is deterministic token overlap with explicit `[ev:id]` overrides. It requires two distinctive shared tokens and reports weak bindings as `partial` rather than proven. We publish the rule; we do not claim semantic understanding. |
| "Could a false sentence still bind?" | Yes, if it repeats two distinctive words from a real observation. That is why two tokens is only `partial`, and why the rule is on screen. |
| "Why keep struck sentences?" | So the omission is auditable. Silently removing a sentence is the exact failure we are fixing. |
| "Does the signature prove truth?" | No. It proves the ledger was not edited after signing. The docs state that distinction on every page. |
| "Can I add my own conclusion?" | Yes, with `[ev:evidence.id]`. It becomes a bound, verifiable claim like everything else. |

## VERITAS · Where it lives

| Surface | Path |
| --- | --- |
| UI | `/veritas` — "Evidence Ledger" in the Investigate group |
| API | `GET /veritas/schema`, `POST /veritas/build`, `/veritas/sample/{ref}`, `/veritas/verify` |
| Engine | `backend/app/services/veritas/ledger.py` |
| Tests | `backend/tests/test_veritas.py` (16 tests) |
| Long form | `docs/VERITAS_EVIDENCE.md` |

---

# The full arc — five features, one argument

If you have twelve minutes, run them in this order. Each answers the question
the previous one raised.

| # | Feature | Question it answers | The line to land |
| --- | --- | --- | --- |
| 1 | **STRATA** | "What do I do with this artefact?" | "Six layers, sixteen classes, and an honest split between what we automate and what you verify." |
| 2 | **Polymorph** | "What is it?" | "Magic-first identification with six classifiers and a deterministic floor that cannot be averaged away." |
| 3 | **CONSILIUM** | "Why should I believe the number?" | "Five learners, measured disagreement, calibrated probability, a coverage guarantee, and a receipt naming what would change the verdict." |
| 4 | **AEGIS** | "Will the answer still hold if the file changes?" | "We mutate our own verdict 22 ways, name the classifier that broke, and sign the result." |
| 5 | **VERITAS** | "Can I trust the words in the report?" | "Every sentence cites a hashed observation. Anything it cannot cite is struck in public, and the ledger is signed." |

Close on the single sentence that connects all five:

> **"We do not ask you to trust a verdict, a score, or a paragraph. We show you
> the method, the disagreement, the calibration, the failure modes and the
> evidence for every sentence — and then we sign it."**

## Final slide outline (14 slides)

1. **We do not ask you to trust a verdict.** (black slide, one line)
2. The gap: one verdict, one file, one uncheckable number.
3. STRATA: sixteen classes × six layers — the stratigraphic column.
4. STRATA live: routing with runner-up candidates and reasons.
5. Polymorph: magic-first identification + six classifiers + a hard floor.
6. CONSILIUM: five learners, diversity heatmap, the floor model.
7. **The lift card in amber** — "no measurable lift → we deploy weighted".
8. Calibration: ECE 0.0315 → 0.0206; conformal coverage 95.5% ≥ 95%.
9. The falsification receipt: 12 observations, 0.990 → 0.387, with names.
10. AEGIS: 22 mutations × full pipeline re-run → per-classifier survival.
11. The Ed25519 certificate — one click, verifiable, bound to hash + seed.
12. VERITAS: two invented sentences struck; provable ratio drops to 71%.
13. VERITAS: Verify ledger → INTACT, every Merkle path green.
14. "Method, disagreement, calibration, failure modes, evidence — and signed."

## Final booth card

> **SMAHG XDR-DFIR — five features you cannot dismiss**
>
> **STRATA** — Six ordered phases across sixteen artefact classes. Commands,
> look-for lists, decision checkpoints, evidence specs — and an honest 51%
> platform-coverage number.
>
> **Polymorph** — Universal magic-first autopsy with six classifiers and a
> deterministic critical floor that cannot be averaged away.
>
> **CONSILIUM** — Five learners, measured diversity, cross-fitted calibration,
> conformal prediction sets, and a falsification receipt. When the ensemble
> cannot prove lift, we refuse to claim it.
>
> **AEGIS** — We attack our own verdict with 22 deterministic mutations,
> re-run the whole pipeline, and publish which classifiers held. Ed25519-signed.
>
> **VERITAS** — Every sentence cites a hashed observation. Anything it cannot
> cite is struck in public. A signed Merkle root proves the ledger was not
> edited afterwards.
>
> *Try it: STRATA → drop a file. CONSILIUM → score a PE at α = 0.01.
> AEGIS → drop an APK, seed 1337, Run. VERITAS → load the untrustworthy example.*
