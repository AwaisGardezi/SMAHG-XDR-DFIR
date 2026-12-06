# VERITAS — an evidence-bound report that deletes its own hallucinations

> The weakest link in a malware platform is not the detector. It is the sentence
> written *after* the detector finished.

---

## 1. The problem nobody demos

Every analyzer produces structured facts: a SHA-256, a format, a verdict, a list
of findings. What the audience reads is a narrative — a paragraph that says
"this is a state-sponsored implant that contacted a command server in Moscow."

That paragraph may be written by a language model, a template, or a tired
analyst at 2 a.m. In all three cases, one sentence can be false while looking
exactly like the ten true sentences around it. A confidence score does not fix
this: the false sentence will inherit the confidence of the true ones.

VERITAS treats it as an **integrity problem**, not a prompt-engineering problem.
It does not try to write a better paragraph. It refuses to ship a sentence it
cannot bind to a specific observation.

---

## 2. The claim in one sentence

> **Every sentence must cite a hashed observation. Anything it cannot cite is
> struck in front of you — and a Merkle root signed with Ed25519 proves nobody
> put it back afterwards.**

---

## 3. How it works

### Step 1 — index the evidence

Every observation in the analysis is registered with a canonical SHA-256
digest:

| Evidence id | Meaning |
| --- | --- |
| `sample.sha256`, `sample.size` | file identity |
| `format.detected_by` | magic-first identification and its reason |
| `consensus.verdict` | verdict, score, probability, agreement |
| `floor.<finding-id>` | deterministic critical evidence the consensus cannot average away |
| `finding.<id>` and `finding.<id>.evidence.<n>` | a finding and each individual piece behind it |
| `ioc.<kind>` | extracted URL / domain / IP / email counts |
| `council.digest` | the signed model council bundle, when supplied |

### Step 2 — generate or audit claims

**Derived claims** are built deterministically from those structured fields.
No language model is involved. Each claim names the evidence ids it came from.

**Submitted claims** come from an arbitrary narrative — an analyst's conclusion
or an AI-generated report. VERITAS splits it into sentences and binds each one:

- an explicit `[ev:evidence.id]` marker binds by id;
- otherwise the sentence must share **two distinctive tokens** with a real
  observation — one coincidental word is never enough;
- three or more shared tokens is full `supported`; two is `partial`;
- zero is `unsupported`.

### Step 3 — strike the unprovable

An `unsupported` sentence is not quietly dropped and not quietly kept. It stays
in the report, visibly struck through with a red STRUCK badge, and is excluded
from `provable_ratio`. The strike itself is auditable — that is the point.

Caveats are a fourth state, `context`: honest statements about the limits of the
analysis. They carry no evidence binding because they are not claims about the
file, and the engine says so instead of faking a citation.

### Step 4 — seal the ledger

Each claim becomes a SHA-256 Merkle leaf over its **text, support state and the
digests of its evidence**. Odd nodes are duplicated. The root, the sample hash,
the claim-text digest and the support counts go into a payload signed with the
installation's Ed25519 key (the same key that signs model manifests and verdicts).

Every claim carries its sibling path, so any one sentence can be verified
independently against the root.

---

## 4. What the signature proves, and what it does not

| It proves | It does not prove |
| --- | --- |
| The ledger was not edited after it was issued | That a supported observation is true |
| Every claim's Merkle path reaches the signed root | That the verdict is correct |
| The sample hash bound to the report is the one analyzed | That the analyst's judgement was sound |
| The platform that signed it holds the matching key | That an external tool's output was honest |

The report says this on the page in plain language. Claiming less, precisely,
is what makes the rest believable.

---

## 5. Live example (captured from the running platform)

Narrative submitted:

> The format was identified from the header bytes.
> The six-classifier consensus returned a verdict for this artefact.
> This is conclusively an APT28 implant from Moscow in 2024.
> It was signed with a stolen certificate and contacted a command server.

Result:

| Claim | State | Evidence |
| --- | --- | --- |
| provenance: 514 bytes, SHA-256 … | PROVEN | `sample.sha256`, `sample.size` |
| consensus: BENIGN, score 3/100 | PROVEN | `consensus.verdict` |
| "identified from the header bytes" | WEAK LINK | `format.detected_by` |
| "conclusively an APT28 implant … Moscow in 2024" | **STRUCK** | none |
| "signed with a stolen certificate …" | **STRUCK** | none |
| PE model did not vote | CONTEXT | none, by design |

`provable_ratio = 0.71`. Verification: **INTACT** — payload hash, key id,
signature and every Merkle path check green.

---

## 6. On-stage demo — 90 seconds

1. Open `/veritas`. Drop any file. Leave the narrative empty for the first pass:
   all derived claims are proven or context, ratio near 100 %.
2. Press **"load an untrustworthy example"**. The textarea fills with the
   two-word-short sentences above.
3. Rebuild. Two sentences turn red and struck; the ratio drops.
4. Expand one struck claim: "No observation could be bound to this sentence."
5. Press **Verify ledger**: INTACT with all checks green — including the struck
   sentences, because tampering with a struck sentence would also break the root.

> "This is the only AI report I know of that shows you its own deletions. It
> does not ask you to trust the writer; it gives you the evidence id, the hash,
> and a Merkle path for every sentence it kept."

---

## 7. Judge Q&A

| Question | Answer |
| --- | --- |
| "Is this just regex on keywords?" | It is deterministic token overlap plus explicit id markers, and it deliberately requires two distinctive tokens. It is not a language model and does not pretend to understand semantics. |
| "Could a false sentence still bind?" | Yes, if it happens to repeat two distinctive words from a real observation. That is why the state is `partial` at two tokens and why we publish the binding rule rather than claiming perfect detection of lies. |
| "Why keep struck sentences at all?" | So the censorship is visible. Silently deleting a sentence is exactly the failure mode we are fixing. |
| "Why sign the root if the report is derived?" | So an exported JSON cannot be edited afterwards — including by us. Verification needs only the public key. |
| "Does the root cover evidence labels?" | It covers the digests used to compute each leaf. A display-only label change cannot alter a verdict and is not signed. |
| "Can an analyst add their own judgement?" | Yes, with `[ev:id]`. The judgement is then bound to the observation it relies on and is verifiable like everything else. |

---

## 8. API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/veritas/schema` | claim kinds, support states, binding rule |
| POST | `/api/v1/veritas/build` | upload → bounded autopsy → signed ledger |
| POST | `/api/v1/veritas/sample/{ref}` | ledger for a stored sample |
| POST | `/api/v1/veritas/verify` | verify any exported ledger |

`build` accepts an optional `narrative` form field and caps it at 12 000
characters. All build routes are role-gated and audit-logged.

---

## 9. Files

| Path | Role |
| --- | --- |
| `backend/app/services/veritas/ledger.py` | evidence index, claim binding, Merkle tree, attestation |
| `backend/app/routers/veritas.py` | four API routes |
| `frontend/src/pages/Veritas.tsx` | ledger UI, claim receipts, verify panel |
| `backend/tests/test_veritas.py` | 16 tests: binding, Merkle, tamper, API contract |
| `docs/VERITAS_EVIDENCE.md` | this document |

---

## 10. What we will not claim

- Not that the engine detects every lie. Two shared words can bind a false
  sentence; the state is `partial` precisely because that is weak evidence.
- Not that a proven claim is true. It is *traceable*, which is a different and
  more useful property in an audit.
- Not that Ed25519 makes the analysis correct. It makes the ledger immutable.
