# CONSILIUM — how the accuracy claim is built, and what it does not claim

> The audience question is always the same: *"Is the model actually right?"*
> The answer that survives scrutiny is not a bigger number. It is a model that
> measures itself, publishes its own failures, and refuses to answer when it
> cannot.

---

## 1. The problem with one model

A single gradient-boosted classifier on EMBER-style features reports a number.
Three things are wrong with that number:

1. **It is uncalibrated.** A boosted tree ensemble is overconfident in the
   tails. A score of 0.95 does not mean 95 of 100 such files are malicious.
2. **Its errors are correlated.** One algorithm has one inductive bias, and it
   fails in the same region every time — which is exactly the region an
   adversary moves into.
3. **It cannot decline.** `argmax(p)` always produces a label. There is no
   mechanism to say "this file sits where I am normally wrong."

CONSILIUM addresses all three with a council of five learners, a measured
arbitration rule, calibration, and conformal abstention.

---

## 2. The five learners

| id | family | implementation | inductive bias |
| --- | --- | --- | --- |
| `lightgbm` | boosting | leaf-wise GBDT | fast, deep interactions |
| `xgboost` | boosting | depth-wise regularised | different split geometry, shrinkage |
| `hist_gb` | boosting | sklearn HistGradientBoosting | third-party routine; degrades gracefully |
| `extra_trees` | bagging | randomised split forest | variance reduction, decorrelated views |
| `logistic` | linear | L2 logistic regression | the floor — no interactions, no memorisation |

If `xgboost` is not installed, the roster reports it `unavailable` with a reason
and the council fits the remaining four. It never silently substitutes a model
and keeps the label.

**Why a linear learner in a malware council?** It is the honest baseline. If the
trees cannot beat an L2 logistic regression on the same features, they are
memorising the corpus, not learning the concept. Shipping the floor keeps that
comparison visible on the page.

---

## 3. Diversity — are five models really five?

Five models that always agree are one model with four decoys. The council
computes the **pairwise disagreement matrix** on out-of-fold predictions:

```
disagreement(i, j) = mean( (p_i >= t) != (p_j >= t) )
```

The matrix is rendered as a heatmap. Two readings are possible and both are
published:

- **High off-diagonal** → the council has genuine inductive spread; its
  disagreement is information.
- **Near-zero off-diagonal** → the council is redundant, and the page says so
  rather than dressing up four clones as an ensemble.

---

## 4. Arbitration — who breaks the tie?

Two combiners are computed out-of-fold:

- **weighted** — parameter-free weighted average of member probabilities,
  weights ∝ skill, deliberately with no fitted parameters so it cannot overfit
  the validation set;
- **stack** — a logistic meta-learner on the five member scores.

The stack is adopted **only** when its advantage over the weighted average
survives a bootstrap interval that excludes zero. On the shipped council:

```
weighted  0.9081   stack  0.9038        (stack is worse — it is not adopted)
ensemble vs best single member (XGBoost 0.9062):
lift mean -0.0034   95% CI [-0.0092, +0.0023]
claim: no measurable lift — the 95% interval for the difference includes zero
```

So the deployed combiner is `weighted` — the fitted stack did **not** beat the
parameter-free average out-of-fold — and the UI prints **"Ensemble lift —
measured, not assumed"** in amber rather than quoting the prettier number. That
sentence is the single most important one on the page.

---

## 5. Calibration — does the number mean anything?

Boosted ensembles are overconfident. The council applies **cross-fitted
isotonic regression**: five folds, each fold's rows calibrated by a curve fitted
only on the other four, then one final curve fitted on all out-of-fold scores
for deployment. No row is ever calibrated by a curve that saw it.

| | Brier | ECE | ROC AUC |
| --- | --- | --- | --- |
| before | 0.1223 | 0.0315 | 0.9081 |
| after | 0.1234 | **0.0206** | 0.9027 |

Brier rises by 0.001 and ROC AUC falls by 0.005 while ECE falls by a third. That
trade is stated explicitly in the report: isotonic regression is monotone but its
flat regions create ties, so a small ranking cost buys a probability an analyst
can actually quote. The council accepts it deliberately, and the page shows both
columns so the trade is visible.

---

## 6. Abstention — the distribution-free guarantee

The deployed object is **not a label**. It is a prediction *set* from
split-conformal prediction.

Given out-of-fold nonconformity scores `s = 1 - p(true label)`, compute the
finite-sample quantile

```
q = s_( ceil((n+1)(1-alpha)) )
```

and keep every label whose nonconformity is `<= q`. This gives, with no
distributional assumption whatsoever,

```
P( true label ∈ set ) >= 1 - alpha
```

Measured on the shipped council:

| α | guarantee | measured coverage | commit rate | abstain |
| --- | --- | --- | --- | --- |
| 0.01 | 99 % | **99.2 %** | 26 % | 74 % |
| 0.05 | 95 % | **95.5 %** | 58 % | 42 % |
| 0.10 | 90 % | **90.1 %** | 82 % | 18 % |

Every measured coverage meets or exceeds its guarantee. The cost is now a number
the operator chooses: **at 99 % confidence, the council declines to answer on
74 % of files.** That is the honest trade, and the UI puts the slider in the
operator's hand instead of hiding it behind a threshold.

A set with one label commits. A set with two labels abstains (`ambiguous`). An
empty set abstains (`empty`) — and an empty set is reported, never silently
converted into a label.

---

## 7. The shortcut audit

Before trusting any metric, the council asks the cheapest possible question:
*does one column already solve this?* It computes the single-feature ROC AUC for
every column and reports the maximum.

- **max single-feature AUC ≈ 1.0** → the corpus leaks. Every headline metric
  downstream is worthless, and the report says so.
- **max single-feature AUC ≈ 0.5–0.8** → the metrics describe learned structure
  across features, not a giveaway column.

On the shipped corpus the strongest column scores 0.7922 on its own, which is
high enough to be reported and low enough that no single feature explains the
task.

---

## 8. The falsification receipt

A probability answers *how confident*. It does not answer *why*. The
falsification receipt (`services/ml/falsifier.py`) answers the adversarial
version: **what would have to be absent for this verdict to flip?**

Method:

1. Rank observations by their contribution toward the verdict.
2. Neutralise them one at a time, in that order, re-scoring after each step.
3. Report the **support set** — the exact prefix that crosses the threshold.

Honesty rules, each one pinned by a test:

| Situation | What the receipt says |
| --- | --- |
| The verdict flips | `falsifiable`, with the minimal witness and the crossing step |
| The verdict never flips | `robust` — no single observation carries it |
| A feature is already absent | skipped — neutralising it changes nothing |
| The verdict is already negative | `nothing to falsify` — the useful question is the opposite direction, and this receipt does not answer it in the wrong direction |
| The model exposes no contributions | `unavailable` with a reason, never a fabricated ranking |

Example, live on a synthetic malicious PE:

```
Falsifiable verdict — neutralising 12 observations drops the score
from 0.990 to 0.387, below the 0.50 threshold. 1 of them move the score
by less than a point on their own — the verdict is spread across a
pattern rather than resting on one artefact.
```

That sentence is a defensible claim in front of a reviewer. "99 % malicious" is
not.

---

## 9. Provenance — what corpus, and what it proves

The report carries a `provenance` block:

```
kind:             synthetic-pe
generator:        scripts/train_council.py
seed:             1337
samples:          1200
parse failures:   0
mean size:        7080 bytes
label source:     by construction — each file was built as benign or malicious
claim:            this measures whether the council learns the feature space and
                  how well it is calibrated. It is NOT a malware-prevalence
                  estimate and must not be quoted as detection accuracy against
                  real-world samples.
```

The corpus generator uses a **latent-intent model**: each sample is drawn from a
latent malicious/benign intent with noise, and the observable cues (import
families, strings, entropy, section layout) are correlated with that latent
variable rather than deterministically derived from the label. Cross-over is
deliberate: 45 % of malicious files carry benign UI imports, 25 % of benign
files carry an injection import. No single column separates the classes.

That is the difference between a benchmark and a lookup table — and the shortcut
audit above is what proves it worked.

---

## 10. What we will not claim

- We do not claim the council beats a single LightGBM. The bootstrap interval
  says it does not, and the page says so in amber.
- We do not claim real-world detection accuracy. The corpus is synthetic and
  labelled by construction.
- We do not claim a committed label is correct. We claim the true label is in the
  returned set at least 1 − α of the time, measured at 95.5 % against a 95 %
  guarantee.
- We do not claim the falsification receipt proves the model wrong. It reports
  what the model itself says would change its mind.

Claiming less, precisely, is what makes the rest believable.

---

## 11. Reproducing it

```bash
# train + install a fresh council (writes data/ml/council/ and council-report.json)
.venv/Scripts/python.exe scripts/train_council.py --samples 1200 --folds 4 --install

# inspect the installed report
.venv/Scripts/python.exe -c "import json;print(json.load(open('data/ml/council-report.json'))['combiner'])"

# score a file end-to-end through the API
curl -s -X POST "http://127.0.0.1:8000/api/v1/council/score?alpha=0.05" \
     -H "Authorization: Bearer $TOKEN" -F "file=@sample.exe"

# tests
cd backend && ../.venv/Scripts/python.exe -m pytest tests/test_council.py tests/test_falsifier.py -q
```

The bundle is Ed25519-signed (`data/ml/council/manifest.sig`), verified on load,
and the status endpoint reports `signature_valid` — a tampered manifest is
detected, not trusted.
