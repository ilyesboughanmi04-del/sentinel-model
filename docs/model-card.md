# Model card: `sentinel-hgb-1.0.0`

## Summary

| | |
|---|---|
| Task | Binary classification of HTTP requests: `normal` / `anomalous` |
| Model | scikit-learn `HistGradientBoostingClassifier`, monotonic increasing in every feature |
| Input | Feature schema **f1** (20 features) computed by `sentinel_features` from the request **path** and **parameters string** |
| Output | Anomaly score in [0, 1]; label from threshold `t`; risk level from `t` / `t_high` |
| Training data | CSIC 2010 HTTP Dataset |
| Artifacts | `backend/artifacts/model.joblib`, `backend/artifacts/model_meta.json` |
| Reproduce | `python ml-training/src/train.py` (seed 42) or `ml-training/notebooks/01_explore_and_train.ipynb` |

## Intended use

Flag suspicious requests reaching MiniShop's server code for review in the Sentinel dashboard.
A prediction is an **estimate, not proof** of malicious intent. The model is not a blocking WAF.

## Data

CSIC 2010: 72,000 normal and 25,065 anomalous HTTP requests to one Spanish e-commerce application
(36,000 normal training, 36,000 normal test, 25,065 anomalous test).

- Only the request path, parameters (query for GET, form body for POST/PUT), method, content type and
  length are read. Headers such as `Cookie` are discarded when the files are loaded.
- 78,860 rows are exact duplicates of (path, params), mostly repeated page loads. They are kept as
  real traffic, and every copy of a request stays in the same split.
- 37 requests labelled both normal and anomalous were dropped.
- Split: group-aware, stratified 60/20/20 on 18,168 unique requests
  (train 46,252 rows, validation 24,207 rows, test 14,347 rows).

## Features (schema f1)

Evidence-only. Every feature measures a technique used in attacks, never what normal traffic looks
like for one application:

| Group | Features |
|---|---|
| Path | backup/temp extension, executable extension, `file.ext/more` pattern, scanner probe words, unusual characters, traversal, length > 100, double encoding |
| Parameters | duplicate names, malformed names, values > 100 chars, attack syntax characters (`< > ' " ; \| $ ( ) { } [ ] * \` and backtick), double encoding, SQL keyword patterns, SQL meta characters, XSS patterns, traversal patterns, command-injection patterns, CR/LF, control characters |

All text is percent-decoded first: UTF-8, falling back to Latin-1 because CSIC uses Latin-1 and
browsers use UTF-8. Decoding is repeated to undo double encoding. This makes the features
independent of how Next.js re-encodes URLs.

**Deliberately excluded:** HTTP method, content type, body size, parameter count, value length
distribution, path identity. In CSIC these describe the shop's own forms (all normal POSTs have a
body, PUT appears only in attacks). In MiniShop they would flag normal traffic: bodies are never
collected, and searches are short.

## Training

1. **Evidence-isolation augmentation** (training split only). Rare signals such as traversal, CRLF and
   overflow-length values almost always co-occur with stronger ones in CSIC, so models never learn
   them alone. For each unique anomalous training request, copies keeping one evidence feature
   are added (2,466 rows), only for features that never fire on a normal training request.
2. **Monotonic constraints**: more attack evidence can never lower the score.
3. Class weights balanced; thresholds chosen on validation:
   - `t = 0.8059` maximises F2 (recall weighted ×2) among thresholds with validation false-positive
     rate ≤ 2%. Without the cap, F2 can prefer "flag everything" when anomalies are common in the
     evaluation data, but live traffic is mostly normal;
   - `t_high = 0.8463` is the lowest threshold ≥ t with validation precision ≥ 0.98.

### Model comparison (validation)

| Model | ROC-AUC | PR-AUC | Precision | Recall | MiniShop recall | MiniShop FPR |
|---|---|---|---|---|---|---|
| Logistic regression (+aug) | 0.756 | 0.598 | 0.946 | 0.516 | 1.00 | 0.031 |
| Decision tree (+aug) | 0.755 | 0.597 | 0.946 | 0.514 | 0.96 | 0.031 |
| Random forest (+aug) | 0.756 | 0.599 | 0.946 | 0.516 | 1.00 | 0.031 |
| HGB (+aug) | 0.756 | 0.599 | 0.946 | 0.516 | 1.00 | 0.031 |
| **HGB monotonic (+aug), selected** | 0.756 | 0.598 | 0.946 | 0.516 | **1.00** | **0.031** |
| HGB monotonic, no augmentation | 0.756 | 0.598 | 0.946 | 0.516 | 0.88 | 0.031 |
| TF-IDF char 1–3-grams + LR | 0.812 | 0.637 | 0.446 | 0.757 | 1.00 | **1.000** |

The handcrafted models are practically tied on CSIC. The monotonic model was selected for its
guarantee and its transfer to MiniShop. The TF-IDF model learns CSIC's vocabulary and flags every
normal MiniShop request, which shows why the features are evidence-only.

## Evaluation (held-out CSIC test, evaluated once)

| Metric | at `t` (traffic-weighted) | at `t_high` | at `t`, unique requests |
|---|---|---|---|
| Precision | 0.943 | 0.990 | 0.922 |
| Recall | 0.550 | 0.497 | 0.488 |
| F1 | 0.695 | 0.662 | 0.638 |
| False-positive rate | 1.46% | 0.22% | 3.93% |
| ROC-AUC / PR-AUC | 0.771 / 0.685 | | 0.733 / 0.735 |

Confusion matrix at `t`: TN 9,828 · FP 146 · FN 1,969 · TP 2,404. See `ml-training/reports/test_evaluation.png`.

**Recall by anomaly type** (unique anomalous test requests, type from the rule-based tagger):

| Type | Count | Recall |
|---|---|---|
| SQL injection | 170 | 1.00 |
| XSS | 106 | 1.00 |
| No pattern, no parameters (resource probes) | 323 | 0.87 |
| No pattern, with parameters (application-specific tampering) | 1,176 | 0.26 |

**Latency:** feature extraction plus inference for one request: p50 3.5 ms, p95 4.6 ms
(local CPU, Python 3.14, scikit-learn 1.9.1, n = 500).

## Comparison with published CSIC 2010 results

Many published CSIC 2010 results report accuracy above 95%. `ml-training/src/benchmark.py` reproduces
that level and shows where the gap with this model comes from
(`ml-training/reports/benchmark_comparison.csv`; same threshold rule, test split evaluated once):

| Protocol | Model | Test rows also in train | Accuracy | Precision | Recall | FPR | MiniShop FPR |
|---|---|---|---|---|---|---|---|
| Random row split (common in the literature) | TF-IDF char n-grams | 84% | **0.975** | 0.945 | 0.972 | 2.4% | **100%** |
| Random row split | Sentinel f1 | 84% | 0.835 | 0.948 | 0.461 | 1.0% | 3.1% |
| Group split (this project) | TF-IDF char n-grams | 0% | 0.829 | 1.000 | 0.440 | 0.0% | **100%** |
| Group split (this project) | **Sentinel f1, deployed** | 0% | 0.853 | 0.943 | 0.550 | 1.5% | **3.1%** |

- With a random row split, 84% of test rows are exact copies of training rows, because 79% of
  CSIC rows are duplicates. Scores near the published ones are measuring memorisation.
- A vocabulary model (TF-IDF) ranks CSIC requests better (ROC-AUC 0.94 vs 0.77 on the group split)
  because it learns that shop's parameter names and values. It flags **every** normal MiniShop
  request, so it cannot be deployed on a different application.
- The deployed model gives up CSIC-specific recall (application tampering) in exchange for
  behaving correctly on the application it actually monitors.

## MiniShop controlled set

57 hand-written requests against MiniShop (`ml-training/data/minishop_controlled.csv`):
32 normal (pages, searches, marketing parameters, accents, apostrophes) and 25 authorised test attacks
(SQLi, XSS, traversal, command injection, CRLF, overflow, scanner probes, double encoding, null byte).

- Recall 1.00 (25/25). False-positive rate 3.1% (1/32): `q=O'Neil speaker` scores 0.834, which is
  **medium** risk. A lone apostrophe is a common false positive for web attack detectors.
- **This set was used while designing the features**, so it is a domain-transfer check, not an
  unbiased accuracy estimate. Results per request: `ml-training/reports/minishop_controlled_results.csv`.

## Limitations

- **Domain shift.** Trained on one 2010 Spanish shop. App-specific anomalies (≈ 47% of CSIC's
  anomalous unique test requests have no transferable evidence) are largely missed, by design.
- **POST bodies are not collected** from MiniShop, so attacks inside form bodies are invisible live.
- **Path traversal in the URL path** is normalised away by Next.js before MiniShop's code runs
  (`/../../etc/passwd` arrives as `/etc/passwd`). Traversal in query values is still visible.
- Pattern features target well-known attack syntax. Obfuscation beyond URL double encoding
  (comment splitting, Unicode homoglyphs) can evade them.
- **No live ground truth.** Live predictions are never used as accuracy measurements. Live
  evaluation relies on controlled tests with known labels.
- The rule-based `attack_tag` is a display heuristic and not a model output.
