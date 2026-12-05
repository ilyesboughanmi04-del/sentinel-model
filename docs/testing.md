# Testing and validation

Results of the Phase 7 validation of the deployed system (2026-12-05).

| Component | Deployed at |
|---|---|
| MiniShop | https://minishop-indol.vercel.app |
| Sentinel API, model `sentinel-hgb-1.0.0` | https://sentinel-model-production.up.railway.app |
| Dashboard | https://sentinel-theta-seven.vercel.app |

## 1. Automated test suites

| Suite | Command | Result |
|---|---|---|
| Feature extraction and model artifact | `python -m pytest tests` | 28 passed |
| API: ingestion, auth, validation, failures, read endpoints | `cd backend && python -m pytest` | 28 passed |
| MiniShop agent: redaction, event building, signing, fail-safe sending | `npm test` (minishop) | 15 passed |
| Database access rules, run with the public key against the live project | `node database/verify_public_access.mjs <url> <publishable key>` | all checks passed |
| Dashboard | `npm run lint && npm run build` (dashboard) | clean |

The database check confirms that the publishable key can read the dashboard views and cannot
insert, update or delete rows, or call `ingest_event` or `purge_old_telemetry`.

## 2. Live end-to-end test

`e2e/live_test.py` sends a list of requests to the **deployed** MiniShop. The pipeline is the
real one: the agent sends signed events to the API, the model classifies them, and the results
are stored in Supabase. The script then reads the stored events back with the public read-only
key and scores them. Each request carries a marker parameter `e2e=<run>-<case>`, which is
alphanumeric and adds no attack evidence.

The cases are in `e2e/live_cases.csv`: 36 normal and 36 attack requests. They were written
before the run and are not part of the training data or the earlier controlled set. The normal
cases deliberately include realistic edge cases: apostrophes, quotes, `$`, `C++`, accents,
Japanese text, ad-click IDs, and SQL or HTML words in natural sentences.

```bash
SUPABASE_URL=... SUPABASE_PUBLISHABLE_KEY=... python e2e/live_test.py
```

**Run `6a57543a`.** Full per-request data: `e2e/reports/live_20261205_6a57543a.json`.

| Measure | Result |
|---|---|
| MiniShop server errors (5xx) | 0 of 72 |
| Requests captured and stored | 67 of 72 (93%), see "Not stored" below |
| Confusion matrix (stored requests) | TP 26 · FP 5 · TN 31 · FN 5 |
| Precision / recall | 0.84 / 0.84 |
| False-positive rate | 13.9% (5 of 36 normal requests) |
| Alerts | Created for exactly the medium/high-risk predictions |

| Attack family | Detected | Rule-based tag correct |
|---|---|---|
| SQL injection | 7 / 7 | 4 / 7 |
| Cross-site scripting | 5 / 5 | 5 / 5 |
| Path traversal | 3 / 3 | 3 / 3 |
| Command injection | 4 / 4 | 4 / 4 |
| Other (CRLF, Log4Shell, SSRF) | 2 / 3 | 2 / 2 |
| Scanner probes | 5 / 9 | 5 / 5 |

**Errors, explained:**

- *False positives*: the five normal searches that contain a single quote, double quote, `$`,
  parentheses or an inch mark (`men's watch`, `"wireless earbuds"`, `under $100`,
  `usb-c to hdmi (4k)`, `27"`). In the CSIC 2010 training data, normal requests almost never
  contain these characters, so one of them is enough to pass the threshold (score 0.84–0.94
  against 0.806).
- *Missed probes*: `/server-status`, `/actuator/env`, `/sftp-config.json` and
  `/.vscode/sftp.json`. None of these paths matches the probe word list. The last two had also
  been seen from real scanners in production before the test.
- *Missed SSRF*: a URL to the cloud metadata address in a parameter. The feature set has no
  signal for URLs inside values.
- *Tag errors*: `admin'--`, `;SELECT pg_sleep(5)` and `(SELECT CASE …)` were detected but tagged
  `other`, because the tag's SQL patterns require forms like `UNION SELECT` or `SELECT … FROM`.

**Not stored:**

- `/wp-admin/`: Next.js answers a trailing-slash request with a 308 redirect before the proxy
  runs, so only the redirected request is reported, and the test client did not follow it.
- The last four requests (`/.DS_Store` and the three tampering cases): **Vercel's firewall**
  started challenging the test machine (HTTP 403, `X-Vercel-Mitigated: challenge`) after the
  burst of scanner-like requests. These requests were stopped at the hosting platform and never
  reached MiniShop or Sentinel. The tampering cases were therefore not measured. Since the
  challenge also blocked normal pages from that IP, no further traffic was sent to the live site.

**Latency** (from the stored timestamps, so independent of the test machine's clock):

| Measure | p50 | p95 | Max |
|---|---|---|---|
| Request at MiniShop → event stored in the database | 122 ms | 450 ms | 1,646 ms |
| Model inference in the API | 5.1 ms | 15.2 ms | |
| MiniShop response as seen by the test client (incl. internet) | 188 ms | 369 ms | |

Realtime delivery to the dashboard was checked in a real browser (Phase 6). Requests sent to the
live MiniShop appeared in the open Live view about one second later.

## 3. Fail-open test (Sentinel API down)

The agent must never slow down or break MiniShop. `e2e/failopen_test.mjs` runs a production build
of the current MiniShop code four times. Each time the Sentinel API is in a different state:

| Mode | API state | Requests | Failures | p50 | p95 | Events received by API |
|---|---|---|---|---|---|---|
| off | agent disabled (baseline) | 120 | 0 | 2.8 ms | 5.2 ms | 0 |
| healthy | local fake API that verifies the HMAC signature | 120 | 0 | 4.3 ms | 8.1 ms | 124, all with valid signatures |
| refused | API down (connection refused) | 120 | 0 | 2.9 ms | 8.2 ms | 0 |
| hanging | API accepts the connection but never answers | 120 | 0 | 3.8 ms | 7.1 ms | 0 |

Result: **PASS**. Every request succeeded, and latency stayed at baseline even when the API
hung, because events are sent after the response with a 1.5 s timeout. The healthy run also
shows that every request, plus the warm-up requests and the startup check, produced exactly one
correctly signed event. The test uses a throwaway secret and local servers only, so it touches
neither the deployed API nor the database.

```bash
node e2e/failopen_test.mjs <path to a built MiniShop>
```

Report: `e2e/reports/failopen_20261205.json`.

## 4. Security checks

| Check | Result |
|---|---|
| Unsigned, wrongly signed, tampered or stale events | Rejected with 401 (API tests) |
| Client-supplied `prediction` or `website_id` fields | Rejected with 422 (API tests) |
| Ingest secret, service-role key or API URL in browser bundles | Not found in MiniShop (674 KB) or the dashboard bundles |
| Dashboard rewrites | Only `/health`, `/health/ready` and `/api/v1/model/info` are forwarded; posting events through the dashboard returns 404 |
| Dashboard response headers | CSP (connections limited to the site and the Supabase project), `X-Frame-Options: DENY`, `nosniff`, strict referrer policy |
| Sensitive query values | Redacted to `[REDACTED]` by the agent before sending (agent tests); request bodies are never collected |

## 5. Known limitations

- The model is trained on CSIC 2010. It detects technique evidence (injection syntax, traversal,
  known probe paths) and misses attacks that look like normal values, such as parameter
  tampering, SSRF URLs and unknown probe paths. Isolated punctuation in normal searches can be
  flagged (section 2).
- Only the path and query string are analysed. POST bodies are never collected, so attacks in
  form bodies are invisible.
- Requests that Next.js answers before the proxy runs (trailing-slash redirects, static files by
  extension) are not reported.
- Delivery is best effort: one attempt, no queue. Events from a period when the API is down are
  lost, which is the price of never slowing the store down.
- Attack families are rule-based tags applied after the model's decision, not model output.

### Future improvements

- **Fewer false positives on natural text:** train with synthetic normal values that contain
  everyday punctuation (possessives, quoted phrases, prices, parentheses), so that one isolated
  character is weak evidence and only real injection syntax is strong evidence.
- **Wider probe coverage:** extend the probe word list with paths seen from real scanners
  (`server-status`, `actuator`, `sftp-config`, `.vscode`, `.idea`, `.aws`), and add a feature
  for URLs inside parameter values (SSRF).
- **Better tags:** recognise `'--`, stacked `; SELECT` and sub-`SELECT` forms as SQL injection.
- **Retraining on own traffic:** collect labelled MiniShop traffic and retrain or calibrate on it
  rather than on CSIC 2010 only.
- **Reliable delivery:** a small queue with retries, so that events survive short API outages.
- **Wider capture:** inspect bounded, redacted request bodies for form endpoints, and report
  requests that Next.js answers before the proxy runs.

## 6. Definition of Done (specification §20)

| Item | Status | Evidence |
|---|---|---|
| MiniShop deployed on Vercel | ✓ | https://minishop-indol.vercel.app |
| Dashboard deployed on Vercel | ✓ | https://sentinel-theta-seven.vercel.app ([screenshots](https://github.com/lyes007/sentinel/tree/main/docs/screenshots)) |
| FastAPI deployed on Railway | ✓ | `/health/ready` returns 200 with model, database and ingestion all ready |
| Supabase schema and security policies | ✓ | `database/*.sql`; public-key access check passes (section 1) |
| Model trained and evaluated on a documented dataset | ✓ | CSIC 2010, [model card](model-card.md), `ml-training/reports/` |
| Deployed model loads the correct artifacts | ✓ | The API refuses an artifact whose schema, feature order, width or classes differ (API tests); `model_registry` shows `sentinel-hgb-1.0.0` |
| Training and inference feature schemas match | ✓ | Both import `sentinel_features` (schema f1); checked at startup and in tests |
| Real MiniShop requests generate telemetry | ✓ | Section 2: 67 of 72 live requests stored; the 5 others were answered before the agent ran (redirect, hosting firewall) |
| Events authenticated and validated | ✓ | HMAC + timestamp, strict schema (API tests) |
| Predictions generated by the backend | ✓ | Client-supplied predictions are rejected with 422; every stored event has a backend prediction |
| Events and predictions persisted in Supabase | ✓ | Section 2 reads them back from the database |
| Dashboard displays stored events | ✓ | Overview, Live, Explorer, Threats pages |
| New events appear live | ✓ | Realtime check in a real browser: rows appear about 1 s after the request |
| Controlled tests only on authorized targets | ✓ | Only the project's own MiniShop; the fail-open test runs locally |
| MiniShop works when Sentinel is unavailable | ✓ | Section 3: 0 failures, baseline latency with the API refused or hanging |
| Secrets and sensitive data not exposed | ✓ | Section 4 |
| Performance and evaluation results documented | ✓ | Sections 2–3 and the model card |
| Limitations and future improvements explained | ✓ | Section 5, future improvements, and the model card |
