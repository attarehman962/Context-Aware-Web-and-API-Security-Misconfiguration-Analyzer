# CAWASMA ML verification (read-only, evidence-based)

Goal: prove whether the ML parts of CAWASMA actually work, with evidence.
All checks were run **inside the Docker `api` image** (`cawasma-api-1`), the way a
real scan runs, with the eval stack (`frontend/scripts/eval-stack.sh`:
VAmPI → eval TLS front → CAWASMA api/worker on the `cawasma-eval` network).
Nothing in the code, config, tests or evaluation data was changed. This file is
**not committed**.

Image: `cawasma-backend:dev` (built with `INSTALL_ML=true`, the default).
Scan used for Part 4: `scan_id = c52a3d0a-d4f6-4ec5-b470-a9bf2f46a275`.

## PASS / FAIL summary

| Part | What it checks | Result |
|------|----------------|--------|
| 1 | Which classifier is active in the api image | **PASS** |
| 2 | Endpoint sensitivity classifier (class stable when embeddings off) | **PASS** |
| 3 | Response-body classifier (ML vs regex, redaction) | **PASS** (with 2 narrow ML gaps + example-suppression, see notes) |
| 4 | End-to-end scan, HDR-004 on `/users/v1/_debug` | **PASS** (exact match) |
| 5 | No external AI calls; summary is built-in | **PASS** |

---

## Part 1 — Which classifier is active (inside the Docker api image)

PASS. Evidence (run inside `cawasma-api-1`):

| Check | Result |
|-------|--------|
| `import app.ml.body_classifier` | **OK** |
| `import app.ml.sensitivity` | **OK** |
| `spacy.load("en_core_web_sm")` | **OK** — pipeline `['tok2vec','tagger','parser','attribute_ruler','lemmatizer','ner']` |
| all-MiniLM-L6-v2 loads | **OK** — `embeddings_available = True`; log `sensitivity: embedding model loaded` |
| `HF_HUB_OFFLINE` | **1** (and `TRANSFORMERS_OFFLINE=1`) — model runs offline |
| Which fn `classify_response` calls | **ML `app.ml.body_classifier.detect`** (`detect.__module__ == "app.ml.body_classifier"`) |

How we know the path: `core/body_classifier.py:129` calls `_ml_detect()`
(`body_classifier.py:156-163`), which imports `app.ml.body_classifier.detect`.
It returned a callable (not `None`), so the ML detector runs; the built-in
`classify_body` (`body_classifier.py:166`) is used only if that import fails.

---

## Part 2 — Endpoint sensitivity classifier

PASS. `SensitivityClassifier.classify` (`core/sensitivity.py:250`) with embeddings
ON vs OFF. **The class is identical in every row; only the confidence changes.**
The embedding layer blends confidence only — the keyword layer decides the class
(`core/sensitivity.py:256-297`).

| path | class (ON) | conf ON | class (OFF) | conf OFF | embedding used | reason |
|------|-----------|---------|-------------|----------|----------------|--------|
| /users/v1/_debug | HIGH | 0.59 | HIGH | 0.70 | yes | Contains user/account tokens |
| /api/v1/usr/txn/123 | HIGH | 0.59 | HIGH | 0.70 | yes | Contains user/account tokens |
| /admin/config | CRITICAL | 0.59 | CRITICAL | 0.70 | yes | Contains identity/privilege tokens |
| /api/payments/card | CRITICAL | 0.61 | CRITICAL | 0.70 | yes | Contains payment/financial tokens |
| /about | LOW | 0.42 | LOW | 0.70 | no | Public/informational path |
| /static/logo.png | LOW | 0.54 | LOW | 0.70 | yes | Public/informational path |
| /x7f3k9q | LOW | 0.31 | LOW | 0.50 | no | No sensitive tokens detected |

"embedding used" = the result carried the reason *"Semantic similarity agrees
with keyword signal"* (added only when the embedding class agrees, `sensitivity.py:291-292`).

Asim's ML classifier `app.ml.sensitivity.classify` (`app/ml/sensitivity.py:172`)
**agrees on all 7**: `_debug`→HIGH, `usr/txn`→HIGH, `admin/config`→CRITICAL,
`payments/card`→CRITICAL, `about`/`logo.png`/`x7f3k9q`→LOW.

---

## Part 3 — Response-body classifier (ML vs built-in regex)

PASS for the mechanism; ML detector is active and redaction holds. Side-by-side of
the **active ML `detect`** (via `classify_response`) vs the **built-in regex
`classify_body`**:

| id | body | ML signals | regex signals | which is right |
|----|------|-----------|---------------|----------------|
| a | `{"username":"admin","password":"S3cret!"}` | CREDENTIALS | CREDENTIALS | both ✓ |
| b | `password=abc123&user=admin` (form) | — | CREDENTIALS | regex (ML gap, narrow) |
| c | `{"name":"John Smith","email":...}` | PII | PII | both ✓ |
| d | `Contact John Smith at the head office.` | — | — | both ✓ (name-only prose is not PII here) |
| e | `{"card":"4111 1111 1111 1111"}` (valid Luhn) | — | FINANCIAL | **ML is right** — this is the canonical Visa *test* card, suppressed on purpose |
| f | `{"card":"4111 1111 1111 1112"}` (invalid Luhn) | — | — | both ✓ (correctly not flagged) |
| g | `{"iban":"GB82WEST12345698765432"}` | — | FINANCIAL | **ML is right** — this is the canonical *example* IBAN, suppressed on purpose |
| h | `{"server":"10.0.3.7","db":"192.168.1.20"}` | INTERNAL_IP | INTERNAL_IP | both ✓ |
| i | `eyJhbGci...` (JWT) | — | — | both ✓ (neither flags a bare JWT) |
| j | `AKIAIOSFODNN7EXAMPLE` (AWS key) | — | CREDENTIALS | regex (ML gap — see note) |

Redaction: **no full secret appears in any evidence string** (checked for
`S3cret!`, `abc123`, the full card, the AWS key, the JWT payload → none present).
ML evidence is masked, e.g. `json-password-field: "password": "****"`,
`person-name: "name": "J. S."`, `rfc1918: 10.0.3.7`.

### Notes on the four differences (verified, not guessed)

- **e and g are not bugs — they are deliberate example/test suppression.**
  `4111111111111111` is in `_TEST_CARDS` (`app/ml/body_classifier.py:206`) and
  `GB82WEST12345698765432` is in `_EXAMPLE_IBANS` (`:232`). Proof the ML detector
  *does* flag real data: a real valid-Luhn card `4539148803436467` →
  `FINANCIAL card-number ****6467`; a freshly-computed valid IBAN
  `GB57BUKB2020155554444` → `FINANCIAL iban`. The built-in regex has no such
  suppression, so it flags the documentation values (a false positive on
  test/example data). For real financial data, ML flags it.
- **spaCy NER is active and genuinely used, but as a precision gate.**
  `_person_names` (`app/ml/body_classifier.py:516-533`) only treats a JSON
  name-type field as PII when an email/phone/address-type field sits within ~400
  chars, then spaCy (`en_core_web_sm`, NER only, `:536-547`) confirms a `PERSON`.
  So `{"name":"John Smith"}` alone and `Contact John Smith` in prose are **not**
  flagged; `{"name":"John Smith","email":...}` **is**. It is not a free-text name
  scanner — that is a design choice to cut false positives on labels/UI strings.

### Genuine (narrow) ML gaps vs the regex fallback

1. **Form-urlencoded credentials** (`password=abc123&user=admin`) are flagged by
   the regex but not by the ML detector (it recognises JSON, env-style and HTML
   password fields, plus provider keys like Stripe `sk_live_...`, but no
   `key=value` form bodies). Low practical impact: HTTP *response* bodies are
   rarely form-urlencoded.
2. **AWS access-key-id** (`AKIAIOSFODNN7EXAMPLE`, even inside an
   `aws_secret_access_key` field) is flagged by the regex as a credential but not
   by the ML detector, which has no `AKIA…` rule (it does flag a realistic
   `api_key=sk_live_...` as `stripe-secret-key`). The tested value is also the
   canonical AWS documentation key.

---

## Part 4 — End-to-end scan (VAmPI, real stack)

PASS — **exact match** with the expected report values. One real scan through
`POST /api/scan` on `https://vampi-tls/` (`RUN_SCANS_INLINE=true`,
`SCAN_CA_BUNDLE=/eval-tls/ca.pem`), polled to `DONE`; read back from
`GET /api/results/{id}`. For `https://vampi-tls/users/v1/_debug`:

| field | value | expected | match |
|-------|-------|----------|-------|
| sensitivity_class | HIGH | HIGH | ✓ |
| body_signals | CREDENTIALS, PII | CREDENTIALS + PII | ✓ |
| HDR-004 base_score | 4.3 | 4.3 | ✓ |
| HDR-004 final_score | 5.0 | 5.0 | ✓ |
| severity | MEDIUM | MEDIUM | ✓ |
| CR / IR / AR | CR:H / IR:H / AR:M | CR:H/IR:H/AR:M | ✓ |
| scoring_method | environmental | — | ✓ |

`final_vector`:
`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N/CR:H/IR:H/AR:M`

`score_reasons`:
`sensitivity:HIGH`, `signal:CREDENTIALS`, `signal:PII`,
`CR:H<-sensitivity:HIGH+signal:CREDENTIALS+signal:PII`,
`IR:H<-signal:CREDENTIALS`, `AR:M<-sensitivity:HIGH+signal:CREDENTIALS`,
`base:4.3`, `environmental:5.0`.

The VAmPI `/users/v1/_debug` body is a JSON array of users with `password`,
`username`, `email` and `admin` fields — so the ML detector's
`json-password-field` (CREDENTIALS) and `email` (PII) rules fire, which drives
CR:H/IR:H/AR:M and 4.3 → 5.0. Scan status `DONE`, contract `1.4.0`, 6 endpoints,
68 findings.

---

## Part 5 — No external calls

PASS.

- api logs during the scan: **no** lines matching
  `huggingface|openai|anthropic|download|hf.co` (excluding `openapi`/`swagger`,
  which are the API-spec sense). None.
- `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1` in the api container — the
  embedding model runs from the baked-in cache, offline.
- The eval scan ran on the isolated `cawasma-eval` network; the only outbound
  target was `https://vampi-tls/` (the scan target).
- Executive summary row: `ai_insights.provider = builtin` for this scan
  (summary begins *"Overall posture: HIGH RISK…"*). There is no external-LLM
  code path (`services/insights.py`).

---

## Final list — anything that does NOT work as the report says

The pipeline the report describes works end-to-end; Part 4 matches exactly.
The only deviations are in the response-body ML detector, and they are narrow:

1. **Form-urlencoded credentials in a response body are not detected by the ML
   classifier** (the regex fallback catches them). Narrow — response bodies are
   seldom form-encoded.
2. **AWS access-key IDs (`AKIA…`) are not detected by the ML classifier** (the
   regex fallback flags them as credentials). ML covers JSON/env/HTML password
   fields and provider keys such as Stripe, but has no `AKIA…` rule.
3. **spaCy person-name PII only fires for a JSON name field accompanied by a
   contact/identity field** (by design). A name on its own, or a name in free
   prose, is not flagged as PII. This is a precision choice, not a failure, but
   is worth stating plainly in a viva: spaCy here is a confirmation gate, not a
   general name finder.

Not deviations (verified as intended behaviour): the ML detector does not flag
the canonical Visa **test** card or the canonical **example** IBAN — it suppresses
known documentation values and still flags real cards/IBANs.
