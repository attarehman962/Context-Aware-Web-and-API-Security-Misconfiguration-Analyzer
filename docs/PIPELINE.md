# CAWASMA — End-to-end pipeline walkthrough

This document maps the whole scan pipeline, from the user clicking **Start
scan** to the finished report. Every statement is drawn from the code and cited
as `path:line`. It was written against `main` at commit `61e003a`.

Plain-English conventions used below: "legacy `@rule` check" means a check in
the older catalogue that is scored with the interim multiplier formula;
"spec-registry check" means a check in `config/checks.yaml` that is scored with
CVSS v3.1 environmental metrics. Both run in the same scan.

---

## 1. One-page overview

### Flowchart

```mermaid
flowchart TD
    A["User fills the scan form<br/>(frontend/src/components/new-scan-form.tsx)"] --> B["POST /api/scan<br/>start_scan (api/routes/contract.py:65)"]
    B --> C{"Checks:<br/>rate limit 5/min,<br/>https + SSRF,<br/>authorisation_confirmed"}
    C -- rejected --> C1["400 / 422 / 429 / 503 error envelope"]
    C -- ok --> D["create_scan row (status QUEUED)<br/>services/scan_service.py"]
    D --> E["queue_scan -> Celery task cawasma.run_scan<br/>services/scan_dispatch.py:24"]
    E --> F["Worker runs run_scan_async<br/>services/scan_runner.py:47 (status RUNNING)"]
    F --> G["run_pipeline<br/>core/pipeline.py:498"]

    G --> G1["seed fetch (unreachable -> ScanError -> FAILED)"]
    G1 --> G2["crawl: discover endpoints<br/>core/crawler.py:140"]
    G2 --> G3["host probes: TLS (SSLyze/ssl) + HTTP->HTTPS"]
    G3 --> H["per endpoint (bounded concurrency):"]
    H --> H1["GET fetch via safe engine<br/>core/engine.py"]
    H1 --> H2["classify path -> sensitivity class<br/>core/sensitivity.py"]
    H2 --> H3["classify body -> signals<br/>core/body_classifier.py"]
    H3 --> H4["run checks: spec-registry + legacy @rule"]
    H4 --> H5["score each finding<br/>core/cvss.py"]
    H5 --> I["correlate attack chains<br/>core/chains.py:108"]
    I --> J["persist_result: endpoints, findings, TLS,<br/>chains, ai_insight (services/result_service.py:83)"]
    J --> K["status DONE; progress 100"]

    F -. per-step progress write .-> P["Scan.progress_detail"]
    P -. SSE polls DB .-> Q["GET /api/scan/{id}/events<br/>api/routes/contract.py:176"]
    Q --> R["Dashboard live status<br/>use-live-scan.ts"]
    K --> S["GET /api/results/{id}<br/>+ /export json|csv|html|pdf"]
    S --> T["Results + finding detail views<br/>+ report downloads"]
```

### Stage table

| # | Stage | What it does | Main file | Main function / class | Input | Output |
|---|-------|--------------|-----------|-----------------------|-------|--------|
| a | Dashboard form | User enters target + options, ticks authorisation, submits | `frontend/src/components/new-scan-form.tsx` | `onSubmit` (line 86), `useCreateScan` | Form fields | `POST /api/scan` request body |
| b | API: start scan | Validate, rate-limit, SSRF-check, create DB row, dispatch | `backend/app/api/routes/contract.py:65` | `start_scan` | `ScanRequest` | `202` + `ScanStatus`, QUEUED scan row |
| c | Celery worker | Run the scan, move QUEUED→RUNNING→DONE/FAILED, publish progress | `backend/app/services/scan_runner.py:47` | `run_scan_async` | scan id | scan rows written, status transitions |
| d | HTTPS engine | Safe async httpx fetches: SSRF, scope, size cap, passive mode | `backend/app/core/engine.py:160` | `HttpEngine`, `PinnedNetworkBackend` | URL + method | `ScanResponse` |
| e | Crawler | Discover endpoints (HTML, JS, wordlist, recursion) | `backend/app/core/crawler.py:92` | `Crawler.crawl` (line 140) | seed URL | `list[DiscoveredEndpoint]` |
| f | Check registry | Register + run 25 spec checks and 58 legacy rules | `backend/app/core/checks/registry.py`, `checks/base.py` | `run_spec_checks`, `run_checks` | `ScanResponse` + context | `RawFinding`s |
| g | Sensitivity classifier | Path → CRITICAL/HIGH/MEDIUM/LOW with reasons | `backend/app/core/sensitivity.py:233` | `SensitivityClassifier.classify` (line 265) | URL path | `ClassificationResult` |
| h | Body classifier | Body → CREDENTIALS/PII/FINANCIAL/INTERNAL_IP signals | `backend/app/core/body_classifier.py:113` | `classify_response`, `classify_body` | response body | `BodyClassification` |
| i | CVSS engine | Base vector → environmental score (or interim formula) | `backend/app/core/cvss.py` | `score_finding`, `environmental_score`, `compute_score` | base vector + class + signals | `ContextScore` / `ScoreResult` |
| j | Chain correlator | Combine findings into 5 attack-chain templates | `backend/app/core/chains.py:108` | `correlate` | findings + endpoints | `list[DetectedChain]` |
| k | Storage | Persist endpoints, findings, TLS, chains, insight | `backend/app/services/result_service.py:83` | `persist_result` | `ScanResult` | 10 DB tables |
| l | Executive summary | Deterministic in-process summary (no external AI) | `backend/app/services/insights.py:16` | `generate_insight` | `ScanResult` | `ai_insights` row |
| m | Results & reports | Results views + JSON/CSV/HTML/PDF export, redacted | `backend/app/core/reports.py`, `services/contract_service.py:333` | `export`, `render_html`, `render_pdf` | stored results | HTTP responses / files |

---

## 2. Stage-by-stage walkthrough

### a. Dashboard: the scan form

The home page renders the scan form: `frontend/src/app/page.tsx` renders
`NewScanForm` from `frontend/src/components/new-scan-form.tsx`.

The form collects a target URL, an **authorisation tick-box**, and advanced
options. The authorisation checkbox is `authorisation_confirmed`
(`new-scan-form.tsx:187-192`) and always starts unticked
(`new-scan-form.tsx:38`). The Start button is disabled until it is ticked:
`const canStart = values.authorisation_confirmed && !createScan.isPending`
(`new-scan-form.tsx:76`), and submit is blocked if the URL is invalid or the box
is unticked (`new-scan-form.tsx:89`). A hint, "Confirm authorisation to start.",
shows while it is unticked (`new-scan-form.tsx:293-295`).

Advanced options are `crawl_depth` (radio, line 229-232), `use_wordlist`
(line 241-244) and `passive_only` (line 250-253).

On submit the form calls `createScan.mutate(toScanRequest(values), ...)`
(`new-scan-form.tsx:94`) and, on success, navigates to
`/scans/{scan_id}` (`new-scan-form.tsx:97`). `useCreateScan`
(`frontend/src/lib/queries.ts`) wraps `createScan`
(`frontend/src/lib/api.ts:52`), which sends
`POST /api/scan` with a JSON body (`api.ts:56-60`). The request body carries
`url`, `authorisation_confirmed`, `crawl_depth`, `use_wordlist` and
`passive_only` (the `ScanRequest` contract).

### b. API: `POST /api/scan`

Route: `start_scan` in `backend/app/api/routes/contract.py:65`, returning `202`
(`contract.py:60`).

1. **Rate limit (5 / minute).** `await check_scan_rate_limit(request)`
   (`contract.py:78`). The limit value is `SCAN_RATE_LIMIT = "5/minute"`
   (`backend/app/config.py:88`). It is a fixed window counted per client IP in
   Redis (`INCR` + `EXPIRE`), falling back to a per-process counter if Redis is
   down (`backend/app/services/rate_limit.py`, module docstring + `hit`). Over
   the limit returns `429`.
2. **Target validation + SSRF.** `validate_target_url(body.url)` then
   `validate_url_ssrf(body.url)` (`contract.py:85-88`); failures become `400
   INVALID_TARGET` (`contract.py:89-92`). HTTPS-only and public-IP are enforced
   here as UX; the engine re-checks every request later (`contract.py:86-87`).
3. **Authorisation check.** The schema field `authorisation_confirmed:
   Literal[True]` (`backend/app/api/schemas/contract.py:80`) with a validator
   that rejects anything that is not JSON boolean `true`
   (`schemas/contract.py:86-93`), so `1`/`"true"` are refused with `422`.
4. **DB record.** `scan_service.create_scan(...)` with `dispatch=False`
   (`contract.py:94-104`). The options stored include
   `runner = "api" if settings.RUN_SCANS_INLINE else "celery"`
   (`contract.py:101`). The new row starts `QUEUED`.
5. **Hand-off to Celery.** If `RUN_SCANS_INLINE` it runs as a FastAPI background
   task (`contract.py:107-108`); otherwise `scan_dispatch.queue_scan(scan.id)`
   (`contract.py:111`). If the broker is down, `QueueUnavailable` → the scan is
   marked FAILED and the API answers `503 QUEUE_UNAVAILABLE`
   (`contract.py:112-120`). A `Location: /api/results/{id}` header is set
   (`contract.py:122`).

Queuing uses the scan id as the Celery task id so it can be revoked later:
`run_scan.apply_async(args=[str(scan_id)], task_id=str(scan_id), ...)`
(`backend/app/services/scan_dispatch.py:28-30`).

### c. Celery worker and scan states

The task is `cawasma.run_scan` (`backend/app/workers/tasks.py:38-51`); it is a
thin wrapper that calls `asyncio.run(_run_and_dispose(scan_id))`
(`tasks.py:50`), which calls `run_scan_async` and then disposes the DB engine so
each task gets a clean connection (`tasks.py:55-62`). The Celery app sets a hard
30-minute limit and a soft 25-minute limit (`backend/app/workers/celery_app.py:31-32`),
and validates the check registry when a worker starts (`celery_app.py:38-44`).

State transitions live in `run_scan_async`
(`backend/app/services/scan_runner.py:47`):

- The scan is loaded; if already `DONE`/`FAILED` it is ignored
  (`scan_runner.py:58-60`).
- If cancel was already requested, it goes straight to `FAILED` "Cancelled by
  the user." (`scan_runner.py:61-66`, constant `CANCELLED` at line 36).
- Otherwise `status = RUNNING`, progress 0 (`scan_runner.py:68-72`).
- The pipeline runs under `asyncio.wait_for(..., timeout=settings.SCAN_TIMEOUT)`
  (`scan_runner.py:92-102`); a timeout becomes a `ScanError` (`scan_runner.py:103-104`).
  `SCAN_TIMEOUT = 1200.0` seconds (`backend/app/config.py:86`).
- On success: `persist_result`, then `status = DONE`, progress 100
  (`scan_runner.py:105-111`).
- On any exception: `status = FAILED`; only `ScanError` messages are shown to the
  user, other errors become a generic message (`scan_runner.py:119-133`).

**Progress and SSE.** The pipeline reports progress through an async
`on_progress` callback (`scan_runner.py:76-86`). Each call checks
`cancel_requested` with a fresh read and raises `ScanCancelled` if set
(`scan_runner.py:81-82`), then writes `progress`, `current_stage` and
`progress_detail` and commits (`scan_runner.py:83-86`). Live status is served by
`scan_events` (`backend/app/api/routes/contract.py:176`), which streams
Server-Sent Events. `_events` re-reads the scan every `SSE_POLL_SECONDS` from a
fresh session and emits only when the shown state changes
(`contract.py:211-232`); it sends `retry: 3000` and a keep-alive comment every
15 s, and ends after `DONE`/`FAILED` (`contract.py:214`, `226`, `230-232`).
`SSE_POLL_SECONDS = 1.0` and `SSE_MAX_STREAMS_PER_CLIENT = 10`
(`backend/app/config.py:90-91`). The browser follows the stream in
`frontend/src/lib/use-live-scan.ts` and polls every 2 s while it is down (per
`CLAUDE.md`).

### d. HTTPS engine

`HttpEngine` (`backend/app/core/engine.py:160`) wraps one HTTP/2-capable httpx
client:

- **HTTP/2** is on: `httpx.AsyncHTTPTransport(http2=True, ...)`
  (`engine.py:197-201`).
- **Concurrency** is capped by a semaphore from
  `MAX_CONCURRENT_REQUESTS = 10` (`engine.py:186-187`, `config.py:61`); the
  transport's connection limits use the same number (`engine.py:200`).
- **Timeout** comes from `REQUEST_TIMEOUT = 15.0` s (`engine.py:209`,
  `config.py:56`); idempotent GET/HEAD/OPTIONS are retried `REQUEST_RETRIES = 1`
  time (`engine.py:365-378`, `config.py:65`).
- **Maximum response size.** Bodies are read streamed and cut off at
  `MAX_RESPONSE_SIZE = 5_000_000` bytes, setting `truncated`
  (`engine.py:381-403`, `config.py:57`).
- **SSRF guard, every hop.** Redirects are followed manually
  (`follow_redirects=False`, `engine.py:208`). Before each hop
  `validate_url_ssrf(current, ...)` runs (`engine.py:317-321`), and the connection
  itself goes through `PinnedNetworkBackend` (`engine.py:95`, installed at
  `engine.py:205`), which resolves the host, validates every address, and
  connects to a validated IP — so a name that is public at check time and
  private at connect time (DNS rebinding) is refused (`engine.py:111-135`). The
  SSRF rules block cloud-metadata addresses such as `169.254.169.254`
  (`backend/app/utils/security.py:32-43`, `_ip_is_disallowed` at line 75) and
  private / loopback / link-local / non-global addresses
  (`security.py:96-101`). `allow_private` relaxes private ranges for tests/eval
  only (`security.py:152-157`).
- **Scope.** The engine is created with `scope_host` (`engine.py:182`); `in_scope`
  refuses any URL whose scheme is not http(s) or whose host is not exactly the
  scope host (`engine.py:219-231`), and a redirect that leaves the scope is not
  followed (`engine.py:329-334`).
- **Passive mode.** With `passive_only`, only GET/HEAD are sent; anything else
  returns an error response (`engine.py:306-308`, `PASSIVE_METHODS` at line 42).
- **No cookies kept between requests.** The client is built with an empty,
  no-domain cookie jar (`engine.py:216`), and Set-Cookie headers are recorded on
  every redirect hop as metadata only — name and value length, never the value
  (`engine.py:416-422`).
- A bad target never raises: every outcome is a `ScanResponse`
  (`engine.py:299-363`).

State-changing routes are never requested; that rule is in the crawler (see
stage e).

### e. Crawler / endpoint discovery

`Crawler` (`backend/app/core/crawler.py:92`); entry point `crawl`
(`crawler.py:140`). Four strategies share one visited set
(`crawler.py:1-26`):

1. **HTML extraction** — `<a href>`, `<form action>` (with method), `<script
   src>`, `<link href>`, `<iframe src>` (`_extract_html`, `crawler.py:235-251`).
2. **JavaScript scan** — `fetch()`, `axios.*`, `baseURL`, and quoted API routes
   (`/api/`, `/rest/`, `/graphql`, `/vN/`), plus relative `api/…`/`rest/…`
   routes resolved against the root (`_JS_PATTERNS` / `_JS_RELATIVE`,
   `crawler.py:51-59`; `_extract_js`, `crawler.py:253-263`). It also reads the
   concrete, non-templated GET paths of any OpenAPI/Swagger document
   (`_add_openapi_paths`, `crawler.py:196-222`).
3. **Wordlist probing** — a small list in `backend/app/data/wordlist.txt`
   (34 lines), loaded as `PROBE_PATHS` (`backend/app/core/wordlist.py:25`);
   skipped in passive mode (`crawler.py:106-107`, `164-169`). A soft-404
   baseline is learned first with one random path so a catch-all SPA shell is
   not reported as `/.env` etc. (`_fetch_soft_404`, `crawler.py:265-271`).
4. **Recursive crawl** — breadth-first to the depth cap, each level fetched
   concurrently and processed in order for deterministic output
   (`crawler.py:145-161`).

Depth is the per-scan `crawl_depth`, never above the global cap:
`min(max_depth or MAX_CRAWL_DEPTH, MAX_CRAWL_DEPTH)` with `MAX_CRAWL_DEPTH = 2`
(`crawler.py:105`, `config.py:59`). Pages fetched are capped at
`MAX_CRAWL_PAGES = 50` (`config.py:66`) and endpoints at `MAX_ENDPOINTS = 200`
(`config.py:58`, used `crawler.py:124`, `150`). **State-changing routes are
never requested**: a path matching `_STATE_CHANGING` (create/delete/reset/drop/
logout/…) is skipped (`crawler.py:64-72`, applied at `crawler.py:191`, `220`).
Off-host links are logged and never fetched (`_in_scope`, `crawler.py:224-233`).

Each discovered endpoint is a `DiscoveredEndpoint` dataclass (url, path, method,
`discovered_by`) (`crawler.py:75-83`); `discovered_by` is a `DiscoveryMethod`
enum (SEED / HTML / JAVASCRIPT / WORDLIST / RECURSIVE,
`backend/app/db/models/enums.py:41-48`). The crawler is database-free; the
service layer persists the endpoints later (stage k), where they become rows in
the `endpoints` table.

### f. Check registry and checks

Two check systems run side by side (`pipeline.py:11-18`).

**Spec-registry checks (25).** Defined in `config/checks.yaml` and implemented
one file per family under `backend/app/core/checks/spec/`. A check is registered
with `@register_check("AAA-NNN")`
(`backend/app/core/checks/registry.py:87`) and takes a `ScanResponse` and
`EndpointInfo`, returning `RawFinding`s (`registry.py:45-54`). Modules are
imported automatically by `load_implementations` (`registry.py:124-129`).
`run_spec_checks` runs every registered check of a given scope
(`registry.py:252-272`); whether a check fires is decided by its
`http_condition` plus its `applies_to` / `artifact` gates (`applies`,
`registry.py:209-233`). At startup an implementation with no spec stops the
process; a spec with no implementation is only warned (`registry.py:132-145`).
There are 25 registered implementations (confirmed by loading the registry) and
25 specs in `checks.yaml`.

**Legacy `@rule` checks (58).** The catalogue is data only:
`backend/app/core/checks/catalog.py` holds 58 `RuleMeta` entries and asserts the
count (`catalog.py:602-603`). Detection functions live in the per-category
modules and are registered with `@rule`
(`backend/app/core/checks/base.py:83-86`); `run_checks` runs them all
(`backend/app/core/checks/__init__.py:24-34`). The legacy base score is computed
from the vector, not the catalogue's hand-written score, because 31 entries
disagreed (`base.py:103-126`).

**The seven categories.** `FindingCategory`
(`backend/app/db/models/enums.py:51-60`) defines seven members: `HEADERS`,
`COOKIES`, `CORS`, `TLS`, `REST_API`, `AUTH`, `INFO_DISCLOSURE`. (The enum's
docstring says "eight" but lists seven — a stale comment; the members are
seven.)

One example legacy `@rule` per category:

| Category | Check | Function | File:line | Rule it applies |
|----------|-------|----------|-----------|-----------------|
| HEADERS | HDR-009 | `hdr_009_coop` | `checks/headers.py:19` | Missing `Cross-Origin-Opener-Policy` |
| COOKIES | CKI-004 | `cki_004_token_in_url` | `checks/cookies.py:38` | Session token passed in the URL |
| CORS | COR-001 | `cor_001_wildcard` | `checks/cors.py:15` | `Access-Control-Allow-Origin: *` |
| TLS | TLS-001 | `tls_001_legacy` | `checks/tls_rules.py:18` | Legacy TLS 1.0/1.1 offered |
| REST_API | API-002 | `api_002_trace` | `checks/rest_api.py:32` | HTTP TRACE method enabled |
| AUTH | AUT-001 | `aut_001_basic` | `checks/auth.py:23` | HTTP Basic authentication in use |
| INFO_DISCLOSURE | INF-001 | `inf_001_internal_ip` | `checks/info_disclosure.py:13` | Internal IP in the response |

**Where the counts live.** 58 catalogue checks: `catalog.py` (`CATALOG` dict,
line 48; assert at line 602). 25 specs: `config/checks.yaml`, loaded by
`load_specs` (`registry.py:114-116`). `checks.yaml` adds 4 spec-only ids not in
the catalogue — HDR-013, HDR-014, INF-007, TLS-009 — so the union is 62
(verified by loading both). The pipeline scores the spec checks with
environmental metrics and the remaining legacy rules with the interim formula
(`pipeline.py:11-18`).

### g. Endpoint sensitivity classifier (NLP)

`SensitivityClassifier` (`backend/app/core/sensitivity.py:233`); classification
in `classify` (`sensitivity.py:265`). It is a hybrid: a deterministic keyword
layer that is authoritative for the reasons, and an optional embedding layer that
only blends confidence (`sensitivity.py:1-15`).

- **Path tokenising.** `raw_tokens` splits the lowercased path on `/-_.?=&` and
  drops pure-digit tokens (`sensitivity.py:200-206`). `_tokenize` then expands
  abbreviations (`sensitivity.py:209-220`).
- **16-term abbreviation dictionary.** `_ABBREVIATIONS`
  (`sensitivity.py:29-46`) maps 16 short tokens to full forms — for example
  `usr→user`, `auth→authentication`, `pwd→password`, `txn→transaction`,
  `acct→account`. Caller-supplied expansions take priority
  (`sensitivity.py:218`).
- **Keyword families → class.** `_KEYWORD_RULES` (`sensitivity.py:51-152`) maps
  token families to a class and a human reason, in priority order (CRITICAL
  first). Matching allows an exact token or a substring for keywords of length
  ≥ 4 (`_family_match`, `sensitivity.py:223-230`). The winning class is the
  highest-ranked matched family (`sensitivity.py:283-285`); families are also
  returned for `applies_to.sensitivity_family` (`FAMILY_NAMES`,
  `sensitivity.py:156-164`).
- **all-MiniLM-L6-v2 embeddings, anchors, cosine similarity.** If
  `sentence-transformers` is installed, `SentenceTransformer("all-MiniLM-L6-v2")`
  is loaded once and each class's anchor phrase is encoded
  (`sensitivity.py:244-254`). `_ANCHORS` holds one phrase per class
  (`sensitivity.py:174-179`). At classify time the path is encoded and compared
  to each anchor with a normalised dot product (cosine similarity)
  (`sensitivity.py:297-306`). The keyword **class is kept**; the embedding only
  averages into the confidence, with a small bonus when it agrees
  (`sensitivity.py:307-313`).
- **Fallback.** The embedding layer is optional; without it the classifier uses
  the keyword layer alone (`sensitivity.py:244-258`, `_try_load_model`).
- **Output.** `ClassificationResult(context_class, confidence, reason, families)`
  (`sensitivity.py:182-197`); `context_class` is `ContextClass` LOW / MEDIUM /
  HIGH / CRITICAL. The pipeline prefers the ML module's class when it loads and
  conforms, keeping the built-in reasons (`pipeline.py:379`, `709-724`).

### h. Response-body classifier

`classify_response` (`backend/app/core/body_classifier.py:113`) calls the ML
contract classifier `app.ml.body_classifier.detect` when it imports, else the
built-in `classify_body` (`body_classifier.py:129-131`, `156-163`); a classifier
exception falls back too (`body_classifier.py:142-143`). Built-in detection is
regex-based, no model dependency (`body_classifier.py:1-10`).

- **Four signal groups.** `BodyClassification` has `credentials`, `pii`,
  `financial`, `internal_ip` (`body_classifier.py:89-97`); the ML signal names
  are CREDENTIALS / PII / FINANCIAL / INTERNAL_IP (`_SIGNAL_FIELDS`,
  `body_classifier.py:105-110`).
- **Regex patterns.** Credentials: JWT, AWS `AKIA…`, PEM private-key header, and
  `key/secret/token/password = …` (`_CRED_PATTERNS`, `body_classifier.py:23-32`).
  PII: email, SSN `###-##-####`, grouped/E.164 phone numbers
  (`body_classifier.py:33-40`, checked at line 180). Financial: money with a
  currency/cents, IBAN (mod-97 validated), and card candidates validated with
  the **Luhn** checksum and a brand-prefix test (`body_classifier.py:41-55`,
  `_iban_ok` line 58, `_card_ok`/`_luhn_ok` lines 67-86, used lines 187-197).
  Internal IP: RFC-1918 ranges (`_PRIVATE_IP`, `body_classifier.py:51-55`,
  checked at line 199).
- **spaCy NER for names, and its fallback.** The built-in classifier in
  `core/` uses regex only. Name detection via spaCy NER lives in the ML module
  `backend/app/ml/body_classifier.py` (Asim's), reached through the contract at
  `body_classifier.py:129-141`; when that module cannot be imported the engine
  falls back to the regex-only built-in (`body_classifier.py:156-163`), so the
  scanner never depends on spaCy.
- **Redaction.** Detected secrets are never returned raw. The built-in evidence
  is a redacted, truncated snippet via `safe_evidence(body, max_len=300)`
  (`body_classifier.py:205-207`); the ML path joins already-redacted detections
  and truncates to 300 chars (`body_classifier.py:151-152`).
- **Bonus and force-critical.** Each present signal adds its `RESPONSE_BONUS`
  (`backend/app/core/cvss.py:40-45`, applied `body_classifier.py:149`,
  `177`…). `force_critical` is a property that is true when credentials are
  present (`body_classifier.py:99-102`).

### i. Context-aware CVSS engine

Two scoring paths, kept strictly apart (`backend/app/core/cvss.py:1-15`).

**Environmental path (spec-registry checks).** `score_finding`
(`cvss.py:231-242`) looks up the check's base vector from `checks.yaml`
(`spec_for(...).base_cvss_vector`) and calls `environmental_score`
(`cvss.py:196-228`):

1. The base vector is parsed and checked to be a CVSS v3.1 base vector
   (`cvss.py:207-210`).
2. `security_requirements` (`cvss.py:164-193`) sets CR/IR/AR. The endpoint class
   row from `config/cvss_mapping.yaml` is the starting point, and each body
   signal can only raise a requirement (`combine: max`, ordered L < M < H, `X`
   adds nothing) (`cvss.py:181-192`; mapping file lines 8-29). **The highest
   wins.** For example HIGH is `CR:H, IR:M, AR:M` and CREDENTIALS is
   `CR:H, IR:H, AR:M` (`cvss_mapping.yaml:14`, `20`).
3. The requirements are appended to the vector as `/CR:../IR:../AR:..` (always
   all three, `X` included) and scored by the **`cvss` library** `CVSS3(vector)`;
   the formula is not re-implemented (`cvss.py:204`, `213-215`).
4. The result is a `ContextScore` with `vector`, `base_score`, `final_score`,
   severity bucket and machine-readable `score_reasons`
   (`cvss.py:111-131`, `216-228`). Severity buckets follow CVSS v3.1
   (`severity_bucket`, `cvss.py:133-139`).

**Interim path (legacy rules without a spec).** `compute_score`
(`cvss.py:72-97`): `final = round(min(10, base × multiplier + response_bonus),
1)`. Multipliers are CRITICAL 2.0 / HIGH 1.5 / MEDIUM 1.0 / LOW 0.6
(`CONTEXT_MULTIPLIERS`, `cvss.py:31-37`); the body bonus applies only to
`_BONUS_RULES` (`pipeline.py:65`, `443`).

**The `force_critical` rule (API-013 and INF-003 only).** In the pipeline,
`_FORCE_CRIT_RULES = {"API-013", "INF-003"}` (`pipeline.py:67`) and
`force = (raw.rule_id in _FORCE_CRIT_RULES) and body_class.credentials`
(`pipeline.py:444`). When true, `compute_score` sets severity CRITICAL and
`final = max(final, 9.0)` (`cvss.py:88-90`). It only exists on the interim
(legacy) path; the environmental `score_finding` has no force-critical step.

**What is stored** (per finding, `services/result_service.py:132-156`, columns
in `db/models/finding.py`): `cvss_vector` + `base_score` (official base, lines
69-70), `final_vector` + `final_score` (context-aware, lines 75-80),
`score_reasons` (line 80), `severity_bucket` (line 83),
`cawasma_context_multiplier` and `response_bonus` (interim only, lines 73-74),
plus `owasp_map`, `cwe_map`, redacted `evidence`. Which method scored it is
visible from whether `final_vector`/`score_reasons` are present (environmental)
or the multiplier/bonus are (interim).

### j. Attack-chain correlator

Templates come from `config/chains.yaml` (format 1.1); logic in
`correlate` (`backend/app/core/chains.py:108-159`).

**The five templates** (`config/chains.yaml:13-86`):

| Id | Name | Groups (any-of per group) | Scope | Composite vector → score |
|----|------|---------------------------|-------|--------------------------|
| C001 | Session theft via XSS | `[CKI-001]`, `[HDR-002, HDR-013]` | same_host | `…/S:C/C:H/I:H/A:N` → **9.3** CRITICAL |
| C002 | Error disclosure + version banner | `[API-004, INF-007]`, `[HDR-007, HDR-008]` | same_host | `…/AC:H/…/C:L/I:L/A:L` → **5.6** MEDIUM |
| C003 | Credentialed CORS read on sensitive API | `[COR-002, COR-003]` | same_endpoint | `…/C:H/I:H/A:N` → **8.1** HIGH |
| C004 | Credential interception on login | `[HDR-001]`, `[TLS-005]` | same_host | `…/AC:H/…/C:H/I:H/A:N` → **6.8** MEDIUM |
| C005 | Exposed config leaks live credentials | `[INF-003, INF-004]` | same_endpoint | `…/S:C/C:H/I:H/A:H` → **10.0** CRITICAL |

**How a match is found** (`chains.py:108-159`). For each template, for each
"scope unit" (one endpoint, one host, or the whole scan — `_units`,
`chains.py:79-105`), a chain fires only when **every** group has at least one
member finding in that unit (`chains.py:117-121`). Extra gates: if the template
sets `endpoint_sensitivity`, at least one endpoint in the unit must have a
matching class (`chains.py:124-130`); if it sets `body_signals`, a member
endpoint must carry a matching signal (`chains.py:132-141`). C003 requires
`endpoint_sensitivity: [HIGH, CRITICAL]` (`chains.yaml:50`); C005 requires
`body_signals: [CREDENTIALS]` (`chains.yaml:81`). A chain fires at most once per
template per unit, in template order (`chains.py:113-115`).

**The composite score** is the CVSS v3.1 base score of the template's
`composite_cvss_vector`, taken straight from the spec — not a multiplier
(`chains.py:148-149`; `spec.score` on the `ChainSpec`). The validator guarantees
the composite is above every member (`chains.py:14-16`). Each member finding's
evidence is annotated with the chains it belongs to (`_mark_chain_members`,
`pipeline.py:698-706`), and chains are stored as their own rows (stage k).

### k. Storage: the database tables and migrations

Persistence is `persist_result` (`backend/app/services/result_service.py:83`),
writing inside the worker's transaction. The models register ten tables:

| Table | Model file | Holds |
|-------|-----------|-------|
| `scans` | `db/models/scan.py` | One scan: target, status, progress, options, timings, error |
| `endpoints` | `db/models/endpoint.py` | One discovered endpoint: url/path/method, status, sensitivity class + confidence + reasons, `body_signals` JSON, `discovered_by` |
| `findings` | `db/models/finding.py` | One finding: check id, category, class, `cvss_vector`+`base_score`, `final_vector`+`final_score`, `score_reasons`, severity, OWASP/CWE maps, redacted evidence, impact, recommendation |
| `headers` | `db/models/header.py` | Security-relevant response headers kept per endpoint (allow-list, `result_service.py:33-49`) |
| `cookies` | `db/models/cookie.py` | Cookie metadata only: name, value length, HttpOnly/Secure/SameSite, domain, path |
| `tls_info` | `db/models/tls.py` | Host TLS: protocols, weak ciphers, issues, negotiated protocol/cipher, certificate facts |
| `attack_chains` | `db/models/attack_chain.py` | One detected chain: code, name, composite score + vector, severity, evidence |
| `chain_findings` | `db/models/attack_chain.py` (`chain_findings`) | Association table linking chains to their member findings |
| `ai_insights` | `db/models/ai_insight.py` | The executive summary row (`provider = "builtin"`) |
| `feedback` | `db/models/feedback.py` | User feedback on a finding (analyst rating) |

Table names are set with `__tablename__` in each model; `chain_findings` is the
many-to-many association imported alongside `AttackChain`
(`db/models/__init__.py:11`). What `persist_result` writes: endpoint rows with
their headers and cookies (`result_service.py:87-120`), finding rows with the
full score breakdown (`result_service.py:125-159`), one TLS row if the host was
reachable (`result_service.py:162-179`), chain rows linked to exactly their
member findings (`result_service.py:182-197`), and one `AiInsight`
(`result_service.py:200-206`).

**Alembic migrations** (`backend/migrations/versions/`):

- `0001_initial_schema.py` — initial schema.
- `0002_tls_weak_ciphers_and_issues.py` — TLS weak ciphers and issues columns.
- `0003_finding_environmental_vector.py` — the finding's environmental vector /
  reasons columns.
- `0004_attack_chain_vector_evidence.py` — attack-chain composite vector +
  evidence.
- `0005_scan_progress_detail_cancel.py` — `progress_detail` and the cancel flag.

Schema changes go through Alembic; models use `JSONType` (JSONB on Postgres,
JSON on SQLite) to stay portable (`CLAUDE.md`, Conventions).

### l. Built-in executive summary

`generate_insight` (`backend/app/services/insights.py:16`) writes a short
summary from the scan's own stats — it is **not** an external LLM call
(`insights.py:1-7`). It derives an overall posture from the critical/high counts
(`insights.py:26-33`), lists the endpoint and finding counts by severity
(`insights.py:35-40`), the top three findings by context-aware score
(`insights.py:42-50`), any attack chains with their composite scores
(`insights.py:52-58`), and a remediation line when criticals exist
(`insights.py:60-64`). The result is stored as one `ai_insights` row with
`provider="builtin"` (`result_service.py:200-206`).

### m. Results and reports

**Views.** `GET /api/results/{scan_id}` (`contract.py:241`) always returns `200`
for a known scan; `findings` and `chains` stay empty until `DONE`
(`contract.py:263-266`). It supports severity/category/owasp/in-chain filters and
paging (`contract.py:244-282`). One finding with its full breakdown is
`GET /api/results/{id}/findings/{finding_id}` (`get_finding`,
`contract.py:294`). Scan history is `GET /api/scans` (`list_scans`,
`contract.py:366`). On the frontend, `/scans/[id]`
(`frontend/src/app/scans/[id]/page.tsx`) renders `ScanResultsView`, which shows
live status while running and the findings when done; the finding detail is
`frontend/src/components/results/finding-detail.tsx` and the list is
`findings-list.tsx`.

**Exports.** `GET /api/results/{id}/export?format=json|csv|html|pdf`
(`export_results`, `contract.py:319`). Export is only allowed when the scan is
`DONE`, else `409` (`contract.py:331-336`). `contract_service.export`
(`services/contract_service.py:333-344`) renders: JSON by dumping the contract
model; CSV via `_csv`; HTML via `render_html`; PDF via `render_pdf`. Media types
are in `MEDIA_TYPES` (`contract_service.py:325-329`) and the response is sent as
an attachment (`contract.py:341-345`).

**Reports and redaction.** `render_html` / `render_pdf` are in
`backend/app/core/reports.py`; the PDF is the same HTML rendered through
WeasyPrint, which raises `ReportFormatUnavailable` if its native libraries are
absent (`reports.py:6-7`, `161-168`; surfaced as `501 FORMAT_UNAVAILABLE`,
`contract.py:339-340`). Evidence is redacted when stored (`result_service.py`
uses `redact_text` / `_redacted`, lines 52-61, 138, 151) and again at export via
`redact_evidence` (`reports.py:121`). The HTML/PDF report also shows the score
story (`score_story`, `reports.py:58`).

---

## 3. Worked trace of one finding — HDR-004 on VAmPI `/users/v1/_debug`

HDR-004 is "Missing or Weak X-Content-Type-Options". It is a **spec-registry**
check: it is registered in `backend/app/core/checks/spec/security_headers.py`
(the id-to-header map at line 33, factory registration at line 66) and specified
in `config/checks.yaml` with base vector
`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` (base score **4.3**). So it is
scored with environmental metrics, not the interim formula.

Trace from request to report:

1. **Discovery.** The crawler finds `/users/v1/_debug` (VAmPI exposes it; it is
   a GET route, so it is kept) — `Crawler.crawl` → `_add`
   (`crawler.py:140`, `117`).
2. **Fetch.** `_analyse_endpoint` does `engine.fetch(de.url, method="GET")`
   (`pipeline.py:368`). The response has no `X-Content-Type-Options` header.
3. **Path classification.** `classifier.classify("/users/v1/_debug")`
   (`pipeline.py:375`). The token `users` matches the user/account family, so the
   class is **HIGH** (`sensitivity.py:109-113`, example trace).
4. **Body classification.** `/users/v1/_debug` on VAmPI returns the user table,
   which contains credentials and personal data, so
   `classify_response` returns signals **CREDENTIALS + PII**
   (`pipeline.py:380-382`, `body_classifier.py:113`).
5. **Check fires.** `run_spec_checks` runs HDR-004; its `http_condition` (missing
   or non-`nosniff`) holds, so it returns a `RawFinding`
   (`pipeline.py:427-439`, `registry.py:252-272`).
6. **Scoring.** `_spec_findings` calls `score_finding(raw, HIGH, {CREDENTIALS,
   PII})` (`pipeline.py:211`). `security_requirements` takes the max per metric:
   HIGH gives `CR:H/IR:M/AR:M`, CREDENTIALS gives `CR:H/IR:H/AR:M`, PII gives
   `CR:H/IR:M/AR:X` → **CR:H / IR:H / AR:M** (`cvss_mapping.yaml:14`, `20`, `22`;
   `cvss.py:181-192`). The `cvss` library scores
   `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N/CR:H/IR:H/AR:M`:
   base **4.3**, environmental **final 5.0**, severity MEDIUM. (Verified by
   running `environmental_score`.)
7. **Storage.** The finding is stored with `cvss_vector` + `base_score=4.3`,
   `final_vector` (the vector with `/CR:H/IR:H/AR:M`), `final_score=5.0`,
   `score_reasons` and `severity_bucket=MEDIUM`
   (`result_service.py:140-148`).
8. **Report.** It shows in the results list and finding detail with base 4.3 and
   context-aware 5.0, and in the HTML/PDF export with the score story (stage m).

**Same check on the public root page.** On `/` (a public, LOW/MEDIUM page with no
sensitive body signals), `security_requirements` returns `CR:X/IR:X/AR:X` (LOW is
the neutral baseline, `cvss_mapping.yaml:10`), so the environmental score equals
the base: **final 4.3** (`reasons` include `no-context-change`, `cvss.py:216-217`).
Verified by running `environmental_score` at LOW/MEDIUM with no signals.

**Why `force_critical` does not apply.** Two independent reasons: (1) HDR-004 is
scored by the environmental path (`score_finding`), which has no force-critical
step at all; the force rule lives only in the interim `compute_score`
(`cvss.py:88-90`). (2) Even on the interim path, HDR-004 is not in
`_FORCE_CRIT_RULES = {"API-013", "INF-003"}` (`pipeline.py:67`, `444`), so the
credentials in the body do not raise this header finding. Credential exposure
forces CRITICAL only for the two credential-exposure checks API-013 and INF-003.

---

## 4. CI/CD pipeline

All CI is one workflow, `.github/workflows/ci.yml` (`name: CI`, line 1). It runs
on pushes to `main` and on pull requests (`ci.yml:6-8`), with concurrency that
cancels superseded runs (`ci.yml:11-13`). Jobs are independent:

| Job | Trigger | What must pass |
|-----|---------|----------------|
| `branch-name` (line 16) | PRs only (`if: github.event_name == 'pull_request'`, line 18) | The head branch matches `^(atta\|asim\|neelam)/p[0-9]{2}-[a-z0-9-]+$` or `^(atta\|asim\|neelam)/fix-(atta\|asim\|neelam)-p[0-9]{2}-[a-z0-9-]+$` (`ci.yml:27-33`) |
| `backend-lint` (line 34) | always | `ruff check` (line 49), `ruff format --check` (line 51), `mypy` (line 53), `python scripts/validate_specs.py all` (line 55), `python scripts/export_openapi.py --check` (line 57) |
| `backend-test` (line 59) | always | Against a `postgres:16-alpine` service (lines 62-80): `alembic upgrade head` (line 95), `alembic check` (line 97), `alembic downgrade base` (line 99), `pytest -q` (line 101) |
| `frontend` (line 105) | always | `npm ci` (120), ESLint `npm run lint` (122), Prettier `npm run format:check` (124), `npm run typecheck` (126), `npm test` Vitest (128), `npm run build` (130), Playwright e2e on the mock API `npm run test:e2e` (136) |
| `frontend-e2e-eval` (line 149) | always | Starts VAmPI (TLS front) + CAWASMA api/worker via `frontend/scripts/eval-stack.sh` (line 163), then the full flow `npm run test:e2e:real -- eval-flow` against the real stack (line 177) |

**Docker Compose — the full stack.** `docker-compose.yml` defines the services:
`postgres` (line 34), `redis` (line 53), `api` (line 65, runs migrations then
`uvicorn app.main:app`, lines 7-9 of the service block), `worker` (line 88, runs
`celery -A app.workers.celery_app.celery_app worker`), and `frontend` (line 111,
behind the `frontend` profile, line 112). `make up` builds and starts the whole
app and waits for healthchecks; `make up-backend` starts the backend only
(`CLAUDE.md`, Commands).

**Test targets.** Backend tests run on host SQLite (`make test`) or against
Postgres as CI does (`TEST_DATABASE_URL=...`). Eval targets come up with
`docker-compose.eval.yml` on an isolated network; the vertical-slice demo adds
`docker-compose.demo.yml`; a per-scan eval target uses
`docker-compose.eval-scan.yml` (all at repo root). The CI real-stack job builds
VAmPI behind a TLS front via `frontend/scripts/eval-stack.sh`.

---

## 5. Folder map

```
cawasma/
├── backend/                 FastAPI + Celery backend (Atta/Asim)
│   ├── app/
│   │   ├── core/            DB-free scanner: engine, crawler, checks/, cvss,
│   │   │                    reports, sensitivity + body classifiers, chains, tls, pipeline
│   │   ├── api/             routes/ (contract.py, health.py) + schemas/ (Pydantic contract)
│   │   ├── db/              base (JSONType), session, models/ (10 tables)
│   │   ├── workers/         celery_app.py, tasks.py (cawasma.run_scan)
│   │   ├── ml/              sensitivity.classify + body_classifier.detect (Asim)
│   │   ├── services/        orchestration + persistence (scan_runner, result_service, …)
│   │   ├── utils/           validators, security (SSRF), redaction, logging
│   │   └── data/            wordlist.txt
│   ├── migrations/          Alembic (0001–0005)
│   ├── scripts/             seed.py, reset.py, validate_specs.py, export_openapi.py
│   └── tests/               unit/ integration/ api/ checks/ fixtures/
├── frontend/                Next.js 16 dashboard (Neelam): src/app, src/components, src/lib
├── config/                  checks.yaml, cvss_mapping.yaml, chains.yaml (Asim), postgres init
├── docs/                    project documentation (this file lives here)
├── eval/                    targets, ground truth, labels, harness, results (Asim)
├── scripts/                 repo-level scripts (clean_machine_check.sh, …)
├── docker-compose*.yml      app, eval, eval-scan, demo stacks
├── Makefile                 up / test / lint / migrate / seed / … 
└── CLAUDE.md, README.md, CHANGELOG.md
```

---

## 6. Viva quick sheet

1. **What is CAWASMA's main idea?** Prioritisation, not detection: the same
   misconfiguration scores differently by where it occurs and what the response
   returns. Show the two scoring paths in `backend/app/core/cvss.py:1-15`.

2. **How does a scan start, end to end?** Form → `POST /api/scan` → DB row
   (QUEUED) → Celery `cawasma.run_scan` → `run_pipeline`. Show
   `api/routes/contract.py:65` and `workers/tasks.py:38`.

3. **How is the user stopped from scanning without permission?** The request must
   carry `authorisation_confirmed: true` (JSON boolean only), enforced by the
   schema. Show `api/schemas/contract.py:80-93`; the UI blocks submit at
   `new-scan-form.tsx:76`.

4. **What stops the scanner attacking an internal host (SSRF)?** Every hop is
   SSRF-checked and the connection is pinned to a validated IP (DNS-rebinding
   safe); cloud-metadata and private IPs are blocked. Show `core/engine.py:111-135`,
   `317-321`, and `utils/security.py:75-101`.

5. **How are endpoints discovered?** Four strategies — HTML, JS/OpenAPI,
   wordlist, recursion — bounded by depth/pages/endpoints, skipping
   state-changing routes. Show `core/crawler.py:140` and `64-72`.

6. **How is an endpoint's sensitivity decided?** Keyword families over tokenised
   path (authoritative), optional all-MiniLM-L6-v2 cosine similarity blends
   confidence only. Show `core/sensitivity.py:265`, `51-152`, `174-179`.

7. **What does the abbreviation dictionary do?** Expands 16 short tokens
   (`usr→user`, `pwd→password`, …) so paths match keyword families. Show
   `core/sensitivity.py:29-46`.

8. **How does the body classifier find sensitive data without leaking it?**
   Regex + Luhn/IBAN validation for four signal groups, spaCy NER for names in
   the ML module, and redacted evidence only. Show
   `core/body_classifier.py:23-55`, `67-86`, `205-207`.

9. **How does the context-aware score actually get computed?** The base vector
   gets CR/IR/AR from the class + signals (highest wins), and the `cvss` library
   recomputes the environmental score — no custom formula. Show `core/cvss.py:196-228`
   and `config/cvss_mapping.yaml`.

10. **Why keep base score and context-aware score separate?** The base score is
    the official, re-computable CVSS; the final score is the environmental
    re-score. Stored in different columns. Show `db/models/finding.py:69-80`.

11. **What is the `force_critical` rule and where does it apply?** Credential
    exposure forces CRITICAL, but only for API-013 and INF-003 on the interim
    path. Show `core/pipeline.py:67`, `444` and `core/cvss.py:88-90`.

12. **How are attack chains found and scored?** Each of five templates fires per
    scope unit when every group matches and the context gates pass; the score is
    the composite vector's base score. Show `core/chains.py:108-159` and
    `config/chains.yaml`.

13. **Is the "AI insight" an external LLM?** No — it is a deterministic,
    in-process summary with `provider="builtin"`. Show `services/insights.py:1-7`
    and `services/result_service.py:200-206`.

14. **How does live progress reach the browser?** The worker writes
    `progress_detail` each step; the SSE route polls the DB and emits on change.
    Show `services/scan_runner.py:76-86` and `api/routes/contract.py:211-232`.

15. **How many checks are there, and in what two systems?** 58 catalogue checks
    + 4 spec-only ids = 62; 25 are spec-registry (environmental scoring), the
    rest are legacy `@rule` (interim formula). Show `catalog.py:602-603`,
    `config/checks.yaml`, and `core/pipeline.py:11-18`.
```
