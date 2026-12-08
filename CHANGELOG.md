# Changelog

All notable changes to CAWASMA are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-08

First complete release: a defensive, black-box, HTTPS-only web and API
security misconfiguration scanner whose focus is context-aware prioritisation.

### Added
- Async scan engine (HTTP/2, bounded concurrency, SSRF guard re-checked on
  every redirect hop, passive GET/HEAD mode) and endpoint crawler
  (seed, HTML, JS, OpenAPI, wordlist; state-changing routes skipped).
- 62 misconfiguration checks (58 catalogue + 4 spec-only); 25 scored through
  CVSS v3.1 environmental metrics from approved specs, 37 via the interim
  formula.
- Context-aware scoring: endpoint sensitivity classifier
  (`all-MiniLM-L6-v2` with a keyword/abbreviation layer) and response-body
  signal detection (credentials, PII, financial, internal IP), combined into
  CVSS environmental security requirements.
- Attack-chain correlation (5 templates), JSON/CSV/HTML/PDF reports, Celery
  queue, live SSE scan status, and a Next.js dashboard.
- Evaluation harness benchmarking against OWASP ZAP and Nuclei.

### Changed
- Frontend: upgraded Next.js to 16.4.5 to clear the build-time security
  advisory that blocked `next build` on 16.4.3.

### Removed
- Optional external LLM URL-abbreviation integration and its API-key settings.
  The deterministic, in-process executive summary (`ai_insights`,
  `provider = "builtin"`) is retained and uses no external model.

### Security
- No secrets are committed; `.env` is git-ignored. Evidence is redacted before
  being logged, stored or reported.
