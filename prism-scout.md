# PRISM Scout

**Passive Security Recon Engine** — part of the PRISM security consultancy toolkit.

Discovers publicly visible security vulnerabilities in web applications through passive,
non-intrusive analysis of browser-observable artifacts. Designed for ethical client acquisition
and responsible disclosure outreach.

---

## What it scans

### Secrets & Credentials
Regex-based scanning across harvested JavaScript bundles and inline scripts — 23+ patterns covering AWS, GCP, Azure, OpenAI, Anthropic, Stripe, Twilio, SendGrid, GitHub, Slack, Firebase, Supabase, database connection strings, JWTs, and PEM private keys. Only bundles served from the target's own registered domain are scanned — third-party CDN files (Google Analytics, Microsoft auth, HubSpot, etc.) are excluded because the target cannot place secrets there and scanning them produces only false positives. Evidence is masked before storage (first 20 chars shown with surrounding code context for independent verification).

### Security Headers
Full HTTP response header audit: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, CORS misconfigurations, server version disclosure, and X-Powered-By leakage.

### Source Maps
Detection of publicly accessible `.js.map` files that expose full original source code including server-side logic, file structure, and business logic. Only flags maps served from the target's own domain — third-party CDN maps (e.g. HubSpot, Salesforce) are excluded.

### Cookies
Session and tracking cookie audit: missing `Secure` and `HttpOnly` flags, missing `SameSite` attribute, and overly broad cookie scope. Known tracking cookies (GA, Meta Pixel, Microsoft UET, Hotjar, etc.) are classified and excluded from security findings.

### Subresource Integrity (SRI)
Detects third-party scripts and stylesheets loaded without `integrity` attributes, which allows CDN compromise to silently inject malicious code into pages.

### DNS Security
- **Email authentication:** SPF, DKIM, and DMARC record audit including policy strictness and reporting configuration
- **CAA records:** Verifies Certificate Authority Authorization records restricting which CAs can issue TLS certificates
- **Subdomain enumeration:** Queries Certificate Transparency logs (crt.sh with automatic fallback to SSLMate Certspotter) and filters to actively-resolving subdomains

### Technology Fingerprinting
28 technology signatures across frameworks (React, Next.js, Vue, Nuxt, Angular, Svelte, Remix, Astro, Vite), CMS (WordPress, Shopify, Wix, Squarespace, Webflow, Ghost), CDN/hosting (Cloudflare, Vercel, Netlify, AWS CloudFront), UI libraries, analytics, auth providers (Auth0, Clerk), and backend services (Supabase, Firebase). Generates specific findings for high-risk stacks (WordPress plugin surface, Supabase RLS verification).

### API Endpoint Analysis
Analyses all XHR/fetch requests captured during page load: REST API versioning, GraphQL detection with optional introspection probe, sensitive path patterns (`/admin`, `/internal`, `/debug`, `/config`), API credentials leaked in URL query parameters, and a full summary of the observable API surface.

### OWASP Top 10 Passive Checks
GET requests to 18 well-known sensitive paths — `.env`, `.git/HEAD`, `.git/config`, `phpinfo.php`, `wp-config.php.bak`, `config.yml`, `config.json`, `.DS_Store`, `server-status`, and more. Also analyses `robots.txt` for inadvertently disclosed hidden paths, checks for `security.txt` as a positive signal, and probes admin panel accessibility.

### CORS Misconfiguration Analysis
Deep CORS policy testing: origin reflection probes (sends crafted `Origin` headers to detect blind reflection), null origin acceptance, wildcard-with-credentials conflicts. Goes beyond static header checks — actively tests server behavior.

### WAF Detection & Fingerprinting
22-vendor signature database covering Cloudflare, AWS WAF, CloudFront, Imperva, Akamai, F5 BIG-IP, Sucuri, Barracuda, Fortinet, Palo Alto, ModSecurity, Vercel, Netlify, Fastly, and more. Detects WAF presence via headers, cookies, and body patterns. Flags WAF version disclosure as a secondary finding.

### Content Security Policy (CSP) Deep Analysis
9-check CSP policy parser: `unsafe-inline` (with nonce/hash override detection), `unsafe-eval`, `data:`/`blob:` URI schemes, wildcard sources, missing `frame-ancestors`, deprecated `report-uri`, missing `base-uri`, permissive `object-src`, and HTTP sources. Also detects report-only mode without enforcement.

### LLM/AI Endpoint Detection
Novel scanner — no competing tool checks for exposed AI infrastructure. Probes for OpenAI-compatible API endpoints (`/v1/models`, `/v1/chat/completions`), LangServe/LangChain endpoints (`/invoke`, `/playground`), Gradio inference APIs, Ollama model listings, MLflow experiment tracking, and Streamlit apps. Also scans JavaScript for AI SDK imports, API base URLs, and LLM client initialization patterns.

### Cloud Storage Exposure
Detects references to cloud storage buckets (AWS S3, Azure Blob, Google Cloud Storage, Firebase Storage, DigitalOcean Spaces, Backblaze B2, Cloudflare R2) in page HTML, JavaScript, and network requests. Probes discovered buckets for public directory listing. Flags sensitive naming patterns (backup, staging, private, admin) in bucket names.

### JavaScript Supply Chain Risk
Goes beyond version-based CVE detection (handled by the dependency checker). Detects CDN typosquatting (misspelled CDN hostnames), obfuscated loader patterns (Magecart-style `eval(atob(...))` and `String.fromCharCode` assembly), dynamic script injection without integrity verification, scripts from suspicious TLDs, and `eval()`/`Function()` with external data inputs. Inventories the third-party script attack surface.

### Privacy & Tracking Audit (GDPR/CCPA)
Comprehensive privacy compliance assessment: detects presence/absence of Cookie Consent Management Platforms (17 CMP signatures), inventories analytics (GA, Mixpanel, Heap, Amplitude), session replay (FullStory, LogRocket, Mouseflow), advertising (Meta Pixel, Google Ads, TikTok, LinkedIn), and data broker integrations (Oracle BlueKai, LiveRamp, Comscore). Detects browser fingerprinting techniques (Canvas, WebGL, AudioContext, font enumeration). Checks for accessible privacy policy pages. Flags tracking active without consent as a HIGH regulatory risk.

### OpenAPI/Swagger Discovery
Probes 20+ common locations for API specification files (OpenAPI 2.x/3.x, Swagger). Parses discovered specs to extract endpoint inventories, authentication requirements, and response schemas. Flags unauthenticated endpoints, debug/internal/admin routes in production specs, internal server URLs that leak infrastructure topology, and deprecated but still-active API versions. Also detects Swagger UI, ReDoc, and RapiDoc documentation interfaces.

### CVE Enrichment for Detected Stack
Cross-references fingerprinted software versions against the NVD (National Vulnerability Database) API v2 and the CISA Known Exploited Vulnerabilities catalog. Extracts versions from meta generator tags (WordPress, Ghost, Drupal), Server/X-Powered-By headers (nginx, Apache, PHP), HTML attributes (Angular `ng-version`), and JS content (jQuery, Bootstrap version strings). Uses NVD `virtualMatchString` for version-range-aware matching — only returns CVEs that genuinely affect the detected version. Maps CVSS scores to severity levels and flags CISA KEV entries as CRITICAL regardless of CVSS. Detects end-of-life software (PHP 7.4, Node.js 14/16, Angular 12-15, etc.) that no longer receives security patches. All findings are CONFIRMED confidence backed by authoritative vulnerability databases.

### Webhook & SSRF Surface Detection
Maps the inbound and outbound URL-handling attack surface that enables Server-Side Request Forgery. Probes 37 common webhook receiver paths (generic, payment, CI/CD, messaging, integration platform) and detects alive endpoints via response codes (200, 405, 401, 403). Scans HTML forms for URL-accepting input fields (callback_url, redirect_uri, webhook_url, image_url, etc.) that are SSRF injection points. Detects 10 SSRF-prone technology signatures (wkhtmltopdf, PhantomJS, Puppeteer, imgproxy, Thumbor, Cloudinary fetch, link previewers, PDF generators). Identifies server-side proxy endpoints from JavaScript fetch/XHR patterns (/api/proxy, /api/preview, /api/screenshot). Flags 34 open redirect parameter names that serve as SSRF chaining primitives. Discovers 15 webhook integration signatures (Stripe, GitHub, Slack, Twilio, PayPal, Shopify, etc.) that reveal the application's webhook surface area. All checks are passive — no POST requests or exploitation payloads.

### Favicon Hash Fingerprinting
Identifies technologies by their default favicon using MurmurHash3 (32-bit) — the same algorithm Shodan uses, making hashes directly cross-referenceable. Extracts favicon URLs from `<link rel="icon">` tags and falls back to `/favicon.ico`. Database of 64 known default favicons covering network appliances (Fortinet, Palo Alto, SonicWall, Cisco ASA, pfSense, Ubiquiti, MikroTik), web servers (Tomcat, IIS, Nginx), CMS platforms (WordPress, Drupal, Joomla), JavaScript frameworks (Next.js, Nuxt, Angular, React, Vue, Vite), admin panels (phpMyAdmin, cPanel, Plesk, Webmin, Portainer), CI/CD tools (Jenkins, GitLab, SonarQube, Argo CD, Harbor), monitoring stacks (Grafana, Kibana, Prometheus, Zabbix), databases (pgAdmin, CouchDB, Redis Commander), and security tools (Vault, Keycloak, Consul). Even unrecognized favicons produce a hash for Shodan infrastructure correlation.

### Forms
Password fields submitting over HTTP (critical), authentication forms missing CSRF tokens (medium).

### SSL/TLS
Certificate metadata, issuer, expiry, TLS version, and SAN entries.

---

## Setup

```bash
# Requires Python 3.12 — do NOT use 3.13+ (C extension incompatibilities)
brew install python@3.12

# One-time setup: creates virtualenv, installs dependencies, downloads Chromium
make setup

# Create .env from template
make env
# Edit .env — configure LLM backend (see LLM Integration below)

# Launch web GUI
make gui
# Open http://localhost:8080
```

---

## Usage

### Web GUI (recommended)
```bash
make gui
```
Open `http://localhost:8080`, enter a domain or URL, click Scan. Results appear in the history panel with a **View Report →** link when complete.

### CLI
```bash
make scan URL=example.com
```

---

## LLM Integration

After scanning, an LLM call produces:
- Composite risk score (0.0–10.0) considering compounding factors
- Risk label (critical / high / medium / low)
- Non-technical executive summary for business owners

Three backends are supported via `.env`:

**Ollama (local, default):**
```env
LLM_BACKEND=ollama
LOCAL_MODEL=qwen3:32b
```

**Anthropic Cloud:**
```env
LLM_BACKEND=anthropic
ANTHROPIC_API_KEY=sk-ant-...
```
Recommended model: `claude-sonnet-4-6` — typically < $0.01 per scan.

**Any OpenAI-compatible server (LM Studio, vLLM, etc.):**
```env
LLM_BACKEND=openai_compat
LOCAL_MODEL=your-model-name
LOCAL_BASE_URL=http://localhost:1234/v1
```

Scanner-generated findings and remediation notes are fully functional without any LLM configured. The LLM layer adds:
- **Secret verification (Phase 4.5):** Ambiguous credential matches (Firebase config keys, JWT/Supabase tokens, generic secret variables) are sent to the LLM for verification before being reported as Critical. Public client-side identifiers (analytics IDs, tracking tokens) are reclassified as INFO with near-zero confidence (0.05, `llm_rejected`). Confirmed secrets are promoted to CONFIRMED confidence (1.0, `llm_verified`). Without an LLM, these findings remain Critical with LOW confidence.
- **Risk scoring:** Composite risk score (0.0–10.0) and executive summary. The LLM now receives confidence labels alongside severity for more nuanced risk assessment.

---

## Project Structure

```
prism_scout/
├── config.py                  # Environment-based configuration
├── confidence.py              # Confidence scoring engine (scanner-level rules)
├── models/
│   ├── target.py              # Target, TargetStatus
│   ├── finding.py             # Finding, Severity, FindingCategory, ConfidenceLevel
│   ├── scan.py                # Scan, ScanStatus
│   └── context.py             # ScanContext — carries data through pipeline
├── scanner/
│   ├── registry.py            # Scanner phase organisation
│   ├── http_analyzer.py       # Security headers, SSL/TLS, CORS
│   ├── browser_recon.py       # Playwright: JS harvesting, forms, HTML, meta tags
│   ├── secret_detector.py     # 23+ credential regex patterns (masked output)
│   ├── tech_fingerprint.py    # 28 technology signatures
│   ├── api_analyzer.py        # API endpoint analysis, GraphQL introspection
│   ├── owasp_checker.py       # OWASP Top 10 passive path probes
│   ├── cookie_analyzer.py     # Cookie flag audit with tracking-cookie allowlist
│   ├── sri_checker.py         # Subresource Integrity check for third-party assets
│   ├── dns_email_auth.py      # SPF, DKIM, DMARC record audit
│   ├── dns_caa_checker.py     # CAA record audit
│   ├── ct_enumerator.py       # CT log subdomain enumeration (crt.sh + certspotter)
│   ├── takeover_checker.py    # Subdomain takeover detection
│   ├── tls_audit.py           # Deep TLS cipher suite analysis (SSLyze)
│   ├── shodan_enrichment.py   # Shodan InternetDB passive infrastructure recon
│   ├── ip_reputation.py       # IP reputation checks
│   ├── wellknown_checker.py   # .well-known path analysis
│   ├── html_comment_analyzer.py  # HTML comment leak detection
│   ├── mixed_content_checker.py  # HTTP/HTTPS mixed content
│   ├── dependency_checker.py  # Retire.js vulnerable library detection
│   ├── cors_analyzer.py       # Deep CORS misconfiguration analysis
│   ├── waf_detector.py        # 22-vendor WAF fingerprinting
│   ├── csp_analyzer.py        # CSP policy weakness analysis (9 checks)
│   ├── llm_endpoint_detector.py  # LLM/AI endpoint detection (novel)
│   ├── cloud_exposure.py      # Cloud bucket exposure (S3, Azure, GCP, etc.)
│   ├── supply_chain_checker.py   # JS supply chain risk analysis
│   ├── privacy_audit.py      # Privacy & tracking audit (GDPR/CCPA)
│   ├── openapi_scanner.py    # OpenAPI/Swagger spec discovery + analysis
│   ├── cve_enrichment.py    # CVE lookup via NVD API + CISA KEV catalog
│   ├── webhook_ssrf.py      # Webhook & SSRF surface detection
│   └── favicon_hash.py     # Favicon hash fingerprinting (Shodan-compatible)
├── db/
│   ├── engine.py              # SQLAlchemy engine (SQLite WAL, future PostgreSQL)
│   ├── models.py              # ORM models: DBSession, DBScan, DBFinding
│   └── repository.py          # Data access layer (returns plain dicts)
├── auth/
│   └── tokens.py              # Token-gated demo session management
├── agent/
│   ├── orchestrator.py        # 5-phase scan pipeline coordinator
│   ├── llm_client.py          # Multi-backend LLM client (Anthropic, Ollama, OpenAI-compat)
│   ├── prompts.py             # LLM prompts (risk scoring, report, outreach)
│   └── verifier.py            # LLM-assisted secret verification + confidence promotion
├── report/
│   └── generator.py           # Report generation
└── utils/
    ├── logger.py              # Structured logging
    ├── rate_limiter.py        # Async request throttling
    ├── http_client.py         # Pipeline-scoped shared httpx.AsyncClient pool
    ├── site_profile.py        # Unified noise model (differential canary fingerprinting)
    └── catch_all_detector.py  # Canary paths (root + /api/* + /api/v1/*)
gui.py                         # FastAPI web GUI + HTML report renderer + dashboard
main.py                        # Typer CLI entry point
```

---

## Makefile Commands

| Command | Description |
|---|---|
| `make setup` | One-time: create virtualenv, install deps, download Chromium |
| `make env` | Create `.env` from template |
| `make gui` | Launch web GUI at `http://localhost:8080` |
| `make scan URL=example.com` | CLI scan of a single target |
| `make install` | Reinstall/update Python dependencies |
| `make browsers` | Reinstall Playwright Chromium |
| `make clean` | Remove virtualenv and data |
| `make clean-data` | Remove scan data only |

---

## Confidence Scoring

Every finding carries two independent dimensions: **severity** ("how bad is this if real?") and **confidence** ("how sure are we it's real?"). These are combined into an **actionability score** that determines report sort order.

**Five confidence levels:** CONFIRMED (0.95–1.0), HIGH (0.75–0.94), MEDIUM (0.50–0.74), LOW (0.25–0.49), TENTATIVE (0.0–0.24).

**Actionability formula:** `severity_weight × confidence_score` — so a HIGH-severity CONFIRMED finding (0.76) outranks a CRITICAL LOW-confidence finding (0.35).

**Scanner-level assignment:** Each of the 30 scanner modules has tailored confidence rules. Binary checks (header present/absent, cookie flag set/missing, DNS record exists) produce CONFIRMED findings. Pattern matches (secret regexes, dependency version detection) produce HIGH. Third-party data (Shodan) and inference-based detections (OWASP 403 responses) produce MEDIUM or TENTATIVE.

**LLM verification integration:** When the verifier confirms a fuzzy secret as a real credential, confidence is promoted to CONFIRMED (1.0) with `llm_verified` status. When it identifies a false positive (public client-side key), confidence drops to 0.05 with `llm_rejected` status. Verification failures preserve the original scanner-assigned confidence.

Reports display a colored confidence indicator next to each severity badge, and findings are sorted by actionability rather than raw severity.

---

## Architecture & Noise Model

PRISM Scout's accuracy depends heavily on being able to tell "real endpoint" from "server returns the same thing for anything you ask for". Most of the non-obvious engineering in the codebase lives in that distinction. This section documents the architectural layers that handle it.

### Shared HTTP client pool (`utils/http_client.py`)

Every target-hitting scanner shares a single pipeline-scoped `httpx.AsyncClient` pool, carried on `ScanContext.http_client`. The orchestrator builds the pool at the very start of `run_scan` — before Phase 1 — so even the earliest collection step (`http_analyzer.analyze`) can use it, and tears it down in a `finally` block after Phase 5. Scanners reach it through `get_client_or_fallback(ctx)`, which returns a `_ClientHandle` whose `owns_lifetime` flag tells `__aexit__` whether to close the underlying client — scanners that receive the shared pool leave it open; scanners that hit the fallback path (no pool on ctx, usually in tests) close their own.

The concrete benefit is TCP/TLS connection reuse across the scanner pipeline: before this change, every scanner opened its own client, so a full scan paid the handshake cost a dozen-plus times per host. After this change, all target-probing scanners reuse the same pooled connections and the same DNS cache. Scanners currently on the pool: `http_analyzer`, `waf_detector`, `favicon_hash`, `privacy_audit`, `cloud_exposure`, `takeover_checker`, `webhook_ssrf`, `openapi_scanner`, `owasp_checker`, `llm_endpoint_detector`, `wellknown_checker`, `cors_analyzer`, and `site_profile` itself.

Scanners pass per-call `follow_redirects=` and `timeout=` overrides where they need different semantics from the pool defaults (`follow_redirects=False`, `timeout=10.0`). `http_analyzer` in particular forces `follow_redirects=True, timeout=15.0` per call so its historic "chase every redirect, give the target a long budget" behaviour survives the pool's stricter defaults. Enrichment scanners that hit third-party hosts with different TLS trust stores (`cve_enrichment`, `shodan_enrichment`, `ct_enumerator`, `dependency_checker`, `ip_reputation`, `api_analyzer`) intentionally stay off the shared pool — there's no connection-reuse benefit when every request is to a different host.

### Unified SiteProfile noise model (`utils/site_profile.py`)

The single decision point for "is this response real or noise?" is `SiteProfile.classify_response()`. It replaced a previous generation of per-scanner noise heuristics (catch-all detection, redirect-flood suppression, HTML-content heuristics, WAF-block detection) that each lived in its own scanner and could not share state.

The profile is built once per target in Phase 1.5 by issuing GETs to a small set of high-entropy canary paths that no real server would have routes for. Each canary response is reduced to a `CanaryFingerprint` — `(status, content_type, body_length, body_hash, location)` — with the body hash computed over a normalised body (UUIDs, hex hashes, base64 tokens, long digit runs, and epoch timestamps are all collapsed to single-letter placeholders before hashing, so dynamic trace IDs and request timestamps don't defeat the comparison).

`classify_response()` takes a scanner probe response and asks "does this match any canary fingerprint?" If yes, the response is byte-indistinguishable from what the server returns for a random unknown path and therefore carries zero signal about whether the probed path actually exists — regardless of status code. This kills IIS 403.14 directory-listing middleware, framework 403-for-everything plaintext responses, WAF keyword blocks, login-wall 302 redirect floods, and the traditional SPA 200-HTML catch-all in a single uniform pass.

The profile also carries three sub-profiles (`catch_all`, `waf`, `redirect`) and a high-level `site_type` classification (SPA, JSON_API, LOGIN_WALL, WAF_BLOCKED, STATIC) that scanners can consult for adaptive behaviour.

### Namespaced canaries

The canary set probes three path prefixes instead of just root:

- `/prism-canary-*` — root namespace (SPA shell, generic 404, etc.)
- `/api/prism-canary-*` — unversioned API namespace
- `/api/v1/prism-canary-*` — versioned API namespace

This matters because many real targets serve different catch-all responses for different namespaces — an HTML SPA shell at root but a uniform JSON `{"error":"not_found"}` under `/api/*`. A webhook probe to `/api/v1/webhooks/foo` that returns the JSON shell would not match a root HTML fingerprint, so the pre-namespaced version missed the noise entirely and emitted a cluster of false-positive findings. Adding per-prefix canaries fixes this without any changes to `classify_response()` — the existing strict status/content-type/body-hash match handles it, because the `/api/v1/*` canary builds a fingerprint that the webhook probe then matches.

### Webhook cluster aggregation & uniform-body demotion (`scanner/webhook_ssrf.py`)

Even with per-namespace canaries, profiling gaps can occur — a target might return catch-all JSON for paths the canary set doesn't anticipate. As a second-line defence, `_aggregate_webhook_cluster()` collapses clusters of ≥10 webhook findings into a single summary finding and, when the cluster is very large (≥25) AND every finding has a byte-identical body hash, demotes the summary to LOW severity and reframes the title as "Catch-all webhook surface suspected — likely profiling gap". The evidence field still enumerates the paths so a human can verify manually with `curl` and confirm whether the canaries need to be extended.

### Secret detector false-positive pre-filter (`scanner/secret_detector.py`)

The "Generic Secret Var" regex (`password:"..."`, `api_key:"..."`, `secret:"..."`) matches JavaScript object literals — which means it also matches RPC dispatch tables and command maps found in compiled bundles. ConnectWise Automate's `dvm*` command table (`passwd:"dvmChangeDevicePassword"`, `config:"dvmConfigureDevice"`) produced spurious "Critical: hardcoded secret" findings in early scans.

A character-class + entropy pre-filter runs on the captured value before a match is emitted, but only for the generic pattern — specific regexes (AWS, Stripe, GitHub, Slack) have tight enough boundaries to not need it. The filter rejects values that (a) have no digits or punctuation and match a method-name shape (camelCase with a recognisable verb prefix like `get`, `set`, `update`, `create`, `dvm`, ...), or (b) have no digits and Shannon entropy below 3.5 bits/char. Real credentials (AWS keys, Stripe tokens, base64 / hex blobs) all fail at least one of those tests and continue to fire.

The LLM verifier's raw-context window was also widened from 20 → 120 characters each side, because the `dvm*` FP required seeing sibling keys in the object literal to be recognisable. The short masked context shown in the HTML report stays at 20 chars for readability.

### Cookie analyzer audit (`scanner/cookie_analyzer.py`)

The session-cookie hardening checks (HttpOnly / Secure / SameSite) had three correctness gaps that the April 2026 audit closed. First, CSRF-token cookies (`XSRF-TOKEN`, `csrftoken`, `_csrf`, `__RequestVerificationToken`, etc.) are intentionally JS-readable for the double-submit pattern — flagging them for missing HttpOnly was noise, so an exact-match allowlist now exempts them (they still get flagged for missing Secure / SameSite). Second, session cookies missing multiple flags used to emit a separate Finding per flag; these are now collapsed into one Finding per cookie with title `Session Cookie Hardening: <name> (missing: HttpOnly, Secure, SameSite)` and severity = max of component severities, cutting noise without losing signal. Third, a new HIGH check fires when `SameSite=None` is set without `Secure` on HTTPS — modern browsers silently reject that combination, leaving the cookie with no cross-site protection at all, which the previous per-attribute pipeline had no way to express.

### CSP and CORS noise audit (`scanner/csp_analyzer.py`, `scanner/cors_analyzer.py`)

Defence-in-depth findings (missing `base-uri`, missing `object-src 'none'`, missing `report-uri`) were producing near-universal LOW findings on every target with any CSP at all, which drowned out the actually-exploitable ones. The audit collapsed the three hardening checks into a single consolidated "CSP: Hardening Opportunities (N)" LOW finding, downgraded `Content-Security-Policy-Report-Only` mode from MEDIUM to LOW, and added a wildcard allowlist (`*.googleapis.com`, `*.cloudfront.net`, `*.stripe.com`, ~30 entries) so that CDN-backed wildcards in `style-src`/`connect-src`/`img-src`/`font-src` are treated as benign. Script-src wildcards remain MEDIUM — they're the actually-dangerous case. Bare `*` is never considered benign.

The CORS analyzer gained probe gating: if the baseline response returned an error status (5xx, or 4xx with no `Access-Control-Allow-Origin` header at all), the reflection probes are skipped because there's no CORS surface to test and the probes are pure scan-budget waste. The wildcard-with-credentials check still fires regardless, because that combination is a static header error and fires on the baseline response even if the probe gate is closed.

---

## Persistence & Sessions

Scans are persisted in SQLite (WAL mode, foreign keys enforced) via SQLAlchemy ORM. The database supports two session types:

- **Owner session:** permanent, full access to all scans, token management, and dashboard stats.
- **Demo sessions:** token-gated, time-limited (default 24h), capped at 10 scans. Tokens use `ps_` prefix with base62 encoding and SHA-256 hashed storage. Expired sessions and their data are automatically cleaned up via CASCADE deletion.

Running scans are held in memory for real-time progress polling; completed scans live in the DB. The Repository pattern returns plain dicts so the rest of the codebase never imports ORM models directly — designed for a future single-swap migration to PostgreSQL.

---

## Known Limitations & Roadmap

**Not yet implemented:**
- Bulk/batch scanning from CSV
- PDF report export (WeasyPrint is installed, templates pending)
- JavaScript AST analysis (deeper secret detection bypassing obfuscation)
- Webhook integration for automated client notification
- Scheduled recurring scans

**Planned — new scanner modules:**
- Enhanced email security (BIMI, MTA-STS, DANE)

**Planned improvements:**
- Client pipeline tracking (prospect → contacted → engaged → client)
- Custom secret pattern configuration via `.env`
- Rate-limited bulk scanning with progress dashboard
- Manual verification toggle in the dashboard (manual_verified / manual_rejected)
- Extend LLM verification beyond secrets to any finding with confidence < 0.75

---

## Legal Notice

This tool performs **passive reconnaissance only**. All checks are equivalent to what
a standard browser or search engine crawler would observe during normal page load.
No forms are submitted, no authentication is attempted, and no vulnerabilities are exploited.

Use as part of an ethical security consulting practice with appropriate responsible
disclosure policies. Always obtain permission before conducting security assessments
on systems you do not own.
