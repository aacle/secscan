# secscan — build tracking

Stack: Python 3.9+ stdlib-only core · FastAPI + React frontend (phase 2)

## Phase 1 — working CLI
- [x] Project scaffold (`pyproject.toml`, package layout)
- [x] Data models + scoring (grade, critical cap, quick wins)
- [x] Raw DNS resolver over UDP (A/AAAA/NS/MX/TXT/CAA/DS/DNSKEY/SOA)
- [x] HTTP fetcher (redirect chain, cookies, headers, body)
- [x] HTML parser for client-side / third-party checks
- [x] TLS prober (cert, versions 1.0–1.3, cipher, ALPN, OCSP via openssl)
- [x] Port scanner (concurrent, banner grab)
- [x] Scan context (single shared fetch/TLS/DNS per target, parallel prefetch)
- [x] Core checks: HTTP headers, SSL/TLS, DNS, Email, Cookies, Network, Disclosure, Client-Side
- [x] Extended checks: Redirects, CORS/API, Third-Party & Privacy
- [x] Bonus panels: Login forms (conditional), CDN/WAF, Attack surface (opt-in)
- [x] CLI (`secscan <domain>`, pretty bars, `--json`, `--fast`, `--ports`)
- [x] Unit tests (offline, mocked packets/HTML) — 11 passing
- [x] Live verification: example.com (82 B+), github.com (84 B+), expired.badssl.com (46 D, critical cap)
- [x] README with usage + responsible-use notice
- [x] Packaging verified (`pip install -e .` in clean venv → `secscan` command works)

## Research-driven add-ons (based on MDN Observatory, OWASP WSTG, SSLyze/testssl.sh practice)
- [x] Cross-check vs MDN HTTP Observatory (vulncure.com: MDN grade D/30, 12 header tests — directionally matches our HTTP Headers score)
- [x] Backend tool per part: dnspython (DNS), cryptography (certs), BeautifulSoup4 (HTML), publicsuffix2 (registrable domain) — each with stdlib fallback
- [x] Deep mode (`--deep`): SSLyze TLS deep scan (protocols incl. TLS 1.3, ROBOT, Heartbleed, CCS, compression, renegotiation, downgrade SCSV, PQ groups) + nmap service scan when present
- [x] New extended category: Technology & CMS Exposure (framework/CMS fingerprint, WP login, debug endpoints, `--active` sensitive-file probes)
- [x] More checks: HSTS includeSubDomains, X-XSS-Protection modern stance, cert key strength / signature alg / SAN / SCTs, CAA iodef, SPF lookup budget + duplicate SPF, DMARC pct/alignment, MTA-STS policy fetch, SameSite=None+Secure, SMTP STARTTLS, HTTP/3 alt-svc, meta generator, postMessage/window.open patterns
- [x] Re-verify: unit tests (system + venv-with-deps), live vulncure.com (+ `--deep`), example.com, github.com

## Phase 2 — frontend
- [x] FastAPI wrapper exposing the same JSON report (`src/secscan/api.py`, `secscan-serve`, concurrency cap)
- [x] React/Vite UI recreating the audit card (donut, grade, category bars, drill-down with fixes) — verified in real browser, desktop + mobile
- [x] Recent scans (localStorage, click to reopen, clear) — server-side history/trend not yet
- [x] Live scan progress: SSE streaming (`POST /api/scan/stream`) → circular checklist ticking off each category, then result; backend auto-discovery (:8000 fallback) + retry on error
- [ ] Shareable report link / grade badge
- [ ] Grade trend chart (needs server-side report storage)

## False-positive audit (google.com report)
- [x] HTTP→HTTPS: follow full redirect chain with browser UA (google.com upgrades browsers in 2 hops; bots get http 200) — was FAIL, now PASS
- [x] DNS fallback: EDNS (1232B + DO bit) + TCP retry on TC — large TXT RRsets (google SPF) no longer truncate to zero records
- [x] CSP Report-Only graded WARN (monitoring ≠ enforcement) instead of "no CSP" FAIL
- [x] HSTS preload-list awareness via hstspreload.org API (header-less but browser-enforced = PASS)
- [x] TLS 1.3 "unknown locally" downgraded WARN → INFO (absence of proof ≠ finding; `--deep` verifies)
- [x] Cookies: session-like names FAIL, preference cookies WARN; CSRF cookies exempt from HttpOnly
- [x] innerHTML/outerHTML-only → INFO (static scan can't prove untrusted data); eval/document.write stay WARN
- [x] SPF lookup estimator: RFC-count per mechanism (no MX host overcount)
- [x] Debug/sensitive endpoints: soft-200 app shells (github.com/debug) no longer flagged — require real debug/content signatures
- [x] Regression scans: google.com 79→85 B+ (2 verified-real fails left), github debug FP fixed (ext 79→90), vulncure/example unchanged, 24 unit tests pass

## Diagnosis round (10-domain sample: google, github, cloudflare, mozilla, wordpress.org, stripe, vulncure, example, wikipedia, shopify)
- [x] Bug: dnspython backend sent no DO/AD flags + wrong DNSKEY field → signed zones (cloudflare.com) read as unsigned
- [x] Bug: fallback resolver leaked RRSIG blobs into TXT/DS values (now filtered by record type)
- [x] Bug: transient TLS timeouts graded as critical "handshake failed" → retry with longer budget, then honest "couldn't assess" warn
- [x] Bug: UI/CLI showed warnings as "failed" → now passed / warnings / failed with 3-segment bar
- [x] Noise → ungraded tips (failed on 8–10 of 10 well-run sites, or not security): Permissions-Policy, COOP, CORP/COEP, Cache-Control on homepage, OCSP stapling (OCSP being retired), HTTP/2, HTTP/3, IPv6, CAA iodef, MTA-STS presence, DKIM-not-found (selector unknowable), inline scripts (graded via CSP), target=_blank noopener (browsers imply it)
- [x] Removed duplicates: meta referrer (dup of Referrer-Policy header), network HTTP/2 (dup of ALPN), technology version leaks (dup of disclosure)
- [x] Re-weighted: DNSSEC 1.0→0.5; SRI-missing FAIL→WARN (MDN Observatory parity); SPF ~all PASS when DMARC enforcing (M3AAWG guidance); bare X-Powered-By name 0.5
- [x] New basic checks: domain expiry + registrar transfer lock (RDAP via IANA bootstrap), www/apex both valid HTTPS + dangling-CNAME takeover, end-of-life server software (PHP/Apache/IIS/OpenSSL)
- [x] Result: grades now spread by real posture (stripe 100 A+, mozilla 98, github 95 … example 82, vulncure 81); vulncure's domain expiring in 16 days now surfaced; badssl still D; 29 tests pass

## Suggested next checks (not built yet)
- [ ] Exposed admin panels with signatures (/phpmyadmin, /admin login pages) — opt-in
- [ ] Domain/IP reputation (Google Safe Browsing API key, Spamhaus DBL via own resolver)
- [ ] Subdomain sweep from CT logs → dangling-CNAME check on every subdomain (extends `--attack-surface`)
- [ ] Multi-page crawl: header consistency on /login and other key pages, cookies set after login
- [ ] Known-vulnerable JS libraries via retire.js database (beyond jQuery/Bootstrap floor versions)

## Phase 3 — later
- [ ] Multi-page crawl (headers consistency beyond homepage)
- [ ] Scheduled rescans / monitoring alerts
- [ ] Optional `--active` probes (.env/.git existence) — off by default
