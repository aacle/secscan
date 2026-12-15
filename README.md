# secscan

[![CI](https://github.com/aacle/secscan/actions/workflows/ci.yml/badge.svg)](https://github.com/aacle/secscan/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)

**A website security audit anyone can run.** Point it at a domain and it checks
~50 things — HTTPS, TLS, HTTP headers, DNS, email spoofing protection, cookies,
ports, information leaks — then grades the site **0–100** and tells you, in
plain English, exactly how to fix what failed.

```text
Score: 81/100   Grade B+
38 passed    7 warnings    4 failed

HTTP Headers      20/100  ← fix these first
SSL/TLS Security  82/100
DNS Security      78/100
...
```

Every failed check ships with a **copy-paste fix** and an effort estimate
(`~5 min fix` / `~15 min fix` / `needs developer`), and the report leads with
**quick wins** — the fixes that raise your grade the most for the least effort.

Built on one principle: **basic security for everyone.** The grade is only moved
by things that genuinely matter (a broken certificate, missing SPF, exposed
database ports). Advanced hardening is still reported, but as ungraded
*optional tips* — so a well-run site scores A/A+, and a neglected one doesn't
hide behind an inflated average.

## The audit in action

<p align="center">
  <a href="docs/screenshots/ui-1.png"><img src="docs/screenshots/ui-1.png" width="49%" alt="secscan screenshot 1" /></a>
  <a href="docs/screenshots/ui-2.png"><img src="docs/screenshots/ui-2.png" width="49%" alt="secscan screenshot 2" /></a><br/>
  <a href="docs/screenshots/ui-3.png"><img src="docs/screenshots/ui-3.png" width="49%" alt="secscan screenshot 3" /></a>
  <a href="docs/screenshots/ui-4.png"><img src="docs/screenshots/ui-4.png" width="49%" alt="secscan screenshot 4" /></a>
</p>

## Setup

### 1. Run it in 10 seconds — no install, no dependencies

```bash
git clone https://github.com/aacle/secscan && cd secscan
PYTHONPATH=src python3 -m secscan example.com
```

Works on a bare Python 3.9+ interpreter. Preferred backends (dnspython,
cryptography, BeautifulSoup, …) improve accuracy when present, and the scanner
falls back to stdlib implementations automatically when they're not.

### 2. Install the CLI (recommended)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
secscan example.com
```

> **macOS note:** use a venv as shown — the system Python 3.9 often can't do
> editable installs (`pip install -e .`) directly.

### 3. Web UI (optional)

```bash
pip install -e ".[api]"                      # FastAPI backend
npm --prefix web install && npm --prefix web run build
secscan-serve                                # → http://127.0.0.1:8000
```

One server serves both API and UI: paste a domain, watch the live progress
checklist stream in, then read the report card (donut score, category
drill-downs, quick wins, scan history). Dev mode: `uvicorn secscan.api:app
--port 8000` plus `npm --prefix web run dev` (Vite on :5173, proxies `/api`).

## Usage

```bash
secscan example.com                            # terminal report
secscan example.com --json report.json         # also write JSON
secscan example.com --json -                    # JSON only, to stdout
secscan example.com --fast                      # skip port scan + API-doc probes
secscan example.com --ports 80,443,8000-8010     # custom port list
secscan example.com --attack-surface            # + subdomains from CT logs
secscan example.com --deep                      # + SSLyze TLS scan & nmap (if installed)
secscan example.com --active                    # + sensitive-file probes (.git/.env)
secscan example.com --timeout 8                 # gentler timeouts for slow links
```

Exit code `0` = scan completed (even for an F site); `2` = unusable input.
Only scan sites **you own or are authorised to test** — see
[Responsible use](#responsible-use).

## What it checks

**Core** — these 8 categories form the headline grade (simple mean; a category
with nothing to grade, e.g. a site that sets no cookies, is excluded, not
scored 0):

| Category | Graded checks | Optional tips shown (ungraded) |
|---|---|---|
| HTTP Headers | HSTS (+ preload status), CSP (+ unsafe-inline/eval), X-Frame-Options, nosniff, Referrer-Policy | Permissions-Policy, COOP, CORP/COEP, Cache-Control |
| SSL/TLS | Trusted chain, expiry, hostname match, TLS 1.0/1.1 off, modern TLS, cipher strength | OCSP stapling (retiring industry-wide), HTTP/2 |
| DNS | Resolution, ≥2 nameservers, DNSSEC, CAA, **domain expiry**, **registrar transfer lock** (RDAP) | IPv6, CAA iodef |
| Email | MX, SPF, DMARC policy + reporting, single SPF record | DKIM (selectors can't be guessed), MTA-STS |
| Cookies | Secure, HttpOnly, SameSite, `__Secure-/__Host-` prefixes, Domain scoping | — |
| Network | 443 open, database/admin ports closed, minimal surface, **end-of-life server software** | HTTP/3 |
| Info Disclosure | Server/version headers, security.txt, robots.txt, verbose error pages, directory listing, source maps | — |
| Client-Side | Mixed content, `eval`/`innerHTML`, iframe sandboxing | inline scripts, `rel=noopener` |

**Extended** — own sub-score, shown alongside the grade:

- **Redirects & HTTPS** — http→https 301, short chains, HTTPS final page,
  **www/apex both serve valid HTTPS**, dangling-CNAME subdomain-takeover risk
- **CORS & API exposure** — credentialed wildcard CORS, reflected origins,
  TRACE, public Swagger/OpenAPI/GraphQL
- **Third-party & privacy** — third-party origins, SRI, outdated JS libraries,
  trackers, fingerprinting patterns
- **Technology & CMS exposure** — fingerprinting, WordPress admin exposure,
  debug endpoints; sensitive files under `--active`
- **Deep scan (opt-in `--deep`)** — SSLyze: full cipher/protocol enumeration
  incl. TLS 1.3, ROBOT, Heartbleed, CCS, compression, renegotiation, downgrade
  SCSV; nmap `-sV` service versions when installed

**Bonus panels (never graded)** — login-form security when a password form is
found, CDN/WAF detection, `--attack-surface` subdomain report.

## Scoring

- Checks are **pass / warn / fail** (warn counts half) with a per-check weight.
- **A grade you can trust:** anything that failed on 8–10 of 10 well-run sites
  in our diagnosis runs, or that can't be judged from outside (DKIM selectors,
  homepage cache headers), is shown as an ungraded tip — it never drags the
  score.
- Grades: `A+ ≥95 · A ≥90 · B+ ≥80 · B ≥75 · C ≥60 · D ≥40 · F <40`.
- **Critical cap:** an expired/untrusted certificate, plain-HTTP-only site,
  credentialed wildcard CORS, exposed database ports or a dangling-CNAME
  takeover risk caps the score at 59 — a decent average can't hide it.
- Sanity-tested against the real web: stripe.com 100 A+, mozilla.org 98 A+,
  github.com 95 A+, example.com 82 B+ (it serves plain HTTP), expired.badssl.com D.

## Backends per subsystem

Best-in-class open-source libraries when installed, stdlib fallback always:

| Subsystem | Preferred | Fallback |
|---|---|---|
| DNS | **dnspython** (DNSSEC-aware, DO/AD) | built-in UDP/53 parser |
| Certificates | **cryptography** | CPython decoder, then `openssl x509` |
| Deep TLS (`--deep`) | **SSLyze** | stdlib per-version handshakes |
| Service scan (`--deep`) | **nmap** | concurrent socket scan + banners |
| HTML | **BeautifulSoup4** | `html.parser` |
| Public suffix | **publicsuffix2** | built-in list |

`pip install -e ".[deep]"` adds SSLyze (AGPL — kept optional for that reason);
nmap is invoked as an external binary, never linked.

## JSON contract

`--json` (and `GET/POST /api/scan`) emit a stable schema: `core_score`,
`grade`, `counts`, `quick_wins`, `critical_failures`, `categories[]` with
per-check `status / detail / fix / effort / weight`. This is the contract the
web UI consumes; `POST /api/scan/stream` returns the same report after emitting
live SSE progress events.

## Responsible use

All default checks are passive — normal requests a browser might make, plus
light port probing. `--active` adds sensitive-file probes (.git, .env, …) and
is for **your own, authorised sites only**. The scanner sends no exploit
traffic. Known limits: homepage-only client-side analysis, TLS 1.0/1.1 probing
depends on the local OpenSSL build (macOS system Python's LibreSSL reports TLS
1.3 as *info* — `--deep` confirms), subdomain takeover checked for www/apex
only (full CT-log sweep is on the roadmap in TODO.md).

## Development

```bash
python3 -m unittest discover -s tests    # 29 offline unit tests
npm --prefix web run build               # typecheck + build frontend
```

Layout: `src/secscan/` — `context.py` (one shared probe per target, prefetched
in parallel), `dns_client.py`, `http_client.py`, `tls_client.py`, `net.py`,
`html_parse.py`, `checks/` (one module per category), `scan.py` (orchestration
+ SSE progress), `cli.py`, `scoring.py`, `models.py`, `api.py` (FastAPI);
`web/` (React 19 + Vite + TypeScript). Design decisions live in PRODUCT.md /
DESIGN.md / TODO.md.

## License

MIT — see [LICENSE](LICENSE).
