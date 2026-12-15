"""Technology & CMS exposure (extended tier): fingerprinting, debug endpoints, sensitive files."""
from __future__ import annotations

import re

from ..models import PASS, WARN, FAIL, INFO
from . import chk

CAT = "technology_exposure"
VERSION_RE = re.compile(r"\d+\.\d+(?:\.\d+)?")
TECH_HINTS = [
    ("WordPress", re.compile(r"wp-content|wp-includes|wp-json|WordPress", re.I)),
    ("Next.js", re.compile(r"__next|Next\.js|/_next/static", re.I)),
    ("Nuxt", re.compile(r"__nuxt|/_nuxt/", re.I)),
    ("Angular", re.compile(r"ng-version|Angular", re.I)),
    ("Django", re.compile(r"csrftoken|__debug__", re.I)),
    ("Ruby on Rails", re.compile(r"rails-ujs|data-turbolinks", re.I)),
    ("Laravel", re.compile(r"laravel_session", re.I)),
    ("PHP", re.compile(r"PHPSESSID|/wp-includes|powered by php", re.I)),
]


def detected_tech(ctx):
    hay = []
    try:
        hay.append(ctx.primary.body or "")
    except Exception:
        pass
    try:
        for k, v in (ctx.primary.header_dict() or {}).items():
            hay.append("%s %s" % (k, v))
    except Exception:
        pass
    try:
        hay.append(ctx.page.meta_content("generator"))
    except Exception:
        pass
    blob = "\n".join(hay)
    return [name for name, rx in TECH_HINTS if rx.search(blob)]


def _exposed(probes, fallback):
    return [p for p, st in probes.items() if st == 200 and fallback != 200]


DEBUG_SIGNATURE = re.compile(
    r"actuator|whitelabel error|django|traceback|server status|phpinfo|xdebug|stack trace", re.I)


def classify_debug(probes, fallback, fetch_fn, homepage_title=""):
    """Exposed only with real debug content — SPA/app-shell soft-200s (same <title>
    as the homepage, e.g. github.com/debug) are not findings."""
    from ..html_parse import parse_page

    exposed = []
    for path, status in probes.items():
        if status != 200 or fallback == 200:
            continue
        res = fetch_fn(path)
        body = getattr(res, "body", "") or ""
        ctype = ""
        try:
            ctype = (res.header("content-type", "") or "").lower()
        except Exception:
            pass
        is_json = "json" in ctype and body.lstrip().startswith("{")
        signature = bool(DEBUG_SIGNATURE.search(body))
        title = ""
        try:
            title = parse_page(body, getattr(res, "final_url", "") or "").title or ""
        except Exception:
            pass
        soft_fallback = bool(homepage_title) and title == homepage_title and not signature and not is_json
        if (signature or is_json) and not soft_fallback:
            exposed.append(path)
    return exposed


SENSITIVE_SIGNATURES = {
    "/.git/HEAD": re.compile(r"^(?:[0-9a-f]{40}|ref: refs/)", re.M),
    "/.git/config": re.compile(r"\[core\]"),
    "/.env": re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=\S+", re.M),
    "/wp-config.php.bak": re.compile(r"define\s*\("),
    "/.DS_Store": re.compile(r"^Bud1"),
    "/backup.zip": re.compile(r"^PK\x03\x04"),
}


def classify_sensitive(probes, fallback, fetch_fn):
    """Exposed only when the body actually looks like the sensitive file —
    a soft-200 HTML app shell at /.env is not a leaked .env."""
    exposed = []
    for path, status in probes.items():
        if status != 200 or fallback == 200:
            continue
        sig = SENSITIVE_SIGNATURES.get(path)
        if sig is None:
            continue
        body = getattr(fetch_fn(path), "body", "") or ""
        if sig.search(body):
            exposed.append(path)
    return exposed


def run(ctx):
    out = []

    def add(*a, **kw):
        out.append(chk(CAT, *a, **kw))

    tech = detected_tech(ctx)
    add("technology_detected", "Technology fingerprint", INFO,
        ("Detected: %s (fingerprint only — versions are graded below)." % ", ".join(tech))
        if tech else "No well-known framework/CMS fingerprints in the homepage.")

    h = ctx.primary.header_dict() if ctx.primary.status else {}
    leaks = []
    for hdr in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        v = h.get(hdr, "")
        if v and VERSION_RE.search(v):
            leaks.append("%s: %s" % (hdr, v[:50]))
    try:
        gen = ctx.page.meta_content("generator")
        if gen and VERSION_RE.search(gen):
            leaks.append("meta generator: %s" % gen[:50])
    except Exception:
        pass
    # Already graded once in Information Disclosure (server_header / powered_by /
    # meta_generator); grading again here double-penalised the same header.
    add("technology_versions", "Framework/CMS versions (see Information Disclosure)", INFO,
        ("Version leaks: %s." % "; ".join(leaks)) if leaks else "No version-bearing technology headers/meta.")

    body = ctx.primary.body or ""
    wp_hint = "wordpress" in tech or "wp-content" in body.lower() or "wp-includes" in body.lower()
    if wp_hint:
        probes, fallback = ctx.cms_probes
        exposed = _exposed({k: probes[k] for k in ("/wp-login.php", "/wp-admin/") if k in probes}, fallback)
        bits = []
        if "/wp-login.php" in exposed:
            bits.append("/wp-login.php is publicly reachable (brute-force surface)")
        if "/wp-admin/" in exposed:
            bits.append("/wp-admin/ responds publicly")
        wpjson = probes.get("/wp-json/")
        if wpjson == 200 and fallback != 200:
            bits.append("/wp-json/ REST API is public (check what it enumerates)")
        if bits:
            add("wordpress_exposure", "WordPress admin surface locked down", WARN,
                "; ".join(bits) + ".",
                "Restrict /wp-login.php + /wp-admin by IP/2FA (security plugin or edge rule).",
                "needs developer", 1.0)
        else:
            add("wordpress_exposure", "WordPress admin surface locked down", PASS,
                "WordPress detected, but admin/login endpoints are not publicly exposed.", "", "", 1.0)
    else:
        add("wordpress_exposure", "WordPress admin surface locked down", PASS,
            "No WordPress fingerprint detected.", "", "", 1.0)

    probes, fallback = ctx.debug_probes
    homepage_title = ""
    try:
        homepage_title = ctx.page.title or ""
    except Exception:
        pass
    exposed = classify_debug(probes, fallback, ctx.fetch_path, homepage_title=homepage_title)
    if exposed:
        add("debug_endpoints", "Debug/monitoring endpoints not exposed", FAIL,
            "Publicly reachable with debug content: %s — these often leak config/secrets." % ", ".join(exposed),
            "Disable debug/actuator endpoints in production or put them behind auth/VPN.",
            "needs developer", 1.5, critical=True)
    else:
        add("debug_endpoints", "Debug/monitoring endpoints not exposed", PASS,
            "No debug endpoints with real debug content (app-shell soft-200s ignored).", "", "", 1.5)

    if ctx.active:
        probes, fallback = ctx.sensitive_probes
        exposed = classify_sensitive(probes, fallback, ctx.fetch_path)
        if exposed:
            add("sensitive_files", "No sensitive files web-accessible (--active)", FAIL,
                "Reachable: %s — these can contain secrets/source." % ", ".join(exposed),
                "Block dotfiles and backups at the web server / edge; rotate any exposed secret.",
                "needs developer", 2.0, critical=True)
        else:
            add("sensitive_files", "No sensitive files web-accessible (--active)", PASS,
                "No sensitive files answered.", "", "", 2.0)
    else:
        add("sensitive_files", "No sensitive files web-accessible (--active)", INFO,
            "Skipped by default — rerun with --active to probe /.git, /.env and backup files.")
    return out
