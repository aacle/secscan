"""Bonus panels: login forms (conditional), CDN/WAF, attack surface.

These are informational — they never affect the headline grade.
"""
from __future__ import annotations

from urllib.parse import urlparse

from ..models import PASS, WARN, FAIL, INFO
from . import chk

CAT_LOGIN = "login_forms"
CAT_CDN = "cdn_waf"
CAT_SURFACE = "attack_surface"

CSRF_HINTS = ("csrf", "_token", "authenticity_token", "__requestverificationtoken",
              "xsrf", "_wpnonce", "securitytoken")


def login_checks(ctx):
    page = ctx.login_page
    if page is None:
        return [chk(CAT_LOGIN, "login_detected", "Login form assessment", INFO,
                    "No login/password form found on the homepage or /login — check not applicable.")]
    out = []
    forms = page.password_forms()

    def add(*a, **kw):
        out.append(chk(CAT_LOGIN, *a, **kw))

    insecure = []
    post_ok = True
    csrf_ok = True
    for form, _pw in forms:
        action = form["action"] or ""
        if action.lower().startswith("http://"):
            insecure.append(action)
        if form["method"] != "post":
            post_ok = False
        names = " ".join(i["name"].lower() for i in form["inputs"])
        if not any(h in names for h in CSRF_HINTS):
            csrf_ok = False
    if insecure:
        add("login_https", "Login submitted only over HTTPS", FAIL,
            "Password form posts to plaintext HTTP: %s." % insecure[0][:70],
            "Serve login pages and form actions over HTTPS only.", "needs developer", 2.0, critical=True)
    else:
        add("login_https", "Login submitted only over HTTPS", PASS,
            "Password form(s) submit over HTTPS.", "", "", 2.0, critical=False)
    if post_ok:
        add("login_method", "Login uses POST", PASS, "Password form method is POST.", "", "", 1.0)
    else:
        add("login_method", "Login uses POST", FAIL,
            "A password form uses GET — credentials would land in URLs/logs/history.",
            "Change the login form method to POST.", "~5 min fix", 1.0, critical=True)
    if csrf_ok:
        add("login_csrf", "Login form carries a CSRF token", PASS,
            "A CSRF-style hidden field is present.", "", "", 1.0)
    else:
        add("login_csrf", "Login form carries a CSRF token", WARN,
            "No CSRF hidden field found (some frameworks use double-submit cookies instead — verify manually).",
            "Add a per-session anti-CSRF token to login/state-changing forms.", "needs developer", 1.0)
    return out


def cdn_checks(ctx):
    h = ctx.primary.header_dict() if ctx.primary.status else {}
    hay = " ".join("%s %s" % (k, v) for k, v in h.items()).lower()
    hints = []
    table = [
        ("cloudflare", "Cloudflare"), ("cf-ray", "Cloudflare"), ("__cf", "Cloudflare"),
        ("akamai", "Akamai"), ("x-amz-", "AWS"), ("cloudfront", "AWS CloudFront"),
        ("fastly", "Fastly"), ("x-served-by", "Fastly (likely)"), ("x-cache", "CDN cache"),
        ("bunnycdn", "BunnyCDN"), ("stackpath", "StackPath/CDN77"),
    ]
    for needle, label in table:
        if needle in hay:
            hints.append(label)
    # CNAME clue
    try:
        cname = ctx.dns_values(ctx.host, "CNAME")
        cs = " ".join(str(c) for c in cname).lower()
        for needle, label in (("cloudflare", "Cloudflare"), ("akamai", "Akamai"),
                              ("cloudfront", "AWS CloudFront"), ("fastly", "Fastly")):
            if needle in cs and label not in hints:
                hints.append(label)
    except Exception:
        pass
    if hints:
        return [chk(CAT_CDN, "cdn_detected", "CDN / WAF in front", PASS,
                    "Detected: %s. (Bonus only — absence is not penalised.)" % ", ".join(sorted(set(hints))))]
    return [chk(CAT_CDN, "cdn_detected", "CDN / WAF in front", INFO,
                "No CDN/WAF fingerprints detected (optional hardening; not penalised).")]


def attack_surface_checks(ctx):
    if not ctx.attack_surface:
        return [chk(CAT_SURFACE, "attack_surface_scan", "Subdomain attack surface", INFO,
                    "Disabled — rerun with --attack-surface to enumerate subdomains from certificate-transparency logs.")]
    names = ctx.ct_subdomains
    if not names:
        return [chk(CAT_SURFACE, "attack_surface_scan", "Subdomain attack surface", INFO,
                    "No subdomains found in CT logs (or crt.sh unreachable).")]
    sample = ", ".join(sorted(names)[:8])
    return [chk(CAT_SURFACE, "attack_surface_scan", "Subdomain attack surface", INFO,
                "%d subdomain(s) seen in CT logs for %s (%s…). Review for stray staging/dev hosts and dangling CNAMEs."
                % (len(names), ctx.domain, sample))]
