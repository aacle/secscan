"""HTTP security headers."""
from __future__ import annotations

from ..models import PASS, WARN, FAIL, INFO
from . import chk

CAT = "http_headers"
GOOD_REFERRER = {
    "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin",
    "origin", "origin-when-cross-origin", "same-origin, strict-origin-when-cross-origin",
}


def parse_csp(value):
    directives = {}
    for part in (value or "").split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = " ".join(tokens[1:]).lower()
    return directives


def run(ctx):
    out = []
    h = ctx.primary.header_dict() if ctx.primary.status else {}
    if ctx.primary.error and ctx.primary.status == 0:
        return [chk(CAT, "fetch", "HTTPS response received", FAIL,
                    "Could not fetch the site over HTTPS: %s" % ctx.primary.error,
                    "Make sure the site is reachable over HTTPS on port 443.")]

    def add(*a, **kw):
        out.append(chk(CAT, *a, **kw))

    # HSTS
    hsts = h.get("strict-transport-security", "")
    preload = getattr(ctx, "hsts_preload", None) or {}
    if not hsts and preload.get("status") == "preloaded":
        add("hsts", "Strict-Transport-Security (HSTS)", PASS,
            "No header, but %s is in the browser HSTS preload list — browsers enforce HTTPS anyway."
            % (preload.get("preloadedDomain") or ctx.host),
            'Optionally also send the header: add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
            "~5 min fix", 2.0)
    elif not hsts:
        add("hsts", "Strict-Transport-Security (HSTS)", FAIL,
            "Header missing — browsers may fall back to plaintext HTTP (SSL stripping risk).",
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
            "~5 min fix", 2.0)
    else:
        max_age = 0
        for part in hsts.split(";"):
            part = part.strip().lower()
            if part.startswith("max-age="):
                try:
                    max_age = int(part.split("=", 1)[1])
                except ValueError:
                    max_age = 0
        if max_age >= 31536000:
            extra = " with preload directive ready" if "preload" in hsts else ""
            add("hsts", "Strict-Transport-Security (HSTS)", PASS,
                "max-age=%d (≥1 year)%s." % (max_age, extra),
                "", "", 2.0)
        elif max_age > 0:
            add("hsts", "Strict-Transport-Security (HSTS)", WARN,
                "max-age=%d is short; use at least 31536000 (1 year)." % max_age,
                'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
                "~5 min fix", 2.0)
        else:
            add("hsts", "Strict-Transport-Security (HSTS)", WARN,
                "Header present but max-age missing/invalid: %r." % hsts[:80],
                'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
                "~5 min fix", 2.0)

    # CSP (enforcing header preferred; Report-Only = monitoring only, graded as warn)
    csp_raw = h.get("content-security-policy", "")
    csp_ro = h.get("content-security-policy-report-only", "")
    report_only = not csp_raw and bool(csp_ro)
    effective_raw = csp_raw or csp_ro
    csp = parse_csp(effective_raw)
    if not effective_raw:
        add("csp_present", "Content-Security-Policy present", FAIL,
            "No CSP header — script injection (XSS) has no browser-level backstop.",
            "Start with: default-src 'self'; object-src 'none'; base-uri 'self'",
            "needs developer", 2.0)
    else:
        if report_only:
            add("csp_present", "Content-Security-Policy present", WARN,
                "CSP exists only as Content-Security-Policy-Report-Only — violations are logged, not blocked.",
                "Promote the policy to a Content-Security-Policy header once reports are clean.",
                "needs developer", 2.0)
        else:
            add("csp_present", "Content-Security-Policy present", PASS,
                "CSP header is set.", "", "", 2.0)
        effective_script = csp.get("script-src", csp.get("default-src", ""))
        unsafe = [t for t in ("'unsafe-inline'", "'unsafe-eval'") if t in effective_script]
        if "'unsafe-eval'" in unsafe:
            add("csp_unsafe", "CSP avoids unsafe-inline / unsafe-eval", WARN if report_only else FAIL,
                "'unsafe-eval' allows eval() — removes much of CSP's XSS protection."
                + (" (report-only policy — nothing is enforced yet)." if report_only else ""),
                "Replace eval-based code; consider nonces/hashes in script-src.", "needs developer", 1.0)
        elif unsafe:
            add("csp_unsafe", "CSP avoids unsafe-inline / unsafe-eval", WARN,
                "%s weakens CSP against inline-script XSS." % ", ".join(unsafe),
                "Move inline scripts to files or use nonces/hashes in script-src.", "needs developer", 1.0)
        else:
            add("csp_unsafe", "CSP avoids unsafe-inline / unsafe-eval", PASS,
                "No unsafe-inline/unsafe-eval in script-src.", "", "", 1.0)
        missing = [d for d in ("object-src", "base-uri") if d not in csp]
        has_frame = "frame-ancestors" in csp or "x-frame-options" in h
        if missing or not has_frame:
            bits = []
            if missing:
                bits.append("missing directives: " + ", ".join(missing))
            if not has_frame:
                bits.append("no frame-ancestors / X-Frame-Options")
            add("csp_directives", "CSP key directives (object-src, base-uri, frame-ancestors)", WARN,
                "; ".join(bits) + ".",
                "Add: object-src 'none'; base-uri 'self'; frame-ancestors 'self'", "~15 min fix", 1.0)
        else:
            add("csp_directives", "CSP key directives (object-src, base-uri, frame-ancestors)", PASS,
                "object-src, base-uri set and framing controlled.", "", "", 1.0)

    # X-Frame-Options (or CSP equivalent)
    xfo = h.get("x-frame-options", "").strip().upper()
    if xfo in ("DENY", "SAMEORIGIN") or "frame-ancestors" in csp:
        add("x_frame_options", "Clickjacking protection (X-Frame-Options / frame-ancestors)", PASS,
            ("X-Frame-Options: %s" % xfo) if xfo else "frame-ancestors in CSP.", "", "", 1.0)
    elif xfo:
        add("x_frame_options", "Clickjacking protection (X-Frame-Options / frame-ancestors)", WARN,
            "Unrecognised X-Frame-Options value: %r." % xfo,
            'add_header X-Frame-Options "SAMEORIGIN" always;', "~5 min fix", 1.0)
    else:
        add("x_frame_options", "Clickjacking protection (X-Frame-Options / frame-ancestors)", FAIL,
            "Neither X-Frame-Options nor CSP frame-ancestors — page can be framed (clickjacking).",
            'add_header X-Frame-Options "SAMEORIGIN" always;', "~5 min fix", 1.0)

    # X-Content-Type-Options
    xcto = h.get("x-content-type-options", "").strip().lower()
    if xcto == "nosniff":
        add("x_content_type", "X-Content-Type-Options: nosniff", PASS, "nosniff is set.", "", "", 1.0)
    else:
        add("x_content_type", "X-Content-Type-Options: nosniff", WARN,
            "Header missing or not 'nosniff'%s — browsers may MIME-sniff responses." % (": %r" % xcto if xcto else ""),
            'add_header X-Content-Type-Options "nosniff" always;', "~5 min fix", 1.0)

    # Referrer-Policy
    ref = h.get("referrer-policy", "").strip().lower()
    if ref in GOOD_REFERRER:
        add("referrer_policy", "Referrer-Policy", PASS, "Mode: %s." % ref, "", "", 1.0)
    elif ref == "unsafe-url":
        add("referrer_policy", "Referrer-Policy", FAIL,
            "unsafe-url leaks full URLs (including paths/query) to third parties.",
            'add_header Referrer-Policy "strict-origin-when-cross-origin" always;', "~5 min fix", 1.0)
    elif ref:
        add("referrer_policy", "Referrer-Policy", PASS, "Mode: %s." % ref, "", "", 1.0)
    else:
        add("referrer_policy", "Referrer-Policy", WARN,
            "No Referrer-Policy — full page URL may leak to linked third parties.",
            'add_header Referrer-Policy "strict-origin-when-cross-origin" always;', "~5 min fix", 1.0)

    # Advanced hardening headers — shown as ungraded tips. Failing on 9–10 of 10
    # well-run sites in diagnosis (incl. mozilla.org/stripe.com), they are not
    # "basic security", and MDN Observatory doesn't score them either.
    pp = h.get("permissions-policy", "")
    if pp:
        add("permissions_policy", "Permissions-Policy (hardening tip)", PASS,
            "Permissions-Policy set.", "", "", 0.0)
    else:
        add("permissions_policy", "Permissions-Policy (hardening tip)", INFO,
            "Optional: restrict powerful browser features (camera, mic, location) site-wide.",
            'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
            "~5 min fix")

    coop = h.get("cross-origin-opener-policy", "").strip().lower()
    if coop.startswith("same-origin"):
        add("coop", "Cross-Origin-Opener-Policy (hardening tip)", PASS,
            "COOP: %s." % coop, "", "", 0.0)
    else:
        add("coop", "Cross-Origin-Opener-Policy (hardening tip)", INFO,
            "Optional: isolates your window from cross-origin popups (XS-leak hardening).",
            'add_header Cross-Origin-Opener-Policy "same-origin" always;', "~5 min fix")

    corp = h.get("cross-origin-resource-policy", "").strip().lower()
    coep = h.get("cross-origin-embedder-policy", "").strip().lower()
    if corp in ("same-origin", "same-site") and coep:
        add("corp_coep", "Cross-Origin isolation CORP/COEP (hardening tip)", PASS,
            "CORP: %s, COEP: %s." % (corp, coep), "", "", 0.0)
    else:
        add("corp_coep", "Cross-Origin isolation CORP/COEP (hardening tip)", INFO,
            "Optional, advanced: only needed for cross-origin isolation (SharedArrayBuffer etc.).",
            'add_header Cross-Origin-Resource-Policy "same-origin" always;', "needs developer")

    # HSTS includeSubDomains (only graded when HSTS itself exists)
    if hsts:
        if "includesubdomains" in hsts.lower():
            add("hsts_subdomains", "HSTS includeSubDomains", PASS,
                "HSTS covers subdomains as well.", "", "", 0.5)
        else:
            add("hsts_subdomains", "HSTS includeSubDomains", WARN,
                "HSTS lacks includeSubDomains — subdomains can still be SSL-stripped.",
                "Append '; includeSubDomains' to the Strict-Transport-Security value.", "~5 min fix", 0.5)
    else:
        add("hsts_subdomains", "HSTS includeSubDomains", INFO,
            "Not applicable — no HSTS header (see HSTS check).")

    # X-XSS-Protection: modern stance is absent or '0' (auditor is deprecated/bypassable)
    xss = h.get("x-xss-protection", "").strip().lower()
    if not xss or xss == "0":
        add("x_xss_protection", "X-XSS-Protection modern setting", PASS,
            ("Absent — correct for modern browsers." if not xss else "Set to 0 (auditor disabled) — correct."),
            "", "", 0.5)
    elif "mode=block" in xss:
        add("x_xss_protection", "X-XSS-Protection modern setting", WARN,
            "1; mode=block re-enables the deprecated XSS auditor, which is bypassable and can introduce holes.",
            "Remove the header or set 'X-XSS-Protection: 0'.", "~5 min fix", 0.5)
    else:
        add("x_xss_protection", "X-XSS-Protection modern setting", WARN,
            "Unusual value %r — prefer absent or '0'." % xss[:40],
            "Remove the header or set 'X-XSS-Protection: 0'.", "~5 min fix", 0.5)

    # Cache-Control on HTML
    # A public homepage without Cache-Control is normal; the risk is only on
    # authenticated pages, which a passive homepage scan can't see — tip only.
    cc = h.get("cache-control", "")
    if not cc:
        add("cache_control", "Cache-Control on sensitive pages (tip)", INFO,
            "Homepage sends no Cache-Control (fine for public pages). Make sure logged-in pages do.",
            "Set Cache-Control: no-store on authenticated/sensitive pages.", "~15 min fix")
    else:
        add("cache_control", "Cache-Control on sensitive pages (tip)", PASS,
            "Cache-Control: %s." % cc[:60], "", "", 0.0)

    return out
