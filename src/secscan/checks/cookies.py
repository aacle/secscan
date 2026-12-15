"""Cookie security — attributes aggregated across all Set-Cookie headers."""
from __future__ import annotations

from ..models import PASS, WARN, FAIL, INFO
from . import chk

CAT = "cookie_security"
import re as _re

_SESSION_RE = _re.compile(r"sess|sid|auth|token|jwt|login|remember", _re.I)
_CSRF_RE = _re.compile(r"csrf|xsrf", _re.I)


def _is_session(name):
    return bool(_SESSION_RE.search(name))


def parse_cookies(raw_list):
    cookies = []
    for raw in raw_list:
        parts = [p.strip() for p in raw.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attrs = {}
        flags = set()
        for p in parts[1:]:
            if "=" in p:
                k, v = p.split("=", 1)
                attrs[k.strip().lower()] = v.strip()
            else:
                flags.add(p.lower())
        cookies.append({"name": name, "attrs": attrs, "flags": flags})
    return cookies


def run(ctx):
    out = []

    def add(*a, **kw):
        out.append(chk(CAT, *a, **kw))

    cookies = parse_cookies(ctx.primary.set_cookies())
    if not cookies:
        add("no_cookies", "Cookies issued examined", INFO,
            "Site set no cookies on the homepage response — nothing to grade here.")
        return out

    names = ", ".join(c["name"] for c in cookies)

    def missing(pred):
        return [c["name"] for c in cookies if not pred(c)]

    bad = missing(lambda c: "secure" in c["flags"])
    if bad:
        # Session cookies without Secure can be stolen over plaintext HTTP (fail);
        # preference/analytics cookies without it are a lesser hygiene issue (warn).
        st = FAIL if any(_is_session(n) for n in bad) else WARN
        add("secure", "Cookies use Secure", st,
            "Missing Secure on: %s%s." % (", ".join(bad),
                " — session cookie(s) can ride plain HTTP" if st == FAIL else
                " — non-session cookie(s); still add Secure so they never leak over HTTP"),
            "Add '; Secure' to every Set-Cookie.", "~15 min fix", 2.0)
    else:
        add("secure", "Cookies use Secure", PASS, "All cookies (%s) are Secure." % names, "", "", 2.0)

    bad = missing(lambda c: "httponly" in c["flags"])
    csrf_ok = [n for n in bad if _CSRF_RE.search(n)]
    bad_real = [n for n in bad if not _CSRF_RE.search(n)]
    if bad_real:
        st = FAIL if any(_is_session(n) for n in bad_real) else WARN
        add("httponly", "Cookies use HttpOnly", st,
            "Missing HttpOnly on: %s — readable from JavaScript (XSS steals sessions)."
            % ", ".join(bad_real),
            "Add '; HttpOnly' to session cookies set by the server.", "~15 min fix", 2.0)
    elif bad:
        add("httponly", "Cookies use HttpOnly", PASS,
            "Only CSRF cookie(s) (%s) lack HttpOnly — intentional for double-submit CSRF patterns."
            % ", ".join(csrf_ok), "", "", 2.0)
    else:
        add("httponly", "Cookies use HttpOnly", PASS, "All cookies are HttpOnly.", "", "", 2.0)

    def samesite_ok(c):
        v = c["attrs"].get("samesite", "").lower()
        return v in ("lax", "strict")
    bad = missing(samesite_ok)
    if bad:
        hard = [c["name"] for c in cookies
                if c["attrs"].get("samesite", "").lower() not in ("lax", "strict", "none", "")]
        if len(bad) == len(cookies) and not hard:
            add("samesite", "Cookies use SameSite=Lax/Strict", WARN,
                "No explicit SameSite on: %s (modern browsers default to Lax; explicit is better)."
                % ", ".join(bad),
                "Add '; SameSite=Lax' (or Strict for session cookies).", "~15 min fix", 1.0)
        else:
            add("samesite", "Cookies use SameSite=Lax/Strict", WARN,
                "SameSite missing/weak on: %s." % ", ".join(bad),
                "Add '; SameSite=Lax' to every cookie.", "~15 min fix", 1.0)
    else:
        add("samesite", "Cookies use SameSite=Lax/Strict", PASS, "All cookies set SameSite.", "", "", 1.0)

    prefixed = [c for c in cookies if c["name"].startswith(("__Secure-", "__Host-"))]
    problems = []
    for c in prefixed:
        if c["name"].startswith("__Secure-") and "secure" not in c["flags"]:
            problems.append("%s lacks Secure" % c["name"])
        if c["name"].startswith("__Host-"):
            if "secure" not in c["flags"]:
                problems.append("%s lacks Secure" % c["name"])
            if "domain" in c["attrs"]:
                problems.append("%s must not set Domain" % c["name"])
            if c["attrs"].get("path", "/") != "/":
                problems.append("%s must use Path=/" % c["name"])
    if prefixed and not problems:
        add("prefixes", "__Secure-/__Host- prefixes honoured", PASS,
            "Prefixed cookies meet their contract.", "", "", 0.5)
    elif problems:
        add("prefixes", "__Secure-/__Host- prefixes honoured", FAIL,
            "; ".join(problems) + ".", "Fix the prefixed cookie attributes per the prefix spec.",
            "needs developer", 0.5)
    else:
        add("prefixes", "__Secure-/__Host- prefixes honoured", INFO,
            "No __Secure-/__Host- prefixed cookies in use (optional hardening).")

    bad_none = [c["name"] for c in cookies
                if c["attrs"].get("samesite", "").lower() == "none" and "secure" not in c["flags"]]
    if bad_none:
        add("samesite_none_secure", "SameSite=None only with Secure", FAIL,
            "SameSite=None without Secure on: %s — browsers reject/drop these cookies."
            % ", ".join(bad_none),
            "Add '; Secure' to every SameSite=None cookie (needed for cross-site embeds).",
            "~5 min fix", 1.0)
    else:
        add("samesite_none_secure", "SameSite=None only with Secure", PASS,
            "No insecure SameSite=None cookies.", "", "", 1.0)

    broad = [c["name"] for c in cookies
             if c["attrs"].get("domain", "").lstrip(".").lower() == ctx.domain and "." in ctx.host.strip(ctx.domain)]
    if broad:
        add("domain_scope", "Cookie Domain not overly broad", WARN,
            "Domain=%s on %s widens cookie scope to all subdomains: %s." % (ctx.domain, ctx.host, ", ".join(broad)),
            "Omit the Domain attribute (host-only cookie) unless subdomains truly need it.",
            "needs developer", 0.5)
    else:
        add("domain_scope", "Cookie Domain not overly broad", PASS,
            "No overly broad Domain scoping detected.", "", "", 0.5)
    return out
