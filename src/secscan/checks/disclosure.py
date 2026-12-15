"""Information disclosure: headers, security.txt, robots, error pages."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from ..models import PASS, WARN, FAIL, INFO
from . import chk

CAT = "information_disclosure"
VERSION_RE = re.compile(r"\d+\.\d+(?:\.\d+)?")
ERROR_PATTERNS = [
    ("stack trace", re.compile(r"Traceback \(most recent call last\)|at [\w.$]+\([\w.]+:\d+\)")),
    ("SQL error", re.compile(r"SQL syntax|mysql_fetch|ORA-\d{5}|sqlite3\.OperationalError", re.I)),
    ("PHP/framework error detail", re.compile(r"Fatal error:|Warning: .* in .* on line \d+|Parse error:", re.I)),
    ("debug/environment leak", re.compile(r"DEBUG\s*=\s*True|APP_DEBUG|Whoops|Youch", re.I)),
]
SENSITIVE_ROBOTS = ("/.env", "/.git", "/wp-admin", "/admin", "/backup", "/db", "/config", "/private")

# Branches that no longer receive security fixes (conservative: only versions
# definitively past vendor EOL). (product regex, first SUPPORTED version, label)
EOL_RULES = [
    (re.compile(r"\bPHP/(\d+)\.(\d+)", re.I), (8, 2), "PHP", "PHP < 8.2 (8.1 EOL Dec 2025)"),
    (re.compile(r"\bApache/(\d+)\.(\d+)", re.I), (2, 4), "Apache httpd", "Apache 2.2 and older (EOL 2017)"),
    (re.compile(r"\bMicrosoft-IIS/(\d+)\.(\d+)", re.I), (10, 0), "IIS", "IIS < 10 (Windows Server 2012 R2 EOL 2023)"),
    (re.compile(r"\bOpenSSL/(\d+)\.(\d+)", re.I), (3, 0), "OpenSSL", "OpenSSL 1.x (EOL 2023)"),
]


def find_eol(*header_values):
    found = []
    blob = " ".join(v for v in header_values if v)
    for rx, floor, product, label in EOL_RULES:
        for m in rx.finditer(blob):
            ver = (int(m.group(1)), int(m.group(2)))
            if ver < floor:
                found.append("%s %d.%d — %s" % (product, ver[0], ver[1], label))
    return found


def run(ctx):
    out = []

    def add(*a, **kw):
        out.append(chk(CAT, *a, **kw))

    h = ctx.primary.header_dict() if ctx.primary.status else {}
    server = h.get("server", "")
    if server and VERSION_RE.search(server):
        add("server_header", "Server header hides exact version", WARN,
            "Server discloses version: %r." % server[:60],
            "Strip version numbers from the Server header (e.g. nginx server_tokens off).",
            "~5 min fix", 1.0)
    elif server:
        add("server_header", "Server header hides exact version", PASS,
            "Server present without a version number.", "", "", 1.0)
    else:
        add("server_header", "Server header hides exact version", PASS,
            "No Server header disclosed.", "", "", 1.0)

    powered = h.get("x-powered-by", "")
    version_hdrs = {k: v for k, v in h.items() if "version" in k}

    eol = find_eol(server, powered, *version_hdrs.values())
    if eol:
        add("eol_software", "No end-of-life server software", FAIL,
            "Unsupported software that gets no security patches: %s." % "; ".join(eol),
            "Upgrade to a supported release (and hide version numbers afterwards).",
            "needs developer", 1.5)
    elif (server and VERSION_RE.search(server)) or powered or version_hdrs:
        add("eol_software", "No end-of-life server software", PASS,
            "Disclosed versions are not on a known end-of-life branch.", "", "", 1.5)
    else:
        add("eol_software", "No end-of-life server software", INFO,
            "No versions disclosed, so end-of-life status can't be checked from outside (that's good).")

    # A bare framework name (e.g. "Next.js") is low-value to attackers — low weight.
    if powered:
        add("powered_by", "No X-Powered-By / framework version headers", WARN,
            "X-Powered-By: %r reveals the framework%s." % (
                powered[:60], " and version" if VERSION_RE.search(powered) else ""),
            "Remove X-Powered-By (and any *-Version headers).", "~5 min fix",
            1.0 if VERSION_RE.search(powered) else 0.5)
    elif version_hdrs:
        add("powered_by", "No X-Powered-By / framework version headers", WARN,
            "Version headers present: %s." % ", ".join(version_hdrs),
            "Remove version-leaking headers.", "~5 min fix", 1.0)
    else:
        add("powered_by", "No X-Powered-By / framework version headers", PASS,
            "No framework-identifying headers.", "", "", 1.0)

    st = ctx.security_txt
    if st.status == 200 and "contact:" in st.body.lower():
        expired = False
        for line in st.body.splitlines():
            if line.lower().startswith("expires:"):
                try:
                    dt = datetime.fromisoformat(line.split(":", 1)[1].strip().replace("Z", "+00:00"))
                    expired = dt < datetime.now(timezone.utc)
                except Exception:
                    expired = False
        if expired:
            add("security_txt", "security.txt (RFC 9116) present & fresh", FAIL,
                "security.txt exists but its Expires date has passed.",
                "Update the Expires date in security.txt.", "~5 min fix", 1.0)
        else:
            add("security_txt", "security.txt (RFC 9116) present & fresh", PASS,
                "Valid security.txt with a Contact field.", "", "", 1.0)
    else:
        add("security_txt", "security.txt (RFC 9116) present & fresh", WARN,
            "No /.well-known/security.txt — researchers have no standard vulnerability-reporting channel.",
            "Publish /.well-known/security.txt with Contact: and Expires: fields.", "~15 min fix", 1.0)

    robots = ctx.robots
    if robots.status == 200 and robots.body:
        hits = [s for s in SENSITIVE_ROBOTS if s in robots.body.lower()]
        if hits:
            add("robots_txt", "robots.txt doesn't advertise sensitive paths", WARN,
                "robots.txt lists sensitive paths (anyone can read it): %s." % ", ".join(hits),
                "Don't rely on robots.txt for secrecy; remove sensitive Disallow entries and protect the paths.",
                "~15 min fix", 0.5)
        else:
            add("robots_txt", "robots.txt doesn't advertise sensitive paths", PASS,
                "robots.txt present, nothing sensitive listed.", "", "", 0.5)
    else:
        add("robots_txt", "robots.txt doesn't advertise sensitive paths", PASS,
            "No robots.txt served.", "", "", 0.5)

    nf = ctx.notfound
    leaks = [label for label, rx in ERROR_PATTERNS if nf.body and rx.search(nf.body)]
    if leaks:
        add("error_pages", "Error pages don't leak internals", FAIL,
            "404 page exposes %s." % ", ".join(leaks),
            "Use generic error pages in production; disable debug modes.", "needs developer", 1.0)
    else:
        add("error_pages", "Error pages don't leak internals", PASS,
            "Probe of a missing URL returned a clean response (HTTP %s)." % (nf.status or "n/a"),
            "", "", 1.0)

    generator = ctx.page.meta_content("generator") if hasattr(ctx, "page") else ""
    if generator and VERSION_RE.search(generator):
        add("meta_generator", "Meta generator hides version", WARN,
            "Generator meta leaks version: %r." % generator[:60],
            "Remove the generator meta tag or strip its version (common CMS setting).", "~15 min fix", 0.5)
    else:
        add("meta_generator", "Meta generator hides version", PASS,
            "No version-bearing generator meta.", "", "", 0.5)

    body = ctx.primary.body or ""
    if "index of /" in body.lower() or "directory listing" in body.lower():
        add("directory_listing", "No directory listing", FAIL,
            "Homepage response looks like a directory listing.",
            "Disable directory listing (Options -Indexes / autoindex off).", "~5 min fix", 1.0)
    else:
        add("directory_listing", "No directory listing", PASS, "No listing pattern detected.", "", "", 1.0)

    if ".map" in body and (".js.map" in body or "sourceMappingURL" in body):
        add("source_maps", "No exposed source maps referenced in homepage", WARN,
            "Homepage references .map source files — they can expose original source code.",
            "Don't ship source maps to production, or restrict access to them.", "needs developer", 0.5)
    else:
        add("source_maps", "No exposed source maps referenced in homepage", PASS,
            "No source-map references in homepage HTML.", "", "", 0.5)
    return out
