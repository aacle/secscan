"""Client-side security in the fetched homepage HTML."""
from __future__ import annotations

import re

from ..models import PASS, WARN, FAIL, INFO
from . import chk

CAT = "client_side_security"
DANGER_PATTERNS = [
    ("eval(", "eval()"),
    ("document.write", "document.write()"),
    ("innerHTML", "innerHTML assignment"),
    ("outerHTML", "outerHTML assignment"),
    ("document.domain", "document.domain manipulation"),
]


def run(ctx):
    out = []

    def add(*a, **kw):
        out.append(chk(CAT, *a, **kw))

    page = ctx.page
    if not ctx.primary.body:
        add("page_fetched", "Homepage HTML available for client-side review", FAIL,
            "No HTML body could be retrieved%s." % ((" (%s)" % ctx.primary.error) if ctx.primary.error else ""),
            "Ensure the homepage is served over HTTPS.", "needs developer", 1.0)
        return out

    # mixed content: http:// subresources on an https page
    mixed = [u for u in page.resources if u.lower().startswith("http://")]
    if mixed:
        add("mixed_content", "No mixed content (http:// subresources)", FAIL,
            "%d http:// subresource(s) on an HTTPS page, e.g. %s." % (len(mixed), mixed[0][:70]),
            "Load every subresource over HTTPS (or protocol-relative URLs).", "needs developer", 1.5)
    else:
        add("mixed_content", "No mixed content (http:// subresources)", PASS,
            "All subresources load over HTTPS.", "", "", 1.5)

    # target=_blank without noopener
    risky = [a["href"] for a in page.anchors
             if a["target"].lower() == "_blank" and "noopener" not in a["rel"].lower()
             and "noreferrer" not in a["rel"].lower()]
    # Modern browsers (Chrome 88+, Firefox 79+, Safari 12.1+) imply noopener for
    # target=_blank, so missing rel is legacy-browser hygiene only — not graded.
    if risky:
        add("noopener", "target=_blank links use rel=noopener (info)", INFO,
            "%d _blank link(s) without rel=noopener — modern browsers add it automatically." % len(risky),
            'Optional for old browsers: add rel="noopener" to target="_blank" links.', "~15 min fix")
    else:
        add("noopener", "target=_blank links use rel=noopener (info)", PASS,
            "No _blank links missing noopener.", "", "", 0.0)

    inline = page.inline_scripts()
    # Inline scripts are safe with CSP nonces/hashes; the real risk ('unsafe-inline')
    # is graded by http_headers/csp_unsafe — counting it here too double-penalised.
    add("inline_scripts", "Inline scripts (info)", INFO,
        ("%d inline <script> block(s) — fine with CSP nonces/hashes; avoid 'unsafe-inline'." % len(inline))
        if inline else "No inline scripts.")

    inline_text = "\n".join(s["body"] for s in inline)
    strong = [label for needle, label in DANGER_PATTERNS
              if needle in ("eval(", "document.write", "document.domain") and needle in inline_text]
    weak = [label for needle, label in DANGER_PATTERNS
            if needle in ("innerHTML", "outerHTML") and needle in inline_text]
    # eval/document.write are intrinsically risky; innerHTML/outerHTML writes are
    # only dangerous with untrusted data (undecidable statically) — info, not warn.
    if strong:
        add("dangerous_patterns", "No dangerous DOM patterns inline", WARN,
            "Inline scripts use: %s." % ", ".join(strong + weak),
            "Prefer textContent / DOM APIs over innerHTML/eval/document.write.", "needs developer", 1.0)
    elif weak:
        add("dangerous_patterns", "No dangerous DOM patterns inline", INFO,
            "Inline scripts use %s — normal in many frameworks; a risk only if fed untrusted data."
            % ", ".join(weak))
    else:
        add("dangerous_patterns", "No dangerous DOM patterns inline", PASS,
            "No eval/document.write/innerHTML patterns in inline scripts.", "", "", 1.0)

    unsandboxed = [f["src"] for f in page.iframes if not f["sandbox"]]
    if page.iframes and unsandboxed:
        add("iframe_sandbox", "Iframes sandboxed", WARN,
            "%d of %d iframe(s) lack a sandbox attribute." % (len(unsandboxed), len(page.iframes)),
            'Add sandbox="allow-scripts" (tighten as needed) to third-party iframes.', "needs developer", 1.0)
    else:
        add("iframe_sandbox", "Iframes sandboxed", PASS,
            ("%d iframe(s), all sandboxed." % len(page.iframes)) if page.iframes else "No iframes on the page.",
            "", "", 1.0)

    handlers = page.event_handlers + page.javascript_urls
    if handlers:
        add("event_handlers", "No inline event handlers / javascript: URLs", WARN,
            "%d inline handler(s) or javascript: URL(s) — these also need 'unsafe-inline' in CSP." % handlers,
            "Bind handlers from external JS files instead of on* attributes.", "needs developer", 0.5)
    else:
        add("event_handlers", "No inline event handlers / javascript: URLs", PASS,
            "None found.", "", "", 0.5)

    wild_post = re.search(r"postMessage\s*\([^)]*['\"]\*['\"]", inline_text) if inline else None
    listener = re.search(r"addEventListener\s*\(\s*['\"]message['\"]", inline_text) if inline else None
    if wild_post:
        add("postmessage_wildcard", "postMessage wildcard target", FAIL,
            "Inline code calls postMessage(..., '*') — any frame can receive the data.",
            "Send postMessage only to explicit targetOrigins you trust.", "needs developer", 1.0)
    elif listener and "origin" not in inline_text.lower():
        add("postmessage_wildcard", "postMessage listener validates origin", WARN,
            "Inline 'message' listener found with no origin validation visible.",
            "Check event.origin against an allow-list before acting on message data.", "needs developer", 1.0)
    else:
        add("postmessage_wildcard", "postMessage listener validates origin", PASS,
            "No risky postMessage patterns in inline scripts.", "", "", 1.0)

    if re.search(r"window\.open\s*\([^)]*['\"]_blank['\"]", inline_text) if inline else None:
        add("window_open", "window.open _blank uses noopener", WARN,
            "Inline window.open(..., '_blank') without an obvious noopener feature string.",
            "Pass 'noopener' in the window features string for _blank popups.", "needs developer", 0.5)
    else:
        add("window_open", "window.open _blank uses noopener", PASS,
            "No risky window.open('_blank') patterns inline.", "", "", 0.5)

    return out
