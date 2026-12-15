"""Third-party scripts & privacy (extended tier)."""
from __future__ import annotations

import re
from urllib.parse import urlparse

from ..models import PASS, WARN, FAIL, INFO
from . import chk
from .cookies import parse_cookies

CAT = "third_party_privacy"
TRACKER_HINTS = (
    "google-analytics.com", "googletagmanager.com", "connect.facebook.net", "hotjar.com",
    "mixpanel.com", "segment.com", "clarity.ms", "doubleclick.net", "scorecardresearch.com",
    "fullstory.com", "amplitude.com", "bat.bing.com",
)
LIB_RE = re.compile(r"(jquery|bootstrap|angular|react|vue)[-/]?v?(\d+)\.(\d+)(?:\.(\d+))?", re.I)
FINGERPRINT_HINTS = ("getContext('2d')", 'getContext("2d")', "toDataURL", "AudioContext",
                     "webkitAudioContext", "navigator.sendBeacon=(fingerprint)")
OUTDATED = {"jquery": (3, 7, 1), "bootstrap": (4, 0, 0)}


def run(ctx):
    out = []

    def add(*a, **kw):
        out.append(chk(CAT, *a, **kw))

    page = ctx.page
    root = ctx.domain

    def host_of(url):
        try:
            return (urlparse(url).hostname or "").lower()
        except Exception:
            return ""

    third_hosts = {}
    for url in page.resources:
        h = host_of(url)
        if h and ctx.root_of(h) != root:
            third_hosts.setdefault(ctx.root_of(h), h)
    n_third = len(third_hosts)

    if n_third == 0:
        add("third_party_count", "Few third-party origins", PASS,
            "Homepage loads subresources only from your own origin.", "", "", 1.0)
    elif n_third <= 4:
        add("third_party_count", "Few third-party origins", PASS,
            "%d third-party origin(s): %s." % (n_third, ", ".join(sorted(third_hosts)[:5])), "", "", 1.0)
    elif n_third <= 8:
        add("third_party_count", "Few third-party origins", WARN,
            "%d third-party origins: %s." % (n_third, ", ".join(sorted(third_hosts)[:6])),
            "Audit each third party; drop unused trackers/widgets.", "needs developer", 1.0)
    else:
        add("third_party_count", "Few third-party origins", FAIL,
            "%d third-party origins load code/data in your page." % n_third,
            "Cut third parties to the minimum; each is supply-chain + privacy risk.", "needs developer", 1.0)

    ext_scripts = [s for s in page.scripts if s["src"] and ctx.root_of(host_of(s["src"])) != root]
    ext_css = [l for l in page.links if "stylesheet" in l["rel"].lower() and l["href"]
               and ctx.root_of(host_of(l["href"])) != root]
    # SRI only exists on script/link tags with integrity attr; links parser keeps href/rel only,
    # so grade scripts (and note CSS via counts).
    if not ext_scripts:
        add("sri", "Subresource Integrity on third-party scripts", PASS,
            "No third-party scripts on the homepage.", "", "", 1.5)
    else:
        missing = [s["src"] for s in ext_scripts if not s["integrity"]]
        if not missing:
            add("sri", "Subresource Integrity on third-party scripts", PASS,
                "All %d third-party script(s) carry integrity hashes." % len(ext_scripts), "", "", 1.5)
        elif len(missing) == len(ext_scripts):
            # Loaded over HTTPS (http:// is graded by mixed_content), so this is a
            # hardening gap, not a hole — WARN, matching MDN Observatory's weighting.
            add("sri", "Subresource Integrity on third-party scripts", WARN,
                "None of the %d third-party script(s) use integrity hashes — if that CDN is compromised, "
                "its code runs on your site." % len(ext_scripts),
                'Add integrity="sha384-…" + crossorigin="anonymous" (cdnjs/SRI generators help).',
                "~15 min fix", 1.5)
        else:
            add("sri", "Subresource Integrity on third-party scripts", WARN,
                "%d of %d third-party script(s) missing integrity hashes." % (len(missing), len(ext_scripts)),
                "Add integrity hashes to the remaining scripts.", "~15 min fix", 1.5)

    outdated = []
    for s in page.scripts:
        m = LIB_RE.search(s.get("raw_src") or s["src"])
        if m:
            lib = m.group(1).lower()
            floor = OUTDATED.get(lib)
            if floor:
                ver = tuple(int(x or 0) for x in m.groups()[1:4])
                if ver < floor:
                    outdated.append("%s %d.%d.%d" % (lib, ver[0], ver[1], ver[2]))
    if outdated:
        add("outdated_libs", "No outdated JS libraries with known fixes", WARN,
            "Outdated: %s — old jQuery/Bootstrap carry published XSS CVEs." % ", ".join(sorted(set(outdated))),
            "Upgrade to current library versions.", "needs developer", 1.0)
    else:
        add("outdated_libs", "No outdated JS libraries with known fixes", PASS,
            "No outdated library versions detected in script URLs.", "", "", 1.0)

    cookies = parse_cookies(ctx.primary.set_cookies())
    foreign = [c["name"] for c in cookies
               if c["attrs"].get("domain", "").lstrip(".").lower()
               and ctx.root_of(c["attrs"]["domain"].lstrip(".")) != root]
    if foreign:
        add("third_party_cookies", "No third-party cookies set", WARN,
            "Cookies scoped to foreign domains: %s." % ", ".join(foreign),
            "Avoid third-party cookies; they leak cross-site identifiers.", "needs developer", 0.5)
    else:
        add("third_party_cookies", "No third-party cookies set", PASS,
            "No foreign-domain cookies on the homepage response.", "", "", 0.5)

    trackers = sorted({ctx.root_of(host_of(u)) for u in page.resources
                       if any(hint in (host_of(u) or "") for hint in TRACKER_HINTS)})
    if trackers:
        add("trackers", "Tracking scripts kept minimal & known", WARN,
            "%d tracker origin(s): %s." % (len(trackers), ", ".join(trackers[:5])),
            "Keep only trackers you use; disclose them in your privacy policy.", "~15 min fix", 0.5)
    else:
        add("trackers", "Tracking scripts kept minimal & known", PASS,
            "No well-known tracker origins detected.", "", "", 0.5)

    inline_text = "\n".join(s["body"] for s in page.inline_scripts())
    fp = [h for h in FINGERPRINT_HINTS if h in inline_text]
    if fp:
        add("fingerprinting", "No obvious fingerprinting code inline", WARN,
            "Inline scripts reference fingerprinting-prone APIs (%s)." % ", ".join(sorted({x.split('=')[0] for x in fp})),
            "Review fingerprinting scripts for necessity + privacy-policy disclosure.", "needs developer", 0.5)
    else:
        add("fingerprinting", "No obvious fingerprinting code inline", PASS,
            "No fingerprinting API patterns in inline scripts.", "", "", 0.5)
    return out
