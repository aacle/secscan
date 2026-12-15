"""Redirects & HTTPS enforcement (extended tier)."""
from __future__ import annotations

from urllib.parse import urljoin

from .. import http_client as _http
from ..models import PASS, WARN, FAIL, INFO
from . import chk

CAT = "redirects_https"
BROWSER_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")


def _follow_chain(probe, fetch_fn, max_hops=5):
    """Follow redirects from the first HTTP probe. Subsequent hops use a browser UA
    because some large sites (e.g. google.com) only upgrade browsers to HTTPS and
    serve plain-HTTP 200s to bots — what matters is the browser experience."""
    chain = [(probe.url, probe.status)]
    current = probe
    seen = {probe.url}
    for _ in range(max_hops):
        if not (300 <= (current.status or 0) < 400):
            break
        loc = current.header("location", "") if hasattr(current, "header") else ""
        if not loc:
            break
        next_url = urljoin(getattr(current, "final_url", None) or current.url, loc)
        if next_url in seen:
            chain.append((next_url, -1))  # loop marker
            break
        seen.add(next_url)
        current = fetch_fn(next_url)
        chain.append((next_url, current.status))
    return chain, current


def _alt_host_check(ctx, add):
    """www ↔ apex: visitors type both. A broken certificate on the other name, or a
    CNAME pointing at a deleted service (subdomain-takeover risk), is a basic miss."""
    probe = getattr(ctx, "alt_host_probe", None) or {}
    alt = probe.get("host") or ""
    if not alt:
        return
    if probe.get("cname_dangling"):
        add("alt_host", "www / apex both serve valid HTTPS", FAIL,
            "%s is a CNAME to %s, which no longer exists — an attacker may be able to claim it "
            "(subdomain takeover)." % (alt, probe.get("cname")),
            "Delete the dangling CNAME, or re-create the service it points to.",
            "~15 min fix", 2.0, critical=True)
    elif not probe.get("resolves"):
        add("alt_host", "www / apex both serve valid HTTPS", INFO,
            "%s does not resolve — fine if you never use it (visitors typing it get an error)." % alt,
            "Optional: point %s at your site and redirect it." % alt, "~15 min fix")
    elif probe.get("https_ok"):
        add("alt_host", "www / apex both serve valid HTTPS", PASS,
            "%s also serves HTTPS with a valid certificate (HTTP %s)." % (alt, probe.get("status")),
            "", "", 1.0)
    else:
        err = probe.get("error") or "no response"
        cert_issue = "CERTIFICATE" in err.upper() or "SSL" in err.upper()
        add("alt_host", "www / apex both serve valid HTTPS", FAIL if cert_issue else WARN,
            "%s resolves but HTTPS fails there (%s) — visitors typing it see a %s."
            % (alt, err[:90], "certificate warning" if cert_issue else "broken page"),
            "Add %s to your TLS certificate and redirect it to your main site." % alt,
            "~15 min fix", 1.0)


def _browser_fetch(url, timeout=4.0):
    return _http.fetch(url, timeout=timeout, follow=False, headers={"User-Agent": BROWSER_UA})


def run(ctx):
    out = []

    def add(*a, **kw):
        out.append(chk(CAT, *a, **kw))

    probe = ctx.http_probe
    chain, final_hop = ([], probe)
    if probe.status and 300 <= probe.status < 400:
        def _fetch(url, _t=getattr(ctx, "timeout", 4.0)):
            return _browser_fetch(url, timeout=_t)

        chain, final_hop = _follow_chain(probe, _fetch)
    if probe.error and probe.status == 0:
        add("http_redirects", "HTTP redirects to HTTPS", WARN,
            "Plain-HTTP probe failed (%s) — many hosts only listen on 443; acceptable if http serves nothing."
            % probe.error,
            "If port 80 is open, redirect it 301 to https://.", "~15 min fix", 2.0)
    elif chain and (getattr(final_hop, "final_url", None) or final_hop.url or "").lower().startswith("https://"):
        hops = " → ".join(u for u, _st in chain[:4])
        add("http_redirects", "HTTP redirects to HTTPS", PASS,
            "Browsers reach HTTPS within %d hop(s): %s." % (len(chain) - 1, hops[:150]), "", "", 2.0)
    elif chain and chain[-1][1] == -1:
        add("http_redirects", "HTTP redirects to HTTPS", FAIL,
            "Redirect loop over HTTP: %s." % " → ".join(u for u, _s in chain[:4]),
            "Fix the looping redirect rule.", "needs developer", 2.0)
    elif 300 <= probe.status < 400:
        loc = probe.header("location", "")
        add("http_redirects", "HTTP redirects to HTTPS", FAIL,
            "http:// redirects %d hop(s) but never reaches HTTPS (last: %s; first Location: %s)."
            % (len(chain) - 1, chain[-1][0][:70] if chain else "?", loc[:60]),
            "Point the HTTP→HTTPS redirect directly at the https:// URL.", "~15 min fix", 2.0)
    elif probe.status == 200:
        add("http_redirects", "HTTP redirects to HTTPS", FAIL,
            "Site is served over plain HTTP with no redirect — credentials/content cross the wire in clear.",
            "301-redirect all http:// traffic to https://.", "~15 min fix", 2.0, critical=True)
    elif probe.status:
        add("http_redirects", "HTTP redirects to HTTPS", WARN,
            "http:// responded HTTP %d (no redirect)." % probe.status,
            "Set a catch-all 301 from http:// to https://.", "~15 min fix", 2.0)
    else:
        add("http_redirects", "HTTP redirects to HTTPS", WARN,
            "No HTTP response received.", "Redirect http:// to https:// if port 80 is open.", "~15 min fix", 2.0)

    history = ctx.primary.history or []
    urls = [hstep.get("url", "") for hstep in history]
    hops = max(0, len(history) - 1)
    if len(urls) != len(set(urls)):
        add("redirect_chain", "No redirect loops / short chains", FAIL,
            "Redirect loop detected in the chain to the final page.",
            "Remove the looping redirect rule.", "needs developer", 1.0)
    elif hops <= 1:
        add("redirect_chain", "No redirect loops / short chains", PASS,
            "Reached the final page in %d redirect(s)." % hops, "", "", 1.0)
    elif hops == 2:
        add("redirect_chain", "No redirect loops / short chains", WARN,
            "%d redirects before content — each hop is a downgrade/abandon risk." % hops,
            "Collapse www/https redirects into a single hop.", "~15 min fix", 1.0)
    else:
        add("redirect_chain", "No redirect loops / short chains", FAIL,
            "%d redirects before content." % hops,
            "Collapse the redirect chain to at most one hop.", "needs developer", 1.0)

    _alt_host_check(ctx, add)

    final = ctx.primary.final_url or ""
    if final.lower().startswith("https://"):
        add("https_final", "Final page served over HTTPS", PASS,
            "Final URL: %s." % final[:80], "", "", 1.0)
    elif ctx.primary.status:
        add("https_final", "Final page served over HTTPS", FAIL,
            "Final URL is not HTTPS: %s." % final,
            "Serve the site itself over HTTPS.", "needs developer", 1.0, critical=True)
    else:
        add("https_final", "Final page served over HTTPS", WARN,
            "Site unreachable over HTTPS from here.", "Check the TLS service on port 443.", "needs developer", 1.0)
    return out
