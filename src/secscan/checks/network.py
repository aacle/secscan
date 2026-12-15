"""Network security: exposed ports & banners."""
from __future__ import annotations

import re

from ..models import PASS, WARN, FAIL, INFO
from ..net import WEB_PORTS, MAIL_PORTS, RISKY_PORTS, open_ports, probe_smtp
from . import chk

CAT = "network_security"
VERSION_RE = re.compile(r"\d+\.\d+(?:\.\d+)?")


def run(ctx):
    out = []

    def add(*a, **kw):
        out.append(chk(CAT, *a, **kw))

    results = ctx.port_results
    if ctx.fast or not results:
        add("port_scan", "Port scan", INFO,
            "Skipped (--fast) — rerun without --fast to scan common ports.")
        open_list = []
    else:
        open_list = open_ports(results)
        if 443 in open_list:
            add("https_open", "HTTPS port 443 open", PASS, "443 is listening.", "", "", 2.0)
        else:
            add("https_open", "HTTPS port 443 open", FAIL,
                "Port 443 appears closed/unreachable from here.",
                "Ensure the TLS service listens on 443 and is reachable.", "needs developer", 2.0)

        risky = [p for p in open_list if p in RISKY_PORTS]
        if risky:
            add("risky_ports", "No database/admin ports exposed", FAIL,
                "Dangerous ports open: %s — databases/admin services reachable from the internet."
                % ", ".join(str(p) for p in risky),
                "Bind DB/admin services to localhost or a private network; firewall the rest.",
                "needs developer", 2.0, critical=True)
        else:
            add("risky_ports", "No database/admin ports exposed", PASS,
                "None of the database/admin ports are reachable.", "", "", 2.0)

        extra = [p for p in open_list if p not in WEB_PORTS and p not in MAIL_PORTS]
        if extra:
            add("extra_ports", "Minimal exposed port surface", WARN,
                "Unexpected open ports: %s. Check each is intentional." % ", ".join(str(p) for p in extra),
                "Close any port that doesn't need to be public.", "needs developer", 1.0)
        else:
            add("extra_ports", "Minimal exposed port surface", PASS,
                "Only expected web/mail ports are open (%s)." % (", ".join(str(p) for p in open_list) or "none"),
                "", "", 1.0)

        versioned = ["%d: %s" % (p, results[p]["banner"][:60]) for p in open_list
                     if results[p].get("banner") and VERSION_RE.search(results[p]["banner"])]
        if versioned:
            add("banner_versions", "Service banners hide exact versions", WARN,
                "Version-leaking banners, e.g. %s." % "; ".join(versioned[:2]),
                "Suppress version strings in service banners (SSH, FTP, mail).", "needs developer", 0.5)
        else:
            add("banner_versions", "Service banners hide exact versions", PASS,
                "No version-bearing banners seen.", "", "", 0.5)

    # SMTP STARTTLS on the primary MX host (mail transport encryption)
    mx_vals = ctx.dns_values(ctx.domain, "MX")
    mx_host = ""
    for m in mx_vals:
        if isinstance(m, dict) and m.get("exchange"):
            mx_host = m["exchange"]
            break
    if mx_host:
        smtp = probe_smtp(mx_host, 25, timeout=min(3.0, ctx.timeout))
        if smtp["reachable"]:
            if smtp["starttls"]:
                add("smtp_starttls", "Inbound mail STARTTLS offered", PASS,
                    "%s advertises STARTTLS." % mx_host, "", "", 1.0)
            else:
                add("smtp_starttls", "Inbound mail STARTTLS offered", WARN,
                    "%s answers SMTP but does not advertise STARTTLS — mail may travel unencrypted."
                    % mx_host,
                    "Enable STARTTLS with a valid certificate on the mail server.", "needs developer", 1.0)
        else:
            add("smtp_starttls", "Inbound mail STARTTLS offered", INFO,
                "Could not probe SMTP on %s:25 (firewalled or not a mail host)." % mx_host)
    else:
        add("smtp_starttls", "Inbound mail STARTTLS offered", INFO,
            "No MX host to probe.")

    # HTTP/3 is performance, not security — info only. (The old HTTP/2 check here
    # duplicated ssl_tls/alpn_h2 and was removed.)
    alt_svc = (ctx.primary.header("alt-svc", "") or "").lower() if ctx.primary.status else ""
    add("http3", "HTTP/3 advertised (info)", INFO,
        "Alt-Svc advertises HTTP/3." if "h3" in alt_svc else
        "No HTTP/3 advertised — optional speed upgrade, not a security issue.")
    return out
