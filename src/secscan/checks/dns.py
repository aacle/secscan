"""DNS security."""
from __future__ import annotations

import random
import string

from .. import dns_client
from ..models import PASS, WARN, FAIL, INFO
from . import chk

CAT = "dns_security"


def _domain_registration_checks(ctx, add):
    """Basic hygiene everyone needs: the domain must not lapse, and must be locked
    against unauthorised transfer (domain hijacks/expiries take down site + email)."""
    from datetime import datetime, timezone

    rdap = getattr(ctx, "rdap", None) or {}
    if not rdap or rdap.get("error"):
        add("domain_expiry", "Domain registration not expiring soon", INFO,
            "Registration data unavailable (RDAP %s)." % (rdap.get("error") or "no response"))
        return
    expiry = None
    for ev in rdap.get("events", []) or []:
        if ev.get("eventAction") == "expiration" and ev.get("eventDate"):
            try:
                expiry = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
            except ValueError:
                expiry = None
    if expiry is None:
        add("domain_expiry", "Domain registration not expiring soon", INFO,
            "Registry did not publish an expiry date for %s." % ctx.domain)
    else:
        days = (expiry - datetime.now(timezone.utc)).days
        when = expiry.strftime("%Y-%m-%d")
        if days < 0:
            add("domain_expiry", "Domain registration not expiring soon", FAIL,
                "Domain registration EXPIRED on %s." % when,
                "Renew the domain at your registrar immediately.", "~5 min fix", 2.0, critical=True)
        elif days < 7:
            add("domain_expiry", "Domain registration not expiring soon", FAIL,
                "Domain expires in %d day(s) (%s) — site and email go down if it lapses." % (days, when),
                "Renew now and turn on auto-renew at your registrar.", "~5 min fix", 2.0)
        elif days < 30:
            add("domain_expiry", "Domain registration not expiring soon", WARN,
                "Domain expires in %d days (%s). Confirm auto-renew is on — a lapsed domain can be re-registered by anyone."
                % (days, when),
                "Check auto-renew and payment details at your registrar (or renew now).", "~5 min fix", 2.0)
        else:
            add("domain_expiry", "Domain registration not expiring soon", PASS,
                "Registered until %s (%d days)." % (when, days), "", "", 2.0)

    statuses = " ".join(s.lower() for s in (rdap.get("status") or []))
    if "transfer prohibited" in statuses or "transferprohibited" in statuses:
        add("registrar_lock", "Registrar transfer lock enabled", PASS,
            "Transfer lock is on — the domain can't be moved to another registrar without unlocking.",
            "", "", 1.0)
    elif statuses:
        add("registrar_lock", "Registrar transfer lock enabled", WARN,
            "No transfer lock (status: %s) — makes domain hijacking via unauthorised transfer easier."
            % ", ".join(rdap.get("status") or [])[:120],
            "Enable 'Registrar lock' / 'Transfer lock' in your registrar dashboard.", "~5 min fix", 1.0)
    else:
        add("registrar_lock", "Registrar transfer lock enabled", INFO,
            "Registry published no domain status codes.")


def run(ctx):
    out = []

    def add(*a, **kw):
        out.append(chk(CAT, *a, **kw))

    a_vals = ctx.dns_values(ctx.host, "A")
    aaaa_vals = ctx.dns_values(ctx.host, "AAAA")
    if a_vals or aaaa_vals:
        add("resolves", "Hostname resolves", PASS,
            "A: %s  AAAA: %s" % (", ".join(a_vals) or "—", ", ".join(aaaa_vals) or "—"), "", "", 2.0)
    else:
        meta = ctx.dns_meta(ctx.host, "A")
        add("resolves", "Hostname resolves", FAIL,
            "No A/AAAA records returned%s." % ((" (error: %s)" % meta["error"]) if meta.get("error") else ""),
            "Publish A/AAAA records for this host at the DNS provider.", "needs developer", 2.0, critical=True)

    # IPv6 is reachability, not security — info only.
    add("ipv6", "IPv6 (AAAA) published (info)", INFO,
        "AAAA record present." if aaaa_vals else
        "No AAAA record — an availability/reach point, not a security issue.")

    ns_vals = ctx.dns_values(ctx.domain, "NS") or ctx.dns_values(ctx.host, "NS")
    if len(ns_vals) >= 2:
        add("ns_redundancy", "≥2 authoritative nameservers", PASS,
            "%d nameservers: %s" % (len(ns_vals), ", ".join(ns_vals[:4])), "", "", 1.0)
    elif len(ns_vals) == 1:
        add("ns_redundancy", "≥2 authoritative nameservers", WARN,
            "Single nameserver (%s) is a single point of failure." % ns_vals[0],
            "Add at least one more authoritative nameserver.", "needs developer", 1.0)
    else:
        add("ns_redundancy", "≥2 authoritative nameservers", WARN,
            "No NS records could be read for the domain.",
            "Check delegation at the registrar.", "needs developer", 1.0)

    ds_vals = ctx.dns_values(ctx.domain, "DS")
    key_vals = ctx.dns_values(ctx.domain, "DNSKEY")
    ad = ctx.dns_meta(ctx.domain, "DS").get("ad")
    if ds_vals and key_vals:
        detail = "DS + DNSKEY present; resolver AD flag %s." % ("set (validated)" if ad else "not set")
        st = PASS if ad else WARN
        add("dnssec", "DNSSEC signed & validated", st, detail,
            "" if ad else "Ensure the DS record at the parent matches and resolvers validate.",
            "" if ad else "needs developer", 1.0)
    elif ds_vals or key_vals:
        add("dnssec", "DNSSEC signed & validated", WARN,
            "Partial DNSSEC deployment (DS: %d, DNSKEY: %d)." % (len(ds_vals), len(key_vals)),
            "Complete DNSSEC signing at the zone operator.", "needs developer", 1.0)
    else:
        # Recommended, but many well-run domains skip it (Google, GitHub, Wikipedia,
        # Mozilla in diagnosis) — low weight, warn only.
        add("dnssec", "DNSSEC signed & validated", WARN,
            "No DS/DNSKEY records — DNS answers are not cryptographically signed.",
            "Enable DNSSEC signing in the DNS provider (one toggle on most hosts, e.g. Cloudflare).",
            "~15 min fix", 0.5)

    caa_vals = ctx.dns_values(ctx.domain, "CAA")
    if caa_vals:
        add("caa", "CAA record restricts certificate issuance", PASS,
            "%d CAA record(s) present." % len(caa_vals), "", "", 1.0)
    else:
        add("caa", "CAA record restricts certificate issuance", WARN,
            "No CAA record — any public CA may issue certificates for this domain.",
            'Add a CAA record: %s. CAA 0 issue "letsencrypt.org" (list every CA you use)' % ctx.domain,
            "~5 min fix", 1.0)

    iodef = [c for c in caa_vals if isinstance(c, dict) and c.get("tag") == "iodef"]
    add("caa_iodef", "CAA iodef reporting (tip)", PASS if iodef else INFO,
        "CAA incident-reporting address configured." if iodef else
        "Optional: lets CAs email you about blocked certificate requests.",
        "" if iodef else 'Add a CAA record: 0 iodef "mailto:security@%s"' % ctx.domain,
        "" if iodef else "~5 min fix", 0.0)

    _domain_registration_checks(ctx, add)

    # wildcard check
    try:
        probe = "secscan" + "".join(random.choice(string.ascii_lowercase) for _ in range(8))
        wild = dns_client.query("%s.%s" % (probe, ctx.domain), "A", timeout=min(3.0, ctx.timeout))[0]
    except Exception:
        wild = []
    if wild:
        add("no_wildcard_dns", "No wildcard DNS record", WARN,
            "Random subdomains resolve (%s) — wildcard record can mask typosquats/dead hosts." % ", ".join(wild[:2]),
            "Remove wildcard A/AAAA records if not required.", "needs developer", 0.5)
    else:
        add("no_wildcard_dns", "No wildcard DNS record", PASS,
            "Random subdomains do not resolve.", "", "", 0.5)
    return out
