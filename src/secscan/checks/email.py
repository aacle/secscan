"""Email security: SPF, DMARC, DKIM, MX, MTA-STS."""
from __future__ import annotations

from ..models import PASS, WARN, FAIL, INFO
from . import chk

CAT = "email_security"
DKIM_SELECTORS = ["default", "selector1", "selector2", "selector-main", "google", "k1", "s1", "s2",
                  "mail", "dkim", "smtp", "mta", "mandrill", "sendgrid", "mailchannels", "mxvault", "lorem"]


def _spf_lookup_estimate(ctx, record, depth=0, seen=None):
    """Approximate RFC 7208 DNS-lookup count (limit 10): include/a/mx/ptr/exists/redirect."""
    if seen is None:
        seen = set()
    if depth > 3 or record in seen:
        return 0
    seen.add(record)
    count = 0
    for token in record.split()[1:]:
        mech = token.split(":", 1)[0].split("=", 1)[0].lower().lstrip("+-~?")
        if mech == "redirect":
            target = token.split("=", 1)[-1]
            nxt = next((t for t in _txt(ctx, target) if t.strip().lower().startswith("v=spf1")), "")
            count += 1 + (_spf_lookup_estimate(ctx, nxt, depth + 1, seen) if nxt else 0)
        elif mech == "include":
            target = token.split(":", 1)[-1]
            nxt = next((t for t in _txt(ctx, target) if t.strip().lower().startswith("v=spf1")), "")
            count += 1 + (_spf_lookup_estimate(ctx, nxt, depth + 1, seen) if nxt else 0)
        elif mech in ("a", "mx", "ptr", "exists"):
            count += 1  # one lookup per mechanism term (RFC 7208 §4.6.4 counting)
    return count


def _dmarc_enforcing(ctx):
    rec = next((t for t in _txt(ctx, "_dmarc." + ctx.domain)
                if t.strip().lower().startswith("v=dmarc1")), "")
    low = rec.lower().replace(" ", "")
    return "p=reject" in low or "p=quarantine" in low


def target_host(ctx, token):
    parts = token.split(":")
    return parts[1] if len(parts) > 1 else ctx.domain


def _txt(ctx, name):
    vals = ctx.dns_values(name, "TXT")
    return [v for v in vals if isinstance(v, str)]


def run(ctx):
    out = []

    def add(*a, **kw):
        out.append(chk(CAT, *a, **kw))

    mx = ctx.dns_values(ctx.domain, "MX")
    if mx:
        hosts = ", ".join(m["exchange"] for m in mx if isinstance(m, dict)) or str(mx)
        add("mx_present", "MX records present", PASS, "Mail hosts: %s." % hosts, "", "", 1.0)
    else:
        add("mx_present", "MX records present", WARN,
            "No MX records — inbound mail to this domain will not deliver.",
            "Publish MX records (or a null MX '.' if the domain truly sends/receives no mail).",
            "needs developer", 1.0)

    spf_records = [t for t in _txt(ctx, ctx.domain) if t.strip().lower().startswith("v=spf1")]
    spf = spf_records[0] if spf_records else ""
    if len(spf_records) > 1:
        add("spf_duplicate", "Exactly one SPF record", FAIL,
            "%d v=spf1 records published — RFC 7208 allows one; receivers may ignore or permerror."
            % len(spf_records),
            "Merge all mechanisms into a single v=spf1 record.", "~15 min fix", 1.0)
    elif spf:
        add("spf_duplicate", "Exactly one SPF record", PASS, "Single SPF record.", "", "", 1.0)
    if not spf:
        add("spf", "SPF record valid, ends -all", FAIL,
            "No SPF (v=spf1) TXT record — anyone can spoof mail from this domain.",
            'Publish TXT: v=spf1 include:<your-sender> -all', "~15 min fix", 2.0)
    elif "-all" in spf:
        add("spf", "SPF record valid, ends -all", PASS, "SPF ends with -all: %s" % spf[:80], "", "", 2.0)
    elif "~all" in spf and _dmarc_enforcing(ctx):
        # With DMARC at quarantine/reject, ~all is the recommended setting
        # (M3AAWG/Google sender guidance): DMARC does the blocking, and ~all
        # avoids breaking forwarded mail before DKIM is evaluated.
        add("spf", "SPF record valid, ends -all", PASS,
            "SPF ends with ~all and DMARC is enforcing — recommended combination: %s" % spf[:80],
            "", "", 2.0)
    elif "~all" in spf:
        add("spf", "SPF record valid, ends -all", WARN,
            "SPF ends with ~all (softfail) and DMARC isn't enforcing, so spoofed mail may still land: %s"
            % spf[:80],
            "Set DMARC to p=quarantine/reject (preferred), or change ~all to -all.", "~15 min fix", 2.0)
    elif "+all" in spf:
        add("spf", "SPF record valid, ends -all", FAIL,
            "SPF contains +all — every host on the internet is authorised to send as you.",
            "Remove +all; end SPF with -all.", "~5 min fix", 2.0)
    elif "redirect=" in spf:
        add("spf", "SPF record valid, ends -all", PASS, "SPF uses redirect=: %s" % spf[:80], "", "", 2.0)
    else:
        add("spf", "SPF record valid, ends -all", WARN,
            "SPF has no -all qualifier: %s" % spf[:80],
            "Append -all once all senders are included.", "~15 min fix", 2.0)

    if spf:
        estimated = _spf_lookup_estimate(ctx, spf)
        if estimated > 10:
            add("spf_lookups", "SPF within 10-lookup DNS budget (RFC 7208)", FAIL,
                "Estimated %d DNS lookups (limit 10) — receivers permerror this SPF. %s"
                % (estimated, spf[:70]),
                "Flatten the SPF record (inline the included IPs) to get under 10 lookups.",
                "needs developer", 1.0)
        elif estimated >= 8:
            add("spf_lookups", "SPF within 10-lookup DNS budget (RFC 7208)", WARN,
                "Estimated %d DNS lookups — close to the RFC 7208 limit of 10." % estimated,
                "Flatten rarely-changing includes to leave headroom.", "needs developer", 1.0)
        else:
            add("spf_lookups", "SPF within 10-lookup DNS budget (RFC 7208)", PASS,
                "Estimated %d DNS lookups (limit 10)." % estimated, "", "", 1.0)
    else:
        add("spf_lookups", "SPF within 10-lookup DNS budget (RFC 7208)", INFO,
            "Not applicable — no SPF record (see SPF check).")

    dmarc = next((t for t in _txt(ctx, "_dmarc." + ctx.domain)
                  if t.strip().lower().startswith("v=dmarc1")), "")
    if not dmarc:
        add("dmarc", "DMARC record (p=reject/quarantine)", FAIL,
            "No DMARC record at _dmarc.%s — spoofed mail faces no policy check." % ctx.domain,
            'Publish TXT at _dmarc: v=DMARC1; p=quarantine; rua=mailto:you@example.com',
            "~15 min fix", 2.0)
    else:
        low = dmarc.lower()
        if "p=reject" in low:
            add("dmarc", "DMARC record (p=reject/quarantine)", PASS, "Policy p=reject: %s" % dmarc[:90], "", "", 2.0)
        elif "p=quarantine" in low:
            add("dmarc", "DMARC record (p=reject/quarantine)", WARN,
                "Policy p=quarantine is good — step up to p=reject: %s" % dmarc[:90],
                "After 2–4 weeks of reports, change p=quarantine to p=reject.", "~5 min fix", 2.0)
        elif "p=none" in low:
            add("dmarc", "DMARC record (p=reject/quarantine)", FAIL,
                "DMARC is in monitoring-only mode (p=none): %s" % dmarc[:90],
                "Move to p=quarantine, then p=reject.", "~15 min fix", 2.0)
        else:
            add("dmarc", "DMARC record (p=reject/quarantine)", WARN,
                "DMARC present without a clear policy: %s" % dmarc[:90],
                "Set p=quarantine and add rua= reporting.", "~15 min fix", 2.0)
        import re as _re

        pct_m = _re.search(r"pct=(\d+)", low)
        pct = int(pct_m.group(1)) if pct_m else 100
        strict = "adkim=s" in low.replace(" ", "") or "adsp=s" in low.replace(" ", "")
        if pct >= 100 and strict:
            add("dmarc_pct_alignment", "DMARC pct=100, strict alignment", PASS,
                "Full sampling with strict alignment tags.", "", "", 0.5)
        elif pct >= 100:
            add("dmarc_pct_alignment", "DMARC pct=100, strict alignment", PASS,
                "pct=100 (relaxed alignment is normal).", "", "", 0.5)
        else:
            add("dmarc_pct_alignment", "DMARC pct=100, strict alignment", WARN,
                "pct=%d — only %d%% of mail is policy-checked." % (pct, pct),
                "Raise pct to 100 once reports look clean.", "~5 min fix", 0.5)
        if "rua=" in low:
            add("dmarc_reporting", "DMARC aggregate reporting (rua)", PASS, "rua= present.", "", "", 1.0)
        else:
            add("dmarc_reporting", "DMARC aggregate reporting (rua)", WARN,
                "No rua= — you won't see spoofing reports.",
                "Add rua=mailto:dmarc-reports@%s" % ctx.domain, "~5 min fix", 1.0)

    found = None
    for sel in DKIM_SELECTORS:
        vals = _txt(ctx, "%s._domainkey.%s" % (sel, ctx.domain))
        if any("v=dkim1" in v.lower() or "p=" in v.lower() for v in vals):
            found = sel
            break
    if found:
        add("dkim", "DKIM signing record", PASS,
            "DKIM key published at %s._domainkey." % found, "", "", 1.0)
    else:
        # DKIM selectors are arbitrary (google.com uses date-based ones), so not
        # finding one at guessed names is not evidence DKIM is off — tip, not graded.
        add("dkim", "DKIM signing record", INFO,
            "No DKIM key at common selectors — can't be confirmed from outside (selectors are custom). "
            "Make sure your mail provider signs with DKIM.",
            "Enable DKIM in your mail provider and publish the CNAME/TXT record it gives you.",
            "needs developer")

    sts = _txt(ctx, "_mta-sts." + ctx.domain)
    sts_ok = any("v=STSv1" in t for t in sts)
    rpt = _txt(ctx, "_smtp_tls_reporting." + ctx.domain)
    # MTA-STS is advanced mail hardening (8/10 well-run domains lack it): the
    # presence check is an ungraded tip; a *broken* deployment is still graded.
    if sts_ok:
        add("mta_sts", "MTA-STS / TLS reporting (tip)", PASS,
            "MTA-STS TXT present%s." % (" + TLS-RPT" if rpt else ""), "", "", 0.0)
        policy = ctx.mta_sts_policy
        mode = ""
        if policy.status == 200:
            for line in policy.body.splitlines():
                if line.lower().startswith("mode:"):
                    mode = line.split(":", 1)[1].strip().lower()
        if mode == "enforce":
            add("mta_sts_policy", "MTA-STS policy served, mode=enforce", PASS,
                "Policy file fetched from mta-sts host, mode=enforce.", "", "", 1.0)
        elif mode:
            add("mta_sts_policy", "MTA-STS policy served, mode=enforce", INFO,
                "Policy is in mode=%r (a normal rollout stage) — receivers report, don't yet enforce." % mode,
                "Switch the policy to 'mode: enforce' once TLS reports look clean.",
                "needs developer")
        else:
            add("mta_sts_policy", "MTA-STS policy served, mode=enforce", WARN,
                "MTA-STS TXT exists but policy file at mta-sts.%s/.well-known/mta-sts.txt not fetched (HTTP %s)."
                % (ctx.domain, policy.status or "error"),
                "Serve the MTA-STS policy over HTTPS on the mta-sts subdomain.", "needs developer", 1.0)
    else:
        add("mta_sts", "MTA-STS / TLS reporting (tip)", INFO,
            "Optional: MTA-STS forces encrypted delivery of inbound mail (otherwise opportunistic).",
            "Publish _mta-sts TXT 'v=STSv1; id=…' and serve the policy at /.well-known/mta-sts.txt.",
            "needs developer")
    return out
