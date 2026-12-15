"""Orchestration: run every category against one shared ScanContext."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from . import checks as checks_pkg  # noqa: F401  (ensures packageimported cleanly)
from .context import ScanContext
from .models import CategoryResult, INFO, Report
from .scoring import finalize
from .checks import bonus, client_side, cookies, cors_api, deep, disclosure, dns, email
from .checks import http_headers, network, redirects, ssl_tls, technology, third_party

CORE = [
    ("http_headers", "HTTP Headers", "shield", http_headers),
    ("ssl_tls", "SSL/TLS Security", "lock", ssl_tls),
    ("dns_security", "DNS Security", "globe", dns),
    ("email_security", "Email Security", "mail", email),
    ("cookie_security", "Cookie Security", "cookie", cookies),
    ("network_security", "Network Security", "network", network),
    ("information_disclosure", "Information Disclosure", "doc", disclosure),
    ("client_side_security", "Client-Side Security", "code", client_side),
]
EXTENDED = [
    ("redirects_https", "Redirects & HTTPS", "redirect", redirects),
    ("cors_api_exposure", "CORS & API Exposure", "api", cors_api),
    ("third_party_privacy", "Third-Party & Privacy", "puzzle", third_party),
    ("technology_exposure", "Technology & CMS Exposure", "fingerprint", technology),
    ("deep_scan", "Deep Scan (opt-in tools)", "radar", deep),
]


def _run_category(ctx, key, name, icon, module, tier):
    try:
        found = module.run(ctx)
    except Exception as exc:  # one broken category must never kill the scan
        return CategoryResult(key, name, tier, icon, checks=[
            checks_pkg.chk(key, "internal_error", "Category completed", INFO,
                           "Check module error: %s: %s" % (type(exc).__name__, exc))
        ])
    return CategoryResult(key, name, tier, icon, checks=list(found))


def scan_target(target, timeout=4.0, fast=False, ports=None, attack_surface=False,
                deep=False, active=False, progress=None):
    started = time.time()

    def emit(**event):
        if progress:
            try:
                progress(event)
            except Exception:
                pass
    ctx = ScanContext.create(target, timeout=timeout, fast=fast,
                             ports=ports, attack_surface=attack_surface,
                             deep=deep, active=active)
    _total = len(CORE) + len(EXTENDED)
    emit(type="start", target=ctx.host, total=_total)
    try:  # warm all DNS lookups the categories will need, in parallel
        from .context import is_ip
        if not is_ip(ctx.host):
            from .checks.email import DKIM_SELECTORS
            pairs = (
                [(ctx.host, t) for t in ("A", "AAAA", "NS", "CNAME")]
                + [(ctx.domain, t) for t in ("A", "AAAA", "NS", "MX", "TXT", "CAA", "DS", "DNSKEY", "SOA")]
                + [("_dmarc." + ctx.domain, "TXT"),
                   ("_mta-sts." + ctx.domain, "TXT"),
                   ("_smtp_tls_reporting." + ctx.domain, "TXT")]
                + [("%s._domainkey.%s" % (s, ctx.domain), "TXT") for s in DKIM_SELECTORS]
            )
            ctx.dns.prefetch(pairs)
    except Exception:
        pass
    emit(type="stage", stage="dns")
    try:
        ctx.prefetch_probes()
    except Exception:
        pass
    emit(type="stage", stage="probes")
    categories = []
    _idx = 0
    for key, name, icon, module in CORE:
        emit(type="category_start", category=key, name=name, tier="core", index=_idx, total=_total)
        categories.append(_run_category(ctx, key, name, icon, module, "core"))
        emit(type="category_done", category=key, name=name, tier="core", index=_idx, total=_total)
        _idx += 1
    for key, name, icon, module in EXTENDED:
        emit(type="category_start", category=key, name=name, tier="extended", index=_idx, total=_total)
        categories.append(_run_category(ctx, key, name, icon, module, "extended"))
        emit(type="category_done", category=key, name=name, tier="extended", index=_idx, total=_total)
        _idx += 1
    try:
        categories.append(CategoryResult("login_forms", "Login & Forms", "bonus",
                                         "key", checks=bonus.login_checks(ctx)))
    except Exception as exc:
        categories.append(CategoryResult("login_forms", "Login & Forms", "bonus", "key", checks=[
            checks_pkg.chk("login_forms", "internal_error", "Login check completed", INFO, str(exc))]))
    try:
        categories.append(CategoryResult("cdn_waf", "CDN / WAF", "bonus", "cloud",
                                         checks=bonus.cdn_checks(ctx)))
    except Exception:
        pass
    try:
        categories.append(CategoryResult("attack_surface", "Attack Surface", "bonus",
                                         "radar", checks=bonus.attack_surface_checks(ctx)))
    except Exception:
        pass

    primary = ctx.primary
    report = Report(
        target=target,
        url=primary.final_url or ctx.origin + "/",
        host=ctx.host,
        domain=ctx.domain,
        scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        duration_seconds=round(time.time() - started, 2),
        categories=categories,
    )
    report = finalize(report)
    emit(type="complete")
    return report
