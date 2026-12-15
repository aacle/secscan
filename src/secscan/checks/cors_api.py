"""CORS & API exposure (extended tier)."""
from __future__ import annotations

from ..models import PASS, WARN, FAIL, INFO
from . import chk

CAT = "cors_api_exposure"
DANGEROUS_METHODS = {"TRACE", "TRACK"}


def run(ctx):
    out = []

    def add(*a, **kw):
        out.append(chk(CAT, *a, **kw))

    opt = ctx.cors_options
    acao = (opt.header("access-control-allow-origin", "") or "").strip()
    acac = (opt.header("access-control-allow-credentials", "") or "").strip().lower()
    vary = (opt.header("vary", "") or "").lower()

    if opt.status == 0:
        add("cors_wildcard", "CORS does not allow everyone (with credentials)", WARN,
            "CORS probe failed (%s)." % opt.error,
            "Review Access-Control-Allow-Origin configuration.", "needs developer", 2.0)
    elif acao == "*" and acac == "true":
        add("cors_wildcard", "CORS does not allow everyone (with credentials)", FAIL,
            "Access-Control-Allow-Origin: * together with credentials — any site can read authenticated responses.",
            "Restrict ACAO to your own trusted origins and never combine * with credentials.",
            "needs developer", 2.0, critical=True)
    elif acao == "*":
        add("cors_wildcard", "CORS does not allow everyone (with credentials)", WARN,
            "Wildcard CORS (ACAO: *) — any origin may read responses. Fine only for truly public data.",
            "Allow-list specific origins if responses carry any private data.", "~15 min fix", 2.0)
    elif acao == "https://evil-client.example":
        add("cors_wildcard", "CORS does not allow everyone (with credentials)", FAIL,
            "Server reflects ANY Origin back — effectively wildcard CORS.",
            "Validate Origin against an allow-list before reflecting it.", "needs developer", 2.0)
    elif acao:
        add("cors_wildcard", "CORS does not allow everyone (with credentials)", PASS,
            "ACAO is a specific origin (%s), not reflected/wildcard." % acao[:60], "", "", 2.0)
    else:
        add("cors_wildcard", "CORS does not allow everyone (with credentials)", PASS,
            "No permissive CORS headers on the probe either." if False else "No Access-Control-Allow-Origin returned to a foreign Origin.", "", "", 2.0)

    if acao and acao != "*" and "origin" not in vary:
        add("cors_vary", "Vary: Origin on dynamic CORS", WARN,
            "ACAO is origin-specific but Vary lacks Origin — caches may serve the wrong origin's policy.",
            "Add 'Vary: Origin' whenever the ACAO value depends on the request Origin.", "~5 min fix", 0.5)
    else:
        add("cors_vary", "Vary: Origin on dynamic CORS", PASS, "No Vary issue detected.", "", "", 0.5)

    allow = (opt.header("allow", "") or opt.header("access-control-allow-methods", "") or "").upper()
    methods = {m.strip() for m in allow.split(",") if m.strip()}
    danger = sorted(methods & DANGEROUS_METHODS)
    trace = ctx.trace_probe
    trace_ok = trace.status not in (0, 405, 501) and "secscan-trace-check-42" in (trace.body or "")
    if danger or trace_ok:
        bits = []
        if danger:
            bits.append("dangerous method(s) advertised: " + ", ".join(danger))
        if trace_ok:
            bits.append("TRACE actually reflects the request (XST risk)")
        add("http_methods", "TRACE/TRACK disabled, methods minimal", FAIL,
            "; ".join(bits) + ".",
            "Disable TRACE/TRACK at the server (TraceEnable off).", "~15 min fix", 1.0)
    elif methods:
        risky = sorted(methods & {"PUT", "DELETE", "PATCH"})
        if risky:
            add("http_methods", "TRACE/TRACK disabled, methods minimal", WARN,
                "Write methods advertised: %s — ensure they require auth + CSRF protection." % ", ".join(risky),
                "Expose only the methods the API needs.", "needs developer", 1.0)
        else:
            add("http_methods", "TRACE/TRACK disabled, methods minimal", PASS,
                "Advertised methods: %s." % ", ".join(sorted(methods)[:6]), "", "", 1.0)
    else:
        add("http_methods", "TRACE/TRACK disabled, methods minimal", PASS,
            "No dangerous methods discovered.", "", "", 1.0)

    if ctx.fast:
        add("api_docs", "API docs not publicly exposed", INFO, "Skipped (--fast).")
    else:
        docs = ctx.api_docs
        fallback = docs.get("_fallback_status")
        exposed = []
        for path in ("/swagger", "/swagger-ui", "/openapi.json", "/api-docs", "/graphql"):
            st = docs.get(path)
            if st == 200 and fallback != 200:
                exposed.append(path)
            elif st == 200 and fallback == 200:
                pass  # SPA catch-all — can't tell; neutral
        if exposed:
            add("api_docs", "API docs not publicly exposed", WARN,
                "Likely-public API surface: %s. Fine if intentional; gate anything sensitive."
                % ", ".join(exposed),
                "Put API docs behind auth or IP allow-list in production.", "needs developer", 1.0)
        else:
            add("api_docs", "API docs not publicly exposed", PASS,
                "No public Swagger/OpenAPI/GraphQL endpoints detected.", "", "", 1.0)
    return out
