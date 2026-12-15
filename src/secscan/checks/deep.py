"""Deep scan (opt-in): SSLyze TLS analysis + nmap service versions.

Runs only with --deep. Findings live in their own extended-tier category so
the default (fast, stdlib) grade is never affected by missing external tools.
"""
from __future__ import annotations

from ..deep_tls import nmap_available, sslyze_available
from ..models import PASS, WARN, FAIL, INFO
from . import chk

CAT = "deep_scan"
RISKY_SERVICES = {"ftp", "telnet", "mysql", "postgresql", "redis", "elasticsearch",
                  "mongodb", "vnc", "rdp", "ms-wbt-server", "memcached"}


def run(ctx):
    out = []

    def add(*a, **kw):
        out.append(chk(CAT, *a, **kw))

    if not ctx.deep:
        add("deep_tls", "Deep TLS scan (SSLyze)", INFO,
            "Disabled — rerun with --deep (installs via pip install 'secscan[deep]') for full cipher/protocol"
            " enumeration incl. ROBOT/Heartbleed/CCS checks."
            if not sslyze_available() else
            "SSLyze is installed — rerun with --deep to include the deep TLS scan.")
        add("deep_ports", "Deep service scan (nmap)", INFO,
            "Disabled — rerun with --deep. nmap %s on this system."
            % ("is available" if nmap_available() else "is not installed"))
        return out

    # --- SSLyze -----------------------------------------------------------
    data = ctx.deep_sslyze or {}
    if data.get("error"):
        add("deep_tls", "Deep TLS scan (SSLyze)", INFO, "SSLyze: %s" % data["error"])
    else:
        protos = data.get("protocols") or {}
        enabled = [name for name, suites in protos.items() if suites]
        counts = ", ".join("%s:%d" % (n, len(s)) for n, s in protos.items() if s is not None)
        has13 = bool(protos.get("TLSv1.3"))
        has12 = bool(protos.get("TLSv1.2"))
        if has13 and has12:
            add("deep_modern_tls", "Deep scan: TLS 1.2+1.3 confirmed", PASS,
                "Accepted cipher suites by version — %s." % counts, "", "", 1.0)
        elif has12 or has13:
            add("deep_modern_tls", "Deep scan: TLS 1.2+1.3 confirmed", WARN,
                "Only %s has accepted suites — %s." % ("TLS 1.3" if has13 else "TLS 1.2", counts),
                "Support both TLS 1.2 and TLS 1.3 with strong suites.", "needs developer", 1.0)
        else:
            add("deep_modern_tls", "Deep scan: TLS 1.2+1.3 confirmed", INFO,
                "No per-version cipher data returned (%s)." % counts)

        hb = data.get("heartbleed_vulnerable")
        if hb is True:
            add("deep_heartbleed", "Deep scan: Heartbleed", FAIL,
                "SSLyze reports the server VULNERABLE to Heartbleed.",
                "Patch OpenSSL immediately and rotate certificates/keys.", "needs developer", 2.0, critical=True)
        elif hb is False:
            add("deep_heartbleed", "Deep scan: Heartbleed", PASS, "Not vulnerable to Heartbleed.", "", "", 1.0)

        robot = (data.get("robot") or "").lower()
        if "vulnerab" in robot and "not" not in robot:
            add("deep_robot", "Deep scan: ROBOT (Bleichenbacher)", FAIL,
                "SSLyze ROBOT result: %s." % data.get("robot"),
                "Disable RSA key-transport ciphers or patch per ROBOT mitigation guidance.",
                "needs developer", 1.5, critical=True)
        elif robot:
            add("deep_robot", "Deep scan: ROBOT (Bleichenbacher)", PASS,
                "SSLyze ROBOT result: %s." % data.get("robot"), "", "", 1.5)

        if data.get("compression_enabled") is True:
            add("deep_compression", "Deep scan: TLS compression (CRIME)", FAIL,
                "TLS compression enabled — CRIME attack surface.",
                "Disable TLS compression (SSL_OP_NO_COMPRESSION).", "needs developer", 1.0)
        elif data.get("compression_enabled") is False:
            add("deep_compression", "Deep scan: TLS compression (CRIME)", PASS,
                "TLS compression disabled.", "", "", 1.0)

        if data.get("ccs_vulnerable") is True:
            add("deep_ccs", "Deep scan: CCS injection", FAIL,
                "Vulnerable to OpenSSL CCS injection.",
                "Patch OpenSSL to a fixed release.", "needs developer", 1.5, critical=True)
        elif data.get("ccs_vulnerable") is False:
            add("deep_ccs", "Deep scan: CCS injection", PASS, "Not vulnerable to CCS injection.", "", "", 1.0)

        if data.get("client_initiated_renegotiation") is True:
            add("deep_renegotiation", "Deep scan: client-initiated renegotiation", WARN,
                "Server accepts client-initiated renegotiation (DoS amplification risk).",
                "Disable client-initiated renegotiation at the TLS terminator.", "needs developer", 1.0)
        elif data.get("client_initiated_renegotiation") is False:
            add("deep_renegotiation", "Deep scan: client-initiated renegotiation", PASS,
                "Client-initiated renegotiation refused.", "", "", 1.0)

        if data.get("fallback_scsv") is True:
            add("deep_fallback_scsv", "Deep scan: TLS downgrade SCSV", PASS,
                "TLS_FALLBACK_SCSV supported.", "", "", 0.5)
        elif data.get("fallback_scsv") is False:
            add("deep_fallback_scsv", "Deep scan: TLS downgrade SCSV", WARN,
                "TLS_FALLBACK_SCSV not recognised — downgrade protection relies on server min-version only.",
                "Use a TLS stack with fallback-SCSV support (all modern stacks).", "needs developer", 0.5)

        curves = data.get("curves") or []
        pq = [c for c in curves if any(t in c.upper() for t in ("MLKEM", "KYBER", "PQ"))]
        if pq:
            add("deep_pq", "Deep scan: post-quantum key exchange", PASS,
                "Post-quantum groups accepted: %s." % ", ".join(pq[:3]), "", "", 0.5)
        elif curves:
            add("deep_pq", "Deep scan: post-quantum key exchange", INFO,
                "Classical groups only (%s) — PQ/hybrid groups are a future-proofing bonus."
                % ", ".join(curves[:4]))

    # --- nmap -------------------------------------------------------------
    nmap_data = ctx.deep_nmap or {}
    if nmap_data.get("error"):
        add("deep_ports", "Deep service scan (nmap)", INFO, "nmap: %s" % nmap_data["error"])
    else:
        services = nmap_data.get("services") or []
        risky = [s for s in services if s["service"].lower() in RISKY_SERVICES]
        listing = ", ".join("%d/%s" % (s["port"], s["service"]) for s in services) or "none open"
        if risky:
            add("deep_ports", "Deep service scan (nmap)", FAIL,
                "Risky services fingerprinted: %s. All open: %s."
                % (", ".join("%d/%s %s" % (s["port"], s["service"], s["version"]) for s in risky), listing),
                "Take database/admin services off the public internet.", "needs developer", 1.5)
        else:
            versioned = [s for s in services if s.get("version")]
            add("deep_ports", "Deep service scan (nmap)", PASS if not versioned else WARN,
                "Open services: %s.%s" % (listing,
                    " Version-bearing banners worth hiding: %s." % ", ".join(
                        "%d/%s %s" % (s["port"], s["service"], s["version"]) for s in versioned[:3])
                    if versioned else ""),
                "" if not versioned else "Suppress exact version strings in service banners.",
                "" if not versioned else "needs developer", 1.0)
    return out
