"""SSL/TLS security."""
from __future__ import annotations

from ..models import PASS, WARN, FAIL, INFO
from . import chk

CAT = "ssl_tls"
WEAK_CIPHER_TOKENS = ("RC4", "DES-CBC", "3DES", "NULL", "EXPORT", "MD5", "anon", "ADH", "eNULL")


def _cert_lines(cert):
    lines = []
    if cert.get("notAfter"):
        lines.append("expires %s" % cert["notAfter"])
    issuer = dict((k, v) for tup in cert.get("issuer", []) for k, v in tup)
    if issuer.get("organizationName"):
        lines.append("issued by %s" % issuer["organizationName"])
    elif issuer.get("commonName"):
        lines.append("issued by %s" % issuer["commonName"])
    return "; ".join(lines)


def run(ctx):
    out = []
    tls = ctx.tls

    def add(*a, **kw):
        out.append(chk(CAT, *a, **kw))

    if not tls.get("reachable"):
        detail = tls.get("main_error") or tls.get("verify_error") or "handshake failed"
        if "timed out" in detail.lower():
            # Can't tell a slow network from a broken server — don't brand the
            # site's TLS as critically broken on a timeout.
            add("handshake", "TLS handshake succeeds", WARN,
                "TLS handshake on port %d timed out twice (server slow or unreachable from here) — "
                "TLS could not be assessed. Rerun the scan." % ctx.port,
                "If this persists, check the server is reachable on port %d." % ctx.port,
                "needs developer", 2.0)
            return out
        add("handshake", "TLS handshake succeeds", FAIL,
            "Could not complete a TLS handshake on port %d: %s" % (ctx.port, detail),
            "Check the TLS server config (certificate, protocols, ciphers).",
            "needs developer", 2.0, critical=True)
        return out

    add("handshake", "TLS handshake succeeds", PASS,
        "Negotiated %s." % (tls.get("version") or "TLS"), "", "", 2.0)

    # trust + hostname
    if tls.get("verified"):
        add("cert_trusted", "Certificate is trusted (valid chain)", PASS,
            "Chain validates to a public trust store. %s." % _cert_lines(tls["cert"]), "", "", 2.0)
    else:
        add("cert_trusted", "Certificate is trusted (valid chain)", FAIL,
            "Certificate does not validate: %s" % (tls.get("verify_error") or "chain error"),
            "Install a real certificate chain (e.g. Let's Encrypt) including intermediates.",
            "~15 min fix", 2.0, critical=True)

    if tls.get("hostname_match"):
        add("cert_hostname", "Certificate matches hostname (SAN)", PASS,
            "Hostname %s is covered by the certificate." % ctx.host, "", "", 1.0)
    else:
        add("cert_hostname", "Certificate matches hostname (SAN)", FAIL,
            "Certificate is not valid for %s — browsers will block the site." % ctx.host,
            "Reissue the certificate with a SAN covering this hostname.", "needs developer", 1.0, critical=True)

    days = tls.get("expiry_days")
    if days is None:
        add("cert_expiry", "Certificate expiry", WARN, "Could not read certificate dates.",
            "Check the certificate with: openssl x509 -in cert.pem -noout -dates", "needs developer", 1.0)
    elif days <= 0:
        add("cert_expiry", "Certificate expiry", FAIL,
            "Certificate EXPIRED %d day(s) ago." % abs(days),
            "Renew the certificate immediately (Let's Encrypt auto-renewal recommended).",
            "~15 min fix", 2.0, critical=True)
    elif days < 14:
        add("cert_expiry", "Certificate expiry", FAIL,
            "Certificate expires in %d day(s) — issue a replacement now." % days,
            "Renew now and enable auto-renewal (certbot / managed TLS).",
            "~15 min fix", 2.0)
    elif days < 30:
        add("cert_expiry", "Certificate expiry", WARN,
            "Certificate expires in %d day(s). %s" % (days, _cert_lines(tls["cert"])),
            "Renew soon and enable auto-renewal.", "~15 min fix", 1.0)
    else:
        add("cert_expiry", "Certificate expiry", PASS,
            "Valid for %d more days. %s" % (days, _cert_lines(tls["cert"])), "", "", 1.0)

    if tls.get("self_signed"):
        add("not_self_signed", "Certificate is not self-signed", FAIL,
            "Issuer equals subject — this is a self-signed certificate.",
            "Use a publicly trusted CA certificate (e.g. Let's Encrypt).", "~15 min fix", 1.0)
    else:
        add("not_self_signed", "Certificate is not self-signed", PASS,
            "Issued by a separate CA.", "", "", 1.0)

    versions = tls.get("versions", {})
    has13 = versions.get("TLSv1.3") is True or tls.get("version") == "TLSv1.3"
    if has13 and versions.get("TLSv1.2"):
        add("modern_tls", "TLS 1.2 and TLS 1.3 enabled", PASS, "Both modern protocols negotiate.", "", "", 1.0)
    elif versions.get("TLSv1.2") and versions.get("TLSv1.3") is None and not has13:
        # Local OpenSSL/LibreSSL cannot probe TLS 1.3 at all — absence of proof is
        # not a finding. --deep (SSLyze) resolves this definitively.
        add("modern_tls", "TLS 1.2 and TLS 1.3 enabled", INFO,
            "TLS 1.2 confirmed; TLS 1.3 could not be probed by this Python/OpenSSL build "
            "(not a finding — rerun with --deep for an SSLyze-verified answer).")
    elif versions.get("TLSv1.2") or has13:
        add("modern_tls", "TLS 1.2 and TLS 1.3 enabled", WARN,
            "Only %s confirmed%s." % ("TLS 1.2" if versions.get("TLSv1.2") else "TLS 1.3",
                                      " (TLS 1.3 could not be probed by this Python/OpenSSL build)" if versions.get("TLSv1.3") is None and not has13 else ""),
            "Enable both TLS 1.2 and 1.3 in the server config.", "needs developer", 1.0)
    else:
        add("modern_tls", "TLS 1.2 and TLS 1.3 enabled", FAIL,
            "Neither TLS 1.2 nor 1.3 could be negotiated.",
            "Enable modern TLS versions in the server config.", "needs developer", 1.0)

    legacy = [v for v in ("TLSv1.0", "TLSv1.1") if versions.get(v) is True]
    unknown = [v for v in ("TLSv1.0", "TLSv1.1") if versions.get(v) is None]
    if legacy:
        add("legacy_tls", "Legacy TLS (1.0/1.1) disabled", FAIL,
            "%s still enabled — vulnerable to downgrade/protocol attacks." % ", ".join(legacy),
            "Disable TLS 1.0/1.1; minimum version TLS 1.2.", "needs developer", 2.0)
    elif unknown:
        add("legacy_tls", "Legacy TLS (1.0/1.1) disabled", WARN,
            "Could not probe %s locally (this OpenSSL build refuses legacy handshakes) — verify with SSL Labs."
            % ", ".join(unknown),
            "Confirm TLS 1.0/1.1 are disabled in the server config.", "needs developer", 2.0)
    else:
        add("legacy_tls", "Legacy TLS (1.0/1.1) disabled", PASS,
            "TLS 1.0/1.1 handshakes are refused.", "", "", 2.0)

    cipher = tls.get("cipher") or ""
    weak = [t for t in WEAK_CIPHER_TOKENS if t.upper() in cipher.upper()]
    if cipher and not weak:
        add("cipher_strength", "Strong cipher negotiated", PASS, "Cipher: %s." % cipher, "", "", 1.0)
    elif weak:
        add("cipher_strength", "Strong cipher negotiated", FAIL,
            "Weak cipher negotiated: %s." % cipher,
            "Restrict the server cipher list to AEAD suites (AES-GCM / ChaCha20-Poly1305).",
            "needs developer", 1.0)
    else:
        add("cipher_strength", "Strong cipher negotiated", WARN,
            "Could not determine negotiated cipher.", "Review server cipher configuration.", "needs developer", 1.0)

    # Certificate facts that need real cert parsing (cryptography when available)
    extra = (tls.get("cert") or {}).get("_extra") or {}
    if extra.get("key_bits"):
        bits = extra["key_bits"]
        ktype = (extra.get("key_type") or "").upper()
        if "ED25519" in ktype or "ED448" in ktype:
            add("cert_key_strength", "Certificate key strength", PASS,
                "%s key (modern)." % extra.get("key_type"), "", "", 1.0)
        elif "EC" in ktype:
            st = PASS if bits >= 256 else (WARN if bits >= 224 else FAIL)
            add("cert_key_strength", "Certificate key strength", st,
                "EC key: %d bits (%s)." % (bits, "strong" if st == PASS else "below 256-bit recommendation"),
                "" if st == PASS else "Reissue with ≥256-bit EC (or ≥2048-bit RSA).",
                "" if st == PASS else "needs developer", 1.0)
        elif "DSA" in ktype:
            add("cert_key_strength", "Certificate key strength", FAIL,
                "DSA certificate key — not recommended.", "Reissue with RSA ≥2048 or EC ≥256.", "needs developer", 1.0)
        else:
            st = PASS if bits >= 2048 else FAIL
            add("cert_key_strength", "Certificate key strength", st,
                "RSA key: %d bits (%s)." % (bits, "strong" if st == PASS else "too small — factorable"),
                "" if st == PASS else "Reissue with a ≥2048-bit RSA key.", "" if st == PASS else "needs developer", 1.0)
    else:
        add("cert_key_strength", "Certificate key strength", INFO,
            "Key size unavailable from this Python/OpenSSL build (install `cryptography` for this check).")

    sig = (extra.get("signature_hash") or "").lower()
    if sig:
        if sig in ("md5", "sha1"):
            add("cert_signature", "Certificate signature algorithm", FAIL,
                "Signed with %s — collision-prone; browsers reject new SHA-1 certs." % sig.upper(),
                "Reissue from a CA using SHA-256 or stronger.", "needs developer", 1.0)
        else:
            add("cert_signature", "Certificate signature algorithm", PASS,
                "Signed with %s." % sig, "", "", 1.0)
    else:
        add("cert_signature", "Certificate signature algorithm", INFO,
            "Signature algorithm unavailable (install `cryptography` for this check).")

    san = (tls.get("cert") or {}).get("subjectAltName") or []
    if san:
        add("cert_san", "Certificate has SAN entries", PASS,
            "%d SAN entr%s." % (len(san), "y" if len(san) == 1 else "ies"), "", "", 1.0)
    elif tls.get("cert"):
        add("cert_san", "Certificate has SAN entries", WARN,
            "No SAN extension — modern browsers ignore the legacy CN fallback.",
            "Reissue with SAN DNS entries covering your hostnames.", "needs developer", 1.0)
    else:
        add("cert_san", "Certificate has SAN entries", INFO, "Certificate details unavailable.")

    if extra.get("has_sct") is True:
        add("cert_sct", "Certificate has embedded SCTs (CT)", PASS,
            "Signed Certificate Timestamps embedded (browser-trusted CT).", "", "", 0.5)
    elif extra.get("has_sct") is False:
        add("cert_sct", "Certificate has embedded SCTs (CT)", WARN,
            "No embedded SCTs — some browsers may distrust this certificate.",
            "Use a CA that embeds SCTs (e.g. Let's Encrypt / Google Trust Services with modern roots).",
            "needs developer", 0.5)
    else:
        add("cert_sct", "Certificate has embedded SCTs (CT)", INFO,
            "CT status unavailable (install `cryptography` for this check).")

    # OCSP is being retired industry-wide (Let's Encrypt ended OCSP in 2025; Chrome
    # never checked it) — informational only, never graded.
    ocsp = tls.get("ocsp_stapling")
    add("ocsp_stapling", "OCSP stapling (info)", INFO,
        "Server staples an OCSP response." if ocsp == "successful" else
        "No stapled OCSP response — not a risk: OCSP is being retired in favour of short-lived certificates.")

    # HTTP/2 is a performance feature, not security — shown for context only.
    alpn = tls.get("alpn")
    add("alpn_h2", "HTTP/2 via ALPN (info)", INFO,
        "ALPN negotiated %s." % (alpn or "nothing")
        + ("" if alpn == "h2" else " Enabling HTTP/2 is a free speed win, not a security fix."))
    return out
