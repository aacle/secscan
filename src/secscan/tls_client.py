"""TLS probing: certificate details, protocol versions, cipher, ALPN, OCSP.

One verified handshake for trust + one unverified pass to still read the
certificate of a broken site, plus a handshake per TLS version.
"""
from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
from datetime import datetime, timezone

VERSIONS = [
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
]


def _context(verify, version=None, alpn=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if verify:
        ctx.load_default_certs()
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if version is not None:
        ctx.minimum_version = version
        ctx.maximum_version = version
    if alpn:
        try:
            ctx.set_alpn_protocols(["h2", "http/1.1"])
        except Exception:
            pass
    if version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
        try:  # legacy probe only
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except Exception:
            pass
    return ctx


def _attempt(host, port, timeout, verify=True, version=None, alpn=False):
    """One handshake. Returns dict; 'ok' False + 'error' on failure."""
    out = {"ok": False, "error": None, "version": None, "cipher": None,
           "alpn": None, "cert": None, "verified": False}
    try:
        ctx = _context(verify, version=version, alpn=alpn)
    except Exception as exc:  # local OpenSSL refuses this version entirely -> inconclusive, not "enabled"
        out["error"] = "local-probe-unsupported: %s" % exc
        return out
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as ss:
                out["ok"] = True
                out["verified"] = verify
                try:
                    out["version"] = ss.version()
                except Exception:
                    pass
                try:
                    cipher = ss.cipher()
                    out["cipher"] = cipher[0] if cipher else None
                except Exception:
                    pass
                try:
                    out["alpn"] = ss.selected_alpn_protocol()
                except Exception:
                    pass
                try:
                    cert = ss.getpeercert()
                except Exception:
                    cert = {}
                if not cert:
                    # CERT_NONE returns {} as dict; the DER form still has the cert,
                    # which is exactly what we need to grade a broken/expired cert.
                    try:
                        der = ss.getpeercert(binary_form=True)
                    except Exception:
                        der = None
                    cert = _decode_der(der) if der else {}
                out["cert"] = cert
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
    return out


def _decode_der_cryptography(der):
    """Preferred decoder (cryptography lib): full dict + _extra key/signature/SCT facts."""
    try:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID

        cert = x509.load_der_x509_certificate(der)
    except Exception:
        return None

    _oid_names = {
        "2.5.4.3": "commonName", "2.5.4.10": "organizationName",
        "2.5.4.11": "organizationalUnitName", "2.5.4.6": "countryName",
        "2.5.4.7": "localityName", "2.5.4.8": "stateOrProvinceName",
        "2.5.4.5": "serialNumber", "1.2.840.113549.1.9.1": "emailAddress",
    }

    def _rdns(name):
        return tuple(
            tuple((_oid_names.get(a.oid.dotted_string, a.oid.dotted_string), a.value) for a in rdn)
            for rdn in name.rdns
        )

    san = []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        for gn in ext.value:
            if isinstance(gn, x509.DNSName):
                san.append(("DNS", gn.value))
            elif isinstance(gn, x509.IPAddress):
                san.append(("IP Address", str(gn.value)))
    except Exception:
        pass

    def _fmt(dt):
        return dt.strftime("%b %d %H:%M:%S %Y GMT")

    try:
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
    except AttributeError:  # older cryptography: naive UTC datetimes
        not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)

    pub = cert.public_key()
    key_type = type(pub).__name__.replace("PublicKey", "")
    key_bits = getattr(pub, "key_size", None)
    try:
        sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None
    except Exception:
        sig_hash = None
    has_sct = False
    try:
        cert.extensions.get_extension_for_oid(x509.OID("1.3.6.1.4.1.11129.2.4.2"))
        has_sct = True
    except Exception:
        has_sct = False
    is_ca = False
    try:
        is_ca = bool(cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca)
    except Exception:
        pass

    return {
        "subject": _rdns(cert.subject),
        "issuer": _rdns(cert.issuer),
        "notBefore": _fmt(not_before),
        "notAfter": _fmt(not_after),
        "subjectAltName": tuple(san),
        "_extra": {
            "key_type": key_type,
            "key_bits": key_bits,
            "signature_hash": sig_hash,
            "has_sct": has_sct,
            "is_ca": is_ca,
            "serial": cert.serial_number,
        },
    }


def _decode_der(der):
    """Decode a DER certificate to the getpeercert() dict shape (best effort)."""
    decoded = _decode_der_cryptography(der)
    if decoded:
        return decoded
    try:  # CPython's own decoder (private but present on all supported Pythons)
        import tempfile

        decode = getattr(ssl._ssl, "_test_decode_cert", None)
        if decode is not None:
            with tempfile.NamedTemporaryFile(delete=False, suffix=".der") as fh:
                fh.write(der)
                path = fh.name
            try:
                return decode(path) or {}
            finally:
                try:
                    import os

                    os.unlink(path)
                except Exception:
                    pass
    except Exception:
        pass
    # Fallback: openssl x509 text output
    exe = shutil.which("openssl")
    if not exe:
        return {}
    try:
        proc = subprocess.run(
            [exe, "x509", "-inform", "DER", "-noout", "-subject", "-issuer", "-dates", "-ext", "subjectAltName"],
            input=der, capture_output=True, timeout=5,
        )
        text = (proc.stdout or b"").decode("utf-8", "ignore") + (proc.stderr or b"").decode("utf-8", "ignore")
    except Exception:
        return {}

    def _rdn(line):
        parts = []
        for chunk in line.split("=", 1)[-1].split(","):
            chunk = chunk.strip()
            if "=" in chunk:
                k, v = chunk.split("=", 1)
                parts.append((_SHORT_ATTR.get(k.strip().upper(), k.strip().lower()), v.strip()))
        return tuple(parts)

    cert = {}
    for line in text.splitlines():
        line = line.strip()
        low = line.lower()
        if low.startswith("subject="):
            cert["subject"] = _rdn(line)
        elif low.startswith("issuer="):
            cert["issuer"] = _rdn(line)
        elif low.startswith("notafter="):
            cert["notAfter"] = line.split("=", 1)[1].strip()
        elif low.startswith("notbefore="):
            cert["notBefore"] = line.split("=", 1)[1].strip()
        elif "dns:" in low:
            cert["subjectAltName"] = tuple(
                ("DNS", x.strip()) for x in line.replace("DNS:", "").split(",") if x.strip()
            )
    return cert


_SHORT_ATTR = {"CN": "commonName", "O": "organizationName", "OU": "organizationalUnitName",
               "C": "countryName", "L": "localityName", "ST": "stateOrProvinceName"}


def _cert_expiry_days(cert):
    if not cert or not cert.get("notAfter"):
        return None
    try:
        expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        expiry = expiry.replace(tzinfo=timezone.utc)
        return (expiry - datetime.now(timezone.utc)).days
    except Exception:
        return None


def _ocsp_status(host, port, timeout):
    """Best-effort OCSP stapling check via the openssl CLI (may be absent)."""
    exe = shutil.which("openssl")
    if not exe:
        return None
    try:
        proc = subprocess.run(
            [exe, "s_client", "-connect", "%s:%d" % (host, port),
             "-servername", host, "-status"],
            input=b"", capture_output=True, timeout=max(3.0, timeout),
        )
        text = (proc.stdout or b"").decode("utf-8", "ignore") + \
               (proc.stderr or b"").decode("utf-8", "ignore")
        if "OCSP Response Status: successful" in text:
            return "successful"
        if "no response sent" in text or "OCSP Response Status" not in text:
            return None
        return "other"
    except Exception:
        return None


def probe_tls(host, port=443, timeout=4.0):
    result = {
        "reachable": False, "main_error": None, "verified": False,
        "verify_error": None, "version": None, "cipher": None, "alpn": None,
        "cert": {}, "expiry_days": None, "versions": {}, "ocsp_stapling": None,
        "hostname_match": None, "self_signed": False,
    }
    main = _attempt(host, port, timeout, verify=True, alpn=True)
    if not main["ok"] and "timed out" in (main["error"] or "").lower():
        # Slow/flaky servers: one retry with a longer budget before judging anything.
        main = _attempt(host, port, timeout * 2, verify=True, alpn=True)
    if main["ok"]:
        result.update(reachable=True, verified=True, version=main["version"],
                      cipher=main["cipher"], alpn=main["alpn"], cert=main["cert"] or {})
    else:
        result["verify_error"] = main["error"]
        retry = _attempt(host, port, timeout, verify=False, alpn=True)
        if not retry["ok"] and "timed out" in (retry["error"] or "").lower():
            retry = _attempt(host, port, timeout * 2, verify=False, alpn=True)
        if retry["ok"]:
            result.update(reachable=True, version=retry["version"],
                          cipher=retry["cipher"], alpn=retry["alpn"],
                          cert=retry["cert"] or {})
        else:
            result["main_error"] = retry["error"] or main["error"]
            result["verify_error"] = main["error"]

    cert = result["cert"]
    result["expiry_days"] = _cert_expiry_days(cert)
    if cert:
        try:
            ssl.match_hostname(cert, host)
            result["hostname_match"] = True
        except Exception:
            result["hostname_match"] = False
        subject = cert.get("subject")
        issuer = cert.get("issuer")
        result["self_signed"] = bool(subject) and subject == issuer

    if result["reachable"]:
        for label, ver in VERSIONS:
            att = _attempt(host, port, min(2.5, timeout), verify=False, version=ver)
            if att["ok"]:
                result["versions"][label] = True
            elif (att.get("error") or "").startswith("local-probe-unsupported"):
                result["versions"][label] = None  # could not test locally
            else:
                result["versions"][label] = False
        result["ocsp_stapling"] = _ocsp_status(host, port, timeout)
    return result
