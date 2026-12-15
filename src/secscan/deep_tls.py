"""Deep-mode external tools: SSLyze (TLS) and nmap (services).

Both are optional and detected at runtime — the stdlib probes remain the
default path. SSLyze is invoked as a library when installed (`pip install
secscan[deep]`); nmap is invoked as a subprocess when on PATH.
"""
from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess


def sslyze_available():
    return importlib.util.find_spec("sslyze") is not None


def nmap_available():
    return shutil.which("nmap") is not None


def _attempt_result(attempt):
    if attempt is None:
        return None
    try:
        from sslyze import ScanCommandAttemptStatusEnum

        if attempt.status != ScanCommandAttemptStatusEnum.COMPLETED:
            return None
    except Exception:
        pass
    return getattr(attempt, "result", None)


def run_sslyze(host, port=443):
    """Run a full SSLyze scan; returns a plain dict (or {'error': ...})."""
    try:
        from sslyze import Scanner, ServerNetworkLocation, ServerScanRequest, ServerScanStatusEnum
    except Exception as exc:
        return {"error": "sslyze not installed (%s); install with: pip install 'secscan[deep]'" % exc}
    try:
        request = ServerScanRequest(server_location=ServerNetworkLocation(hostname=host, port=port))
        scanner = Scanner()
        scanner.queue_scans([request])
        result = next(scanner.get_results(), None)
    except Exception as exc:
        return {"error": "sslyze scan failed: %s: %s" % (type(exc).__name__, exc)}
    if result is None or result.scan_status != ServerScanStatusEnum.COMPLETED or result.scan_result is None:
        return {"error": "sslyze could not complete a scan (no connectivity)"}
    sr = result.scan_result

    def accepted(attr):
        res = _attempt_result(getattr(sr, attr, None))
        if res is None:
            return None
        out = []
        for cs in getattr(res, "accepted_cipher_suites", []) or []:
            name = getattr(getattr(cs, "cipher_suite", None), "name", None) or getattr(cs, "name", None)
            out.append(str(name))
        return out

    def flag(attr, *field_names):
        res = _attempt_result(getattr(sr, attr, None))
        if res is None:
            return None
        for f in field_names:
            if hasattr(res, f):
                return getattr(res, f)
        return None

    robot_res = flag("robot", "robot_result", "result")
    curves_res = _attempt_result(getattr(sr, "elliptic_curves", None))
    curves = []
    if curves_res is not None:
        curve_list = (getattr(curves_res, "accepted_curves", None)
                      or getattr(curves_res, "supported_curves", None) or [])
        for c in curve_list:
            curves.append(str(getattr(c, "name", c)))

    return {
        "protocols": {
            "SSLv2": accepted("ssl_2_0_cipher_suites"),
            "SSLv3": accepted("ssl_3_0_cipher_suites"),
            "TLSv1.0": accepted("tls_1_0_cipher_suites"),
            "TLSv1.1": accepted("tls_1_1_cipher_suites"),
            "TLSv1.2": accepted("tls_1_2_cipher_suites"),
            "TLSv1.3": accepted("tls_1_3_cipher_suites"),
        },
        "heartbleed_vulnerable": flag("heartbleed", "is_vulnerable_to_heartbleed"),
        "robot": str(robot_res) if robot_res is not None else None,
        "compression_enabled": flag("tls_compression", "supports_compression"),
        "ccs_vulnerable": flag("openssl_ccs_injection", "is_vulnerable_to_ccs_injection"),
        "client_initiated_renegotiation": flag(
            "session_renegotiation", "is_vulnerable_to_client_renegotiation_dos",
            "supports_client_initiated_renegotiation"),
        "secure_renegotiation": flag("session_renegotiation", "supports_secure_renegotiation"),
        "fallback_scsv": flag("tls_fallback_scsv", "supports_fallback_scsv"),
        "early_data": flag("tls_1_3_early_data", "supports_early_data"),
        "curves": curves,
    }


NMAP_LINE_RE = re.compile(r"^(\d+)/tcp[ \t]+open[ \t]+(\S+)(?:[ \t]+(.*?))?[ \t]*$", re.M)


def parse_nmap_text(text):
    services = []
    for m in NMAP_LINE_RE.finditer(text or ""):
        services.append({"port": int(m.group(1)), "service": m.group(2), "version": (m.group(3) or "").strip()})
    return services


def run_nmap(host, ports=None, timeout=180):
    """Service-version scan if nmap is present; {'error': ...} otherwise."""
    exe = shutil.which("nmap")
    if not exe:
        return {"error": "nmap not found on PATH (install it to enable service-version scanning)"}
    args = [exe, "-sV", "-T3", "--open"]
    if ports:
        args += ["-p", ",".join(str(p) for p in ports)]
    else:
        args += ["--top-ports", "100"]
    args.append(host)
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout)
        text = (proc.stdout or b"").decode("utf-8", "ignore")
    except Exception as exc:
        return {"error": "nmap failed: %s" % exc}
    return {"services": parse_nmap_text(text)}
