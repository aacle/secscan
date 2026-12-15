import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from secscan import dns_client
from secscan.html_parse import parse_page
from secscan.models import CategoryResult, CheckResult, Report, PASS, WARN, FAIL
from secscan.scoring import finalize, grade_for
from secscan.checks import chk
from secscan.checks.cookies import parse_cookies
from secscan.checks.http_headers import parse_csp
from secscan.context import parse_target


class ScoringTests(unittest.TestCase):
    def _report(self, checks):
        cat = CategoryResult("core_test", "Core", "core", "", checks)
        rep = Report("t", "https://t/", "t", "t", "now", 1.0, [cat])
        return finalize(rep)

    def test_grade_bands(self):
        self.assertEqual(grade_for(96), "A+")
        self.assertEqual(grade_for(90), "A")
        self.assertEqual(grade_for(76), "B")
        self.assertEqual(grade_for(61), "C")
        self.assertEqual(grade_for(45), "D")
        self.assertEqual(grade_for(10), "F")
        self.assertEqual(grade_for(None), "-")

    def test_weighted_category_score(self):
        rep = self._report([
            chk("c", "a", "A", PASS, weight=2.0),
            chk("c", "b", "B", WARN, weight=1.0),
            chk("c", "c", "C", FAIL, weight=1.0),
        ])
        # (2 + 0.5 + 0) / 4 = 62.5 -> 62 or 63 depending on rounding; accept either
        self.assertIn(rep.categories[0].score, (62, 63))
        self.assertEqual(rep.counts()["total"], 3)

    def test_critical_cap(self):
        rep = self._report([
            chk("c", "a", "A", PASS, weight=1.0),
            chk("c", "crit", "Critical thing", FAIL, weight=0.1, critical=True),
        ])
        self.assertTrue(rep.critical_failures)
        self.assertLessEqual(rep.core_score, 59)

    def test_quick_wins_sorted(self):
        rep = self._report([
            chk("c", "w", "Warn easy", WARN, effort="~5 min fix", weight=1.0),
            chk("c", "f", "Fail hard", FAIL, effort="needs developer", weight=2.0),
        ])
        ids = [w["check_id"] for w in rep.quick_wins]
        self.assertEqual(ids[0], "f")  # fails rank before warns


class DnsParserTests(unittest.TestCase):
    def _packet(self):
        # header: id=1, flags=0x820 (QR+AA... use standard response), qd=1 an=1
        header = struct.pack("!HHHHHH", 1, 0x8120, 1, 1, 0, 0)
        question = b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + bytes([93, 184, 216, 34])
        return header + question + answer

    def test_parse_a_record_with_compression(self):
        parsed = dns_client.parse_response(self._packet())
        self.assertEqual(len(parsed["answers"]), 1)
        self.assertEqual(parsed["answers"][0]["value"], "93.184.216.34")
        self.assertEqual(parsed["answers"][0]["type"], "A")

    def test_encode_name(self):
        self.assertEqual(dns_client.encode_name("example.com."), b"\x07example\x03com\x00")


class HtmlParseTests(unittest.TestCase):
    HTML = """
    <html><head><title>T</title>
    <script src="https://cdn.other.com/lib.js"></script>
    <script>var x = eval("1");</script>
    <link rel="stylesheet" href="/style.css">
    </head><body>
    <a href="https://x.com" target="_blank">x</a>
    <img src="http://insecure.com/i.png">
    <iframe src="https://embed.other.com/v"></iframe>
    <form action="/login" method="post">
      <input type="text" name="u"><input type="password" name="p">
      <input type="hidden" name="csrf_token" value="1">
    </form></body></html>"""

    def test_parse(self):
        page = parse_page(self.HTML, "https://example.com/")
        self.assertEqual(len(page.scripts), 2)
        self.assertEqual(len(page.inline_scripts()), 1)
        self.assertTrue(page.password_forms())
        self.assertEqual(page.forms[0]["inputs"][-1]["name"], "csrf_token")
        self.assertIn("http://insecure.com/i.png", page.resources)
        self.assertEqual(page.anchors[0]["target"], "_blank")


class CookieAndCspTests(unittest.TestCase):
    def test_parse_cookies(self):
        cookies = parse_cookies(["sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"])
        self.assertEqual(cookies[0]["name"], "sid")
        self.assertIn("secure", cookies[0]["flags"])
        self.assertEqual(cookies[0]["attrs"]["samesite"], "Lax")

    def test_parse_csp(self):
        csp = parse_csp("default-src 'self'; object-src 'none'; script-src 'self' 'unsafe-inline'")
        self.assertEqual(csp["object-src"], "'none'")
        self.assertIn("'unsafe-inline'", csp["script-src"])


class TargetTests(unittest.TestCase):
    def test_parse_target(self):
        self.assertEqual(parse_target("example.com"), ("example.com", 443))
        self.assertEqual(parse_target("https://Example.com:8443/x"), ("example.com", 8443))
        self.assertEqual(parse_target("http://sub.example.co.uk"), ("sub.example.co.uk", 443))


class ModelJsonTests(unittest.TestCase):
    def test_report_to_dict_shape(self):
        cat = CategoryResult("http_headers", "HTTP Headers", "core", "shield",
                             [chk("http_headers", "hsts", "HSTS", PASS)])
        rep = finalize(Report("example.com", "https://example.com/", "example.com",
                              "example.com", "now", 0.5, [cat]))
        d = rep.to_dict()
        self.assertEqual(d["tool"], "secscan")
        self.assertEqual(d["core_score"], 100)
        self.assertEqual(d["grade"], "A+")
        self.assertEqual(d["categories"][0]["checks"][0]["status"], "pass")


class ModuleImportTests(unittest.TestCase):
    def test_status_names_imported_where_used(self):
        """Regression: a check module using INFO without importing it used to fail
        silently at scan time (category replaced by an internal_error INFO)."""
        import importlib
        import pathlib
        import re

        src = pathlib.Path(__file__).parent.parent / "src" / "secscan" / "checks"
        for path in src.glob("*.py"):
            text = path.read_text()
            mod = importlib.import_module("secscan.checks." + path.stem)
            for status in ("PASS", "WARN", "FAIL", "INFO"):
                if re.search(r"(?<![\w.])" + status + r"\b", text) and not hasattr(mod, status):
                    self.fail("%s uses %s but does not import it" % (path.name, status))


class DeepToolTests(unittest.TestCase):
    def test_nmap_parser(self):
        from secscan.deep_tls import parse_nmap_text

        text = ("PORT    STATE SERVICE VERSION\n"
                "22/tcp  open  ssh     OpenSSH 9.0\n"
                "443/tcp open  https\n"
                "3306/tcp open mysql\n")
        services = parse_nmap_text(text)
        self.assertEqual([s["port"] for s in services], [22, 443, 3306])
        self.assertEqual(services[0]["service"], "ssh")
        self.assertEqual(services[2]["service"], "mysql")

    def test_deep_checks_from_fake_sslyze(self):
        from secscan.checks import deep as deep_checks

        class FakeCtx:
            deep = True
            deep_sslyze = {
                "protocols": {"TLSv1.3": ["TLS_AES_256_GCM_SHA384"], "TLSv1.2": ["ECDHE"],
                              "TLSv1.0": None, "TLSv1.1": None, "SSLv2": None, "SSLv3": None},
                "heartbleed_vulnerable": False,
                "robot": "not_vulnerable",
                "compression_enabled": False,
                "client_initiated_renegotiation": False,
                "fallback_scsv": True,
                "curves": ["X25519"],
            }
            deep_nmap = {"services": [{"port": 3306, "service": "mysql", "version": "8.0"}]}

        results = {c.check_id: c.status for c in deep_checks.run(FakeCtx())}
        self.assertEqual(results["deep_modern_tls"], PASS)
        self.assertEqual(results["deep_heartbleed"], PASS)
        self.assertEqual(results["deep_ports"], FAIL)  # mysql exposed


class CertDecodeTests(unittest.TestCase):
    def test_cryptography_decode_generated_cert(self):
        try:
            from cryptography import x509
            from cryptography.x509.oid import NameOID
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
            import datetime
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
            cert = (x509.CertificateBuilder()
                    .subject_name(name).issuer_name(name)
                    .public_key(key.public_key()).serial_number(12345)
                    .not_valid_before(datetime.datetime(2026, 1, 1))
                    .not_valid_after(datetime.datetime(2027, 1, 1))
                    .sign(key, hashes.SHA256()))
            der = cert.public_bytes(serialization.Encoding.DER)
        except Exception:
            self.skipTest("cryptography unavailable")
        from secscan.tls_client import _decode_der

        decoded = _decode_der(der)
        self.assertEqual(decoded["_extra"]["key_bits"], 2048)
        self.assertEqual(decoded["_extra"]["signature_hash"], "sha256")
        self.assertTrue(decoded["notAfter"].endswith("2027 GMT") or "2027" in decoded["notAfter"])


class Bs4ParseTests(unittest.TestCase):
    def test_bs4_matches_stdlib_shape(self):
        try:
            import bs4  # noqa: F401
        except Exception:
            self.skipTest("beautifulsoup4 not installed (stdlib fallback path is covered elsewhere)")
        page = parse_page('<script src="https://x.com/a.js" integrity="sha384-z"></script>'
                          '<form method="post" action="/login"><input type="password" name="p"></form>',
                          "https://example.com/")
        self.assertEqual(page.scripts[0]["integrity"], "sha384-z")
        self.assertTrue(page.password_forms())


class FalsePositiveRegressionTests(unittest.TestCase):
    def test_dns_query_has_edns_opt(self):
        import struct as _st

        packet = dns_client.build_query("google.com", "TXT")
        _txid, _flags, _qd, _an, _ns, ar = _st.unpack("!HHHHHH", packet[:12])
        self.assertEqual(ar, 1)  # EDNS OPT present -> no 512-byte truncation

    def test_redirect_chain_followed_to_https(self):
        from secscan.checks.redirects import _follow_chain, run as redirects_run

        class Resp:
            def __init__(self, url, status, loc=""):
                self.url = url
                self.status = status
                self._loc = loc
                self.final_url = url
                self.error = None

            def header(self, name, default=None):
                return self._loc if name.lower() == "location" else default

        first = Resp("http://google.com/", 301, "http://www.google.com/")
        https_resp = Resp("https://www.google.com/", 200)

        def fetch(url):
            if url == "http://www.google.com/":
                return Resp(url, 301, "https://www.google.com/")
            return https_resp

        chain, final = _follow_chain(first, fetch)
        self.assertEqual(chain[-1][0], "https://www.google.com/")
        self.assertEqual(final.status, 200)

        class Ctx:
            timeout = 4.0
            http_probe = first

            class primary:
                status = 200
                error = None
                final_url = "https://www.google.com/"
                history = [{"url": "https://www.google.com/", "status": 200, "location": ""}]

        import secscan.checks.redirects as redir

        orig = redir._browser_fetch
        redir._browser_fetch = lambda url, timeout=4.0: fetch(url)
        try:
            results = {c.check_id: c.status for c in redir.run(Ctx())}
        finally:
            redir._browser_fetch = orig
        self.assertEqual(results["http_redirects"], PASS)

    def test_csp_report_only_is_warn_not_fail(self):
        from secscan.checks import http_headers

        class Resp:
            status = 200
            error = None
            body = "<html></html>"

            def header_dict(self):
                return {"content-security-policy-report-only": "default-src 'self'; object-src 'none'"}

        class Ctx:
            primary = Resp()
            host = "example.com"
            hsts_preload = {}

        results = {c.check_id: c for c in http_headers.run(Ctx())}
        self.assertEqual(results["csp_present"].status, WARN)
        self.assertIn("Report-Only", results["csp_present"].detail)

    def test_hsts_preload_passes_without_header(self):
        from secscan.checks import http_headers

        class Resp:
            status = 200
            error = None
            body = "<html></html>"

            def header_dict(self):
                return {}

        class Ctx:
            primary = Resp()
            host = "github.com"
            hsts_preload = {"status": "preloaded", "preloadedDomain": "github.com"}

        results = {c.check_id: c for c in http_headers.run(Ctx())}
        self.assertEqual(results["hsts"].status, PASS)
        self.assertIn("preload", results["hsts"].detail)

    def test_cookie_severity_session_vs_preference(self):
        from secscan.checks import cookies as cookie_checks

        class Resp:
            def __init__(self, cookies):
                self._c = cookies

            def set_cookies(self):
                return self._c

        class Ctx:
            host = "example.com"
            domain = "example.com"
            primary = Resp(["NID=pref; Path=/; HttpOnly"])  # preference cookie, no Secure

        results = {c.check_id: c for c in cookie_checks.run(Ctx())}
        self.assertEqual(results["secure"].status, WARN)  # not FAIL for non-session

        Ctx.primary = Resp(["sessionid=abc; Path=/; HttpOnly"])  # session cookie, no Secure
        results = {c.check_id: c for c in cookie_checks.run(Ctx())}
        self.assertEqual(results["secure"].status, FAIL)

    def test_innerhtml_only_is_info_not_warn(self):
        from secscan.checks import client_side
        from secscan.html_parse import parse_page as pp

        class Resp:
            status = 200
            error = None
            body = '<script>el.outerHTML = x;</script>'
            final_url = "https://example.com/"

        class Ctx:
            primary = Resp()
            page = pp(Resp.body, "https://example.com/")

        results = {c.check_id: c for c in client_side.run(Ctx())}
        self.assertEqual(results["dangerous_patterns"].status, "info")


class DiagnosisRoundTests(unittest.TestCase):
    def test_fallback_resolver_filters_rrsig(self):
        import struct as _st

        header = _st.pack("!HHHHHH", 1, 0x8120, 1, 2, 0, 0)
        question = b"\x07example\x03com\x00" + _st.pack("!HH", 16, 1)
        txt = b"\x0bv=spf1 -all"
        ans_txt = b"\xc0\x0c" + _st.pack("!HHIH", 16, 1, 300, len(txt)) + txt
        ans_sig = b"\xc0\x0c" + _st.pack("!HHIH", 46, 1, 300, 4) + b"\xde\xad\xbe\xef"
        parsed = dns_client.parse_response(header + question + ans_txt + ans_sig)
        values = [a["value"] for a in parsed["answers"] if a["type"] == "TXT"]
        self.assertEqual(values, ["v=spf1 -all"])  # RRSIG blob excluded

    def test_eol_detection(self):
        from secscan.checks.disclosure import find_eol

        self.assertTrue(find_eol("Apache/2.2.15 (CentOS)", "PHP/7.4.3"))
        self.assertEqual(find_eol("nginx/1.25.3", "PHP/8.3.1", "Apache/2.4.58"), [])
        self.assertTrue(any("IIS" in x for x in find_eol("Microsoft-IIS/8.5")))

    def test_domain_registration_checks(self):
        from datetime import datetime, timedelta, timezone
        from secscan.checks import dns as dns_checks

        soon = (datetime.now(timezone.utc) + timedelta(days=16)).strftime("%Y-%m-%dT%H:%M:%SZ")
        out = []

        class Ctx:
            domain = "example.com"
            rdap = {"events": [{"eventAction": "expiration", "eventDate": soon}],
                    "status": ["client transfer prohibited"]}

        dns_checks._domain_registration_checks(Ctx(), lambda *a, **kw: out.append(chk(dns_checks.CAT, *a, **kw)))
        res = {c.check_id: c.status for c in out}
        self.assertEqual(res["domain_expiry"], WARN)  # 16 days -> confirm auto-renew
        self.assertEqual(res["registrar_lock"], PASS)

    def test_spf_softfail_ok_with_enforcing_dmarc(self):
        from secscan.checks import email as email_checks

        txt = {
            "example.com": ["v=spf1 include:_spf.example.net ~all"],
            "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
        }

        class Ctx:
            domain = "example.com"

            def dns_values(self, name, rtype):
                if rtype == "TXT":
                    return txt.get(name, [])
                if rtype == "MX":
                    return [{"preference": 10, "exchange": "mx.example.com"}]
                return []

            class mta_sts_policy:
                status = 404
                body = ""

        res = {c.check_id: c.status for c in email_checks.run(Ctx())}
        self.assertEqual(res["spf"], PASS)
        self.assertEqual(res["dkim"], "info")  # can't prove absence without selector

    def test_hardening_tips_dont_change_score(self):
        rep_a = finalize(Report("t", "u", "t", "t", "now", 1.0, [CategoryResult("c", "C", "core", "", [
            chk("c", "a", "A", PASS, weight=1.0), chk("c", "b", "B", FAIL, weight=1.0)])]))
        rep_b = finalize(Report("t", "u", "t", "t", "now", 1.0, [CategoryResult("c", "C", "core", "", [
            chk("c", "a", "A", PASS, weight=1.0), chk("c", "b", "B", FAIL, weight=1.0),
            chk("c", "tip", "Tip", PASS, weight=0.0), chk("c", "tip2", "Tip2", "info")])]))
        self.assertEqual(rep_a.core_score, rep_b.core_score)


class Soft200RegressionTests(unittest.TestCase):
    def _resp(self, body, ctype="text/html"):
        outer = self

        class R:
            status = 200
            final_url = "https://github.com/debug"

            def __init__(self):
                self.body = body

            def header(self, name, default=None):
                return ctype if name.lower() == "content-type" else default

        return R()

    def test_app_shell_soft200_not_debug(self):
        from secscan.checks.technology import classify_debug

        shell = "<html><title>GitHub</title><body>app shell</body></html>"
        probes = {"/debug": 200, "/trace": 200}
        exposed = classify_debug(probes, 404, lambda p: self._resp(shell), homepage_title="GitHub")
        self.assertEqual(exposed, [])

    def test_real_debug_content_flagged(self):
        from secscan.checks.technology import classify_debug, classify_sensitive

        probes = {"/actuator/env": 200}
        exposed = classify_debug(
            probes, 404,
            lambda p: self._resp('{"activeProfiles":["prod"]}', "application/json"),
            homepage_title="Example")
        self.assertEqual(exposed, ["/actuator/env"])

        probes2 = {"/.env": 200, "/.git/HEAD": 200}
        bodies = {"/.env": "API_KEY=secret123\n", "/.git/HEAD": "<html>shell</html>"}
        exposed2 = classify_sensitive(probes2, 404, lambda p: self._resp(bodies[p]))
        self.assertEqual(exposed2, ["/.env"])


if __name__ == "__main__":
    unittest.main()
