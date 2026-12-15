"""ScanContext: one target, probed once, shared by every check category."""
from __future__ import annotations

import ipaddress
import json
import random
import string
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from . import dns_client, http_client, tls_client
from .html_parse import parse_page
from .net import DEFAULT_PORTS, scan_ports
from .http_client import USER_AGENT


def parse_target(value):
    """Accept 'example.com', 'https://example.com/path', 'example.com:8443'."""
    raw = (value or "").strip()
    if not raw:
        raise ValueError("empty target")
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urllib.parse.urlparse(raw)
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        raise ValueError("could not find a hostname in %r" % value)
    port = parsed.port or 443
    return host, port


_RDAP_BOOTSTRAP = {"loaded": False, "map": {}}
_RDAP_LOCK = __import__("threading").Lock()


def _rdap_base_for(tld):
    """Registry RDAP base URL for a TLD from IANA's bootstrap (fetched once per process)."""
    with _RDAP_LOCK:
        if not _RDAP_BOOTSTRAP["loaded"]:
            _RDAP_BOOTSTRAP["loaded"] = True
            try:
                req = urllib.request.Request("https://data.iana.org/rdap/dns.json",
                                             headers={"User-Agent": USER_AGENT})
                with urllib.request.urlopen(req, timeout=6) as resp:
                    boot = json.loads(resp.read(2_000_000).decode("utf-8", "ignore"))
                for tlds, bases in boot.get("services", []):
                    https = [b for b in bases if b.startswith("https://")] or bases
                    for t in tlds:
                        _RDAP_BOOTSTRAP["map"][t.lower()] = https[0]
            except Exception:
                pass
    return _RDAP_BOOTSTRAP["map"].get((tld or "").lower())


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


@dataclass
class ScanContext:
    target_input: str
    host: str
    port: int = 443
    timeout: float = 4.0
    fast: bool = False
    ports: list = field(default_factory=list)
    attack_surface: bool = False
    deep: bool = False
    active: bool = False
    _cache: dict = field(default_factory=dict, repr=False)

    @classmethod
    def create(cls, target, timeout=4.0, fast=False, ports=None, attack_surface=False,
               deep=False, active=False):
        host, port = parse_target(target)
        return cls(
            target_input=target, host=host, port=port, timeout=timeout,
            fast=fast, ports=list(ports) if ports else list(DEFAULT_PORTS),
            attack_surface=attack_surface, deep=deep, active=active,
        )

    # -- identity --------------------------------------------------------
    @property
    def domain(self):
        """Registrable-ish domain: last two labels (good enough for grouping)."""
        if is_ip(self.host):
            return self.host
        parts = self.host.split(".")
        if len(parts) <= 2:
            return self.host
        second_level = {"co.uk", "org.uk", "com.au", "co.in", "com.br", "co.jp"}
        if ".".join(parts[-2:]) in second_level and len(parts) >= 3:
            return ".".join(parts[-3:])
        return ".".join(parts[-2:])

    def root_of(self, host):
        if not host or is_ip(host):
            return host or ""
        host = host.rstrip(".").lower()
        try:  # publicsuffix2 (full PSL) when installed; tiny built-in list otherwise
            import publicsuffix2

            global _PSL
            try:
                _PSL
            except NameError:
                _PSL = publicsuffix2.PublicSuffixList()
            root = _PSL.root(host)
            if root:
                return root
        except Exception:
            pass
        parts = host.split(".")
        if len(parts) <= 2:
            return ".".join(parts)
        second_level = {"co.uk", "org.uk", "com.au", "co.in", "com.br", "co.jp"}
        if ".".join(parts[-2:]) in second_level and len(parts) >= 3:
            return ".".join(parts[-3:])
        return ".".join(parts[-2:])

    @property
    def origin(self):
        host_part = "[%s]" % self.host if ":" in self.host else self.host
        if self.port == 443:
            return "https://%s" % host_part
        return "https://%s:%d" % (host_part, self.port)

    @property
    def http_origin(self):
        host_part = "[%s]" % self.host if ":" in self.host else self.host
        if self.port == 443:
            return "http://%s" % host_part
        return "http://%s:%d" % (host_part, self.port)

    def prefetch_probes(self):
        """Run the independent network probes concurrently (categories stay sequential & simple)."""
        from concurrent.futures import ThreadPoolExecutor

        tasks = [
            lambda: self.primary,
            lambda: self.http_probe,
            lambda: self.tls,
            lambda: self.robots,
            lambda: self.security_txt,
            lambda: self.notfound,
            lambda: self.cors_options,
            lambda: self.trace_probe,
            lambda: self.login_page,
            lambda: self.rdap,
            lambda: self.hsts_preload,
            lambda: self.alt_host_probe,
        ]
        if not self.fast:
            tasks.append(lambda: self.port_results)
            tasks.append(lambda: self.api_docs)

        def _run(fn):
            try:
                fn()
            except Exception:
                pass

        with ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(_run, tasks))

    # -- lazy shared probes ----------------------------------------------
    @property
    def dns(self):
        if "dns" not in self._cache:
            self._cache["dns"] = dns_client.make_cache(timeout=self.timeout)
        return self._cache["dns"]

    def dns_values(self, name, rtype):
        if is_ip(self.host) and name == self.host and rtype in ("A", "AAAA"):
            return [self.host]
        return self.dns.values(name, rtype)

    def dns_meta(self, name, rtype):
        if is_ip(self.host):
            return {"ad": False, "nxdomain": False, "error": None}
        return self.dns.get(name, rtype)[1]

    @property
    def primary(self):
        if "primary" not in self._cache:
            self._cache["primary"] = http_client.fetch(
                self.origin + "/", timeout=self.timeout, follow=True
            )
        return self._cache["primary"]

    @property
    def http_probe(self):
        """http:// variant, not followed — for the redirect checks."""
        if "http_probe" not in self._cache:
            url = self.http_origin + "/"
            self._cache["http_probe"] = http_client.fetch(
                url, timeout=self.timeout, follow=False
            )
        return self._cache["http_probe"]

    @property
    def tls(self):
        if "tls" not in self._cache:
            self._cache["tls"] = tls_client.probe_tls(
                self.host, self.port, timeout=max(3.0, self.timeout)
            )
        return self._cache["tls"]

    @property
    def port_results(self):
        if "ports" not in self._cache:
            if self.fast:
                self._cache["ports"] = {}
            else:
                self._cache["ports"] = scan_ports(
                    self.host, ports=self.ports, timeout=min(1.5, self.timeout)
                )
        return self._cache["ports"]

    @property
    def page(self):
        if "page" not in self._cache:
            self._cache["page"] = parse_page(self.primary.body, self.primary.final_url or self.origin + "/")
        return self._cache["page"]

    def fetch_path(self, path, follow=True, method="GET"):
        return http_client.fetch(
            urllib.parse.urljoin(self.origin + "/", path),
            method=method, timeout=self.timeout, follow=follow,
        )

    @property
    def robots(self):
        if "robots" not in self._cache:
            self._cache["robots"] = self.fetch_path("/robots.txt")
        return self._cache["robots"]

    @property
    def security_txt(self):
        if "security_txt" not in self._cache:
            from concurrent.futures import ThreadPoolExecutor

            with ThreadPoolExecutor(max_workers=2) as ex:
                futures = [ex.submit(self.fetch_path, p)
                           for p in ("/.well-known/security.txt", "/security.txt")]
                results = [f.result() for f in futures]
            res = results[0] if results[0].status == 200 else (
                results[1] if results[1].status == 200 else results[0])
            self._cache["security_txt"] = res
        return self._cache["security_txt"]

    @property
    def notfound(self):
        if "notfound" not in self._cache:
            nonce = "".join(random.choice(string.ascii_lowercase) for _ in range(12))
            self._cache["notfound"] = self.fetch_path("/secscan-nonexistent-" + nonce)
        return self._cache["notfound"]

    @property
    def cors_options(self):
        if "cors_options" not in self._cache:
            self._cache["cors_options"] = http_client.fetch(
                self.origin + "/", method="OPTIONS", timeout=self.timeout, follow=False,
                headers={"Origin": "https://evil-client.example",
                         "Access-Control-Request-Method": "GET"},
            )
        return self._cache["cors_options"]

    @property
    def trace_probe(self):
        if "trace_probe" not in self._cache:
            self._cache["trace_probe"] = http_client.fetch(
                self.origin + "/", method="TRACE", timeout=self.timeout, follow=False,
                headers={"X-Secscan-Proof": "secscan-trace-check-42"},
            )
        return self._cache["trace_probe"]

    @property
    def api_docs(self):
        """{path: status} for common API-doc paths, SPA-fallback aware."""
        if "api_docs" not in self._cache:
            from concurrent.futures import ThreadPoolExecutor

            paths = ["/swagger", "/swagger-ui", "/openapi.json", "/api-docs", "/graphql",
                     "/secscan-docprobe-" + "x" * 8]
            with ThreadPoolExecutor(max_workers=6) as ex:
                statuses = list(ex.map(
                    lambda p: self.fetch_path(p, method="HEAD", follow=False).status, paths))
            got = dict(zip(paths[:-1], statuses[:-1]))
            got["_fallback_status"] = statuses[-1]
            self._cache["api_docs"] = got
        return self._cache["api_docs"]

    @property
    def login_page(self):
        """ParsedPage of a login form if one is found (homepage, else /login)."""
        if "login_page" not in self._cache:
            page = self.page if self.page.password_forms() else None
            if page is None:
                from concurrent.futures import ThreadPoolExecutor

                with ThreadPoolExecutor(max_workers=3) as ex:
                    results = list(ex.map(self.fetch_path, ("/login", "/signin", "/sign-in")))
                for res in results:
                    if res.status == 200 and res.body:
                        candidate = parse_page(res.body, res.final_url)
                        if candidate.password_forms():
                            page = candidate
                            break
            self._cache["login_page"] = page
        return self._cache["login_page"]

    @property
    def ct_subdomains(self):
        if "ct_subdomains" not in self._cache:
            names = []
            if self.attack_surface:
                try:
                    req = urllib.request.Request(
                        "https://crt.sh/?q=%%25.%s&output=json" % self.domain,
                        headers={"User-Agent": USER_AGENT},
                    )
                    with urllib.request.urlopen(req, timeout=max(6.0, self.timeout)) as resp:
                        rows = json.loads(resp.read(3_000_000).decode("utf-8", "ignore"))
                    seen = set()
                    for row in rows or []:
                        for name in str(row.get("name_value", "")).splitlines():
                            name = name.strip().lower().lstrip("*.")
                            if name and name not in seen:
                                seen.add(name)
                                names.append(name)
                except Exception:
                    names = []
            self._cache["ct_subdomains"] = names
        return self._cache["ct_subdomains"]

    # -- technology / deep probes -----------------------------------------
    def probe_paths(self, paths):
        """HEAD-probe paths in parallel + a random-path SPA-fallback baseline.

        Returns (dict path->status, fallback_status). A path counts as
        'really there' only when its status differs from the baseline.
        """
        key = ("paths", tuple(paths))
        if key not in self._cache:
            from concurrent.futures import ThreadPoolExecutor

            nonce = "".join(random.choice(string.ascii_lowercase) for _ in range(10))
            all_paths = list(paths) + ["/secscan-probe-" + nonce]
            with ThreadPoolExecutor(max_workers=6) as ex:
                statuses = list(ex.map(
                    lambda p: self.fetch_path(p, method="HEAD", follow=False).status, all_paths))
            got = dict(zip(all_paths[:-1], statuses[:-1]))
            self._cache[key] = (got, statuses[-1])
        return self._cache[key]

    @property
    def debug_probes(self):
        return self.probe_paths(
            ["/actuator/health", "/actuator/env", "/debug", "/__debug__", "/server-status", "/trace"])

    @property
    def cms_probes(self):
        return self.probe_paths(["/wp-login.php", "/wp-json/", "/wp-admin/"])

    @property
    def sensitive_probes(self):
        return self.probe_paths(
            ["/.git/HEAD", "/.git/config", "/.env", "/wp-config.php.bak", "/.DS_Store", "/backup.zip"])

    @property
    def rdap(self):
        """Domain registration data via RDAP. Queries the TLD's registry directly using
        IANA's bootstrap file (rdap.org redirector as fallback), one retry each."""
        if "rdap" not in self._cache:
            data = {}
            if not is_ip(self.host):
                urls = []
                base = _rdap_base_for(self.domain.rsplit(".", 1)[-1])
                if base:
                    urls.append(base.rstrip("/") + "/domain/" + self.domain)
                urls.append("https://rdap.org/domain/%s" % self.domain)
                last_err = "no response"
                for url in urls:
                    for _attempt in range(2):
                        try:
                            req = urllib.request.Request(
                                url, headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json"})
                            with urllib.request.urlopen(req, timeout=max(6.0, self.timeout)) as resp:
                                data = json.loads(resp.read(500_000).decode("utf-8", "ignore"))
                            break
                        except Exception as exc:
                            last_err = type(exc).__name__
                            data = {}
                    if data:
                        break
                if not data:
                    data = {"error": last_err}
            self._cache["rdap"] = data
        return self._cache["rdap"]

    @property
    def alt_host(self):
        """The www/apex counterpart of the scanned host ('' when not applicable)."""
        if is_ip(self.host):
            return ""
        if self.host == self.domain:
            return "www." + self.domain
        if self.host == "www." + self.domain:
            return self.domain
        return ""

    @property
    def alt_host_probe(self):
        """{'resolves', 'cname', 'cname_dangling', 'https_ok', 'error', 'status'} for alt_host."""
        if "alt_host_probe" not in self._cache:
            info = {"host": self.alt_host, "resolves": False, "cname": "", "cname_dangling": False,
                    "https_ok": None, "status": 0, "error": None}
            alt = self.alt_host
            if alt:
                cnames = self.dns_values(alt, "CNAME")
                a = self.dns_values(alt, "A") or self.dns_values(alt, "AAAA")
                info["resolves"] = bool(a)
                if cnames:
                    info["cname"] = str(cnames[0]).rstrip(".")
                    if not a:
                        target_meta = self.dns_meta(info["cname"], "A")
                        info["cname_dangling"] = bool(target_meta.get("nxdomain"))
                if info["resolves"]:
                    res = http_client.fetch("https://%s/" % alt, timeout=self.timeout, follow=False)
                    info["status"] = res.status
                    info["error"] = res.error
                    info["https_ok"] = res.status != 0 and not res.error
            self._cache["alt_host_probe"] = info
        return self._cache["alt_host_probe"]

    @property
    def hsts_preload(self):
        """HSTS preload-list status via the hstspreload.org API ({} = unknown/unavailable).

        Browsers enforce preload-listed domains over HTTPS even with no header,
        so a missing header on a preloaded domain is not a real finding.
        """
        if "hsts_preload" not in self._cache:
            info = {}
            for candidate in dict.fromkeys([self.host, self.domain]):
                try:
                    req = urllib.request.Request(
                        "https://hstspreload.org/api/v2/status?domain=%s" % candidate,
                        headers={"User-Agent": USER_AGENT},
                    )
                    with urllib.request.urlopen(req, timeout=4) as resp:
                        data = json.loads(resp.read(65536).decode("utf-8", "ignore"))
                    if data.get("status") == "preloaded":
                        info = data
                        break
                    info = info or data
                except Exception:
                    continue
            self._cache["hsts_preload"] = info
        return self._cache["hsts_preload"]

    @property
    def mta_sts_policy(self):
        if "mta_sts_policy" not in self._cache:
            url = "https://mta-sts.%s/.well-known/mta-sts.txt" % self.domain
            self._cache["mta_sts_policy"] = http_client.fetch(url, timeout=self.timeout, follow=False)
        return self._cache["mta_sts_policy"]

    @property
    def deep_sslyze(self):
        if "deep_sslyze" not in self._cache:
            from .deep_tls import run_sslyze

            self._cache["deep_sslyze"] = run_sslyze(self.host, self.port)
        return self._cache["deep_sslyze"]

    @property
    def deep_nmap(self):
        if "deep_nmap" not in self._cache:
            from .deep_tls import run_nmap

            self._cache["deep_nmap"] = run_nmap(self.host, ports=self.ports, timeout=180)
        return self._cache["deep_nmap"]
