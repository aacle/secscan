"""Tiny HTTP fetcher on urllib (stdlib only).

Captures the redirect chain, all Set-Cookie headers and response headers,
because several check categories need exactly those.
"""
from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

USER_AGENT = "secscan/0.1 (website security audit)"


@dataclass
class FetchResult:
    url: str
    status: int = 0
    headers: List[Tuple[str, str]] = field(default_factory=list)
    body: str = ""
    history: List[dict] = field(default_factory=list)  # {url,status,location}
    error: Optional[str] = None

    # -- header helpers -------------------------------------------------
    def header(self, name: str, default: Optional[str] = None) -> Optional[str]:
        lname = name.lower()
        for k, v in self.headers:
            if k.lower() == lname:
                return v
        return default

    def header_all(self, name: str) -> List[str]:
        lname = name.lower()
        return [v for k, v in self.headers if k.lower() == lname]

    def header_dict(self) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for k, v in self.headers:
            out.setdefault(k.lower(), v)
        return out

    @property
    def final_url(self) -> str:
        return self.history[-1]["url"] if self.history else self.url

    def set_cookies(self) -> List[str]:
        vals = []
        for k, v in self.headers:
            if k.lower() == "set-cookie":
                vals.append(v)
        return vals

    @property
    def ok(self) -> bool:
        return self.status != 0 and self.error is None


class _Recorder(urllib.request.HTTPRedirectHandler):
    def __init__(self, history):
        self.history = history

    def http_error_301(self, req, fp, code, msg, headers):
        return self._redir(req, fp, code, headers)

    def http_error_302(self, req, fp, code, msg, headers):
        return self._redir(req, fp, code, headers)

    def http_error_303(self, req, fp, code, msg, headers):
        return self._redir(req, fp, code, headers)

    def http_error_307(self, req, fp, code, msg, headers):
        return self._redir(req, fp, code, headers)

    def http_error_308(self, req, fp, code, msg, headers):
        return self._redir(req, fp, code, headers)

    def _redir(self, req, fp, code, headers):
        self.history.append(
            {"url": req.full_url, "status": code, "location": headers.get("Location", "")}
        )
        return super().http_error_302(req, fp, code, "", headers)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch(url, method="GET", headers=None, timeout=4.0, follow=True, data=None):
    """Fetch a URL; never raises — errors land in FetchResult.error."""
    result = FetchResult(url=url)
    hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    handlers = [urllib.request.HTTPSHandler()]
    if follow:
        handlers.append(_Recorder(result.history))
    else:
        handlers.append(_NoRedirect())
    opener = urllib.request.build_opener(*handlers)
    try:
        resp = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as exc:  # 4xx/3xx-no-follow still carry a response
        resp = exc
        result.error = None
    except Exception as exc:  # URLError, timeout, SSL errors, …
        result.error = "%s: %s" % (type(exc).__name__, exc)
        return result
    try:
        result.status = resp.getcode() or 0
        result.final_url  # noqa - history handled below
        result.headers = [(k, v) for k, v in resp.headers.items()] if resp.headers else []
        try:
            raw = resp.read(650_000) or b""
        except Exception:
            raw = b""
        result.body = raw.decode("utf-8", "ignore")
    finally:
        try:
            resp.close()
        except Exception:
            pass
    if not result.history or result.history[-1]["url"] != resp.geturl():
        result.history.append({"url": resp.geturl(), "status": result.status, "location": ""})
    return result
