"""Minimal HTML extraction for client-side / third-party / login checks."""
from __future__ import annotations

from html.parser import HTMLParser
from urllib.parse import urljoin


class PageParser(HTMLParser):
    def __init__(self, base_url=""):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.scripts = []        # {src, integrity, body, type}
        self.links = []          # {href, rel}
        self.anchors = []        # {href, target, rel}
        self.forms = []          # {action, method, inputs:[{type,name,autocomplete}]}
        self.iframes = []        # {src, sandbox}
        self.metas = []          # {name, http_equiv, content}
        self.resources = []      # absolute urls of subresources
        self.event_handlers = 0  # on* attributes
        self.javascript_urls = 0
        self.title = ""
        self._script = None
        self._title_open = False
        self._form = None

    def _abs(self, ref):
        if not ref:
            return ""
        return urljoin(self.base_url, ref)

    def handle_starttag(self, tag, attrs_list):
        attrs = {}
        for k, v in attrs_list:
            attrs[k.lower()] = v or ""
            if k.lower().startswith("on"):
                self.event_handlers += 1
        tag = tag.lower()
        if tag == "script":
            self._script = {
                "src": self._abs(attrs.get("src", "")),
                "raw_src": attrs.get("src", ""),
                "integrity": attrs.get("integrity", ""),
                "type": attrs.get("type", ""),
                "body": "",
            }
            if self._script["src"]:
                self.resources.append(self._script["src"])
        elif tag == "link":
            href = self._abs(attrs.get("href", ""))
            self.links.append({"href": href, "rel": attrs.get("rel", "")})
            if "stylesheet" in attrs.get("rel", "") and href:
                self.resources.append(href)
        elif tag == "a":
            href = attrs.get("href", "")
            if href.strip().lower().startswith("javascript:"):
                self.javascript_urls += 1
            self.anchors.append(
                {"href": href, "target": attrs.get("target", ""), "rel": attrs.get("rel", "")}
            )
        elif tag == "form":
            self._form = {
                "action": self._abs(attrs.get("action", "")) or self.base_url,
                "raw_action": attrs.get("action", ""),
                "method": (attrs.get("method") or "get").lower(),
                "inputs": [],
            }
            self.forms.append(self._form)
        elif tag == "input":
            if self._form is not None:
                self._form["inputs"].append(
                    {
                        "type": attrs.get("type", "text").lower(),
                        "name": attrs.get("name", ""),
                        "autocomplete": attrs.get("autocomplete", ""),
                    }
                )
        elif tag == "iframe":
            src = self._abs(attrs.get("src", ""))
            self.iframes.append({"src": src, "sandbox": attrs.get("sandbox", "")})
            if src:
                self.resources.append(src)
        elif tag in ("img", "source", "video", "audio", "embed", "track"):
            ref = attrs.get("src", "") or attrs.get("data-src", "")
            if ref:
                self.resources.append(self._abs(ref))
        elif tag == "meta":
            self.metas.append(
                {
                    "name": attrs.get("name", "").lower(),
                    "http_equiv": attrs.get("http-equiv", "").lower(),
                    "content": attrs.get("content", ""),
                }
            )
        elif tag == "title":
            self._title_open = True

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "script" and self._script is not None:
            self.scripts.append(self._script)
            self._script = None
        elif tag == "title":
            self._title_open = False
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._script is not None:
            self._script["body"] += data
        if self._title_open:
            self.title += data

    # derived helpers ---------------------------------------------------
    def inline_scripts(self):
        return [s for s in self.scripts if not s["src"].strip() and s["body"].strip()]

    def password_forms(self):
        out = []
        for f in self.forms:
            pw = [i for i in f["inputs"] if i["type"] == "password"]
            if pw:
                out.append((f, pw))
        return out

    def meta_content(self, name):
        for m in self.metas:
            if m["name"] == name:
                return m["content"]
        return ""


def _parse_bs4(html_text, base_url=""):
    """BeautifulSoup-backed parse filling the same PageParser structures."""
    from bs4 import BeautifulSoup

    parser = PageParser(base_url)
    soup = BeautifulSoup(html_text or "", "html.parser")
    if soup.title and soup.title.string:
        parser.title = str(soup.title.string)

    def attrs_of(tag):
        out = {}
        for k, v in (tag.attrs or {}).items():
            out[k.lower()] = " ".join(v) if isinstance(v, (list, tuple)) else str(v)
            if k.lower().startswith("on"):
                parser.event_handlers += 1
        return out

    for tag in soup.find_all(True):
        name = tag.name.lower()
        if name == "script":
            a = attrs_of(tag)
            src = parser._abs(a.get("src", ""))
            parser.scripts.append({
                "src": src, "raw_src": a.get("src", ""),
                "integrity": a.get("integrity", ""), "type": a.get("type", ""),
                "body": tag.get_text() or "",
            })
            if src:
                parser.resources.append(src)
        elif name == "link":
            a = attrs_of(tag)
            href = parser._abs(a.get("href", ""))
            parser.links.append({"href": href, "rel": a.get("rel", "")})
            if "stylesheet" in a.get("rel", "") and href:
                parser.resources.append(href)
        elif name == "a":
            a = attrs_of(tag)
            href = a.get("href", "")
            if href.strip().lower().startswith("javascript:"):
                parser.javascript_urls += 1
            parser.anchors.append({"href": href, "target": a.get("target", ""), "rel": a.get("rel", "")})
        elif name == "form":
            a = attrs_of(tag)
            form = {
                "action": parser._abs(a.get("action", "")) or base_url,
                "raw_action": a.get("action", ""),
                "method": (a.get("method") or "get").lower(),
                "inputs": [],
            }
            for inp in tag.find_all("input"):
                ia = attrs_of(inp)
                form["inputs"].append({
                    "type": ia.get("type", "text").lower(),
                    "name": ia.get("name", ""),
                    "autocomplete": ia.get("autocomplete", ""),
                })
            parser.forms.append(form)
        elif name == "input":
            attrs_of(tag)  # counts on* handlers consistently
        elif name == "iframe":
            a = attrs_of(tag)
            src = parser._abs(a.get("src", ""))
            parser.iframes.append({"src": src, "sandbox": a.get("sandbox", "")})
            if src:
                parser.resources.append(src)
        elif name in ("img", "source", "video", "audio", "embed", "track"):
            a = attrs_of(tag)
            ref = a.get("src", "") or a.get("data-src", "")
            if ref:
                parser.resources.append(parser._abs(ref))
        elif name == "meta":
            a = attrs_of(tag)
            parser.metas.append({
                "name": a.get("name", "").lower(),
                "http_equiv": a.get("http-equiv", "").lower(),
                "content": a.get("content", ""),
            })
        else:
            attrs_of(tag)
    return parser


def parse_page(html_text, base_url=""):
    try:
        import bs4  # noqa: F401

        return _parse_bs4(html_text, base_url)
    except Exception:
        pass
    parser = PageParser(base_url)
    try:
        parser.feed(html_text or "")
        parser.close()
    except Exception:
        pass
    if parser._script is not None:  # unclosed <script>
        parser.scripts.append(parser._script)
        parser._script = None
    return parser
