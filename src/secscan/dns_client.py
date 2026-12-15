"""Minimal DNS-over-UDP resolver (stdlib only).

Supports A, AAAA, NS, CNAME, SOA, MX, TXT, DS, DNSKEY, CAA.
Falls back to getaddrinfo for A/AAAA if the recursive resolver is unreachable.
"""
from __future__ import annotations

import random
import socket
import struct
from typing import Dict, List, Optional, Tuple

TYPE_CODES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16,
    "AAAA": 28, "DS": 43, "DNSKEY": 48, "CAA": 257,
}
CODE_TYPES = {v: k for k, v in TYPE_CODES.items()}
RESOLVERS = ["8.8.8.8", "1.1.1.1"]


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        b = label.encode("idna") if _needs_idna(label) else label.encode()
        out += bytes([len(b)]) + b
    return out + b"\x00"


def _needs_idna(label: str) -> bool:
    try:
        label.encode("ascii")
        return False
    except UnicodeEncodeError:
        return True


def decode_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels = []
    jumped = False
    next_off = offset
    hops = 0
    while True:
        if offset >= len(data) or hops > 20:
            break
        length = data[offset]
        if length == 0:
            if not jumped:
                next_off = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                break
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                next_off = offset + 2
            offset = ptr
            jumped = True
            hops += 1
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("utf-8", "ignore"))
        offset += length
    return ".".join(labels), next_off


def _parse_rdata(data: bytes, rtype: int, offset: int, rdlen: int):
    end = offset + rdlen
    try:
        if rtype == 1 and rdlen == 4:  # A
            return socket.inet_ntop(socket.AF_INET, data[offset:end])
        if rtype == 28 and rdlen == 16:  # AAAA
            return socket.inet_ntop(socket.AF_INET6, data[offset:end])
        if rtype in (2, 5):  # NS, CNAME
            name, _ = decode_name(data, offset)
            return name
        if rtype == 15:  # MX
            pref = struct.unpack("!H", data[offset:offset + 2])[0]
            name, _ = decode_name(data, offset + 2)
            return {"preference": pref, "exchange": name}
        if rtype == 16:  # TXT: one or more length-prefixed strings
            parts, p = [], offset
            while p < end:
                ln = data[p]
                p += 1
                parts.append(data[p:p + ln].decode("utf-8", "ignore"))
                p += ln
            return "".join(parts)
        if rtype == 6:  # SOA
            mname, p = decode_name(data, offset)
            rname, p2 = decode_name(data, p)
            return {"mname": mname, "rname": rname}
        if rtype == 257:  # CAA: flags(1) tag-len(1) tag value
            flags = data[offset]
            tlen = data[offset + 1]
            tag = data[offset + 2:offset + 2 + tlen].decode("utf-8", "ignore")
            value = data[offset + 2 + tlen:end].decode("utf-8", "ignore")
            return {"flags": flags, "tag": tag, "value": value}
        if rtype == 43:  # DS
            keytag, alg, dtype = struct.unpack("!HBB", data[offset:offset + 4])
            return {"key_tag": keytag, "algorithm": alg, "digest_type": dtype,
                    "digest": data[offset + 4:end].hex()}
        if rtype == 48:  # DNSKEY
            flags, proto, alg = struct.unpack("!HBB", data[offset:offset + 4])
            return {"flags": flags, "protocol": proto, "algorithm": alg,
                    "public_key": data[offset + 4:end].hex()[:32] + "..."}
    except Exception:
        return None
    return data[offset:end].hex()


def parse_response(data: bytes):
    """Parse a DNS response packet -> dict with flags + answers."""
    if len(data) < 12:
        return {"answers": [], "ad": False, "rcode": None}
    _txid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    offset = 12
    for _ in range(qd):
        _, offset = decode_name(data, offset)
        offset += 4
    answers = []
    for _ in range(an):
        _, offset = decode_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = _parse_rdata(data, rtype, offset, rdlen)
        answers.append({"type": CODE_TYPES.get(rtype, str(rtype)), "value": rdata})
        offset += rdlen
    return {
        "answers": answers,
        "ad": bool(flags & 0x0020),
        "authentic_data": bool(flags & 0x0020),
        "rcode": flags & 0x000F,
        "nxdomain": (flags & 0x000F) == 3,
        "truncated": bool(flags & 0x0200),
        "flags": flags,
    }


def build_query(name: str, rtype: str) -> bytes:
    txid = random.randint(0, 65535)
    # RD + AD wanted, QD=1, AR=1 (EDNS OPT below: 1232-byte UDP buffer + DO bit,
    # so large TXT RRsets aren't truncated at 512 bytes and DNSSEC records come back)
    header = struct.pack("!HHHHHH", txid, 0x0120, 1, 0, 0, 1)
    question = encode_name(name) + struct.pack("!HH", TYPE_CODES[rtype], 1)
    opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0x00008000, 0)  # OPT: root, type41, size1232, DO=1
    return header + question + opt


def _tcp_query(packet: bytes, server: str, timeout: float) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect((server, 53))
        s.sendall(struct.pack("!H", len(packet)) + packet)
        raw_len = s.recv(2)
        if len(raw_len) < 2:
            raise ConnectionError("short DNS-over-TCP response")
        (length,) = struct.unpack("!H", raw_len)
        data = b""
        while len(data) < length:
            chunk = s.recv(length - len(data))
            if not chunk:
                break
            data += chunk
        return data


def query(name: str, rtype: str, server: str = "8.8.8.8", timeout: float = 3.0):
    """Return (values, meta). values is a list of parsed rdata; meta has ad/nxdomain/error."""
    meta = {"ad": False, "nxdomain": False, "rcode": None, "error": None}
    try:
        packet = build_query(name, rtype)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(packet, (server, 53))
            data, _ = s.recvfrom(8192)
        parsed = parse_response(data)
        if parsed.get("truncated"):  # TC bit: retry over TCP for the full answer
            try:
                parsed = parse_response(_tcp_query(packet, server, timeout))
            except Exception:
                pass
        meta.update({k: parsed[k] for k in ("ad", "nxdomain", "rcode") if k in parsed})
        # Only the requested type: with the DO bit set, answers also carry RRSIG
        # records, which must never leak into TXT/DS/... values.
        return [a["value"] for a in parsed["answers"]
                if a["value"] is not None and a["type"] == rtype], meta
    except Exception as exc:  # network blocked, timeout, etc.
        meta["error"] = str(exc)
        if rtype in ("A", "AAAA"):
            try:
                infos = socket.getaddrinfo(name, None, socket.AF_INET if rtype == "A" else socket.AF_INET6)
                vals = sorted({i[4][0] for i in infos})
                if vals:
                    meta["error"] = None
                return vals, meta
            except Exception:
                pass
        return [], meta


class DnsCache:
    """Caches per (name, type) so every check reuses one lookup."""

    def __init__(self):
        self._cache: Dict[Tuple[str, str], Tuple[list, dict]] = {}

    def get(self, name: str, rtype: str):
        key = (name.rstrip(".").lower(), rtype.upper())
        if key not in self._cache:
            vals, meta = [], {"ad": False, "nxdomain": False, "rcode": None, "error": None}
            for server in RESOLVERS:
                vals, meta = query(key[0], key[1], server=server)
                if vals or meta.get("nxdomain") or meta.get("ad"):
                    break
                if meta.get("error") is None:
                    break
            self._cache[key] = (vals, meta)
        return self._cache[key]

    def values(self, name: str, rtype: str):
        return self.get(name, rtype)[0]

    def prefetch(self, pairs, workers=12):
        """Warm the cache for many (name, type) pairs concurrently."""
        from concurrent.futures import ThreadPoolExecutor

        uniq = list(dict.fromkeys((n.rstrip(".").lower(), t.upper()) for n, t in pairs))
        if not uniq:
            return
        with ThreadPoolExecutor(max_workers=min(workers, len(uniq))) as ex:
            list(ex.map(lambda p: self.get(p[0], p[1]), uniq))


def _convert_item(item, rtype):
    """Convert one dnspython rdataset item to the shape our UDP parser produces."""
    try:
        if rtype == "MX":
            return {"preference": item.preference, "exchange": str(item.exchange).rstrip(".")}
        if rtype == "TXT":
            return b"".join(item.strings).decode("utf-8", "ignore")
        if rtype == "CAA":
            tag = item.tag.decode("utf-8", "ignore") if isinstance(item.tag, bytes) else str(item.tag)
            value = item.value.decode("utf-8", "ignore") if isinstance(item.value, bytes) else str(item.value)
            return {"flags": item.flags, "tag": tag, "value": value}
        if rtype == "DS":
            return {"key_tag": item.key_tag, "algorithm": int(item.algorithm),
                    "digest_type": int(item.digest_type), "digest": item.digest.hex()}
        if rtype == "DNSKEY":
            key = getattr(item, "key", None) or getattr(item, "public_key", b"") or b""
            return {"flags": item.flags, "protocol": item.protocol, "algorithm": int(item.algorithm),
                    "public_key": key.hex()[:32] + "..."}
        if rtype == "SOA":
            return {"mname": str(item.mname).rstrip("."), "rname": str(item.rname).rstrip(".")}
        return str(item).rstrip(".")  # A/AAAA/NS/CNAME and anything else printable
    except Exception:
        return None


class DnspythonCache:
    """Same get()/values()/prefetch() interface, backed by dnspython when installed."""

    def __init__(self, timeout=3.0):
        import dns.resolver

        self._cache = {}
        self.timeout = timeout
        import dns.flags

        self.resolver = dns.resolver.Resolver(configure=False)
        self.resolver.nameservers = list(RESOLVERS)
        self.resolver.lifetime = timeout
        self.resolver.timeout = timeout
        # DNSSEC-OK + AD request: without these, DNSKEY answers come back empty and
        # the AD (validated) flag is never set, so signed zones looked unsigned.
        self.resolver.use_edns(0, dns.flags.DO, 1232)
        self.resolver.flags = dns.flags.RD | dns.flags.AD

    def get(self, name: str, rtype: str):
        import dns.exception
        import dns.flags
        import dns.resolver

        key = (name.rstrip(".").lower(), rtype.upper())
        if key in self._cache:
            return self._cache[key]
        vals, meta = [], {"ad": False, "nxdomain": False, "rcode": None, "error": None}
        try:
            ans = self.resolver.resolve(key[0], key[1], raise_on_no_answer=False)
            if ans.response is not None:
                meta["ad"] = bool(ans.response.flags & dns.flags.AD)
            vals = [v for v in (_convert_item(i, key[1]) for i in ans) if v is not None]
        except dns.resolver.NXDOMAIN:
            meta["nxdomain"] = True
        except Exception as exc:  # timeouts, SERVFAIL, no nameservers...
            meta["error"] = str(exc)
        self._cache[key] = (vals, meta)
        return self._cache[key]

    def values(self, name: str, rtype: str):
        return self.get(name, rtype)[0]

    def prefetch(self, pairs, workers=12):
        from concurrent.futures import ThreadPoolExecutor

        uniq = list(dict.fromkeys((n.rstrip(".").lower(), t.upper()) for n, t in pairs))
        if not uniq:
            return
        with ThreadPoolExecutor(max_workers=min(workers, len(uniq))) as ex:
            list(ex.map(lambda p: self.get(p[0], p[1]), uniq))


def make_cache(timeout=3.0):
    """Best available DNS backend: dnspython if installed, else the UDP parser above."""
    try:
        import dns.resolver  # noqa: F401

        return DnspythonCache(timeout=max(2.0, timeout))
    except Exception:
        return DnsCache()
