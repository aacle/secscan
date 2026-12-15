"""Concurrent TCP port scan with light banner grabbing (stdlib only)."""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor

DEFAULT_PORTS = [
    21, 22, 23, 25, 80, 110, 143, 443, 465, 587, 993, 995,
    3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9000, 9200, 11211, 27017,
]
WEB_PORTS = {80, 443, 8000, 8080, 8443, 9000}
MAIL_PORTS = {25, 465, 587, 993, 995, 110, 143}
RISKY_PORTS = {21, 23, 3306, 5432, 6379, 9200, 27017, 3389, 5900, 11211}


def _probe(host, port, timeout):
    info = {"open": False, "banner": ""}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            info["open"] = True
            try:
                sock.settimeout(min(0.6, timeout))
                data = sock.recv(160)
                if data:
                    info["banner"] = data.decode("utf-8", "ignore").strip()[:160]
            except Exception:
                pass
    except Exception:
        pass
    return port, info


def scan_ports(host, ports=None, timeout=1.2):
    ports = list(ports) if ports else list(DEFAULT_PORTS)
    results = {}
    with ThreadPoolExecutor(max_workers=24) as ex:
        for port, info in ex.map(lambda p: _probe(host, p, timeout), ports):
            results[port] = info
    return results


def open_ports(results):
    return sorted(p for p, i in results.items() if i.get("open"))


def probe_smtp(host, port=25, timeout=3.0):
    """SMTP greeting + EHLO capabilities (looks for STARTTLS). Never raises."""
    info = {"reachable": False, "greeting": "", "starttls": False, "capabilities": []}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            greeting = _read_smtp(sock)
            info["greeting"] = greeting[:200]
            if greeting:
                info["reachable"] = True
                sock.sendall(b"EHLO secscan.local\r\n")
                caps_text = _read_smtp(sock)
                caps = [ln[4:].strip() for ln in caps_text.splitlines() if len(ln) > 4]
                info["capabilities"] = caps[:12]
                info["starttls"] = any(c.upper().startswith("STARTTLS") for c in caps)
                try:
                    sock.sendall(b"QUIT\r\n")
                except Exception:
                    pass
    except Exception:
        pass
    return info


def _read_smtp(sock):
    data = b""
    try:
        while b"\r\n" not in data[-2:] or len(data) < 4:
            chunk = sock.recv(1024)
            if not chunk:
                break
            data += chunk
            lines = data.decode("utf-8", "ignore").splitlines()
            if lines and len(lines[-1]) > 3 and lines[-1][3:4] == " ":
                break
            if len(data) > 4096:
                break
    except Exception:
        pass
    return data.decode("utf-8", "ignore")
