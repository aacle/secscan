"""secscan command line: secscan <domain> [--json out.json] [--fast] [--ports ...]"""
from __future__ import annotations

import argparse
import json
import sys

from .scan import scan_target
from .scoring import band

BAND_COLOR = {"good": "\033[32m", "warn": "\033[33m", "bad": "\033[31m", "na": "\033[90m"}
RESET = "\033[0m"
BAR_W = 38


def _bar(score, color, width=BAR_W):
    if score is None:
        return "─" * width, ""
    filled = int(round(score / 100.0 * width))
    filled = max(0, min(width, filled))
    bar = "█" * filled + "░" * (width - filled)
    return bar, (color if color else "")


def render_pretty(report, use_color=False):
    lines = []
    score = report.core_score
    grade = report.grade
    b = band(score)
    col = BAND_COLOR.get(b, "") if use_color else ""

    counts = report.counts(("core",))
    ext_counts = report.counts(("extended",))
    total = counts["total"]
    passed = counts["passed"]
    warned = counts["warned"]
    failed = counts["failed"]

    lines.append("Website Security Audit")
    lines.append("%s · %s" % (report.host, report.url))
    lines.append("")
    score_txt = str(score) if score is not None else "—"
    lines.append("Score: %s%s/100%s   Grade %s%s%s" % (col, score_txt, RESET if use_color else "", col, grade, RESET if use_color else ""))
    if report.core_score_raw is not None and score != report.core_score_raw:
        lines.append("Raw category average: %d/100 — capped by critical issue(s): %s"
                     % (report.core_score_raw, "; ".join(report.critical_failures)))
    elif report.critical_failures:
        lines.append("Critical: %s" % "; ".join(report.critical_failures))
    lines.append("%d security checks performed" % total)
    lines.append("%d passed    %d warnings    %d failed" % (passed, warned, failed))
    if (failed or warned) and total:
        pbar_w = 38
        pfilled = int(round(passed / total * pbar_w)) if total else 0
        lines.append("█" * pfilled + "█" * 0 + "░" * (pbar_w - pfilled) + "  passed %d%%" % round(100.0 * passed / total))
    lines.append("Scanned %s in %.1fs · extended audit: %s/100 (%d checks)"
                 % (report.scanned_at, report.duration_seconds,
                    report.extended_score if report.extended_score is not None else "—", ext_counts["total"]))
    lines.append("")
    lines.append("CORE CATEGORIES")

    def cat_line(cat):
        sc = cat.score
        sc_txt = ("%d/100" % sc) if sc is not None else "N/A"
        bar, c = _bar(sc, BAND_COLOR.get(band(sc), "") if use_color else "")
        suffix = "  (%s)" % (" ; ".join(report.critical_failures)) if False else ""
        lines.append("%-26s %s %s%s%s" % (cat.name, bar, c, sc_txt, RESET if (use_color and c) else ""))

    for cat in report.graded_categories("core"):
        cat_line(cat)

    lines.append("")
    lines.append("EXTENDED")
    for cat in report.graded_categories("extended"):
        cat_line(cat)

    bonus_lines = []
    for cat in report.graded_categories("bonus"):
        for c in cat.checks:
            if c.detail:
                bonus_lines.append("%s: %s" % (cat.name, c.detail))
    if bonus_lines:
        lines.append("")
        lines.append("BONUS / INFO")
        for bl in bonus_lines:
            lines.append("• " + bl)

    if report.quick_wins:
        lines.append("")
        lines.append("QUICK WINS — highest-impact fixes first")
        for i, w in enumerate(report.quick_wins[:5], 1):
            mark = "✗" if w["status"] == "fail" else "⚠"
            crit = " [CRITICAL]" if w.get("critical") else ""
            lines.append("%d. %s %s (%s)%s — %s" % (i, mark, w["name"], w["effort"] or "needs developer", crit, w["detail"][:110]))
            if w.get("fix"):
                lines.append("   Fix: %s" % w["fix"][:140])
    lines.append("")
    lines.append("Only scan sites you own or are authorised to test.")
    return "\n".join(lines)


def _parse_ports(text):
    ports = []
    for chunk in text.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            lo, hi = chunk.split("-", 1)
            ports.extend(range(int(lo), int(hi) + 1))
        else:
            ports.append(int(chunk))
    bad = [p for p in ports if not (1 <= p <= 65535)]
    if bad:
        raise argparse.ArgumentTypeError("invalid port(s): %s" % bad)
    return sorted(set(ports))


def build_parser():
    p = argparse.ArgumentParser(
        prog="secscan",
        description="Website security audit — grades a domain across HTTP headers, TLS, "
                    "DNS, email, cookies, network and more (passive checks only).")
    p.add_argument("target", help="domain or URL, e.g. example.com or https://example.com")
    p.add_argument("--json", nargs="?", const="-", metavar="PATH",
                   help="write the JSON report to PATH (or stdout with -); pretty output still shown unless --quiet")
    p.add_argument("--quiet", action="store_true", help="suppress the pretty report")
    p.add_argument("--fast", action="store_true", help="skip the port scan and API-doc probes")
    p.add_argument("--ports", type=_parse_ports, default=None,
                   help="comma-separated ports/ranges to scan, e.g. 80,443,8000-8010")
    p.add_argument("--timeout", type=float, default=4.0, help="per-probe timeout in seconds (default 4)")
    p.add_argument("--attack-surface", action="store_true",
                   help="also enumerate subdomains from certificate-transparency logs (crt.sh)")
    p.add_argument("--deep", action="store_true",
                   help="deep scan with best-in-class external tools when present: SSLyze (pip install 'secscan[deep]') "
                        "for full TLS analysis and nmap for service versions (slower)")
    p.add_argument("--active", action="store_true",
                   help="also probe for sensitive files (.git/.env/backups) — only use on sites you own/are authorised to test")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        report = scan_target(args.target, timeout=args.timeout, fast=args.fast,
                             ports=args.ports, attack_surface=args.attack_surface,
                             deep=args.deep, active=args.active)
    except ValueError as exc:
        print("secscan: %s" % exc, file=sys.stderr)
        return 2

    json_text = json.dumps(report.to_dict(), indent=2)
    json_only = args.json == "-"
    if json_only:
        print(json_text)
        return 0
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(json_text + "\n")
    if not args.quiet:
        use_color = (not args.no_color) and sys.stdout.isatty()
        print(render_pretty(report, use_color=use_color))
        if args.json:
            print("JSON report written to %s" % args.json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
