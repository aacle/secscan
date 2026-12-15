from __future__ import annotations

from typing import Optional

from .models import PASS, WARN, FAIL, Report

# A critical fail caps the headline score so a decent average can't hide it.
CRITICAL_CAP = 59.0


def grade_for(score: Optional[float]) -> str:
    if score is None:
        return "-"
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B+"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def band(score: Optional[float]) -> str:
    """Colour band used by CLI and (later) the web UI."""
    if score is None:
        return "na"
    if score >= 80:
        return "good"
    if score >= 50:
        return "warn"
    return "bad"


def finalize(report: Report) -> Report:
    for cat in report.categories:
        if cat.tier == "bonus":  # informational panels are never scored
            cat.score = None
            continue
        num = 0.0
        den = 0.0
        for chk in cat.checks:
            pts = chk.points
            if pts is not None:
                num += pts
                den += chk.weight
        cat.score = round(num / den * 100) if den > 0 else None

    def tier_mean(tier):
        scores = [c.score for c in report.categories if c.tier == tier and c.score is not None]
        return round(sum(scores) / len(scores)) if scores else None

    report.core_score_raw = tier_mean("core")
    report.extended_score = tier_mean("extended")

    # Only core-tier criticals cap the headline grade; extended-tier criticals
    # (e.g. CORS) already lower the extended sub-score and surface in quick wins.
    critical = [
        f"{c.category}/{c.check_id}: {c.name}"
        for c in report.graded_categories("core")
        for c in c.graded_checks
        if c.critical and c.status == FAIL
    ]
    report.critical_failures = critical
    report.core_score = report.core_score_raw
    if critical and report.core_score is not None:
        report.core_score = min(report.core_score, int(CRITICAL_CAP))
    report.grade = grade_for(report.core_score)

    # Quick wins: failed/warned graded checks, critical first, then weight, easy fixes first.
    effort_rank = {"~5 min fix": 0, "~15 min fix": 1, "needs developer": 2, "": 3}
    wins = [c for c in report.all_graded_checks() if c.status in (FAIL, WARN)]
    wins.sort(key=lambda c: (not c.critical, c.status != FAIL, effort_rank.get(c.effort, 3), -c.weight))
    report.quick_wins = [
        {
            "category": c.category,
            "check_id": c.check_id,
            "name": c.name,
            "status": c.status,
            "detail": c.detail,
            "fix": c.fix,
            "effort": c.effort,
            "critical": c.critical,
        }
        for c in wins[:8]
    ]
    return report
