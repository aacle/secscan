from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import List, Optional

PASS, WARN, FAIL, NA, INFO = "pass", "warn", "fail", "na", "info"
GRADED = (PASS, WARN, FAIL)
CATEGORY_TIERS = ("core", "extended", "bonus")


@dataclass
class CheckResult:
    category: str
    check_id: str
    name: str
    status: str  # pass | warn | fail | na | info
    detail: str = ""
    fix: str = ""
    effort: str = ""  # e.g. "~5 min fix", "needs developer"
    weight: float = 1.0
    critical: bool = False

    @property
    def points(self) -> Optional[float]:
        if self.status == PASS:
            return self.weight
        if self.status == WARN:
            return self.weight * 0.5
        if self.status == FAIL:
            return 0.0
        return None

    def to_dict(self):
        d = asdict(self)
        d["points"] = self.points
        return d


@dataclass
class CategoryResult:
    category: str
    name: str
    tier: str  # core | extended | bonus
    icon: str = ""
    checks: List[CheckResult] = field(default_factory=list)
    score: Optional[float] = None  # filled by scoring.finalize()

    @property
    def graded_checks(self):
        return [c for c in self.checks if c.status in GRADED]

    @property
    def passed(self):
        return sum(1 for c in self.checks if c.status == PASS)

    @property
    def failed(self):
        return sum(1 for c in self.checks if c.status == FAIL)

    @property
    def warned(self):
        return sum(1 for c in self.checks if c.status == WARN)

    def to_dict(self):
        return {
            "category": self.category,
            "name": self.name,
            "tier": self.tier,
            "icon": self.icon,
            "score": self.score,
            "passed": self.passed,
            "warned": self.warned,
            "failed": self.failed,
            "checks": [c.to_dict() for c in self.checks],
        }


@dataclass
class Report:
    target: str
    url: str
    host: str
    domain: str
    scanned_at: str
    duration_seconds: float
    categories: List[CategoryResult] = field(default_factory=list)
    # filled by scoring.finalize()
    core_score: Optional[float] = None
    core_score_raw: Optional[float] = None
    extended_score: Optional[float] = None
    grade: str = "-"
    critical_failures: List[str] = field(default_factory=list)
    quick_wins: List[dict] = field(default_factory=list)
    error: Optional[str] = None

    def category(self, category_id: str) -> Optional[CategoryResult]:
        for c in self.categories:
            if c.category == category_id:
                return c
        return None

    def graded_categories(self, tier: str):
        return [c for c in self.categories if c.tier == tier]

    def all_graded_checks(self):
        out = []
        for c in self.categories:
            if c.tier in ("core", "extended"):
                out.extend(c.graded_checks)
        return out

    def counts(self, tier=None):
        checks = []
        for c in self.categories:
            if tier is None or c.tier in tier:
                checks.extend(c.graded_checks)
        return {
            "total": len(checks),
            "passed": sum(1 for c in checks if c.status == PASS),
            "warned": sum(1 for c in checks if c.status == WARN),
            "failed": sum(1 for c in checks if c.status == FAIL),
        }

    def to_dict(self):
        return {
            "tool": "secscan",
            "version": __import__("secscan").__version__,
            "target": self.target,
            "url": self.url,
            "host": self.host,
            "domain": self.domain,
            "scanned_at": self.scanned_at,
            "duration_seconds": round(self.duration_seconds, 2),
            "core_score": self.core_score,
            "core_score_raw": self.core_score_raw,
            "extended_score": self.extended_score,
            "grade": self.grade,
            "critical_failures": self.critical_failures,
            "counts": self.counts(("core", "extended")),
            "quick_wins": self.quick_wins,
            "error": self.error,
            "categories": [c.to_dict() for c in self.categories],
        }
