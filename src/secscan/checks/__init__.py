"""Check categories. Each module exposes run(ctx) -> list[CheckResult]."""
from __future__ import annotations

from ..models import CheckResult


def chk(category, check_id, name, status, detail="", fix="", effort="", weight=1.0, critical=False):
    return CheckResult(
        category=category, check_id=check_id, name=name, status=status,
        detail=detail, fix=fix, effort=effort, weight=float(weight), critical=critical,
    )
