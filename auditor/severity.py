"""Severity classification and risk scoring."""

from __future__ import annotations

SEVERITY_WEIGHTS = {
    "critical": 10,
    "high": 7,
    "medium": 4,
    "low": 1,
}

SEVERITY_ORDER = ["critical", "high", "medium", "low"]


def risk_score(findings) -> int:
    """Weighted sum of finding severities."""
    return sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)


def overall_severity(findings) -> str:
    """Highest severity present in a finding list."""
    for level in SEVERITY_ORDER:
        if any(f.severity == level for f in findings):
            return level
    return "none"
