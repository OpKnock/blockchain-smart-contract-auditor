"""Auditor orchestration: parse, detect, score."""

from __future__ import annotations

from dataclasses import dataclass, field

from .detectors import ALL_DETECTORS, Finding
from .parser import parse_source
from .severity import overall_severity, risk_score


@dataclass
class Audit:
    """The result of auditing a source text."""

    source: str
    contracts: list
    findings: list[Finding] = field(default_factory=list)
    risk_score: int = 0
    overall_severity: str = "none"

    def findings_by_severity(self) -> dict[str, int]:
        counts = {level: 0 for level in ("critical", "high", "medium", "low")}
        for finding in self.findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        return counts


def audit_source(source: str, detectors=None) -> Audit:
    """Parse source and run every enabled detector against it."""
    unit = parse_source(source)
    findings: list[Finding] = []
    for detector_cls in detectors or ALL_DETECTORS:
        detector = detector_cls(source)
        findings.extend(detector.detect(unit))
    findings.sort(key=lambda f: (-_severity_rank(f.severity), f.line))
    for index, finding in enumerate(findings, start=1):
        finding.id = f"F-{index}"
    return Audit(
        source=source,
        contracts=unit.contracts,
        findings=findings,
        risk_score=risk_score(findings),
        overall_severity=overall_severity(findings),
    )


def _severity_rank(severity: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(severity, 0)
