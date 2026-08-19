"""Audit report generation (Markdown and JSON)."""

from __future__ import annotations

import json
from pathlib import Path

from .auditor import Audit

REMEDIATION_TIPS = {
    "reentrancy": "checks-effects-interactions; reentrancy guards",
    "arithmetic": "Solidity >= 0.8 checked arithmetic or SafeMath",
    "unchecked-send": "check send() results; use transfer()/call with care",
    "tx-origin": "authenticate with msg.sender only",
    "visibility": "explicit visibility and access control (onlyOwner)",
    "hardcoded-credentials": "store secrets off-chain; rotate material",
}


def render_json(audit: Audit) -> str:
    """Serialize the audit as JSON."""
    payload = {
        "contracts": [contract.name for contract in audit.contracts],
        "risk_score": audit.risk_score,
        "overall_severity": audit.overall_severity,
        "findings_by_severity": audit.findings_by_severity(),
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "detector": f.detector,
                "line": f.line,
                "snippet": f.snippet,
                "description": f.description,
                "recommendation": f.recommendation,
            }
            for f in audit.findings
        ],
    }
    return json.dumps(payload, indent=2)


def render_markdown(audit: Audit) -> str:
    """Render a human-readable audit report in Markdown."""
    lines: list[str] = []
    lines.append("# Smart Contract Security Audit")
    lines.append("")
    lines.append("## Executive Summary")
    lines.append("")
    contract_names = ", ".join(c.name for c in audit.contracts) or "n/a"
    lines.append(f"- Contracts audited: {contract_names}")
    lines.append(f"- Findings: {len(audit.findings)}")
    lines.append(f"- Risk score: {audit.risk_score}")
    lines.append(f"- Overall severity: **{audit.overall_severity.upper()}**")
    lines.append("")
    lines.append("### Findings by severity")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for level in ("critical", "high", "medium", "low"):
        lines.append(f"| {level} | {audit.findings_by_severity()[level]} |")
    lines.append("")
    if not audit.findings:
        lines.append("No findings from static analysis. A clean static pass "
                     "does not guarantee security: complex logic flaws "
                     "require manual review.")
        lines.append("")
        return "\n".join(lines)
    lines.append("## Findings")
    lines.append("")
    lines.append("| ID | Severity | Line | Detector | Title |")
    lines.append("|----|----------|------|----------|-------|")
    for finding in audit.findings:
        lines.append(
            f"| {finding.id} | {finding.severity} | {finding.line} | "
            f"{finding.detector} | {finding.title} |"
        )
    lines.append("")
    for finding in audit.findings:
        lines.append(f"### {finding.id}: {finding.title}")
        lines.append("")
        lines.append(f"- **Severity:** {finding.severity}")
        lines.append(f"- **Detector:** {finding.detector}")
        lines.append(f"- **Location:** line {finding.line}")
        if finding.snippet:
            lines.append("")
            lines.append("```solidity")
            lines.append(finding.snippet)
            lines.append("```")
        lines.append("")
        lines.append(f"**Description:** {finding.description}")
        lines.append("")
        lines.append(f"**Recommendation:** {finding.recommendation}")
        lines.append("")
    lines.append("## Remediation summary")
    lines.append("")
    lines.append("| Detector | Guidance |")
    lines.append("|----------|----------|")
    for detector in sorted(REMEDIATION_TIPS):
        lines.append(f"| {detector} | {REMEDIATION_TIPS[detector]} |")
    lines.append("")
    lines.append("## Limitations")
    lines.append("")
    lines.append(
        "This report was produced by static analysis of a Solidity subset. "
        "It may produce false positives and negatives; findings must be "
        "validated manually, and high-value contracts should also be "
        "reviewed by professional auditors with dynamic and formal tooling."
    )
    return "\n".join(lines)


def write_report(audit: Audit, out_dir: str | Path) -> list[Path]:
    """Write the Markdown and JSON reports to ``out_dir``."""
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    md_path = directory / "audit_report.md"
    json_path = directory / "audit_report.json"
    md_path.write_text(render_markdown(audit), encoding="utf-8")
    json_path.write_text(render_json(audit), encoding="utf-8")
    return [md_path, json_path]
