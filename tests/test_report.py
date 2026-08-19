import json

from auditor.auditor import audit_source
from auditor.report import render_json, render_markdown, write_report

REENTRANCY_SOURCE = """
pragma solidity ^0.7.6;

contract VulnerableBank {
    mapping(address => uint256) public balances;

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount);
        msg.sender.call{value: amount}("");
        balances[msg.sender] -= amount;
    }
}
"""


def audited():
    return audit_source(REENTRANCY_SOURCE)


def test_markdown_has_executive_summary():
    md = render_markdown(audited())
    for section in [
        "Smart Contract Security Audit",
        "Executive Summary",
        "Findings by severity",
        "Findings",
        "Remediation summary",
        "Limitations",
    ]:
        assert section in md


def test_markdown_lists_each_finding_with_remediation():
    audit = audited()
    md = render_markdown(audit)
    for finding in audit.findings:
        assert finding.id in md
        assert finding.title in md
        assert finding.recommendation in md


def test_markdown_reports_overall_severity():
    audit = audited()
    md = render_markdown(audit)
    assert audit.overall_severity.upper() in md
    assert f"Risk score: {audit.risk_score}" in md


def test_json_report_roundtrip():
    audit = audited()
    payload = json.loads(render_json(audit))
    assert payload["contracts"] == ["VulnerableBank"]
    assert payload["overall_severity"] == audit.overall_severity
    assert len(payload["findings"]) == len(audit.findings)
    first = payload["findings"][0]
    assert set(first) >= {
        "id",
        "title",
        "severity",
        "detector",
        "line",
        "snippet",
        "description",
        "recommendation",
    }


def test_json_findings_by_severity_counts():
    payload = json.loads(render_json(audited()))
    total = sum(payload["findings_by_severity"].values())
    assert total == len(payload["findings"])
    assert payload["findings_by_severity"]["critical"] >= 1


def test_write_report_creates_files(tmp_path):
    written = write_report(audited(), tmp_path)
    assert len(written) == 2
    assert all(path.exists() for path in written)
    md = (tmp_path / "audit_report.md").read_text(encoding="utf-8")
    data = json.loads(
        (tmp_path / "audit_report.json").read_text(encoding="utf-8")
    )
    assert "Executive Summary" in md
    assert data["contracts"] == ["VulnerableBank"]


def test_empty_audit_report():
    audit = audit_source(
        "pragma solidity ^0.8.17;\ncontract C { uint256 private x; }"
    )
    assert audit.findings == []
    md = render_markdown(audit)
    assert "No findings from static analysis" in md
    payload = json.loads(render_json(audit))
    assert payload["overall_severity"] == "none"
    assert payload["risk_score"] == 0
