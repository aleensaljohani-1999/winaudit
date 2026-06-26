import json
import pytest
from winaudit.models import AssessmentReport, Finding, Severity
from winaudit.report import ReportGenerator


def sample_report() -> AssessmentReport:
    r = AssessmentReport(target="192.168.1.38", assessor="tester")
    r.add_finding(Finding(
        id="PRIVESC-001",
        title="AlwaysInstallElevated Enabled",
        severity=Severity.CRITICAL,
        description="desc",
        evidence="reg key = 0x1",
        recommendation="disable it",
    ))
    r.add_finding(Finding(
        id="SMB-001",
        title="SMB Exposed",
        severity=Severity.HIGH,
        description="desc",
        evidence="port 445 open",
        recommendation="restrict access",
    ))
    return r


class TestReportGenerator:
    def test_text_contains_target(self):
        gen = ReportGenerator()
        text = gen.text(sample_report())
        assert "192.168.1.38" in text

    def test_text_contains_critical(self):
        gen = ReportGenerator()
        text = gen.text(sample_report())
        assert "CRITICAL" in text
        assert "PRIVESC-001" in text

    def test_json_valid(self):
        gen = ReportGenerator()
        output = gen.json(sample_report())
        data = json.loads(output)
        assert data["target"] == "192.168.1.38"
        assert data["summary"]["critical"] == 1
        assert data["summary"]["high"] == 1
        assert len(data["findings"]) == 2

    def test_json_risk_score(self):
        gen = ReportGenerator()
        data = json.loads(gen.json(sample_report()))
        assert data["risk_score"] == 17  # CRITICAL=10 + HIGH=7

    def test_html_contains_table(self):
        gen = ReportGenerator()
        html = gen.html(sample_report())
        assert "<table>" in html
        assert "PRIVESC-001" in html
        assert "AlwaysInstallElevated" in html
