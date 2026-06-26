import pytest
from winaudit.models import Finding, Severity, AssessmentReport


def make_finding(sev: Severity, fid: str = "TEST-001") -> Finding:
    return Finding(
        id=fid,
        title="Test Finding",
        severity=sev,
        description="desc",
        evidence="evidence",
        recommendation="fix it",
    )


class TestSeverityOrdering:
    def test_critical_gt_high(self):
        assert not (Severity.CRITICAL < Severity.HIGH)

    def test_info_lt_low(self):
        assert Severity.INFO < Severity.LOW

    def test_medium_lt_high(self):
        assert Severity.MEDIUM < Severity.HIGH


class TestAssessmentReport:
    def test_add_finding(self):
        r = AssessmentReport(target="192.168.1.1", assessor="tester")
        r.add_finding(make_finding(Severity.CRITICAL))
        assert len(r.findings) == 1

    def test_critical_count(self):
        r = AssessmentReport(target="host", assessor="tester")
        r.add_finding(make_finding(Severity.CRITICAL, "C-001"))
        r.add_finding(make_finding(Severity.CRITICAL, "C-002"))
        r.add_finding(make_finding(Severity.HIGH, "H-001"))
        assert r.critical_count == 2
        assert r.high_count == 1

    def test_risk_score(self):
        r = AssessmentReport(target="host", assessor="tester")
        r.add_finding(make_finding(Severity.CRITICAL))  # weight 10
        r.add_finding(make_finding(Severity.HIGH, "H-001"))     # weight 7
        assert r.risk_score == 17

    def test_findings_by_severity(self):
        r = AssessmentReport(target="host", assessor="tester")
        r.add_finding(make_finding(Severity.MEDIUM, "M-001"))
        r.add_finding(make_finding(Severity.CRITICAL, "C-001"))
        mediums = r.findings_by_severity(Severity.MEDIUM)
        assert len(mediums) == 1
        assert mediums[0].id == "M-001"

    def test_finding_to_dict(self):
        f = make_finding(Severity.HIGH, "H-001")
        d = f.to_dict()
        assert d["severity"] == "HIGH"
        assert d["id"] == "H-001"
        assert d["cve"] is None
