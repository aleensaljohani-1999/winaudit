import pytest
from unittest.mock import patch, MagicMock
from winaudit.core.smb import SMBChecker, SMBCheckResult
from winaudit.models import Severity


class TestSMBChecker:
    def _checker(self):
        return SMBChecker(timeout=1.0)

    def test_no_smb_open_no_findings(self):
        checker = self._checker()
        with patch.object(checker, "_port_open", return_value=False):
            result = checker.check("192.168.1.100")
        assert not result.port_445_open
        assert not result.port_139_open
        assert len(result.findings) == 0

    def test_smb_exposure_generates_finding(self):
        checker = self._checker()
        with (
            patch.object(checker, "_port_open", side_effect=lambda h, p: p in (445, 139)),
            patch.object(checker, "_detect_smb_version", return_value="SMB 3.1.1"),
            patch.object(checker, "_check_ms17_010", return_value=False),
            patch.object(checker, "_check_anonymous", return_value=False),
        ):
            result = checker.check("192.168.1.38")

        assert result.port_445_open
        assert result.port_139_open
        assert any(f.id == "SMB-001" for f in result.findings)
        assert result.findings[0].severity == Severity.HIGH

    def test_ms17_010_critical_finding(self):
        checker = self._checker()
        with (
            patch.object(checker, "_port_open", return_value=True),
            patch.object(checker, "_detect_smb_version", return_value="SMB 1.x"),
            patch.object(checker, "_check_ms17_010", return_value=True),
            patch.object(checker, "_check_anonymous", return_value=False),
        ):
            result = checker.check("192.168.1.38")

        ids = [f.id for f in result.findings]
        assert "SMB-002" in ids
        ms17 = next(f for f in result.findings if f.id == "SMB-002")
        assert ms17.severity == Severity.CRITICAL
        assert ms17.cve == "CVE-2017-0144"

    def test_anonymous_access_finding(self):
        checker = self._checker()
        with (
            patch.object(checker, "_port_open", return_value=True),
            patch.object(checker, "_detect_smb_version", return_value="SMB 3.1.1"),
            patch.object(checker, "_check_ms17_010", return_value=False),
            patch.object(checker, "_check_anonymous", return_value=True),
        ):
            result = checker.check("192.168.1.38")

        ids = [f.id for f in result.findings]
        assert "SMB-003" in ids
