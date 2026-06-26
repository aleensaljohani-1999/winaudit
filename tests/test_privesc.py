import pytest
import platform
from unittest.mock import patch
from winaudit.core.privesc import PrivEscChecker
from winaudit.models import Severity


class TestPrivEscChecker:
    def _checker(self):
        return PrivEscChecker()

    @pytest.mark.skipif(platform.system() != "Windows", reason="Windows only")
    def test_always_install_elevated_detected(self):
        checker = self._checker()
        with (
            patch.object(checker, "_check_always_install_elevated", return_value=True),
            patch.object(checker, "_check_uac", return_value=(5, True)),
            patch.object(checker, "_check_auto_admin_logon", return_value=False),
        ):
            result = checker.check()

        assert result.always_install_elevated
        ids = [f.id for f in result.findings]
        assert "PRIVESC-001" in ids
        crit = next(f for f in result.findings if f.id == "PRIVESC-001")
        assert crit.severity == Severity.CRITICAL

    @pytest.mark.skipif(platform.system() != "Windows", reason="Windows only")
    def test_uac_disabled_finding(self):
        checker = self._checker()
        with (
            patch.object(checker, "_check_always_install_elevated", return_value=False),
            patch.object(checker, "_check_uac", return_value=(-1, False)),
            patch.object(checker, "_check_auto_admin_logon", return_value=False),
        ):
            result = checker.check()

        ids = [f.id for f in result.findings]
        assert "PRIVESC-002" in ids

    @pytest.mark.skipif(platform.system() != "Windows", reason="Windows only")
    def test_uac_never_notify_finding(self):
        checker = self._checker()
        with (
            patch.object(checker, "_check_always_install_elevated", return_value=False),
            patch.object(checker, "_check_uac", return_value=(0, True)),
            patch.object(checker, "_check_auto_admin_logon", return_value=False),
        ):
            result = checker.check()

        ids = [f.id for f in result.findings]
        assert "PRIVESC-003" in ids

    def test_non_windows_returns_empty(self):
        checker = self._checker()
        with patch("platform.system", return_value="Linux"):
            result = checker.check()
        assert len(result.findings) == 0
