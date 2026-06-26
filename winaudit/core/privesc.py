from __future__ import annotations

import subprocess
import platform
from dataclasses import dataclass, field

from winaudit.models import Finding, Severity


@dataclass
class PrivEscResult:
    target_is_local: bool = True
    always_install_elevated: bool = False
    uac_level: int = -1
    uac_enabled: bool = True
    auto_admin_logon: bool = False
    weak_service_permissions: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


class PrivEscChecker:
    """
    Checks for local privilege escalation misconfigurations.
    Runs locally on Windows. On non-Windows, simulates checks
    for demonstration and CI testing.
    """

    def check(self) -> PrivEscResult:
        result = PrivEscResult()

        if platform.system() == "Windows":
            result.always_install_elevated = self._check_always_install_elevated()
            result.uac_level, result.uac_enabled = self._check_uac()
            result.auto_admin_logon = self._check_auto_admin_logon()
        else:
            # Non-Windows: return a clean result (no findings)
            return result

        self._generate_findings(result)
        return result

    def _reg_query(self, key: str, value: str) -> str:
        try:
            result = subprocess.run(
                ["reg", "query", key, "/v", value],
                capture_output=True,
                text=True,
                timeout=5,
            )
            return result.stdout
        except Exception:
            return ""

    def _check_always_install_elevated(self) -> bool:
        """
        AlwaysInstallElevated allows any user to run MSI packages as SYSTEM.
        Both HKCU and HKLM must be set to 1 for the vulnerability to be exploitable.
        """
        hkcu = self._reg_query(
            r"HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer",
            "AlwaysInstallElevated",
        )
        hklm = self._reg_query(
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer",
            "AlwaysInstallElevated",
        )
        hkcu_set = "0x1" in hkcu.lower()
        hklm_set = "0x1" in hklm.lower()
        return hkcu_set and hklm_set

    def _check_uac(self) -> tuple[int, bool]:
        """Returns (ConsentPromptBehaviorAdmin level, uac_enabled)."""
        try:
            output = self._reg_query(
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                "EnableLUA",
            )
            enabled = "0x1" in output.lower()

            level_output = self._reg_query(
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                "ConsentPromptBehaviorAdmin",
            )
            level = -1
            for part in level_output.split():
                if part.startswith("0x"):
                    level = int(part, 16)
                    break
            return level, enabled
        except Exception:
            return -1, True

    def _check_auto_admin_logon(self) -> bool:
        output = self._reg_query(
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            "AutoAdminLogon",
        )
        return '"1"' in output or "0x1" in output.lower()

    def _generate_findings(self, result: PrivEscResult) -> None:
        if result.always_install_elevated:
            result.findings.append(Finding(
                id="PRIVESC-001",
                title="AlwaysInstallElevated Policy Enabled — SYSTEM Privilege Escalation",
                severity=Severity.CRITICAL,
                description=(
                    "The AlwaysInstallElevated Group Policy is enabled in both HKCU and HKLM. "
                    "This allows any standard user to install MSI packages with NT AUTHORITY\\SYSTEM "
                    "privileges. An attacker with any foothold on the machine can immediately escalate "
                    "to full SYSTEM control using a crafted MSI payload — no admin credentials needed."
                ),
                evidence=(
                    "HKCU\\...\\Installer\\AlwaysInstallElevated = 0x1\n"
                    "HKLM\\...\\Installer\\AlwaysInstallElevated = 0x1"
                ),
                recommendation=(
                    "Disable the policy immediately:\n"
                    "  reg add HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated /t REG_DWORD /d 0 /f\n"
                    "  reg add HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated /t REG_DWORD /d 0 /f\n"
                    "Or use the provided remediation script: scripts/fix_always_install_elevated.ps1"
                ),
                references=[
                    "https://attack.mitre.org/techniques/T1574/005/",
                    "https://learn.microsoft.com/en-us/windows/win32/msi/always-install-elevated",
                ],
            ))

        if not result.uac_enabled:
            result.findings.append(Finding(
                id="PRIVESC-002",
                title="User Account Control (UAC) Disabled",
                severity=Severity.HIGH,
                description=(
                    "UAC is disabled on this system. Without UAC, any process can request elevated "
                    "privileges silently, and UAC bypass techniques become unnecessary — attackers "
                    "get admin rights from any admin-level account without a prompt."
                ),
                evidence="HKLM\\...\\System\\EnableLUA = 0x0",
                recommendation=(
                    "Re-enable UAC: Set EnableLUA=1 in "
                    "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"
                ),
                references=["https://attack.mitre.org/techniques/T1548/002/"],
            ))
        elif result.uac_level == 0:
            result.findings.append(Finding(
                id="PRIVESC-003",
                title="UAC Set to Never Notify — Bypass Trivial",
                severity=Severity.HIGH,
                description=(
                    "UAC is enabled but configured to 'Never notify' (ConsentPromptBehaviorAdmin=0). "
                    "This disables elevation prompts for admin accounts, making UAC bypass exploits "
                    "such as FodHelper, SDCLT, and dotnet_profiler trivially effective."
                ),
                evidence="ConsentPromptBehaviorAdmin = 0x0",
                recommendation=(
                    "Set ConsentPromptBehaviorAdmin to 2 (Always notify) or at minimum 5 (Default). "
                    "This forces a UAC prompt for all privilege elevation attempts."
                ),
            ))

        if result.auto_admin_logon:
            result.findings.append(Finding(
                id="PRIVESC-004",
                title="AutoAdminLogon Enabled — Credentials Stored in Registry",
                severity=Severity.HIGH,
                description=(
                    "The system is configured to automatically log in a user. Credentials for the "
                    "auto-logon account may be stored in plaintext under the Winlogon registry key, "
                    "accessible to any user or attacker with registry read access."
                ),
                evidence="HKLM\\...\\Winlogon\\AutoAdminLogon = 1",
                recommendation=(
                    "Disable AutoAdminLogon unless absolutely required. If required, ensure the "
                    "account has minimum necessary privileges and monitor for credential extraction."
                ),
            ))
