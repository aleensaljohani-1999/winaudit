from __future__ import annotations

import platform
import subprocess
import shutil
from dataclasses import dataclass, field

from winaudit.models import Finding, Severity


@dataclass
class HardeningResult:
    defender_enabled: bool = False
    real_time_protection: bool = False
    firewall_enabled: bool = False
    smb1_enabled: bool = False
    anonymous_sid_enum_restricted: bool = False
    findings: list[Finding] = field(default_factory=list)


class HardeningChecker:
    """Checks Windows system hardening configuration."""

    def check(self) -> HardeningResult:
        result = HardeningResult()

        if platform.system() != "Windows":
            return result

        result.defender_enabled, result.real_time_protection = self._check_defender()
        result.firewall_enabled = self._check_firewall()
        result.smb1_enabled = self._check_smb1()
        result.anonymous_sid_enum_restricted = self._check_anonymous_sid()

        self._generate_findings(result)
        return result

    def _powershell(self, cmd: str) -> str:
        if not shutil.which("powershell.exe") and not shutil.which("pwsh"):
            return ""
        ps = shutil.which("powershell.exe") or "pwsh"
        try:
            r = subprocess.run(
                [ps, "-NoProfile", "-Command", cmd],
                capture_output=True, text=True, timeout=15,
            )
            return r.stdout.strip()
        except Exception:
            return ""

    def _reg_query(self, key: str, value: str) -> str:
        try:
            r = subprocess.run(
                ["reg", "query", key, "/v", value],
                capture_output=True, text=True, timeout=5,
            )
            return r.stdout
        except Exception:
            return ""

    def _check_defender(self) -> tuple[bool, bool]:
        output = self._powershell("Get-MpComputerStatus | Select-Object AMRunningMode,RealTimeProtectionEnabled | ConvertTo-Json")
        if not output:
            return False, False
        enabled = '"AMRunningMode"' in output and "Not Running" not in output
        rtp = '"RealTimeProtectionEnabled":  true' in output.lower() or '"RealTimeProtectionEnabled": true' in output.lower()
        return enabled, rtp

    def _check_firewall(self) -> bool:
        output = self._powershell(
            "Get-NetFirewallProfile | Select-Object -ExpandProperty Enabled"
        )
        return "True" in output

    def _check_smb1(self) -> bool:
        output = self._powershell(
            "Get-SmbServerConfiguration | Select-Object -ExpandProperty EnableSMB1Protocol"
        )
        return "True" in output

    def _check_anonymous_sid(self) -> bool:
        output = self._reg_query(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
            "RestrictAnonymousSAM",
        )
        return "0x1" in output.lower()

    def _generate_findings(self, result: HardeningResult) -> None:
        if not result.defender_enabled or not result.real_time_protection:
            result.findings.append(Finding(
                id="HARD-001",
                title="Microsoft Defender Real-Time Protection Disabled",
                severity=Severity.CRITICAL,
                description=(
                    "Windows Defender is not running or real-time protection is disabled. "
                    "Without AV protection, malicious payloads (including Meterpreter reverse shells) "
                    "can execute without being detected or blocked."
                ),
                evidence="Defender AMRunningMode not active or RealTimeProtectionEnabled=False",
                recommendation=(
                    "Enable real-time protection: Set-MpPreference -DisableRealtimeMonitoring $false\n"
                    "Or enable via Windows Security Center."
                ),
            ))

        if not result.firewall_enabled:
            result.findings.append(Finding(
                id="HARD-002",
                title="Windows Firewall Disabled",
                severity=Severity.HIGH,
                description=(
                    "The Windows Firewall is not enabled on one or more profiles. "
                    "This allows unrestricted inbound and outbound connections, including "
                    "reverse TCP shells to attacker-controlled machines."
                ),
                evidence="Get-NetFirewallProfile returned Enabled=False",
                recommendation=(
                    "Enable all firewall profiles:\n"
                    "  Set-NetFirewallProfile -All -Enabled True\n"
                    "Block outbound connections by default for high-security systems."
                ),
            ))

        if result.smb1_enabled:
            result.findings.append(Finding(
                id="HARD-003",
                title="SMBv1 Protocol Enabled",
                severity=Severity.HIGH,
                description=(
                    "SMBv1 is enabled on this system. SMBv1 is an obsolete protocol with "
                    "well-known vulnerabilities including EternalBlue (MS17-010). "
                    "Modern Windows systems do not need SMBv1."
                ),
                evidence="Get-SmbServerConfiguration returned EnableSMB1Protocol=True",
                recommendation=(
                    "Disable SMBv1 immediately:\n"
                    "  Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"
                ),
                references=[
                    "https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3",
                ],
            ))

        if not result.anonymous_sid_enum_restricted:
            result.findings.append(Finding(
                id="HARD-004",
                title="Anonymous SID/Name Translation Not Restricted",
                severity=Severity.MEDIUM,
                description=(
                    "The system allows anonymous users to enumerate user accounts via SID lookup. "
                    "This was exploited in the assessment using Metasploit smb_lookupsid to list "
                    "Administrator, Guest, DefaultAccount, WDAGUtilityAccount, and other accounts."
                ),
                evidence="HKLM\\...\\Lsa\\RestrictAnonymousSAM not set to 1",
                recommendation=(
                    "Restrict anonymous SAM enumeration:\n"
                    "  reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v RestrictAnonymousSAM /t REG_DWORD /d 1 /f\n"
                    "  reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v RestrictAnonymous /t REG_DWORD /d 1 /f"
                ),
            ))
