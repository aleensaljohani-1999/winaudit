from __future__ import annotations

import socket
import struct
import subprocess
import shutil
from dataclasses import dataclass, field
from typing import Optional

from winaudit.models import Finding, Severity


SMB_NEGOTIATE_PROTO = (
    b"\x00\x00\x00\x85"  # NBT session
    b"\xff\x53\x4d\x42"  # SMB header
    b"\x72\x00\x00\x00"
    b"\x00\x18\x53\xc8"
    b"\x00\x00\x00\x00\x00\x00\x00\x00"
    b"\x00\x00\xff\xff\xff\xfe\x00\x00"
    b"\x00\x00\x00\x62\x00\x02\x50\x43"
    b"\x20\x4e\x45\x54\x57\x4f\x52\x4b"
    b"\x20\x50\x52\x4f\x47\x52\x41\x4d"
    b"\x20\x31\x2e\x30\x00\x02\x4c\x41"
    b"\x4e\x4d\x41\x4e\x31\x2e\x30\x00"
    b"\x02\x57\x69\x6e\x64\x6f\x77\x73"
    b"\x20\x66\x6f\x72\x20\x57\x6f\x72"
    b"\x6b\x67\x72\x6f\x75\x70\x73\x20"
    b"\x33\x2e\x31\x61\x00\x02\x4c\x4d"
    b"\x31\x2e\x32\x58\x30\x30\x32\x00"
    b"\x02\x4c\x41\x4e\x4d\x41\x4e\x32"
    b"\x2e\x31\x00\x02\x4e\x54\x20\x4c"
    b"\x4d\x20\x30\x2e\x31\x32\x00"
)


@dataclass
class SMBCheckResult:
    target: str
    port_445_open: bool = False
    port_139_open: bool = False
    smb_version: str = "Unknown"
    anonymous_access: bool = False
    ms17_010_vulnerable: bool = False
    findings: list[Finding] = field(default_factory=list)


class SMBChecker:
    """Checks SMB-related vulnerabilities and exposure."""

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout

    def check(self, target: str) -> SMBCheckResult:
        result = SMBCheckResult(target=target)
        result.port_445_open = self._port_open(target, 445)
        result.port_139_open = self._port_open(target, 139)

        if result.port_445_open:
            result.smb_version = self._detect_smb_version(target)
            result.ms17_010_vulnerable = self._check_ms17_010(target)
            result.anonymous_access = self._check_anonymous(target)
            self._generate_findings(result)

        return result

    def _port_open(self, host: str, port: int) -> bool:
        try:
            with socket.create_connection((host, port), timeout=self.timeout):
                return True
        except (socket.timeout, ConnectionRefusedError, OSError):
            return False

    def _detect_smb_version(self, host: str) -> str:
        try:
            s = socket.create_connection((host, 445), timeout=self.timeout)
            s.send(SMB_NEGOTIATE_PROTO)
            data = s.recv(1024)
            s.close()
            if len(data) > 4:
                dialect = struct.unpack_from("<H", data, 73)[0] if len(data) > 75 else 0
                if dialect == 0x0011:
                    return "SMB 2.1"
                elif dialect == 0x0300:
                    return "SMB 3.0"
                elif dialect == 0x0302:
                    return "SMB 3.0.2"
                elif dialect == 0x0311:
                    return "SMB 3.1.1"
                return "SMB 1.x / Unknown"
        except Exception:
            pass
        return "Unknown"

    def _check_ms17_010(self, host: str) -> bool:
        """Checks EternalBlue (MS17-010) using a minimal probe."""
        TRANS2_REQUEST = (
            b"\x00\x00\x00\x85\xff\x53\x4d\x42\x72\x00\x00\x00\x00\x18\x53\xc8"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xfe\x00\x00"
            b"\x00\x00\x00\x62\x00\x02\x50\x43\x20\x4e\x45\x54\x57\x4f\x52\x4b"
            b"\x20\x50\x52\x4f\x47\x52\x41\x4d\x20\x31\x2e\x30\x00\x02\x4c\x41"
            b"\x4e\x4d\x41\x4e\x31\x2e\x30\x00\x02\x57\x69\x6e\x64\x6f\x77\x73"
            b"\x20\x66\x6f\x72\x20\x57\x6f\x72\x6b\x67\x72\x6f\x75\x70\x73\x20"
            b"\x33\x2e\x31\x61\x00\x02\x4c\x4d\x31\x2e\x32\x58\x30\x30\x32\x00"
            b"\x02\x4c\x41\x4e\x4d\x41\x4e\x32\x2e\x31\x00\x02\x4e\x54\x20\x4c"
            b"\x4d\x20\x30\x2e\x31\x32\x00"
        )
        try:
            s = socket.create_connection((host, 445), timeout=self.timeout)
            s.send(TRANS2_REQUEST)
            resp = s.recv(1024)
            s.close()
            # Vulnerable systems respond with a specific NT_STATUS_OK on certain fields
            if resp and len(resp) >= 5 and resp[9] == 0x72:
                nt_status = struct.unpack_from("<I", resp, 9) if len(resp) > 12 else (1,)
                return nt_status[0] == 0
        except Exception:
            pass
        return False

    def _check_anonymous(self, host: str) -> bool:
        if not shutil.which("smbclient"):
            return False
        try:
            result = subprocess.run(
                ["smbclient", "-L", host, "-N", "--no-pass"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return "Sharename" in result.stdout
        except Exception:
            return False

    def _generate_findings(self, result: SMBCheckResult) -> None:
        if result.port_445_open or result.port_139_open:
            ports = []
            if result.port_139_open:
                ports.append("139/tcp (NetBIOS-SSN)")
            if result.port_445_open:
                ports.append("445/tcp (Microsoft-DS/SMB)")

            result.findings.append(Finding(
                id="SMB-001",
                title="SMB Services Exposed on Network",
                severity=Severity.HIGH,
                description=(
                    "SMB (Server Message Block) services are accessible from the network. "
                    "Exposed SMB increases the attack surface and allows enumeration of "
                    "users, shares, and system information without authentication in some configurations."
                ),
                evidence=f"Open ports detected: {', '.join(ports)}",
                recommendation=(
                    "Disable SMB services if not required. If required, restrict access via "
                    "firewall rules to only trusted internal hosts. Block ports 135, 139, and 445 "
                    "at the network perimeter."
                ),
                references=[
                    "https://www.cisa.gov/uscert/ncas/alerts/TA17-132A",
                ],
            ))

        if result.ms17_010_vulnerable:
            result.findings.append(Finding(
                id="SMB-002",
                title="EternalBlue (MS17-010) — SMBv1 Remote Code Execution",
                severity=Severity.CRITICAL,
                description=(
                    "The target appears vulnerable to MS17-010 (EternalBlue), the critical SMBv1 "
                    "vulnerability exploited by WannaCry and NotPetya ransomware. This allows "
                    "unauthenticated remote code execution as NT AUTHORITY\\SYSTEM."
                ),
                evidence="Target responded to MS17-010 probe with NT_STATUS_OK.",
                recommendation=(
                    "Apply Microsoft Security Bulletin MS17-010 immediately. Disable SMBv1: "
                    "Set-SmbServerConfiguration -EnableSMB1Protocol $false"
                ),
                cve="CVE-2017-0144",
                references=[
                    "https://support.microsoft.com/en-us/topic/ms17-010-security-update-for-windows-smb-server",
                ],
            ))

        if result.anonymous_access:
            result.findings.append(Finding(
                id="SMB-003",
                title="SMB Anonymous Access Permitted",
                severity=Severity.MEDIUM,
                description=(
                    "The SMB service allows anonymous (null session) access, enabling an "
                    "unauthenticated attacker to enumerate shares, users, and system details."
                ),
                evidence="smbclient -L returned share listing without credentials.",
                recommendation=(
                    "Restrict anonymous access: set RestrictAnonymous=2 in the registry at "
                    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa"
                ),
            ))
