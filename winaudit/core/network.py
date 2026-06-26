from __future__ import annotations

import subprocess
import shutil
import re
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class OpenPort:
    port: int
    protocol: str
    service: str
    version: str = ""
    state: str = "open"


@dataclass
class ScanResult:
    target: str
    os_guess: str = "Unknown"
    hostname: str = ""
    open_ports: list[OpenPort] = field(default_factory=list)
    raw_output: str = ""

    @property
    def smb_ports(self) -> list[OpenPort]:
        smb_ports = {135, 139, 445}
        return [p for p in self.open_ports if p.port in smb_ports]

    @property
    def has_smb_exposure(self) -> bool:
        return len(self.smb_ports) > 0


class NetworkScanner:
    """Nmap-based network scanner for target enumeration."""

    HIGH_RISK_SERVICES = {
        135: "MSRPC",
        139: "NetBIOS-SSN",
        445: "Microsoft-DS/SMB",
        23: "Telnet",
        21: "FTP",
        3389: "RDP",
    }

    def __init__(self, timeout: int = 120):
        self.timeout = timeout
        self._check_nmap()

    def _check_nmap(self) -> None:
        if not shutil.which("nmap"):
            raise RuntimeError(
                "nmap is not installed. Install it with: apt install nmap (Linux) "
                "or brew install nmap (macOS)"
            )

    def scan(self, target: str, aggressive: bool = False) -> ScanResult:
        """Run nmap scan against target. Use aggressive=True for OS detection + scripts."""
        flags = ["-sV", "--open"]
        if aggressive:
            flags = ["-sC", "-A", "--open"]

        cmd = ["nmap"] + flags + [target]
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
            return self._parse(target, result.stdout)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"Scan timed out after {self.timeout}s")

    def _parse(self, target: str, output: str) -> ScanResult:
        scan = ScanResult(target=target, raw_output=output)

        for line in output.splitlines():
            line = line.strip()
            # Open port lines: "135/tcp  open  msrpc  Microsoft Windows RPC"
            port_match = re.match(
                r"^(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)", line
            )
            if port_match:
                scan.open_ports.append(
                    OpenPort(
                        port=int(port_match.group(1)),
                        protocol=port_match.group(2),
                        service=port_match.group(3),
                        version=port_match.group(4).strip(),
                    )
                )
            if line.startswith("OS details:") or line.startswith("Running:"):
                scan.os_guess = line.split(":", 1)[1].strip()
            if "Nmap scan report for" in line:
                parts = line.split()
                scan.hostname = parts[-1].strip("()")

        return scan

    def summarize(self, result: ScanResult) -> str:
        lines = [
            f"Target      : {result.target}",
            f"Hostname    : {result.hostname or 'N/A'}",
            f"OS          : {result.os_guess}",
            f"Open ports  : {len(result.open_ports)}",
        ]
        for p in result.open_ports:
            risk = " [HIGH RISK]" if p.port in self.HIGH_RISK_SERVICES else ""
            lines.append(f"  {p.port}/{p.protocol}  {p.service}  {p.version}{risk}")
        return "\n".join(lines)
