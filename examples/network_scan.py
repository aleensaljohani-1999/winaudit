"""
Network scan + SMB assessment against a remote Windows target.
Run from Kali Linux or any host with nmap installed.

Usage:
    python3 examples/network_scan.py 192.168.1.38
"""

import sys
from winaudit.core.network import NetworkScanner
from winaudit.core.smb import SMBChecker
from winaudit.models import AssessmentReport
from winaudit.report import ReportGenerator


def main(target: str) -> None:
    print(f"[*] Starting assessment on {target}\n")
    report = AssessmentReport(target=target, assessor="winaudit-example")
    gen = ReportGenerator()

    # Phase 1: Network scanning
    print("[1/2] Network scan ...")
    try:
        scanner = NetworkScanner()
        scan = scanner.scan(target, aggressive=False)
        print(scanner.summarize(scan))
    except RuntimeError as e:
        print(f"  [!] {e}")

    print()

    # Phase 2: SMB checks
    print("[2/2] SMB assessment ...")
    checker = SMBChecker()
    result = checker.check(target)

    if not result.port_445_open and not result.port_139_open:
        print("  [OK] No SMB services detected.")
    else:
        print(f"  SMB version  : {result.smb_version}")
        print(f"  MS17-010     : {'VULNERABLE' if result.ms17_010_vulnerable else 'Not vulnerable'}")
        print(f"  Anonymous    : {'YES' if result.anonymous_access else 'No'}")
        for f in result.findings:
            print(f"  [{f.severity.value}] {f.id}: {f.title}")
            report.add_finding(f)

    print()
    print(gen.text(report))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: python3 {sys.argv[0]} <target>")
        sys.exit(1)
    main(sys.argv[1])
