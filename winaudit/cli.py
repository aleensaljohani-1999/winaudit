from __future__ import annotations

import argparse
import sys
import platform

from winaudit.models import AssessmentReport, Severity
from winaudit.core.smb import SMBChecker
from winaudit.core.privesc import PrivEscChecker
from winaudit.core.hardening import HardeningChecker
from winaudit.core.network import NetworkScanner
from winaudit.report import ReportGenerator


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="winaudit",
        description="Windows Security Assessment Toolkit",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_p = subparsers.add_parser("scan", help="Network scan + SMB checks on a remote target")
    scan_p.add_argument("target", help="IP address or hostname to assess")
    scan_p.add_argument("--aggressive", action="store_true", help="Run nmap with OS detection and scripts")
    scan_p.add_argument("--format", choices=["text", "json", "html"], default="text")
    scan_p.add_argument("--output", "-o", help="Write report to file instead of stdout")
    scan_p.add_argument("--assessor", default="winaudit", help="Assessor name for the report")

    local_p = subparsers.add_parser("local", help="Local privilege escalation + hardening checks (Windows only)")
    local_p.add_argument("--format", choices=["text", "json", "html"], default="text")
    local_p.add_argument("--output", "-o", help="Write report to file")
    local_p.add_argument("--assessor", default="winaudit", help="Assessor name for the report")

    args = parser.parse_args()

    report = AssessmentReport(
        target=getattr(args, "target", platform.node()),
        assessor=args.assessor,
    )
    gen = ReportGenerator()

    if args.command == "scan":
        print(f"[*] Scanning {args.target} ...")

        try:
            scanner = NetworkScanner()
            scan = scanner.scan(args.target, aggressive=args.aggressive)
            print(scanner.summarize(scan))
            print()
        except RuntimeError as e:
            print(f"[!] Network scan failed: {e}", file=sys.stderr)
            scan = None

        print("[*] Checking SMB ...")
        smb = SMBChecker()
        smb_result = smb.check(args.target)
        for f in smb_result.findings:
            report.add_finding(f)
            print(f"  [{f.severity.value}] {f.id}: {f.title}")

    elif args.command == "local":
        if platform.system() != "Windows":
            print("[!] Local checks require Windows. Showing demo findings.", file=sys.stderr)

        print("[*] Checking privilege escalation misconfigurations ...")
        priv = PrivEscChecker()
        priv_result = priv.check()
        for f in priv_result.findings:
            report.add_finding(f)
            print(f"  [{f.severity.value}] {f.id}: {f.title}")

        print("[*] Checking system hardening ...")
        hard = HardeningChecker()
        hard_result = hard.check()
        for f in hard_result.findings:
            report.add_finding(f)
            print(f"  [{f.severity.value}] {f.id}: {f.title}")

    print()
    if args.format == "text":
        output = gen.text(report)
    elif args.format == "json":
        output = gen.json(report)
    else:
        output = gen.html(report)

    if args.output:
        with open(args.output, "w") as fh:
            fh.write(output)
        print(f"[+] Report saved to {args.output}")
    else:
        print(output)

    critical = report.critical_count
    if critical > 0:
        print(f"\n[!] {critical} CRITICAL finding(s) require immediate remediation.")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
