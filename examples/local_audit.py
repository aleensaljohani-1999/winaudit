"""
Local privilege escalation and hardening checks.
Run directly on the Windows machine being assessed (requires Python on target).

Usage (on Windows):
    python3 examples\local_audit.py
    python3 examples\local_audit.py --format json --output report.json
    python3 examples\local_audit.py --format html --output report.html
"""

import argparse
import sys
import platform
from winaudit.core.privesc import PrivEscChecker
from winaudit.core.hardening import HardeningChecker
from winaudit.models import AssessmentReport
from winaudit.report import ReportGenerator


def main() -> int:
    parser = argparse.ArgumentParser(description="Local Windows security audit")
    parser.add_argument("--format", choices=["text", "json", "html"], default="text")
    parser.add_argument("--output", "-o", help="Write report to file")
    args = parser.parse_args()

    target = platform.node()
    report = AssessmentReport(target=target, assessor="winaudit-local")
    gen = ReportGenerator()

    print(f"[*] Local audit on {target} ({platform.system()} {platform.release()})\n")

    print("[1/2] Checking privilege escalation vectors ...")
    priv = PrivEscChecker()
    priv_result = priv.check()
    for f in priv_result.findings:
        report.add_finding(f)
        print(f"  [{f.severity.value}] {f.id}: {f.title}")
    if not priv_result.findings:
        print("  [OK] No privilege escalation misconfigurations found.")

    print()

    print("[2/2] Checking hardening configuration ...")
    hard = HardeningChecker()
    hard_result = hard.check()
    for f in hard_result.findings:
        report.add_finding(f)
        print(f"  [{f.severity.value}] {f.id}: {f.title}")
    if not hard_result.findings:
        print("  [OK] System hardening checks passed.")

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

    return 2 if report.critical_count > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
