# WinAudit

> Windows Security Assessment Toolkit — local privilege escalation checks, SMB vulnerability scanning, and hardening audits in Python

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://python.org)
[![CI](https://img.shields.io/github/actions/workflow/status/aleensaljohani-1999/winaudit/ci.yml?label=CI)](https://github.com/aleensaljohani-1999/winaudit/actions)

---

## Overview

WinAudit is a Python toolkit for assessing the security posture of Windows systems. It automates the detection of vulnerabilities that are commonly found during professional penetration testing engagements — and generates actionable reports with remediation scripts.

**Built from real-world findings:** The checks in this toolkit are derived from a structured security assessment on a Windows 10 target that demonstrated:

- SMB service enumeration leading to full user account disclosure
- Reverse TCP payload execution as a standard user
- Privilege escalation to `NT AUTHORITY\SYSTEM` via the `AlwaysInstallElevated` misconfiguration

---

## Features

- Network scanning wrapper (nmap) with high-risk service flagging
- SMB exposure and EternalBlue (MS17-010) detection
- Local privilege escalation checks:
  - AlwaysInstallElevated
  - UAC configuration level
  - AutoAdminLogon with credentials in registry
- System hardening checks:
  - Windows Defender / real-time protection status
  - Windows Firewall state
  - SMBv1 enabled/disabled
  - Anonymous SID enumeration restriction
- Reports in text, JSON, and HTML
- PowerShell remediation scripts for every finding
- Zero runtime dependencies for core checks

---

## Getting Started

### Prerequisites

- Python 3.10 or higher
- `nmap` (for network scanning only)

### Install

```bash
git clone https://github.com/aleensaljohani-1999/winaudit.git
cd winaudit
pip install -e .
```

For development:
```bash
pip install -e ".[dev]"
```

---

## Usage

### Remote scan (from Kali or any assessor machine)

```bash
winaudit scan 192.168.1.38
winaudit scan 192.168.1.38 --aggressive
winaudit scan 192.168.1.38 --format json --output report.json
winaudit scan 192.168.1.38 --format html --output report.html
```

### Local audit (run on the Windows machine being assessed)

```bash
winaudit local
winaudit local --format html --output audit_result.html
```

### As a Python library

```python
from winaudit.core.privesc import PrivEscChecker
from winaudit.core.smb import SMBChecker
from winaudit.models import AssessmentReport
from winaudit.report import ReportGenerator

# Check for privilege escalation on the local machine
priv = PrivEscChecker()
result = priv.check()
for finding in result.findings:
    print(f"[{finding.severity.value}] {finding.id}: {finding.title}")

# Check SMB exposure on a remote target
smb = SMBChecker()
smb_result = smb.check("192.168.1.38")
for finding in smb_result.findings:
    print(f"[{finding.severity.value}] {finding.id}: {finding.title}")

# Generate a report
report = AssessmentReport(target="192.168.1.38", assessor="security-team")
for f in smb_result.findings:
    report.add_finding(f)

gen = ReportGenerator()
print(gen.text(report))
```

---

## Output Example

```
======================================================================
  WINDOWS SECURITY ASSESSMENT REPORT
======================================================================
  Target   : 192.168.1.38
  Assessor : security-team
  Date     : 2026-05-27 08:15 UTC
  Findings : 4  |  Risk Score: 34
======================================================================

[CRITICAL]
----------------------------------------------------------------------
  ID          : PRIVESC-001
  Title       : AlwaysInstallElevated Policy Enabled — SYSTEM Privilege Escalation
  Description : The AlwaysInstallElevated Group Policy is enabled in both HKCU and
                HKLM. Any standard user can install MSI packages as NT AUTHORITY\SYSTEM.
  Evidence    : HKCU\...\AlwaysInstallElevated = 0x1 / HKLM\...\AlwaysInstallElevated = 0x1
  Fix         : Run scripts\fix_always_install_elevated.ps1

[HIGH]
----------------------------------------------------------------------
  ID          : SMB-001
  Title       : SMB Services Exposed on Network
  ...
```

---

## Architecture

```
winaudit/
├── winaudit/
│   ├── core/
│   │   ├── network.py      # Nmap wrapper, port + service detection
│   │   ├── smb.py          # SMB exposure, EternalBlue, anonymous access
│   │   ├── privesc.py      # AlwaysInstallElevated, UAC, AutoLogon
│   │   └── hardening.py    # Defender, Firewall, SMBv1, SID restriction
│   ├── models.py           # Finding, Severity, AssessmentReport
│   ├── report.py           # Text / JSON / HTML report generator
│   └── cli.py              # winaudit CLI entrypoint
├── scripts/
│   ├── fix_always_install_elevated.ps1
│   ├── disable_smb1.ps1
│   ├── restrict_smb_access.ps1
│   └── enable_defender.ps1
├── docs/
│   ├── Methodology.md
│   ├── ThreatModel.md
│   └── Findings.md
└── examples/
    ├── network_scan.py
    └── local_audit.py
```

---

## Remediation Scripts

| Script | Finding Addressed |
|--------|------------------|
| `fix_always_install_elevated.ps1` | CRITICAL: SYSTEM escalation via MSI |
| `disable_smb1.ps1` | HIGH: SMBv1 / EternalBlue exposure |
| `restrict_smb_access.ps1` | HIGH: SMB exposure + anonymous enum |
| `enable_defender.ps1` | HIGH: Disabled AV / real-time protection |

All scripts require Administrator privileges and support `-WhatIf` for dry-run preview:
```powershell
.\scripts\fix_always_install_elevated.ps1 -WhatIf
```

---

## Running Tests

```bash
pip install -e ".[dev]"
pytest tests/ -v --cov=winaudit --cov-report=term-missing
```

---

## Documentation

- [Assessment Methodology](docs/Methodology.md) — Phase-by-phase walkthrough
- [Findings Reference](docs/Findings.md) — Full vulnerability descriptions and evidence
- [Threat Model](docs/ThreatModel.md) — Attack chain, actor analysis, risk matrix

---

## Ethical Use

This toolkit is intended for:
- Authorized penetration testing engagements
- Internal security audits on systems you own or have explicit permission to test
- Security research and education

Do not use this toolkit against systems you do not have explicit written authorization to test.

---

## Contributing

Pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## License

MIT — see [LICENSE](LICENSE).
