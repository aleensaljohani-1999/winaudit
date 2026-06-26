# Security Assessment Findings

Assessment target: Windows 10 (MSI GL63 95DK, Intel Core i7, 32GB RAM)
Environment: Host-only VMware network — Kali Linux attacker vs Windows 10 target

---

## CRITICAL Findings

### PRIVESC-001 — AlwaysInstallElevated Policy Enabled

**Severity:** CRITICAL
**MITRE ATT&CK:** T1574.005 — Hijack Execution Flow: DLL Side-Loading via Installer

**Description:**
The `AlwaysInstallElevated` Group Policy was enabled in both HKCU and HKLM registry hives. This allows any Windows user — including a standard account — to install MSI packages with `NT AUTHORITY\SYSTEM` privileges.

**Evidence:**
```
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
AlwaysInstallElevated    REG_DWORD    0x1

reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
AlwaysInstallElevated    REG_DWORD    0x1
```

**Exploit:**
```
msf > use exploit/windows/local/always_install_elevated
msf > set SESSION 3
msf > run
[+] Meterpreter session 14 opened
meterpreter > whoami
nt authority\system
```

**Remediation:**
```powershell
# Immediate fix (run as admin):
.\scripts\fix_always_install_elevated.ps1

# Or manually:
reg add HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated /t REG_DWORD /d 0 /f
reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated /t REG_DWORD /d 0 /f
```

---

## HIGH Findings

### SMB-001 — SMB Services Exposed on Network

**Severity:** HIGH

**Ports detected:** 135/tcp (MSRPC), 139/tcp (NetBIOS-SSN), 445/tcp (Microsoft-DS/SMB)

**Impact:** Allowed enumeration of SMB version, user accounts (via SID lookup), and shared resources without authentication.

**Remediation:**
- Block ports 135, 139, 445 at the network perimeter
- Restrict to trusted internal hosts only
- Run: `.\scripts\restrict_smb_access.ps1`

---

### HARD-001 — Microsoft Defender Real-Time Protection Disabled

**Severity:** HIGH

**Evidence:** Payload `Group3.exe` (Meterpreter reverse TCP) was executed successfully after Defender was disabled or bypassed via Base64 encoding.

**Remediation:**
```powershell
.\scripts\enable_defender.ps1
```

---

## MEDIUM Findings

### SMB-003 — SMB Anonymous Enumeration Permitted

**Severity:** MEDIUM

**Evidence:**
```
msf > use auxiliary/scanner/smb/smb_lookupsid
→ Administrator (500), Guest (501), DefaultAccount (503), WDAGUtilityAccount (504), Group3 (1001)
```

**Remediation:**
```
reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RestrictAnonymousSAM /t REG_DWORD /d 1 /f
```

---

## Prioritized Remediation Plan

| Priority | Action | Script |
|----------|--------|--------|
| Critical | Disable AlwaysInstallElevated | `fix_always_install_elevated.ps1` |
| Critical | Review local administrator permissions | Manual |
| Critical | Apply missing Windows security updates | Windows Update |
| High | Restrict SMB access via firewall | `restrict_smb_access.ps1` |
| High | Enable Microsoft Defender real-time protection | `enable_defender.ps1` |
| High | Disable SMBv1 | `disable_smb1.ps1` |
| Medium | Restrict anonymous SID enumeration | `restrict_smb_access.ps1` |
| Medium | Monitor outbound network connections | SIEM/EDR |
| Low | Security awareness training | Organizational |
| Low | Schedule periodic vulnerability assessments | Recurring |
