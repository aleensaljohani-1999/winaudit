# Threat Model

## Attack Chain Demonstrated

The assessment demonstrated a complete attack chain from initial access to SYSTEM privilege escalation:

```
[Attacker — Kali Linux 192.168.1.4]
        |
        | 1. Nmap scan → discovered SMB ports open (135, 139, 445)
        |
        | 2. Metasploit SMB enumeration:
        |     - smb_version: SMB 3.1.1 detected
        |     - smb_lookupsid: Administrator, Guest, Group3 accounts exposed
        |     - smb_ms17_010: NOT vulnerable (patched)
        |
        | 3. SET payload: Meterpreter/reverse_tcp → Group3.exe
        |     - Encoded as Base64 to evade static AV detection
        |     - Hosted on Python HTTP server
        |
        | 4. Delivery: victim downloads and executes Group3.exe
        |     - Windows Defender blocked hex-encoded payload
        |     - Base64 variant survived transfer; Defender caught it post-decode
        |     - (In lab: Defender was disabled to proceed)
        |
        | 5. Remote access established:
        |     - Meterpreter session: DESKTOP-O5HB50Q\Group3 (standard user)
        |     - Exfiltrated: access.txt, mydata.txt, secrets.txt
        |     - Captured keystrokes: credit card data
        |     - Took screenshot of live desktop
        |
        | 6. Privilege escalation via AlwaysInstallElevated:
        |     - exploit/windows/local/always_install_elevated
        |     - Result: NT AUTHORITY\SYSTEM
        |
[Target — Windows 10 192.168.1.38]
```

## Threat Actors

| Actor | Likelihood | Impact | Notes |
|-------|-----------|--------|-------|
| Internal malicious user | HIGH | CRITICAL | Standard user → SYSTEM via misconfiguration |
| Remote attacker (SMB exposed) | MEDIUM | HIGH | SMB on network enables enumeration |
| Phishing / social engineering | HIGH | CRITICAL | Payload delivery demonstrated in lab |
| Ransomware group | MEDIUM | CRITICAL | AlwaysInstallElevated + unpatched = full compromise |

## Risk Matrix

```
Impact
  ^
  |  [HIGH]  SMB exposure         [CRITICAL] AlwaysInstallElevated
  |  [MED]   Anonymous enum       [HIGH]     Disabled Defender
  |  [LOW]   Info disclosure
  +-------------------------------------------> Likelihood
              Low      Medium      High
```

## Assumptions

- Network-layer access was assumed (host-only VMware environment)
- No domain credentials were available to the attacker
- The payload required user execution (social engineering vector)
- Windows Defender was disabled during the access phase (bypassing it is harder in production)
