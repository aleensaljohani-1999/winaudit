#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Disables the AlwaysInstallElevated policy that allows standard users to
    install MSI packages as NT AUTHORITY\SYSTEM.

.DESCRIPTION
    This misconfiguration was identified as a CRITICAL finding during the
    security assessment. When both HKCU and HKLM registry keys are set to 1,
    any user on the machine can execute a crafted MSI and obtain SYSTEM-level
    access without any additional credentials.

    Exploit module: exploit/windows/local/always_install_elevated (Metasploit)

.EXAMPLE
    .\fix_always_install_elevated.ps1
#>

[CmdletBinding(SupportsShouldProcess)]
param()

$HKCU_KEY = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer"
$HKLM_KEY = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"
$VALUE_NAME = "AlwaysInstallElevated"

function Get-PolicyValue {
    param([string]$Path)
    try {
        $val = Get-ItemProperty -Path $Path -Name $VALUE_NAME -ErrorAction Stop
        return $val.$VALUE_NAME
    } catch {
        return $null
    }
}

Write-Host "Checking AlwaysInstallElevated policy..." -ForegroundColor Cyan

$hkcu_val = Get-PolicyValue -Path $HKCU_KEY
$hklm_val = Get-PolicyValue -Path $HKLM_KEY

if ($hkcu_val -eq 1 -and $hklm_val -eq 1) {
    Write-Host "[CRITICAL] AlwaysInstallElevated is ENABLED in both HKCU and HKLM." -ForegroundColor Red
    Write-Host "           This allows privilege escalation to SYSTEM via MSI packages." -ForegroundColor Red
} elseif ($hkcu_val -eq 1 -or $hklm_val -eq 1) {
    Write-Host "[WARNING]  AlwaysInstallElevated is partially set (not both keys = 1)." -ForegroundColor Yellow
} else {
    Write-Host "[OK]       AlwaysInstallElevated is not enabled." -ForegroundColor Green
    exit 0
}

if ($PSCmdlet.ShouldProcess("Registry", "Disable AlwaysInstallElevated")) {
    $keys = @($HKCU_KEY, $HKLM_KEY)
    foreach ($key in $keys) {
        if (-not (Test-Path $key)) {
            New-Item -Path $key -Force | Out-Null
        }
        Set-ItemProperty -Path $key -Name $VALUE_NAME -Value 0 -Type DWord -Force
        Write-Host "  Set $key\$VALUE_NAME = 0" -ForegroundColor Green
    }
    Write-Host "`n[+] AlwaysInstallElevated disabled successfully." -ForegroundColor Green
    Write-Host "    No reboot required — takes effect immediately." -ForegroundColor Green
}
