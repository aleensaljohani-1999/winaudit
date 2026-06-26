#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Disables SMBv1 protocol to prevent EternalBlue (MS17-010) and related attacks.

.DESCRIPTION
    SMBv1 is an obsolete protocol exploited by WannaCry, NotPetya, and other
    ransomware families. Modern Windows systems have no legitimate need for SMBv1.
    This script disables it on both the server and client sides.
#>

[CmdletBinding(SupportsShouldProcess)]
param()

Write-Host "Checking SMBv1 status..." -ForegroundColor Cyan

$server_config = Get-SmbServerConfiguration | Select-Object -ExpandProperty EnableSMB1Protocol
$client_config = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10" `
    -Name "Start" -ErrorAction SilentlyContinue

if ($server_config) {
    Write-Host "[RISK] SMBv1 server is ENABLED." -ForegroundColor Red
} else {
    Write-Host "[OK]   SMBv1 server is disabled." -ForegroundColor Green
}

if ($PSCmdlet.ShouldProcess("SMB Configuration", "Disable SMBv1")) {
    Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
    Write-Host "[+] SMBv1 server disabled." -ForegroundColor Green

    if ($client_config) {
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10" `
            -Name "Start" -Value 4 -Type DWord
        Write-Host "[+] SMBv1 client driver disabled." -ForegroundColor Green
    }

    Disable-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -NoRestart -ErrorAction SilentlyContinue
    Write-Host "[+] SMBv1 Windows feature disabled." -ForegroundColor Green
    Write-Host "`n[!] A reboot is recommended to fully apply SMBv1 client changes." -ForegroundColor Yellow
}
