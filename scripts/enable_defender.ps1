#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Enables Microsoft Defender real-time protection and configures optimal security settings.
#>

[CmdletBinding(SupportsShouldProcess)]
param()

Write-Host "Configuring Microsoft Defender..." -ForegroundColor Cyan

if ($PSCmdlet.ShouldProcess("Defender", "Enable real-time protection")) {
    Set-MpPreference -DisableRealtimeMonitoring $false
    Set-MpPreference -DisableBehaviorMonitoring $false
    Set-MpPreference -DisableBlockAtFirstSeen $false
    Set-MpPreference -DisableIOAVProtection $false
    Set-MpPreference -DisableScriptScanning $false
    Set-MpPreference -EnableNetworkProtection Enabled
    Set-MpPreference -PUAProtection Enabled

    Write-Host "[+] Real-time protection enabled" -ForegroundColor Green
    Write-Host "[+] Behavior monitoring enabled" -ForegroundColor Green
    Write-Host "[+] Network protection enabled" -ForegroundColor Green
    Write-Host "[+] PUA protection enabled" -ForegroundColor Green

    # Verify
    $status = Get-MpComputerStatus
    if ($status.RealTimeProtectionEnabled) {
        Write-Host "`n[+] Defender is active and protecting the system." -ForegroundColor Green
    } else {
        Write-Host "`n[!] Defender may be managed by Group Policy. Check GPMC or contact your administrator." -ForegroundColor Yellow
    }
}
