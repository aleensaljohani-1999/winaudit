#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Restricts SMB access via Windows Firewall and anonymous access controls.
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [string[]]$AllowedHosts = @()
)

Write-Host "Hardening SMB access controls..." -ForegroundColor Cyan

if ($PSCmdlet.ShouldProcess("Firewall", "Block SMB ports from external access")) {
    # Block SMB ports inbound
    $smb_ports = @(135, 139, 445)
    foreach ($port in $smb_ports) {
        $rule_name = "Block SMB port $port (WinAudit)"
        if (-not (Get-NetFirewallRule -DisplayName $rule_name -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -DisplayName $rule_name `
                -Direction Inbound -Protocol TCP -LocalPort $port `
                -Action Block -Profile Any | Out-Null
            Write-Host "[+] Blocked inbound TCP/$port" -ForegroundColor Green
        } else {
            Write-Host "[=] Rule already exists for TCP/$port" -ForegroundColor Yellow
        }
    }

    # Allow specific hosts if provided
    foreach ($host_ip in $AllowedHosts) {
        New-NetFirewallRule -DisplayName "Allow SMB from $host_ip (WinAudit)" `
            -Direction Inbound -Protocol TCP -LocalPort @(139, 445) `
            -RemoteAddress $host_ip -Action Allow -Profile Any | Out-Null
        Write-Host "[+] Allowed SMB from $host_ip" -ForegroundColor Green
    }

    # Restrict anonymous access
    $lsa_path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
    Set-ItemProperty -Path $lsa_path -Name "RestrictAnonymous" -Value 1 -Type DWord
    Set-ItemProperty -Path $lsa_path -Name "RestrictAnonymousSAM" -Value 1 -Type DWord
    Write-Host "[+] Restricted anonymous SMB/SAM enumeration" -ForegroundColor Green
}

Write-Host "`n[+] SMB access hardening complete." -ForegroundColor Green
