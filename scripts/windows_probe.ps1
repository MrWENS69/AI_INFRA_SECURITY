<#
What a Windows host shows to read-only commands (#395, first step of #393).

Run on a real machine, with Windows PowerShell (what a host has without installing anything):

    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/windows_probe.ps1 -Out probe.json

It changes nothing on the host. Each candidate command is run on its own; what it returns is written with every
property it has, and the error when it fails. The property names are not chosen here: the collector is written
from what this output shows on real machines, and from Microsoft's documentation of each command.

Known from that documentation: Get-HotFix reads Win32_QuickFixEngineering, which "returns only the updates
supplied by Component Based Servicing (CBS)". Its list of installed updates is not complete.
#>
param([string]$Out = "windows-probe.json")

$ErrorActionPreference = "Stop"

function Probe([string]$What, [scriptblock]$Command) {
    try {
        $value = @(& $Command | Select-Object -Property *)
        return [ordered]@{ what = $What; ok = $true; count = $value.Count; value = $value }
    } catch {
        return [ordered]@{ what = $What; ok = $false; error = "$($_.Exception.GetType().Name): $($_.Exception.Message)" }
    }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$uninstall = "Microsoft\Windows\CurrentVersion\Uninstall\*"

$probe = [ordered]@{
    format         = "aisec-windows-probe/1"
    powershell     = $PSVersionTable.PSVersion.ToString()
    edition        = "$($PSVersionTable.PSEdition)"
    administrator  = $admin
    system         = Probe "Get-ComputerInfo" { Get-ComputerInfo }
    version        = Probe "registry: Windows NT\CurrentVersion" {
        Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" }
    updates        = Probe "Get-HotFix" { Get-HotFix }
    software       = Probe "registry: Uninstall keys" {
        Get-ItemProperty -Path "HKLM:\SOFTWARE\$uninstall", "HKLM:\SOFTWARE\WOW6432Node\$uninstall" }
    services       = Probe "Win32_Service" { Get-CimInstance -ClassName Win32_Service }
    administrators = Probe "Get-LocalGroupMember (the Administrators group, by its well-known SID)" {
        Get-LocalGroupMember -SID "S-1-5-32-544" }
    users          = Probe "Get-LocalUser" { Get-LocalUser }
    firewall       = Probe "Get-NetFirewallProfile" { Get-NetFirewallProfile }
    shares         = Probe "Get-SmbShare" { Get-SmbShare }
    listening      = Probe "Get-NetTCPConnection -State Listen" { Get-NetTCPConnection -State Listen }
    remote_desktop = Probe "registry: Terminal Server" {
        Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" }
    winrm          = Probe "Get-Service WinRM" { Get-Service -Name WinRM }
    # how Remote Desktop authenticates and encrypts, and whether a Group Policy sets it (#411)
    rdp_settings   = Probe "Win32_TSGeneralSetting (root/cimv2/TerminalServices)" {
        Get-CimInstance -Namespace "root/cimv2/TerminalServices" -ClassName Win32_TSGeneralSetting }
    # who may reach each share, and how the SMB server is set (#451, #452)
    share_access   = Probe "Get-SmbShareAccess, for each share" {
        Get-SmbShare | ForEach-Object { Get-SmbShareAccess -Name $_.Name } }
    smb_server     = Probe "Get-SmbServerConfiguration" { Get-SmbServerConfiguration }
    # WinRM: its listeners and what the service accepts, read three ways (#453)
    winrm_listeners = Probe "WSMan:\localhost\Listener, each listener with its settings" {
        Get-ChildItem -Path WSMan:\localhost\Listener | ForEach-Object {
            $settings = [ordered]@{ Name = $_.Name; Keys = "$($_.Keys)" }
            Get-ChildItem -Path $_.PSPath | ForEach-Object { $settings[$_.Name] = "$($_.Value)" }
            [pscustomobject]$settings } }
    winrm_service  = Probe "WSMan:\localhost\Service and its Auth folder" {
        $settings = [ordered]@{}
        Get-ChildItem -Path WSMan:\localhost\Service | Where-Object { $_.Type -ne "Container" } |
            ForEach-Object { $settings[$_.Name] = "$($_.Value)" }
        Get-ChildItem -Path WSMan:\localhost\Service\Auth | ForEach-Object { $settings["Auth/$($_.Name)"] = "$($_.Value)" }
        [pscustomobject]$settings }
    winrm_registry = Probe "registry: WSMAN\Service" {
        Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service" }
    winrm_policy   = Probe "registry: Policies\Microsoft\Windows\WinRM\Service (a Group Policy sets it, when it is there)" {
        Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service" }
    winrm_firewall = Probe "Get-NetFirewallRule: the inbound rules of Windows Remote Management" {
        Get-NetFirewallRule -Direction Inbound | Where-Object { $_.Name -like "WINRM-*" } |
            Select-Object Name, DisplayName, @{ Name = "Enabled"; Expression = { "$($_.Enabled)" } },
                @{ Name = "Profile"; Expression = { "$($_.Profile)" } }, @{ Name = "Action"; Expression = { "$($_.Action)" } } }
}

# depth 3: the properties of each object and one level below; deeper values are written as their text
$probe | ConvertTo-Json -Depth 3 | Set-Content -Path $Out -Encoding UTF8
$probe.GetEnumerator() | Where-Object { $_.Value -is [System.Collections.IDictionary] } | ForEach-Object {
    $v = $_.Value
    if ($v.ok) { "{0,-15} ok     {1,5} object(s)  {2}" -f $_.Key, $v.count, $v.what }
    else { "{0,-15} FAILED {1}  ({2})" -f $_.Key, $v.what, $v.error }
}
"written: $Out ($((Get-Item $Out).Length) bytes), administrator: $admin"
