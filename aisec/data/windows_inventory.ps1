# aisec: read-only inventory of a Windows host (aisec recon host). Written from what scripts/windows_probe.ps1
# returned on real Windows Server 2022 and 2025 machines (#395), with Windows PowerShell 5.1.
# It changes nothing on the host. Each part is read on its own: a part that cannot be read (rights, a module that
# is not there) is reported with its error and does not stop the others. Only the fields the inventory uses are
# asked for. Enumerations and dates are asked as text: Windows PowerShell writes them as numbers in JSON.
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Read-Part([scriptblock]$Command) {
    try { return @{ ok = $true; value = @(& $Command) } }
    catch { return @{ ok = $false; error = "$($_.Exception.GetType().Name): $($_.Exception.Message)" } }
}

function Text($Value) { if ($null -eq $Value) { return $null } else { return "$Value" } }

function Stamp($Value) {
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } else { return $null }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$uninstall = "Microsoft\Windows\CurrentVersion\Uninstall\*"

$inventory = [ordered]@{
    format        = "aisec-windows-raw/1"
    powershell    = $PSVersionTable.PSVersion.ToString()
    administrator = $admin
    collected_at  = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
    version       = Read-Part {
        Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" |
            Select-Object ProductName, DisplayVersion, CurrentBuild, UBR, EditionID, InstallationType }
    system        = Read-Part {
        Get-ComputerInfo | Select-Object OsName, OsVersion, OsArchitecture, CsPartOfDomain,
            @{ Name = "OsProductType"; Expression = { Text $_.OsProductType } },
            @{ Name = "CsDomainRole"; Expression = { Text $_.CsDomainRole } } }
    updates       = Read-Part {
        Get-HotFix | Select-Object HotFixID, Description,
            @{ Name = "InstalledOn"; Expression = { Stamp $_.InstalledOn } } }
    software      = Read-Part {
        Get-ItemProperty -Path "HKLM:\SOFTWARE\$uninstall", "HKLM:\SOFTWARE\WOW6432Node\$uninstall" |
            Where-Object { $_.DisplayName } | Select-Object DisplayName, DisplayVersion, Publisher }
    services      = Read-Part {
        Get-CimInstance -ClassName Win32_Service |
            Select-Object Name, DisplayName, State, StartMode, StartName, PathName }
    administrators = Read-Part {
        Get-LocalGroupMember -SID "S-1-5-32-544" | Select-Object Name,
            @{ Name = "ObjectClass"; Expression = { Text $_.ObjectClass } },
            @{ Name = "PrincipalSource"; Expression = { Text $_.PrincipalSource } },
            @{ Name = "SID"; Expression = { Text $_.SID } } }
    users         = Read-Part {
        Get-LocalUser | Select-Object Name, Enabled, PasswordRequired,
            @{ Name = "PasswordLastSet"; Expression = { Stamp $_.PasswordLastSet } },
            @{ Name = "PasswordExpires"; Expression = { Stamp $_.PasswordExpires } },
            @{ Name = "LastLogon"; Expression = { Stamp $_.LastLogon } },
            @{ Name = "SID"; Expression = { Text $_.SID } } }
    firewall      = Read-Part {
        Get-NetFirewallProfile | Select-Object Name,
            @{ Name = "Enabled"; Expression = { Text $_.Enabled } },
            @{ Name = "DefaultInboundAction"; Expression = { Text $_.DefaultInboundAction } },
            @{ Name = "DefaultOutboundAction"; Expression = { Text $_.DefaultOutboundAction } } }
    shares        = Read-Part {
        Get-SmbShare | Select-Object Name, Path, Description, Special,
            @{ Name = "ShareType"; Expression = { Text $_.ShareType } } }
    listening     = Read-Part {
        Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess }
    remote_desktop = Read-Part {
        Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" |
            Select-Object fDenyTSConnections }
    # how Remote Desktop authenticates and encrypts: the effective values, and whether the host, a Group Policy or
    # the default sets each (#411). The numbers are kept as the class gives them.
    remote_desktop_settings = Read-Part {
        Get-CimInstance -Namespace "root/cimv2/TerminalServices" -ClassName Win32_TSGeneralSetting |
            Select-Object TerminalName, UserAuthenticationRequired, SecurityLayer, MinEncryptionLevel,
                PolicySourceUserAuthenticationRequired, PolicySourceSecurityLayer, PolicySourceMinEncryptionLevel }
    # Who may write each service's program and the folders above it (#412). Read-only: Get-Acl. Only what four
    # groups anyone is in are granted or denied is kept (Everyone, Authenticated Users, Users, Interactive), with the
    # flags that say whether an entry applies to the folder itself or to what is created under it.
    service_paths = Read-Part {
        $broad = @("S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4")
        $targets = @{}
        foreach ($service in (Get-CimInstance -ClassName Win32_Service)) {
            $line = "$($service.PathName)"
            $program = $null
            if ($line -match '^\s*"([^"]+)"') { $program = $Matches[1] }
            elseif ($line -match '^\s*(.+?\.exe)(\s|$)') { $program = $Matches[1] }
            if (-not $program) { continue }
            if (-not $targets.ContainsKey($program.ToLowerInvariant())) {
                $targets[$program.ToLowerInvariant()] = @{ path = $program; kind = "file" }
            }
            $folder = Split-Path -Path $program -Parent
            while ($folder) {
                if (-not $targets.ContainsKey($folder.ToLowerInvariant())) {
                    $targets[$folder.ToLowerInvariant()] = @{ path = $folder; kind = "folder" }
                }
                $folder = Split-Path -Path $folder -Parent
            }
        }
        foreach ($target in $targets.Values) {
            $entry = [ordered]@{ path = $target.path; kind = $target.kind; exists = $false; error = $null; rules = @() }
            try {
                if (Test-Path -LiteralPath $target.path) {
                    $entry.exists = $true
                    $rules = @()
                    foreach ($rule in (Get-Acl -LiteralPath $target.path).Access) {
                        $sid = "$($rule.IdentityReference)"
                        try { $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
                        if ($broad -contains $sid) {
                            $rules += [ordered]@{
                                sid = $sid; type = "$($rule.AccessControlType)"; rights = [int]$rule.FileSystemRights
                                rights_text = "$($rule.FileSystemRights)"; inherited = $rule.IsInherited
                                inheritance = "$($rule.InheritanceFlags)"; propagation = "$($rule.PropagationFlags)" }
                        }
                    }
                    $entry.rules = $rules
                }
            } catch { $entry.error = "$($_.Exception.GetType().Name): $($_.Exception.Message)" }
            $entry
        }
    }
    winrm         = Read-Part {
        Get-Service -Name WinRM | Select-Object Name,
            @{ Name = "Status"; Expression = { Text $_.Status } },
            @{ Name = "StartType"; Expression = { Text $_.StartType } } }
}

$inventory | ConvertTo-Json -Depth 5 -Compress
