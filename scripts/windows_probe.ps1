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

# How long a candidate takes (#468): a host has hundreds of firewall rules, and the two ways to read them differ.
function Timed([string]$What, [scriptblock]$Command) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $result = Probe $What $Command
    $result["seconds"] = [math]::Round($watch.Elapsed.TotalSeconds, 2)
    return $result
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

    # ---- the firewall rules in effect (#468): two ways to read them, timed, and what the profiles say in effect
    firewall_profiles_active = Timed "Get-NetFirewallProfile -PolicyStore ActiveStore" {
        Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,
            @{ Name = "Enabled"; Expression = { "$($_.Enabled)" } },
            @{ Name = "DefaultInboundAction"; Expression = { "$($_.DefaultInboundAction)" } },
            @{ Name = "DefaultOutboundAction"; Expression = { "$($_.DefaultOutboundAction)" } },
            @{ Name = "AllowInboundRules"; Expression = { "$($_.AllowInboundRules)" } },
            @{ Name = "AllowLocalFirewallRules"; Expression = { "$($_.AllowLocalFirewallRules)" } } }
    connection_profiles = Timed "Get-NetConnectionProfile" {
        Get-NetConnectionProfile | Select-Object InterfaceAlias,
            @{ Name = "NetworkCategory"; Expression = { "$($_.NetworkCategory)" } },
            @{ Name = "IPv4Connectivity"; Expression = { "$($_.IPv4Connectivity)" } } }
    firewall_rules_cmdlets = Timed "Get-NetFirewallRule -PolicyStore ActiveStore: inbound, enabled, allow, with their filters" {
        $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -Action Allow)
        $ports = @{}
        foreach ($filter in (Get-NetFirewallPortFilter -PolicyStore ActiveStore)) { $ports[$filter.InstanceID] = $filter }
        $addresses = @{}
        foreach ($filter in (Get-NetFirewallAddressFilter -PolicyStore ActiveStore)) { $addresses[$filter.InstanceID] = $filter }
        $programs = @{}
        foreach ($filter in (Get-NetFirewallApplicationFilter -PolicyStore ActiveStore)) { $programs[$filter.InstanceID] = $filter }
        foreach ($rule in $rules) {
            $port = $ports[$rule.InstanceID]
            $address = $addresses[$rule.InstanceID]
            $program = $programs[$rule.InstanceID]
            [pscustomobject]@{
                name = "$($rule.Name)"; display = "$($rule.DisplayName)"; group = "$($rule.DisplayGroup)"
                profile = "$($rule.Profile)"; store = "$($rule.PolicyStoreSourceType)"; edge = "$($rule.EdgeTraversalPolicy)"
                filter_found = [bool]$port
                protocol = "$($port.Protocol)"; local_port = (@($port.LocalPort) -join ",")
                remote_address = (@($address.RemoteAddress) -join ","); local_address = (@($address.LocalAddress) -join ",")
                program = "$($program.Program)" }
        }
    }
    firewall_rules_com = Timed "HNetCfg.FwPolicy2: the rules, inbound, enabled, allow" {
        $policy = New-Object -ComObject HNetCfg.FwPolicy2
        foreach ($rule in $policy.Rules) {
            if ($rule.Enabled -and $rule.Direction -eq 1 -and $rule.Action -eq 1) {
                [pscustomobject]@{
                    name = "$($rule.Name)"; group = "$($rule.Grouping)"; profiles = [int]$rule.Profiles
                    protocol = [int]$rule.Protocol; local_ports = "$($rule.LocalPorts)"
                    remote_addresses = "$($rule.RemoteAddresses)"; local_addresses = "$($rule.LocalAddresses)"
                    program = "$($rule.ApplicationName)"; service = "$($rule.ServiceName)"; edge = "$($rule.EdgeTraversal)" }
            }
        }
    }
    firewall_com_profiles = Timed "HNetCfg.FwPolicy2: the profiles in use, and what each does by default" {
        $policy = New-Object -ComObject HNetCfg.FwPolicy2
        $current = [int]$policy.CurrentProfileTypes
        foreach ($entry in @(@{ name = "Domain"; bit = 1 }, @{ name = "Private"; bit = 2 }, @{ name = "Public"; bit = 4 })) {
            [pscustomobject]@{
                profile = $entry.name; in_use = [bool]($current -band $entry.bit)
                enabled = "$($policy.FirewallEnabled($entry.bit))"
                default_inbound = "$($policy.DefaultInboundAction($entry.bit))"
                block_all_inbound = "$($policy.BlockAllInboundTraffic($entry.bit))" }
        }
    }
    # A rule Windows ships for one app (#468): which property says so. On Windows Server 2022 its application
    # filter holds a package; on Windows Server 2025 and Windows 11 that package reads empty.
    firewall_app_rule = Timed "every property of a rule made for an app, of its application filter and of its security filter" {
        $rule = Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True |
            Where-Object { $_.DisplayGroup -eq "Desktop App Web Viewer" } | Select-Object -First 1
        $told = [ordered]@{}
        foreach ($property in $rule.CimInstanceProperties) { $told["rule.$($property.Name)"] = "$($property.Value)" }
        $application = $rule | Get-NetFirewallApplicationFilter -PolicyStore ActiveStore
        foreach ($property in $application.CimInstanceProperties) { $told["application.$($property.Name)"] = "$($property.Value)" }
        $security = $rule | Get-NetFirewallSecurityFilter -PolicyStore ActiveStore
        foreach ($property in $security.CimInstanceProperties) { $told["security.$($property.Name)"] = "$($property.Value)" }
        [pscustomobject]$told
    }
    # Hardening settings (#470, #471, #472): which registry values exist on a real host, and what they hold. The
    # names of the values of a key are listed without reading them; a password or a user name is never read.
    hardening_registry = Timed "the registry values of credential, elevation and automatic logon settings" {
        $lsa = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
        $system = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        $winlogon = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
        $wanted = @(
            @{ key = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"; names = @("UseLogonCredential") },
            @{ key = $lsa; names = @("RunAsPPL", "RunAsPPLBoot", "NoLMHash", "LmCompatibilityLevel", "LimitBlankPasswordUse",
                                     "RestrictAnonymous", "RestrictAnonymousSAM", "DisableRestrictedAdmin", "LsaCfgFlags") },
            @{ key = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard"; names = @("EnableVirtualizationBasedSecurity") },
            @{ key = $system; names = @("EnableLUA", "ConsentPromptBehaviorAdmin", "ConsentPromptBehaviorUser",
                                        "LocalAccountTokenFilterPolicy", "FilterAdministratorToken", "PromptOnSecureDesktop") },
            @{ key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"; names = @("AlwaysInstallElevated") },
            @{ key = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer"; names = @("AlwaysInstallElevated") },
            @{ key = $winlogon; names = @("AutoAdminLogon", "DefaultPassword", "DefaultUserName", "DefaultDomainName", "AutoLogonCount") },
            @{ key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"; names = @("EnableScriptBlockLogging") }
        )
        $never_read = @("DefaultPassword", "DefaultUserName", "DefaultDomainName")
        foreach ($entry in $wanted) {
            $key = Get-Item -Path $entry.key -ErrorAction SilentlyContinue
            $there = @()
            if ($null -ne $key) { $there = @($key.GetValueNames()) }
            foreach ($name in $entry.names) {
                $present = $there -contains $name
                $value = ""
                if ($present -and ($never_read -notcontains $name)) { $value = "$($key.GetValue($name))" }
                [pscustomobject]@{ key = $entry.key; key_found = ($null -ne $key); name = $name; present = $present; value = $value }
            }
        }
    }
    # Microsoft Defender (#473)
    defender_status = Timed "Get-MpComputerStatus: is the antivirus on, and how old are its signatures" {
        Get-MpComputerStatus | Select-Object AMRunningMode, AMServiceEnabled, AntispywareEnabled, AntivirusEnabled,
            RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, OnAccessProtectionEnabled,
            NISEnabled, IsTamperProtected, AntivirusSignatureAge, AntispywareSignatureAge, DefenderSignaturesOutOfDate,
            @{ Name = "AntivirusSignatureLastUpdated"; Expression = { "$($_.AntivirusSignatureLastUpdated)" } },
            AMProductVersion, AMEngineVersion, IsVirtualMachine
    }
    defender_preferences = Timed "Get-MpPreference: what is turned off and what is excluded" {
        $preference = Get-MpPreference
        [pscustomobject]@{
            DisableRealtimeMonitoring = "$($preference.DisableRealtimeMonitoring)"
            DisableBehaviorMonitoring = "$($preference.DisableBehaviorMonitoring)"
            DisableIOAVProtection = "$($preference.DisableIOAVProtection)"
            DisableScriptScanning = "$($preference.DisableScriptScanning)"
            MAPSReporting = "$($preference.MAPSReporting)"; PUAProtection = "$($preference.PUAProtection)"
            ExclusionPath = @($preference.ExclusionPath | ForEach-Object { "$_" })
            ExclusionExtension = @($preference.ExclusionExtension | ForEach-Object { "$_" })
            ExclusionProcess = @($preference.ExclusionProcess | ForEach-Object { "$_" }) }
    }
    antivirus_products = Timed "the antivirus products registered with Windows Security Center (client Windows only)" {
        Get-CimInstance -Namespace "root/SecurityCenter2" -ClassName AntiVirusProduct |
            Select-Object displayName, productState, pathToSignedProductExe
    }
    # Scheduled tasks (#474): how many, as which account, and how long it takes. The arguments of an action are not
    # read: they can hold a secret. Only their length is.
    scheduled_tasks = Timed "the enabled scheduled tasks that run a program, with the account each runs as" {
        foreach ($task in (Get-ScheduledTask | Where-Object { "$($_.State)" -ne "Disabled" })) {
            foreach ($action in $task.Actions) {
                if ($action.Execute) {
                    [pscustomobject]@{
                        path = "$($task.TaskPath)"; name = "$($task.TaskName)"; state = "$($task.State)"
                        user = "$($task.Principal.UserId)"; group = "$($task.Principal.GroupId)"
                        run_level = "$($task.Principal.RunLevel)"; logon = "$($task.Principal.LogonType)"
                        execute = "$($action.Execute)"; arguments_length = ("$($action.Arguments)").Length }
                }
            }
        }
    }
}

# depth 3: the properties of each object and one level below; deeper values are written as their text
$probe | ConvertTo-Json -Depth 3 | Set-Content -Path $Out -Encoding UTF8
$probe.GetEnumerator() | Where-Object { $_.Value -is [System.Collections.IDictionary] } | ForEach-Object {
    $v = $_.Value
    if ($v.ok) { "{0,-15} ok     {1,5} object(s)  {2}" -f $_.Key, $v.count, $v.what }
    else { "{0,-15} FAILED {1}  ({2})" -f $_.Key, $v.what, $v.error }
}
"written: $Out ($((Get-Item $Out).Length) bytes), administrator: $admin"
