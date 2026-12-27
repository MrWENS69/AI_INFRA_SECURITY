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

# What the given groups are granted or denied on a path, as Get-Acl gives it (#412, #451). It only reads. An account
# is kept by its SID: its name is in the language of the host.
function Read-Rules([string]$Path, [string]$Kind, [string[]]$Groups, [string]$Also = '^$') {
    $entry = [ordered]@{ path = $Path; kind = $Kind; exists = $false; error = $null; rules = @() }
    try {
        if (Test-Path -LiteralPath $Path) {
            $entry.exists = $true
            $rules = @()
            foreach ($rule in (Get-Acl -LiteralPath $Path).Access) {
                $sid = "$($rule.IdentityReference)"
                try { $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
                if ($Groups -contains $sid -or $sid -match $Also) {
                    $rules += [ordered]@{
                        sid = $sid; type = "$($rule.AccessControlType)"; rights = [int]$rule.FileSystemRights
                        rights_text = "$($rule.FileSystemRights)"; inherited = $rule.IsInherited
                        inheritance = "$($rule.InheritanceFlags)"; propagation = "$($rule.PropagationFlags)" }
                }
            }
            $entry.rules = $rules
        }
    } catch { $entry.error = "$($_.Exception.GetType().Name): $($_.Exception.Message)" }
    return $entry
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
        # ReleaseId: a Windows 10 before 20H2 has no DisplayVersion. The architecture is read as the registry has it
        # too: the text of OsArchitecture is in the language of the system.
        $machine = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
        Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" |
            Select-Object ProductName, DisplayVersion, ReleaseId, CurrentBuild, UBR, EditionID, InstallationType,
                @{ Name = "ProcessorArchitecture"; Expression = { $machine.PROCESSOR_ARCHITECTURE } } }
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
            Select-Object Name, DisplayName, State, StartMode, StartName, PathName, ProcessId }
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
    # The firewall in effect (#468): the active store is the sum of every policy that applies, a Group Policy
    # included; without a store the commands read the local one, which decides nothing by itself.
    firewall_active = Read-Part {
        Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,
            @{ Name = "Enabled"; Expression = { Text $_.Enabled } },
            @{ Name = "DefaultInboundAction"; Expression = { Text $_.DefaultInboundAction } },
            @{ Name = "AllowInboundRules"; Expression = { Text $_.AllowInboundRules } } }
    # ... which profile each network of the host is on (the name of a network is not read: it can name a place)
    networks      = Read-Part {
        Get-NetConnectionProfile | Select-Object InterfaceAlias,
            @{ Name = "NetworkCategory"; Expression = { Text $_.NetworkCategory } } }
    # ... and the inbound rules that are enabled, those that allow and those that block. A rule and its filters
    # share their InstanceID: one read per kind of filter for all the rules, not one per rule. A rule made for one
    # app says so in the package of its application filter (Windows Server 2022) or in its own PackageFamilyName
    # (Windows Server 2025, Windows 11, where that package reads empty): both are read, to tell it from a rule
    # with no limit at all. The authentication tells a rule for IPsec peers only.
    firewall_rules = Read-Part {
        $ports = @{}
        foreach ($filter in (Get-NetFirewallPortFilter -PolicyStore ActiveStore)) { $ports[$filter.InstanceID] = $filter }
        $addresses = @{}
        foreach ($filter in (Get-NetFirewallAddressFilter -PolicyStore ActiveStore)) { $addresses[$filter.InstanceID] = $filter }
        $programs = @{}
        foreach ($filter in (Get-NetFirewallApplicationFilter -PolicyStore ActiveStore)) { $programs[$filter.InstanceID] = $filter }
        $services = @{}
        foreach ($filter in (Get-NetFirewallServiceFilter -PolicyStore ActiveStore)) { $services[$filter.InstanceID] = $filter }
        $security = @{}
        foreach ($filter in (Get-NetFirewallSecurityFilter -PolicyStore ActiveStore)) { $security[$filter.InstanceID] = $filter }
        foreach ($rule in (Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True)) {
            $port = $ports[$rule.InstanceID]
            $address = $addresses[$rule.InstanceID]
            [ordered]@{
                name = "$($rule.Name)"; group = "$($rule.DisplayGroup)"; action = Text $rule.Action
                profile = Text $rule.Profile; store = Text $rule.PolicyStoreSourceType
                protocol = "$($port.Protocol)"; local_port = @($port.LocalPort | ForEach-Object { "$_" })
                remote_address = @($address.RemoteAddress | ForEach-Object { "$_" })
                program = "$($programs[$rule.InstanceID].Program)"; package = "$($programs[$rule.InstanceID].Package)"
                package_family = "$($rule.PackageFamilyName)"; app_id = "$($rule.PolicyAppId)"
                service = "$($services[$rule.InstanceID].Service)"
                authentication = Text $security[$rule.InstanceID].Authentication }
        }
    }
    shares        = Read-Part {
        Get-SmbShare | Select-Object Name, Path, Description, Special,
            @{ Name = "ShareType"; Expression = { Text $_.ShareType } } }
    # Who may reach each share (#451): the permissions of the share itself, each account by its name and its SID.
    # What a share gives is what both these and the permissions of its folder allow.
    share_access  = Read-Part {
        foreach ($share in (Get-SmbShare)) {
            foreach ($entry in (Get-SmbShareAccess -Name $share.Name)) {
                $sid = $null
                try {
                    $sid = ([Security.Principal.NTAccount]"$($entry.AccountName)").Translate([Security.Principal.SecurityIdentifier]).Value
                } catch { }
                [ordered]@{ share = "$($share.Name)"; account = "$($entry.AccountName)"; sid = $sid
                            type = Text $entry.AccessControlType; right = Text $entry.AccessRight }
            }
        }
    }
    # ... and who may write the folder of each share that is not an administrative one. Over the network an account
    # is in Everyone, Authenticated Users, Users, Network; a guest in Guests; no account at all is Anonymous. The
    # users, guests and computers of a domain are kept too (the SIDs that end in 513, 514, 515).
    share_paths   = Read-Part {
        $network = @("S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-2", "S-1-5-32-546", "S-1-5-7")
        foreach ($share in (Get-SmbShare | Where-Object { -not $_.Special -and $_.Path })) {
            Read-Rules "$($share.Path)" "folder" $network '^S-1-5-21-[0-9-]+-51[345]$'
        }
    }
    # How the SMB server is set (#452)
    smb_server    = Read-Part {
        Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol, EnableSMB2Protocol, RequireSecuritySignature,
            EncryptData, RejectUnencryptedAccess }
    # The sockets that listen, each with the name of the process that holds it (#670): Get-NetTCPConnection gives
    # the id of that process, Get-Process its name. A name that cannot be read stays empty: the sockets are kept.
    listening     = Read-Part {
        $names = @{}
        try { foreach ($process in (Get-Process)) { $names["$($process.Id)"] = "$($process.ProcessName)" } } catch { }
        Get-NetTCPConnection -State Listen | ForEach-Object {
            [pscustomobject]@{ LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort
                               OwningProcess = $_.OwningProcess; Process = $names["$($_.OwningProcess)"] } }
    }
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
        foreach ($target in $targets.Values) { Read-Rules $target.path $target.kind $broad }
    }
    # Hardening settings (#470, #471, #472): registry values, each as present or absent. The names of the values of
    # a key are listed, and a value is read only when it is not in $never_read: a password kept for automatic logon
    # never leaves the host, only whether it is there does. HKCU is the hive of the account that runs this script.
    settings      = Read-Part {
        $wanted = @(
            @{ id = "wdigest"; key = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"; names = @("UseLogonCredential") },
            @{ id = "lsa"; key = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
               names = @("RunAsPPL", "NoLMHash", "LmCompatibilityLevel", "LimitBlankPasswordUse") },
            @{ id = "system"; key = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
               names = @("EnableLUA", "ConsentPromptBehaviorAdmin", "LocalAccountTokenFilterPolicy", "FilterAdministratorToken") },
            @{ id = "installer_machine"; key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"; names = @("AlwaysInstallElevated") },
            @{ id = "installer_user"; key = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer"; names = @("AlwaysInstallElevated") },
            @{ id = "winlogon"; key = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
               names = @("AutoAdminLogon", "DefaultPassword") }
        )
        $never_read = @("DefaultPassword")
        foreach ($entry in $wanted) {
            $key = $null
            $problem = $null
            $there = @()
            if (Test-Path -LiteralPath $entry.key) {
                try { $key = Get-Item -LiteralPath $entry.key -ErrorAction Stop; $there = @($key.GetValueNames()) }
                catch { $problem = "$($_.Exception.GetType().Name): $($_.Exception.Message)" }
            }
            foreach ($name in $entry.names) {
                $present = $there -contains $name
                $value = $null
                if ($present -and ($never_read -notcontains $name)) { $value = "$($key.GetValue($name))" }
                [ordered]@{ id = $entry.id; name = $name; key_found = ($null -ne $key); present = $present
                            value = $value; error = $problem }
            }
        }
    }
    # Microsoft Defender (#473): is it the antivirus that runs, is real-time protection on, how old are its
    # signatures by Microsoft's own flag ...
    defender_status = Read-Part {
        $status = Get-MpComputerStatus
        [ordered]@{
            running_mode = "$($status.AMRunningMode)"; service = Text $status.AMServiceEnabled
            antivirus = Text $status.AntivirusEnabled; real_time = Text $status.RealTimeProtectionEnabled
            behavior_monitor = Text $status.BehaviorMonitorEnabled; on_access = Text $status.OnAccessProtectionEnabled
            tamper_protected = Text $status.IsTamperProtected
            signature_age = Text $status.AntivirusSignatureAge
            signatures_out_of_date = Text $status.DefenderSignaturesOutOfDate
            signatures_updated = Stamp $status.AntivirusSignatureLastUpdated
            product_version = "$($status.AMProductVersion)" }
    }
    # ... what is excluded from scanning (an account that is not an administrator is answered "N/A: Must be an
    # administrator to view exclusions") ...
    defender_preferences = Read-Part {
        $preference = Get-MpPreference
        [ordered]@{
            disable_realtime = Text $preference.DisableRealtimeMonitoring
            exclusion_paths = @($preference.ExclusionPath | Where-Object { $_ } | ForEach-Object { "$_" })
            exclusion_extensions = @($preference.ExclusionExtension | Where-Object { $_ } | ForEach-Object { "$_" })
            exclusion_processes = @($preference.ExclusionProcess | Where-Object { $_ } | ForEach-Object { "$_" }) }
    }
    # ... and who may write each excluded folder (the first 20)
    defender_exclusions = Read-Part {
        $broad = @("S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4")
        foreach ($path in @((Get-MpPreference).ExclusionPath | Where-Object { $_ } | Select-Object -First 20)) {
            Read-Rules "$path" "folder" $broad
        }
    }
    # Scheduled tasks that run with high rights (#474): as SYSTEM, LOCAL SERVICE, NETWORK SERVICE, or with the
    # highest run level. For each, the program of its actions and who may write it and its folders, read as for
    # the services. The arguments of an action are never read: they can hold a secret.
    tasks         = Read-Part {
        $service_accounts = @("S-1-5-18", "S-1-5-19", "S-1-5-20")
        $tasks = @()
        $targets = @{}
        foreach ($task in (Get-ScheduledTask | Where-Object { "$($_.State)" -ne "Disabled" })) {
            $user = "$($task.Principal.UserId)"
            $sid = $null
            if ($user) {
                try { $sid = ([Security.Principal.NTAccount]$user).Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
            }
            $level = "$($task.Principal.RunLevel)"
            if (($service_accounts -notcontains $sid) -and $level -ne "Highest") { continue }
            foreach ($action in $task.Actions) {
                $execute = "$($action.Execute)"
                if (-not $execute) { continue }
                $program = [Environment]::ExpandEnvironmentVariables($execute.Trim().Trim('"'))
                $resolved = $true
                if ($program -notmatch '[\\/]') {
                    $candidate = Join-Path -Path $env:SystemRoot -ChildPath "System32\$program"
                    if (Test-Path -LiteralPath $candidate) { $program = $candidate } else { $resolved = $false }
                }
                $tasks += [ordered]@{
                    path = "$($task.TaskPath)"; name = "$($task.TaskName)"; user = $user; sid = $sid
                    group = "$($task.Principal.GroupId)"; run_level = $level; execute = $execute
                    program = $program; resolved = $resolved }
                if (-not $resolved) { continue }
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
        }
        $script:task_targets = $targets
        $tasks
    }
    task_paths    = Read-Part {
        if ($null -eq $script:task_targets) { throw "the scheduled tasks were not read" }
        $broad = @("S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4")
        foreach ($target in $script:task_targets.Values) { Read-Rules $target.path $target.kind $broad }
    }
    winrm         = Read-Part {
        Get-Service -Name WinRM | Select-Object Name,
            @{ Name = "Status"; Expression = { Text $_.Status } },
            @{ Name = "StartType"; Expression = { Text $_.StartType } } }
    # What the WinRM service accepts, and its listeners (#453): the values in effect, as the WSMan drive gives them.
    winrm_settings = Read-Part {
        $service = "WSMan:\localhost\Service"
        $settings = [ordered]@{}
        foreach ($name in "AllowUnencrypted", "AllowRemoteAccess") {
            $settings[$name] = Text (Get-Item -Path "$service\$name").Value
        }
        foreach ($name in "Basic", "Kerberos", "Negotiate", "Certificate", "CredSSP", "CbtHardeningLevel") {
            $settings[$name] = Text (Get-Item -Path "$service\Auth\$name").Value
        }
        $settings
    }
    winrm_listeners = Read-Part {
        foreach ($listener in (Get-ChildItem -Path "WSMan:\localhost\Listener")) {
            $settings = @{}
            foreach ($item in (Get-ChildItem -Path $listener.PSPath)) { $settings[$item.Name] = Text $item.Value }
            [ordered]@{ Transport = $settings["Transport"]; Address = $settings["Address"]
                        Port = $settings["Port"]; Enabled = $settings["Enabled"] }
        }
    }
}

$inventory | ConvertTo-Json -Depth 5 -Compress
