"""The inventory of a Windows host (#397).

The two fixtures are real outputs of ``aisec/data/windows_inventory.ps1``, run by Windows PowerShell 5.1 on GitHub's
Windows Server 2022 and 2025 runners. They were reduced (8 software entries, about 15 services, the listening ports
below 49152) and cleaned of what belongs to the runner: its name, its accounts ("labadmin" stands for the runner's
administrator), the machine part of its SIDs, and its own addresses (replaced by documentation addresses).
The same script and ``aisec recon host --local`` run for real on both images in the "Windows probe" workflow."""
import json
import re

import pytest
from conftest import FIXTURES

from aisec.cli import main
from aisec.collectors.host import windows
from aisec.core import host_access
from aisec.ingest import host, host_windows

HOSTS = {"windows-server-2022": ("Windows Server 2022 Datacenter", "21H2", "20348.6019", 5),
         "windows-server-2025": ("Windows Server 2025 Datacenter", "24H2", "26100.34034", 3)}
# what GitHub's images answer of WinRM, the same on the three systems (#453): Basic is accepted, which is not
# Microsoft's default
WINRM = {"allow_unencrypted": False, "allow_remote_access": True, "basic": True, "kerberos": True, "negotiate": True,
         "certificate": False, "credssp": False, "cbt_hardening_level": "Relaxed"}
LISTENERS = [{"transport": "HTTPS", "address": "*", "port": "5986", "enabled": True},
             {"transport": "HTTP", "address": "*", "port": "5985", "enabled": True}]


def _raw(label: str) -> dict:
    return json.loads((FIXTURES / "host" / f"{label}-windows-raw.json").read_text())


@pytest.mark.parametrize("label", sorted(HOSTS))
def test_what_a_real_host_returned_becomes_an_inventory(label):
    name, version, build, updates = HOSTS[label]
    inv = windows.parse(_raw(label), "lab", 1)
    assert inv["format"] == "aisec-host-inventory" and inv["host"] == "lab" and inv["collected_at"] == 1
    assert inv["os"]["id"] == "windows" and inv["os"]["name"] == name and inv["os"]["version"] == version
    assert inv["os"]["build"] == build                     # CurrentBuild.UBR, the two values of the registry
    assert inv["os"]["product_type"] == "Server" and inv["os"]["domain_role"] == "StandaloneServer"
    assert inv["administrator"] is True and inv["not_read"] == []
    w = inv["windows"]
    # Get-HotFix: kept as what it is, and never presented as the whole list (Microsoft: the class it reads "returns
    # only the updates supplied by Component Based Servicing")
    assert w["updates"]["source"] == "Get-HotFix" and w["updates"]["complete"] is False
    assert len(w["updates"]["installed"]) == updates
    assert all(re.fullmatch(r"KB\d+", u["id"]) and re.fullmatch(r"\d{4}-\d\d-\d\dT00:00:00Z", u["installed_on"])
               for u in w["updates"]["installed"])
    # enumerations are the text the host gave, not the numbers Windows PowerShell writes in JSON
    assert [(p["profile"], p["enabled"], p["default_inbound"]) for p in w["firewall"]] == [
        ("Domain", "True", "NotConfigured"), ("Private", "True", "NotConfigured"), ("Public", "True", "NotConfigured")]
    assert w["winrm"] == {"status": "Running", "start_type": "Automatic", "settings": WINRM, "listeners": LISTENERS}
    assert w["remote_desktop"] == {"fDenyTSConnections": 0}          # the registry value, as read
    assert {a["class"] for a in w["administrators"]} == {"User"} and {a["source"] for a in w["administrators"]} == {"Local"}
    assert {s["name"] for s in w["shares"]} == {"ADMIN$", "C$", "D$", "IPC$"} and all(s["special"] for s in w["shares"])
    services = {s["name"]: s for s in w["services"]}
    assert services["WinRM"]["state"] == "Running" and services["WinRM"]["account"] == "NT AUTHORITY\\NetworkService"
    assert services["Spooler"]["command"].lower().endswith("spoolsv.exe")
    assert len(w["software"]) == 8 and w["software"] == sorted(w["software"], key=lambda s: (s["name"].lower(), s["version"]))
    assert any(u["name"] == "Guest" and u["enabled"] is False for u in w["users"])
    # listening ports in the shape of the other host inventories
    assert {"proto": "tcp", "address": "0.0.0.0", "port": 3389} == {k: v for k, v in next(
        s for s in inv["listening"] if s["port"] == 3389 and s["address"] == "0.0.0.0").items() if k != "pid"}


def test_what_could_not_be_read_is_listed_not_left_out():
    """An account that is not an administrator, a module that is not there: the part is in ``not_read`` with the
    error the host gave. (What a standard account reads on a real host is not measured: the runners are
    administrators.)"""
    raw = _raw("windows-server-2022")
    raw["administrator"] = False
    raw["users"] = {"ok": False, "error": "AccessDeniedException: Access denied"}
    del raw["firewall"]
    raw["version"]["value"] = [{k: v for k, v in raw["version"]["value"][0].items() if k != "UBR"}]
    inv = windows.parse(raw, "lab", 1)
    assert inv["administrator"] is False
    assert inv["not_read"] == [{"what": "users", "error": "AccessDeniedException: Access denied"},
                               {"what": "firewall", "error": "not in the output"}]
    assert inv["windows"]["users"] == [] and inv["windows"]["firewall"] == []
    assert inv["os"]["build"] is None and inv["os"]["current_build"] == "20348"      # no UBR: the build is not made up
    raw["listening"] = {"ok": False, "error": "CimException: denied"}
    assert windows.parse(raw, "lab", 1)["listening"] is None                         # not read is not "no port"
    with pytest.raises(ValueError, match="not the output of the Windows inventory script"):
        windows.parse({"format": "aisec-host-inventory"}, "lab")


def test_one_object_is_read_as_a_list_of_one():
    """ConvertTo-Json writes a single object as an object: the 2025 host has one administrator."""
    raw = _raw("windows-server-2025")
    raw["administrators"]["value"] = raw["administrators"]["value"][0]
    assert len(windows.parse(raw, "lab", 1)["windows"]["administrators"]) == 1


# the rules on hardening settings, Defender and scheduled tasks (#470 to #474)
HARDENING = ("wdigest|lsa-protection|lm-hash|ntlm-level|blank-passwords|uac|elevation|always-install|autologon|defender"
             "|task-program|windows-settings|windows-task")


def _findings(inv: dict, services: bool = False, sharing: bool = False, hardening: bool = False) -> dict:
    """The findings by rule. Those on the services (#412), those on shares, the SMB server and WinRM (#451, #452,
    #453) and those on hardening settings, Defender and scheduled tasks (#470 to #474) have their own tests: left
    out unless asked for, so that a test on the firewall or on Remote Desktop reads as what it is about."""
    return {f.rule_id: f for f in host.parse(inv)
            if (services or "service" not in f.rule_id)
            and (sharing or not re.search("share|smb|winrm", f.rule_id))
            and (hardening or not re.search(HARDENING, f.rule_id))}


@pytest.mark.parametrize("label", ["windows-server-2022", "windows-server-2025", "windows-11"])
def test_the_real_machines_as_github_ships_them_have_remote_desktop_on_and_nothing_else(label):
    """#408. Measured before the rules: those of a Linux host reported "No host firewall detected" on a Windows
    inventory whose three firewall profiles are on. On the three real machines the firewall is on, Guest is
    disabled, every enabled account requires a password, and Remote Desktop listens on every address."""
    (finding,) = _findings(windows.parse(_raw(label), "lab", 1)).values()
    # medium since the rules of the firewall are read (#468): on these machines the network is Public and a rule
    # lets Remote Desktop in from any address
    assert finding.rule_id == "host-windows-remote-desktop-enabled" and finding.severity.label == "medium"
    assert finding.location == "port 3389" and finding.public is True and finding.source == "recon-host"
    assert "the registry says Remote Desktop is enabled (fDenyTSConnections is 0)" in finding.description
    assert ("Windows Firewall lets port 3389 in from any address on the Public profile, the profile in use. Public is "
            "how Windows classes the network: a filter outside the host is not seen.") in finding.description
    assert finding.evidence == "fDenyTSConnections: 0; firewall: any-public (rule RemoteDesktop-UserMode-In-TCP)"


def test_a_windows_host_set_wrong_is_told_so():
    inv = windows.parse(_raw("windows-server-2025"), "lab", 1)
    inv["windows"]["firewall"][2]["enabled"] = "False"
    inv["windows"]["firewall_active"][2]["enabled"] = "False"          # the Public profile, in effect too
    for user in inv["windows"]["users"]:
        if user["sid"].endswith("-501"):
            user["enabled"] = True                     # the Guest account; it has never had a password set
    inv["listening"].append({"proto": "tcp", "address": "0.0.0.0", "port": 6379, "pid": 4})
    found = _findings(inv)
    assert sorted(found) == ["host-sensitive-port-public", "host-windows-account-without-password",
                             "host-windows-firewall-off", "host-windows-guest-enabled", "host-windows-remote-desktop-enabled"]
    firewall = found["host-windows-firewall-off"]
    assert firewall.title == "Windows Firewall is off for the Public profile" and firewall.severity.label == "medium"
    assert "Set-NetFirewallProfile -Profile Public -Enabled True" in firewall.description
    # with a profile off nothing on the host filters Remote Desktop when that profile is active: one level up
    assert found["host-windows-remote-desktop-enabled"].severity.label == "medium"
    assert ("Windows Firewall is off on the Public profile, the profile in use: nothing on the host filters it there"
            in found["host-windows-remote-desktop-enabled"].description)
    assert found["host-windows-guest-enabled"].severity.label == "medium" and found["host-windows-guest-enabled"].category == "identity"
    # the rule a Linux host has for a database bound to every address, with what Windows adds
    # an inventory that holds the id of the process that listens and not its name: the port is what was seen (#663)
    assert found["host-sensitive-port-public"].title == "Port 6379 listens on a public address (usually: Redis)"
    assert "holds the id of the process and not its name" in found["host-sensitive-port-public"].description
    assert "Windows Firewall is off on the Public profile, the profile in use" in found["host-sensitive-port-public"].description
    assert found["host-sensitive-port-public"].evidence == "firewall: off"
    # Guest, enabled, not required to have a password, and none was ever set
    account = found["host-windows-account-without-password"]
    assert account.severity.label == "medium" and "No password was ever set for: Guest" in account.description
    assert "net user <name> /passwordreq:yes" in account.description
    # a port that listens on the machine itself only is not exposed
    local = windows.parse(_raw("windows-server-2025"), "lab", 1)
    local["listening"] = [{**s, "address": "127.0.0.1"} for s in local["listening"]]
    assert _findings(local) == {}


def test_an_account_made_with_a_password_carries_the_flag_and_is_a_weak_sign():
    """Read on a real Windows Server 2025 (#400): the account the job made with New-LocalUser and a password says
    that a password is not required, and has a date for its password."""
    inv = windows.parse(_raw("windows-server-2025-standard"), "lab", 1)
    made = next(u for u in inv["windows"]["users"] if u["name"] == "labuser")
    assert made["enabled"] is True and made["password_required"] is False and made["password_last_set"]
    account = _findings(inv)["host-windows-account-without-password"]
    assert account.severity.label == "low" and account.title == "1 enabled local account is not required to have a password"
    assert "Each of them has had a password set" in account.description and "labuser" in account.evidence
    # disabled accounts with the same flag (Guest and DefaultAccount, on every real machine) are not reported
    assert all(u["enabled"] is False for u in inv["windows"]["users"] if u["name"] in ("Guest", "DefaultAccount"))


def test_a_part_the_rules_need_and_that_was_not_read_is_not_silence():
    raw = _raw("windows-server-2022")
    raw["firewall"] = {"ok": False, "error": "CimException: Access denied"}
    raw["users"] = {"ok": False, "error": "AccessDeniedException: Access denied."}
    found = _findings(windows.parse(raw, "lab", 1))
    assert sorted(found) == ["host-windows-remote-desktop-enabled", "not-tested:windows-firewall", "not-tested:windows-users"]
    blind = found["not-tested:windows-firewall"]
    assert blind.severity.label == "info" and blind.tags == ["host", "not-tested"]
    assert blind.title == "Windows host: the firewall profiles not looked at"
    assert "could not be read on the host (CimException: Access denied)" in blind.description
    # a profile that is neither on nor off (a value Group Policy leaves aside) is not decided
    odd = windows.parse(_raw("windows-server-2022"), "lab", 1)
    odd["windows"]["firewall_active"][0]["enabled"] = "NotConfigured"      # the profiles in effect are the ones read
    assert "Domain (NotConfigured) is neither True nor False" in _findings(odd)["not-tested:windows-firewall"].description
    # the port listens although the registry says Remote Desktop is off: reported, and the contradiction is said
    odd["windows"]["remote_desktop"]["fDenyTSConnections"] = 1
    assert "yet the port listens: a Group Policy can set it elsewhere" in _findings(odd)["host-windows-remote-desktop-enabled"].description


def test_the_script_is_shipped_ascii_and_only_reads():
    text = windows.script()
    assert text.isascii() and '"aisec-windows-raw/1"' in text
    commands = set(re.findall(r"\b([A-Z][a-z]+-[A-Z][A-Za-z]+)\b", text))
    assert commands <= {"Get-ItemProperty", "Get-ComputerInfo", "Get-HotFix", "Get-CimInstance", "Get-LocalGroupMember",
                        "Get-LocalUser", "Get-NetFirewallProfile", "Get-SmbShare", "Get-NetTCPConnection", "Get-Service",
                        "Select-Object", "Where-Object", "ConvertTo-Json", "Read-Part",
                        "Get-Acl", "Test-Path", "Split-Path", "Read-Rules",    # the rights on a path: read (#412)
                        # who may reach a share, how the SMB server is set (#451, #452), what WinRM accepts (#453)
                        "Get-SmbShareAccess", "Get-SmbServerConfiguration", "Get-Item", "Get-ChildItem",
                        # the firewall in effect: its profiles, the networks, the inbound rules and their filters (#468)
                        "Get-NetConnectionProfile", "Get-NetFirewallRule", "Get-NetFirewallPortFilter",
                        "Get-NetFirewallAddressFilter", "Get-NetFirewallApplicationFilter",
                        "Get-NetFirewallServiceFilter", "Get-NetFirewallSecurityFilter", "ForEach-Object",
                        # Defender's state and exclusions, the scheduled tasks (#473, #474)
                        "Get-MpComputerStatus", "Get-MpPreference", "Get-ScheduledTask", "Join-Path",
                        # the name of the process that holds a listening socket: a reading (#670)
                        "Get-Process"}, commands
    # What must never leave a host (#472, #474): the password kept for automatic logon is told by the name of its
    # value, which is in the list of values the script does not read, and the arguments of a scheduled task, which
    # can hold a secret, are not read at all.
    assert '$never_read = @("DefaultPassword")' in text
    assert 'if ($present -and ($never_read -notcontains $name)) { $value = "$($key.GetValue($name))" }' in text
    assert text.count("GetValue(") == 1 and ".Arguments" not in text and "DefaultUserName" not in text
    assert not re.search(r"(?m)^[^#\n]*[^-]>\s*\S", text.replace("-ge", "").replace("-gt", ""))      # no redirection to a file


class _Runner:
    host = "localhost"

    def __init__(self, out: str, code: int = 0):
        self.out, self.code, self.scripts = out, code, []

    def run_script(self, text: str):
        self.scripts.append(text)
        return self.code, self.out


def test_the_collector_runs_the_script_once_and_reads_its_json():
    text = (FIXTURES / "host" / "windows-server-2025-windows-raw.json").read_text()
    runner = _Runner("\ufeff" + text)
    inv = windows.WindowsRecon(runner, "srv").collect()
    assert runner.scripts == [windows.script()] and inv["host"] == "srv" and inv["os"]["build"] == "26100.34034"
    for out in ("", "'Get-ComputerInfo' is not recognized", "{ not json"):
        with pytest.raises(ConnectionError, match="returned no JSON"):
            windows.WindowsRecon(_Runner(out, 1), "srv").collect()


def test_recon_host_local_on_a_windows_host(tmp_path, capsys, monkeypatch):
    text = (FIXTURES / "host" / "windows-server-2022-windows-raw.json").read_text()
    monkeypatch.setattr("aisec.collectors.host.linux.platform.system", lambda: "Windows")
    monkeypatch.setattr(windows.PowerShellRunner, "run_script", lambda self, script: (0, text))
    out = tmp_path / "host.json"
    assert main(["recon", "host", "--local", "--name", "srv-2022", "--out", str(out)]) == 0
    printed = capsys.readouterr().out
    # 5 before the hardening settings were read. With them: LSASS is not a protected process (#470), and two things
    # GitHub sets on its images (#471)
    # ... and the password its account is logged on with, kept in the registry (#472)
    # ... and Defender as GitHub sets it on its server images: real-time protection off, both drives excluded (#473)
    assert "host srv-2022: 12 finding(s)" in printed and "[low] LSASS does not run as a protected process" in printed
    assert "[medium] Microsoft Defender's real-time protection is off" in printed
    assert "[medium] Microsoft Defender excludes the whole drive C: from scanning" in printed
    assert "[high] A password is kept in the registry for automatic logon" in printed
    assert "[medium] A local administrator who connects over the network gets full rights" in printed
    assert "[low] Administrators elevate without being asked" in printed
    assert "[medium] Remote Desktop is enabled and listens on every address" in printed   # let in from any address
    assert "[low] The SMB server does not require signing" in printed     # shipped that way; no rule lets port 445 in
    assert "[low] WinRM accepts Basic authentication" in printed                   # how GitHub's image is set
    assert "[low] The program of the service Apache can be replaced by Authenticated Users" in printed
    assert "[low] The path of the service EpicOnlineServices has a space and no quotes" in printed
    inv = json.loads(out.read_text())
    assert inv["os"]["build"] == "20348.6019" and inv["host"] == "srv-2022"
    # the script answered nothing that can be read: said in a line, exit 2
    monkeypatch.setattr(windows.PowerShellRunner, "run_script", lambda self, script: (1, "boom"))
    assert main(["recon", "host", "--local", "--out", str(tmp_path / "x.json")]) == 2
    assert "nothing was read: the inventory script returned no JSON (exit code 1): boom" in capsys.readouterr().err
    assert not (tmp_path / "x.json").exists()


def test_what_a_standard_account_reads_is_the_same_inventory_less_two_command_lines():
    """#400. The fixture is what an account in the Users group only got on a real Windows Server 2025: every part
    is read but what the WinRM service accepts (#453), which the WSMan drive gives to an administrator. Windows
    does not give it the command line and the account of two system services."""
    raw = json.loads((FIXTURES / "host" / "windows-server-2025-standard-windows-raw.json").read_text())
    inv = windows.parse(raw, "srv", 1)
    assert inv["administrator"] is False
    assert [(entry["what"], entry["error"].split(":")[0]) for entry in inv["not_read"]] == [
        ("firewall_rules", "CimException"),                    # "Access is denied": the rules of the firewall (#468)
        ("winrm_settings", "ItemNotFoundException"), ("winrm_listeners", "ItemNotFoundException")]
    assert inv["os"]["build"] and inv["os"]["name"] == "Windows Server 2025 Datacenter"
    assert inv["listening"] and inv["windows"]["updates"]["installed"] and inv["windows"]["firewall"]
    blind = sorted(s["name"] for s in inv["windows"]["services"] if not s["command"])
    assert blind == ["LSM", "NetSetupSvc"]
    assert all(s["account"] is None for s in inv["windows"]["services"] if s["name"] in blind)
    as_admin = windows.parse(json.loads((FIXTURES / "host" / "windows-server-2025-windows-raw.json").read_text()), "srv", 1)
    assert as_admin["administrator"] is True and all(s["command"] for s in as_admin["windows"]["services"])


# ------------------------------------------------- how Remote Desktop authenticates and encrypts (#411)
def test_the_real_machines_require_network_level_authentication_and_tls():
    """What Win32_TSGeneralSetting returned on the three real machines as GitHub ships them: a user must be
    authenticated before a session, the security layer is 2, the encryption level 3 on the servers and 2 on
    Windows 11, each set on the host. No rule on these fires (the test above: Remote Desktop only)."""
    for label, level in (("windows-server-2022", 3), ("windows-server-2025", 3), ("windows-11", 2)):
        inv = windows.parse(_raw(label), "lab", 1)
        assert inv["windows"]["remote_desktop_settings"] == [{
            "terminal": "RDP-Tcp", "user_authentication_required": 1, "security_layer": 2, "min_encryption_level": level,
            "set_by": {"user_authentication_required": 0, "security_layer": 0, "min_encryption_level": 0}}]
        assert inv["not_read"] == []
    # an account that is not an administrator reads them too (measured on a real Windows Server 2025)
    standard = windows.parse(_raw("windows-server-2025-standard"), "lab", 1)
    assert standard["administrator"] is False and standard["windows"]["remote_desktop_settings"][0]["security_layer"] == 2


def test_a_real_machine_set_wrong_on_purpose_fires_every_rule():
    """The fixture is the real output of a throwaway Windows Server 2025: the Public firewall profile off, Guest
    enabled, two accounts made with New-LocalUser, and Remote Desktop set weak with the three methods Microsoft
    documents. After SetSecurityLayer(0), "RDP Security Layer", the class reads 0: the page of the class, which
    numbers the layers 1, 2, 3, is one off, and the machine is followed."""
    inv = windows.parse(_raw("windows-server-2025-misconfigured"), "lab", 1)
    assert inv["windows"]["remote_desktop_settings"][0] == {
        "terminal": "RDP-Tcp", "user_authentication_required": 0, "security_layer": 0, "min_encryption_level": 1,
        "set_by": {"user_authentication_required": 0, "security_layer": 0, "min_encryption_level": 0}}
    found = _findings(inv)
    assert sorted(found) == [
        "host-windows-account-without-password", "host-windows-firewall-off", "host-windows-guest-enabled",
        "host-windows-remote-desktop-enabled", "host-windows-remote-desktop-low-encryption",
        "host-windows-remote-desktop-no-nla", "host-windows-remote-desktop-security-layer"]
    assert all(f.severity.label == "medium" for f in found.values())
    nla = found["host-windows-remote-desktop-no-nla"]
    assert nla.title == "Remote Desktop does not require Network Level Authentication (RDP-Tcp)"
    assert nla.evidence == "UserAuthenticationRequired: 0 (set on the host)" and nla.location == "port 3389"
    assert "native RDP encryption" in found["host-windows-remote-desktop-security-layer"].description
    assert "data sent from the server to the client is not encrypted" in found["host-windows-remote-desktop-low-encryption"].description
    # the two accounts the job made: one never had a password, one has one and carries the flag all the same
    account = found["host-windows-account-without-password"]
    assert account.evidence == ("password_required: False for Guest, nopw-user, pw-user; password never set: Guest, nopw-user")


def test_remote_desktop_settings_that_cannot_be_told_are_not_given_a_meaning():
    inv = windows.parse(_raw("windows-server-2025"), "lab", 1)
    listener = inv["windows"]["remote_desktop_settings"][0]
    # a Group Policy that sets the value is named: the fix is not on the host
    listener.update(user_authentication_required=0)
    listener["set_by"]["user_authentication_required"] = 1
    assert _findings(inv)["host-windows-remote-desktop-no-nla"].evidence == "UserAuthenticationRequired: 0 (set by a Group Policy)"
    # the value the page of the class gives to a layer that does not exist in the method's numbering, and no value
    listener.update(user_authentication_required=1, security_layer=4, min_encryption_level=None)
    found = _findings(inv)
    assert sorted(found) == ["host-windows-remote-desktop-enabled", "not-tested:windows-remote-desktop-settings"]
    assert "RDP-Tcp: SecurityLayer is 4, MinEncryptionLevel is None" in found["not-tested:windows-remote-desktop-settings"].description
    # the part could not be read, or the inventory was written before it was read: said, once
    raw = _raw("windows-server-2025")
    raw["remote_desktop_settings"] = {"ok": False, "error": "CimException: Invalid namespace"}
    blind = _findings(windows.parse(raw, "lab", 1))["not-tested:windows-remote-desktop-settings"]
    assert "could not be read on the host (CimException: Invalid namespace)" in blind.description
    old = windows.parse(_raw("windows-server-2025"), "lab", 1)
    del old["windows"]["remote_desktop_settings"]
    assert "one written before aisec read it" in _findings(old)["not-tested:windows-remote-desktop-settings"].description
    # Remote Desktop does not listen: its settings are not a finding
    quiet = windows.parse(_raw("windows-server-2025-misconfigured"), "lab", 1)
    quiet["listening"] = [s for s in quiet["listening"] if s["port"] != 3389]
    assert not [rule for rule in _findings(quiet) if "remote-desktop" in rule]


# ------------------------------------------------- services an account without rights can take over (#412)
def test_what_githubs_own_machines_show_of_their_services():
    """Read on the real machines as GitHub ships them. The Apache service, disabled, runs as LocalSystem a program
    in a folder made at the root of the system drive: Authenticated Users can write it. On two of the three, a
    service has a path with a space and no quotes, under Program Files, where none of the files Windows would try
    first can be created."""
    for label, unquoted in (("windows-server-2022", True), ("windows-server-2025", False), ("windows-11", True)):
        inv = windows.parse(_raw(label), "lab", 1)
        found = {f.rule_id: f for f in host.parse(inv) if "service" in f.rule_id}
        assert sorted(found) == ["host-windows-service-program-writable"] + (["host-windows-service-unquoted-path"] if unquoted else [])
        apache = found["host-windows-service-program-writable"]
        assert apache.title == "The program of the service Apache can be replaced by Authenticated Users"
        assert apache.severity.label == "low" and apache.location == "service Apache"       # the service is disabled
        assert apache.evidence == "C:\\tools\\Apache24\\bin\\httpd.exe: Authenticated Users may write"
        assert "It runs as LocalSystem (start: Disabled)." in apache.description
        if unquoted:
            weak = found["host-windows-service-unquoted-path"]
            assert weak.title == "The path of the service EpicOnlineServices has a space and no quotes"
            assert weak.severity.label == "low" and "it is a weakness to correct, not a way in found" in weak.description
            assert weak.evidence.startswith("tried first: C:\\Program.exe, C:\\Program Files.exe, C:\\Program Files (x86)\\Epic.exe")
    # what the root of the system drive grants on a real machine: folders may be created there, not files
    root = next(e for e in inv["windows"]["service_paths"] if e["path"] == "C:\\")
    assert host_windows.who_may_write(root) == ([], False)
    assert [(r["sid"], r["rights_text"], r["propagation"]) for r in root["rules"] if r["sid"] == "S-1-5-11"] == [
        ("S-1-5-11", "-536805376", "InheritOnly"), ("S-1-5-11", "AppendData", "None")]
    made_there = next(e for e in inv["windows"]["service_paths"] if e["path"] == "C:\\tools")
    assert host_windows.who_may_write(made_there) == (["Authenticated Users"], False)


def test_the_service_made_on_the_machine_set_wrong_is_a_way_in():
    """The job made a service whose path has a space and no quotes, in a folder made at the root of the drive:
    its program can be replaced, and one of the files Windows tries first can be created."""
    inv = windows.parse(_raw("windows-server-2025-misconfigured"), "lab", 1)
    made = next(s for s in inv["windows"]["services"] if s["name"] == "aisec-unquoted")
    assert made["command"] == "C:\\aisec svc dir\\service host.exe -run" and made["account"] == "LocalSystem"
    found = [f for f in host.parse(inv) if "service" in f.rule_id and "aisec-unquoted" in f.title]
    assert sorted((f.rule_id, f.severity.label) for f in found) == [
        ("host-windows-service-program-writable", "high"), ("host-windows-service-unquoted-path", "high")]
    unquoted = next(f for f in found if f.rule_id == "host-windows-service-unquoted-path")
    assert unquoted.title.endswith("has a space and no quotes, and a file Windows tries first can be created")
    assert unquoted.evidence == "C:\\aisec svc dir\\service.exe (Authenticated Users may create it)"
    assert "C:\\aisec.exe, C:\\aisec svc.exe, C:\\aisec svc dir\\service.exe before the program" in unquoted.description
    # the two files Windows tries at the root cannot be created: the root lets them create folders only
    assert "C:\\aisec.exe (" not in unquoted.evidence


def test_how_a_command_line_is_read_as_windows_reads_it():
    assert host_windows.program_of('"C:\\tools\\Apache24\\bin\\httpd.exe" -k runservice') == ("C:\\tools\\Apache24\\bin\\httpd.exe", True)
    assert host_windows.program_of("C:\\Windows\\System32\\svchost.exe -k netsvcs -p") == ("C:\\Windows\\System32\\svchost.exe", False)
    assert host_windows.program_of("C:\\Program Files\\Sub Dir\\Program.EXE /run") == ("C:\\Program Files\\Sub Dir\\Program.EXE", False)
    assert host_windows.program_of("\\SystemRoot\\System32\\drivers\\afd.sys") == (None, False) == host_windows.program_of(None)
    # Microsoft's own example: "c:\program files\sub dir\program name"
    assert host_windows.tried_first("c:\\program files\\sub dir\\program name.exe") == [
        "c:\\program.exe", "c:\\program files\\sub.exe", "c:\\program files\\sub dir\\program.exe"]


def test_what_cannot_be_decided_of_a_service_is_said():
    # an account that is not an administrator is not given the command line of two system services (#400)
    standard = {f.rule_id: f for f in host.parse(windows.parse(_raw("windows-server-2025-standard"), "lab", 1))}
    blind = standard["not-tested:windows-service-paths"]
    assert blind.description == ("2 service(s) these rules could not decide: LSM (no command line was read); "
                                 "NetSetupSvc (no command line was read).")
    inv = windows.parse(_raw("windows-server-2025"), "lab", 1)
    apache = next(e for e in inv["windows"]["service_paths"] if e["path"].endswith("httpd.exe"))
    # a rule that denies and one that allows are not weighed: not decided, not reported as a way in
    apache["rules"].append({"sid": "S-1-5-32-545", "type": "Deny", "rights": 2, "rights_text": "WriteData",
                            "inherited": False, "inheritance": "None", "propagation": "None"})
    found = _findings(inv, services=True)
    assert "host-windows-service-program-writable" not in found
    assert "Apache (a rule denies writing" in found["not-tested:windows-service-paths"].description
    # the rights could not be read; the program is not there and its folder is open
    apache["rules"], apache["error"] = [], "UnauthorizedAccessException: Access is denied"
    assert "the rights on C:\\tools\\Apache24\\bin\\httpd.exe were not read: UnauthorizedAccessException" in (
        _findings(inv, services=True)["not-tested:windows-service-paths"].description)
    apache["error"], apache["exists"] = None, False
    missing = _findings(inv, services=True)["host-windows-service-program-missing"]
    assert missing.title == "The program of the service Apache does not exist and Authenticated Users can create it"
    # a service that is started by the system and runs as LocalSystem: high; as another account: medium
    for service in inv["windows"]["services"]:
        if service["name"] == "Apache":
            service["start_mode"] = "Auto"
    assert _findings(inv, services=True)["host-windows-service-program-missing"].severity.label == "high"
    for service in inv["windows"]["services"]:
        if service["name"] == "Apache":
            service["account"] = "NT AUTHORITY\\LocalService"
    assert _findings(inv, services=True)["host-windows-service-program-missing"].severity.label == "medium"
    # the part was not read, or the inventory was written before it: said, and no rule on the services
    old = windows.parse(_raw("windows-server-2025"), "lab", 1)
    del old["windows"]["service_paths"]
    assert "one written before aisec read it" in _findings(old, services=True)["not-tested:windows-service-paths"].description
    raw = _raw("windows-server-2025")
    raw["service_paths"] = {"ok": False, "error": "RuntimeException: boom"}
    assert "could not be read on the host (RuntimeException: boom)" in (
        _findings(windows.parse(raw, "lab", 1), services=True)["not-tested:windows-service-paths"].description)


# ---------------------------------------------------------------- a Windows host reached over SSH (#410)
FAKE_SSH = """#!{python}
# Stands for `ssh` and for the host behind it: it answers the one question and the PowerShell command as the real
# hosts of the CI did, and keeps what it was sent.
import os, sys
args = sys.argv[1:]
command = args[args.index("--") + 1]
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(command + "\\n")
kind = os.environ["FAKE_HOST"]
if kind == "hangs":
    import time
    time.sleep(20)
if command == "echo %OS% $env:OS":
    # what the real hosts wrote: cmd.exe, Windows PowerShell as the shell OpenSSH starts, and `sh` on a Linux machine
    sys.stdout.write({{"linux": "%OS% :OS\\n", "powershell-shell": "%OS%\\r\\nWindows_NT\\r\\n"}}.get(
        kind, "Windows_NT $env:OS\\r\\n"))
    sys.exit(0)
if kind == "linux" and command == "uname -r":      # a Linux host answers at least this; the rest it leaves empty
    sys.stdout.write("6.8.0-45-generic\\n")
if command.startswith("powershell.exe "):
    with open(os.environ["FAKE_STDIN"], "wb") as kept:
        kept.write(sys.stdin.buffer.read())
    if kind in ("windows", "powershell-shell"):
        with open(os.environ["FAKE_RAW"], "rb") as raw:
            sys.stdout.buffer.write(raw.read())
    elif kind == "other":
        sys.stdout.write('{{"format": "something-else", "version": 3}}')
sys.exit(0)
"""


@pytest.fixture()
def over_ssh(tmp_path, monkeypatch):
    """`ssh` replaced by a stand-in; returns (set what the host is, the commands it was sent, what arrived on its
    standard input)."""
    import stat
    import sys

    binary = tmp_path / "bin" / "ssh"
    binary.parent.mkdir()
    binary.write_text(FAKE_SSH.format(python=sys.executable))
    binary.chmod(binary.stat().st_mode | stat.S_IEXEC)
    log, received = tmp_path / "ssh.log", tmp_path / "stdin.bin"
    monkeypatch.setenv("PATH", f"{binary.parent}:/usr/bin:/bin")
    monkeypatch.setenv("FAKE_LOG", str(log))
    monkeypatch.setenv("FAKE_STDIN", str(received))
    monkeypatch.setenv("FAKE_RAW", str(FIXTURES / "host" / "windows-server-2025-windows-raw.json"))

    def host_is(kind: str) -> None:
        monkeypatch.setenv("FAKE_HOST", kind)
        log.unlink(missing_ok=True)
        received.unlink(missing_ok=True)

    return host_is, (lambda: log.read_text().splitlines() if log.exists() else []), received


@pytest.mark.posix("its fake program is a shell script")
def test_a_remote_windows_host_gets_the_script_on_its_standard_input(tmp_path, capsys, over_ssh):
    """Read on real hosts first (the CI, Windows Server 2022, 2025 and Windows 11 over their loopback): cmd.exe, the
    shell OpenSSH starts, writes Windows_NT for %OS%, and powershell.exe run with `-Command -` returns the inventory
    for a script that arrives on its standard input. Nothing is written on the host."""
    host_is, sent, received = over_ssh
    out = tmp_path / "inv.json"
    target = ["recon", "host", "--target", "ssh://wens@127.0.0.1:2222", "--name", "win-1", "--out", str(out)]
    host_is("windows")
    assert main(target) == 0
    inv = json.loads(out.read_text())
    assert inv["format"] == "aisec-host-inventory" and inv["host"] == "win-1" and inv["os"]["id"] == "windows"
    assert "Windows Server 2025" in inv["os"]["name"]
    # one question, then one command: no quote and no special character for the shell that answers to change
    assert sent() == ["echo %OS% $env:OS", "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -"]
    assert windows.REMOTE_POWERSHELL == sent()[1] and not re.search(r"""["'&|<>^%$]""", windows.REMOTE_POWERSHELL)
    assert received.read_bytes() == windows.script().encode("ascii")      # the script, byte for byte, and nothing else
    assert "win-1" in capsys.readouterr().out
    # told what the host is, aisec does not ask
    host_is("windows")
    assert main([*target, "--os", "windows"]) == 0 and sent() == [windows.REMOTE_POWERSHELL]
    # with Windows PowerShell as the shell OpenSSH starts, the answer has another shape and tells the same
    host_is("powershell-shell")
    assert main(target) == 0 and sent() == [windows.ASK_WINDOWS, windows.REMOTE_POWERSHELL]
    assert json.loads(out.read_text())["os"]["id"] == "windows"


@pytest.mark.posix("its fake program is a shell script")
def test_a_linux_host_is_read_as_before_and_is_never_sent_powershell(tmp_path, over_ssh):
    from aisec.collectors.host.linux import COMMANDS

    host_is, sent, received = over_ssh
    out = tmp_path / "inv.json"
    target = ["recon", "host", "--target", "ssh://wens@127.0.0.1:2222", "--out", str(out)]
    host_is("linux")
    assert main(target) == 0
    commands = sent()
    assert commands[0] == windows.ASK_WINDOWS and set(COMMANDS.values()) <= set(commands)
    assert not [c for c in commands if "powershell" in c] and not received.exists()
    assert json.loads(out.read_text())["os"].get("id") != "windows"
    host_is("linux")
    assert main([*target, "--os", "linux"]) == 0 and windows.ASK_WINDOWS not in sent()


@pytest.mark.posix("its fake program is a shell script")
@pytest.mark.parametrize("kind, said", [("other", "not the output of the Windows inventory script"),
                                        ("silent", "the inventory script returned no JSON")])
def test_a_host_that_answers_something_else_was_not_read(tmp_path, capsys, over_ssh, kind, said):
    """A host that answers the question and then returns something else, or nothing, is not an inventory with
    nothing in it: the command says so and exits 2."""
    host_is, sent, _ = over_ssh
    out = tmp_path / "inv.json"
    host_is(kind)
    assert main(["recon", "host", "--target", "ssh://wens@127.0.0.1:2222", "--out", str(out)]) == 2
    printed = capsys.readouterr()
    assert printed.out == "" and printed.err.startswith("nothing was read: ") and said in printed.err
    assert not out.exists() and len(sent()) == 2


@pytest.mark.posix("its fake program is a shell script")
def test_the_scope_guard_and_the_scheduled_collector_hold_for_a_windows_host(tmp_path, over_ssh):
    from aisec import collect
    from aisec.collectors.host.linux import SshRunner
    from aisec.core.kb import KnowledgeBase
    from aisec.core.scope import ScopeError
    from aisec.orchestrator import Config

    host_is, sent, _ = over_ssh
    host_is("windows")
    # a host that is not a lab host is refused before anything is sent, Windows or not
    with pytest.raises(ScopeError, match="not a lab host"):
        windows.remote(SshRunner("ssh://ops@203.0.113.10"), os="windows")
    assert sent() == []
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                 intel_dir=str(tmp_path / "intel"), collect=[
                     {"kind": "recon-host", "name": "win-lab", "target": "ssh://wens@127.0.0.1:2222"},
                     {"kind": "recon-host", "name": "win-told", "target": "ssh://wens@127.0.0.1:2222", "os": "windows"},
                     {"kind": "recon-host", "name": "win-prod", "target": "ssh://ops@203.0.113.10", "os": "windows"}])
    kb = KnowledgeBase(cfg.kb_path)
    produced = collect.run_collectors(cfg, kb)
    read = {json.loads(p.read_text())["host"]: json.loads(p.read_text())["os"]["id"] for p in produced}
    assert read == {"win-lab": "windows", "win-told": "windows"}
    assert any(e["action"] == "win-prod:error" and "not a lab host" in e["detail"] for e in kb.events())
    # asked once for the host that was not told, never for the one that was
    assert sent().count(windows.ASK_WINDOWS) == 1 and sent().count(windows.REMOTE_POWERSHELL) == 2


@pytest.mark.posix("its fake program is a shell script")
def test_a_host_that_stops_answering_was_not_read_and_is_not_a_crash(over_ssh):
    """Seen on a real host: a command that never returns ended in a traceback. It is a host that was not read."""
    from aisec.collectors.host.linux import HostRecon, SshRunner

    host_is, _, _ = over_ssh
    host_is("hangs")
    runner = SshRunner("ssh://wens@127.0.0.1:2222", timeout=1)
    with pytest.raises(ConnectionError, match=r"no answer in 1 s to `echo %OS%"):
        windows.remote(runner, os="auto")
    with pytest.raises(ConnectionError, match="no answer in 1 s to `cat /etc/os-release`"):
        HostRecon(runner, "lab").collect()
    with pytest.raises(ConnectionError, match="no answer in 1 s to `powershell.exe"):
        runner.run_with_input(windows.REMOTE_POWERSHELL, b"x", timeout=1)


# ------------------------------------------------- shares, the SMB server and WinRM (#451, #452, #453)
def _sharing(inv: dict) -> dict:
    return {rule: f for rule, f in _findings(inv, sharing=True).items() if re.search("share|smb|winrm", rule)}


def test_what_githubs_own_machines_answer_of_their_shares_their_smb_server_and_winrm():
    """Read on the three real machines as GitHub ships them. Only administrative shares, each open to
    Administrators, Backup Operators and Interactive: no finding. The SMB server does not require signing on Windows
    Server 2022 and 2025 and does on Windows 11; SMB 1 is off on all. WinRM runs, listens on every address over HTTP
    and HTTPS, refuses unencrypted traffic and accepts Basic."""
    for label, signing in (("windows-server-2022", False), ("windows-server-2025", False), ("windows-11", True)):
        inv = windows.parse(_raw(label), "lab", 1)
        w = inv["windows"]
        assert inv["not_read"] == [] and w["share_paths"] == []
        assert sorted({(e["account"], e["sid"], e["type"], e["right"]) for e in w["share_access"]}) == [
            ("BUILTIN\\Administrators", "S-1-5-32-544", "Allow", "Full"),
            ("BUILTIN\\Backup Operators", "S-1-5-32-551", "Allow", "Full"),
            ("NT AUTHORITY\\INTERACTIVE", "S-1-5-4", "Allow", "Full")]
        assert {e["share"] for e in w["share_access"]} == {"ADMIN$", "C$", "D$", "IPC$"}
        assert w["smb_server"] == {"smb1_enabled": False, "smb2_enabled": True, "signing_required": signing,
                                   "encrypt_data": False, "reject_unencrypted_access": True}
        assert w["winrm"]["settings"] == WINRM and w["winrm"]["listeners"] == LISTENERS
        found = _sharing(inv)
        assert sorted(found) == ([] if signing else ["host-windows-smb-signing-not-required"]) + ["host-windows-winrm-basic-auth"]
        basic = found["host-windows-winrm-basic-auth"]
        assert basic.severity.label == "low" and basic.category == "identity" and basic.location == "WinRM service"
        assert basic.evidence == ("Basic: true; AllowUnencrypted: false; listeners: HTTPS 5986 on *, HTTP 5985 on *; "
                                  "firewall, port 5985: limited; firewall, port 5986: any-public")
        assert "Windows Firewall lets port 5985 in from LocalSubnet only, on the Public profile" in basic.description
        assert "This host refuses unencrypted traffic" in basic.description
        if not signing:
            unsigned = found["host-windows-smb-signing-not-required"]
            # low on these machines: no rule of the firewall names the port of file sharing
            assert unsigned.severity.label == "low"
            assert unsigned.evidence == "RequireSecuritySignature: False; firewall, port 445: none"
            assert "No rule of Windows Firewall names port 445 on the Public profile" in unsigned.description
            assert "It is how Windows Server is shipped" in unsigned.description
            assert "Set-SmbServerConfiguration -RequireSecuritySignature $true" in unsigned.description


def test_the_shares_and_winrm_of_the_machine_set_wrong():
    """The real output of the throwaway Windows Server 2025 of the CI: a share that gives Everyone full control of
    a folder Authenticated Users may modify, a share Everyone may read on a folder only administrators write,
    signing not required, and WinRM told to accept unencrypted traffic while it accepts Basic. SMB 1 could not be
    turned on there ("The specified service does not exist"): its rule has no real machine behind it."""
    inv = windows.parse(_raw("windows-server-2025-misconfigured"), "lab", 1)
    w = inv["windows"]
    assert inv["not_read"] == [] and w["smb_server"]["smb1_enabled"] is False
    assert [(e["share"], e["account"], e["sid"], e["right"]) for e in w["share_access"] if e["share"].startswith("aisec")] == [
        ("aisec-open", "Everyone", "S-1-1-0", "Full"), ("aisec-read", "Everyone", "S-1-1-0", "Read")]
    assert [p["path"] for p in w["share_paths"]] == ["C:\\aisec open share", "C:\\aisec read share"]
    found = host.parse(inv)
    by_rule = {}
    for finding in found:
        by_rule.setdefault(finding.rule_id, []).append(finding)
    assert sorted(rule for rule in by_rule if re.search("share|smb|winrm", rule)) == [
        "host-windows-share-open-to-everyone", "host-windows-share-writable-by-everyone",
        "host-windows-smb-signing-not-required", "host-windows-winrm-basic-auth", "host-windows-winrm-unencrypted"]
    (writable,) = by_rule["host-windows-share-writable-by-everyone"]
    assert writable.severity.label == "medium" and writable.location == "share aisec-open"
    assert writable.title == "The share aisec-open can be changed by Everyone"
    assert writable.evidence == ("share: Everyone: Allow Full; folder C:\\aisec open share: writable by Authenticated Users")
    assert "both have to allow it, and both do" in writable.description
    (readable,) = by_rule["host-windows-share-open-to-everyone"]
    assert readable.severity.label == "low" and readable.title == "The share aisec-read can be read by Everyone"
    assert readable.evidence == "Everyone: Allow Read"
    (clear,) = by_rule["host-windows-winrm-unencrypted"]
    assert clear.severity.label == "high" and clear.title == "WinRM accepts unencrypted traffic and Basic authentication"
    assert clear.evidence == ("AllowUnencrypted: true; Basic: true; listeners: HTTPS 5986 on *, HTTP 5985 on *; "
                              "firewall, port 5985: off; firewall, port 5986: off")
    assert "a password can cross the network as it is" in clear.description
    (basic,) = by_rule["host-windows-winrm-basic-auth"]
    assert basic.severity.label == "low" and "This host refuses unencrypted traffic" not in basic.description


def test_a_share_is_writable_only_when_the_share_and_its_folder_both_say_so():
    def with_share(change=None):
        inv = windows.parse(_raw("windows-server-2025-misconfigured"), "lab", 1)
        if change:
            change(inv["windows"])
        return _sharing(inv)

    # the share lets Everyone change it and the folder lets no broad group write: the folder is what holds
    def closed_folder(w):
        w["share_paths"][0]["rules"] = [r for r in w["share_paths"][0]["rules"] if r["sid"] != "S-1-5-11"]
    found = with_share(closed_folder)
    assert "host-windows-share-writable-by-everyone" not in found
    limited = found["host-windows-share-open-to-everyone"]
    assert limited.severity.label == "low"

    # the folder was not read, or a rule denies writing there: not decided, and said
    def unread_folder(w):
        w["share_paths"][0].update(error="UnauthorizedAccessException: Access is denied", rules=[])
    found = with_share(unread_folder)
    assert "host-windows-share-writable-by-everyone" not in found
    assert "aisec-open (the share lets Everyone change it, and who may write its folder C:\\aisec open share was not read: " \
           "UnauthorizedAccessException: Access is denied)" in found["not-tested:windows-share-access"].description

    def denied(w):
        w["share_paths"][0]["rules"].append({"sid": "S-1-5-32-545", "type": "Deny", "rights": 2, "propagation": "None"})
    found = with_share(denied)
    assert "host-windows-share-writable-by-everyone" not in found
    assert "a rule denies writing" in found["not-tested:windows-share-access"].description

    # a Deny entry on the share itself, or a right that is not one of the three: not decided
    def share_denies(w):
        w["share_access"].append({"share": "aisec-open", "account": "BUILTIN\\Guests", "sid": "S-1-5-32-546",
                                  "type": "Deny", "right": "Full"})
    found = with_share(share_denies)
    assert "host-windows-share-writable-by-everyone" not in found
    assert "its permissions deny a group anyone is in" in found["not-tested:windows-share-access"].description

    # a share given to one group of the host, or to an account: nothing to say
    def narrow(w):
        for entry in w["share_access"]:
            if entry["share"].startswith("aisec"):
                entry.update(account="WIN-LAB\\backup", sid="S-1-5-21-0-0-0-1005")
    assert not [rule for rule in with_share(narrow) if "share" in rule]

    # the users of a domain are a group anyone is in (their SID ends in 513)
    def domain(w):
        for entry in w["share_access"]:
            if entry["share"] == "aisec-open":
                entry.update(account="CORP\\Domain Users", sid="S-1-5-21-1-2-3-513", right="Change")
    assert with_share(domain)["host-windows-share-writable-by-everyone"].title == "The share aisec-open can be changed by Domain Users"

    # who may reach the shares was not read, or the inventory is older than this: said once, no rule runs
    raw = _raw("windows-server-2025-misconfigured")
    raw["share_access"] = {"ok": False, "error": "CimException: Access is denied"}
    found = _sharing(windows.parse(raw, "lab", 1))
    assert not [rule for rule in found if rule.startswith("host-windows-share")]
    assert "who may reach the 2 share(s) of the host could not be read (CimException: Access is denied)" in \
        found["not-tested:windows-share-access"].description
    old = windows.parse(_raw("windows-server-2025-misconfigured"), "lab", 1)
    del old["windows"]["share_access"]
    assert "one written before aisec read it" in _sharing(old)["not-tested:windows-share-access"].description
    assert host_windows.network_group("S-1-5-4") is None            # Interactive: who signs in on the machine itself


def test_the_smb_server_rules_and_what_they_do_not_decide():
    inv = windows.parse(_raw("windows-server-2025"), "lab", 1)
    inv["windows"]["smb_server"].update(smb1_enabled=True, signing_required=True)
    found = _sharing(inv)
    assert "host-windows-smb-signing-not-required" not in found
    smb1 = found["host-windows-smb1-enabled"]
    assert smb1.severity.label == "medium" and smb1.evidence == "EnableSMB1Protocol: True"
    assert "Set-SmbServerConfiguration -EnableSMB1Protocol $false" in smb1.description
    # a value that is neither True nor False is not given a meaning
    inv["windows"]["smb_server"].update(smb1_enabled=None, signing_required="unknown")
    found = _sharing(inv)
    assert not [rule for rule in found if rule.startswith("host-windows-smb")]
    assert "EnableSMB1Protocol (None), RequireSecuritySignature ('unknown')" in found["not-tested:windows-smb-server"].description
    # the Server service does not run: nothing is shared, nothing to say
    inv = windows.parse(_raw("windows-server-2025"), "lab", 1)
    for service in inv["windows"]["services"]:
        if service["name"] == "LanmanServer":
            service["state"] = "Stopped"
    assert not [rule for rule in _sharing(inv) if "smb" in rule]
    # not read on the host: said once, with the error; an inventory older than this: said too
    raw = _raw("windows-server-2025")
    raw["smb_server"] = {"ok": False, "error": "CimException: Access is denied"}
    blind = [f for f in host.parse(windows.parse(raw, "lab", 1)) if f.rule_id == "not-tested:windows-smb-server"]
    assert len(blind) == 1 and blind[0].title == "Windows host: how the SMB server is set not looked at"
    assert "could not be read on the host (CimException: Access is denied)" in blind[0].description
    old = windows.parse(_raw("windows-server-2025"), "lab", 1)
    del old["windows"]["smb_server"]
    assert "one written before aisec read it" in _sharing(old)["not-tested:windows-smb-server"].description


def test_winrm_rules_run_where_the_service_runs_and_say_what_they_could_not_read():
    # unencrypted traffic without Basic: medium; with it: high (the machine set wrong, above)
    inv = windows.parse(_raw("windows-server-2025-misconfigured"), "lab", 1)
    inv["windows"]["winrm"]["settings"]["basic"] = False
    found = _sharing(inv)
    assert found["host-windows-winrm-unencrypted"].severity.label == "medium"
    assert found["host-windows-winrm-unencrypted"].title == "WinRM accepts unencrypted traffic"
    assert "host-windows-winrm-basic-auth" not in found
    # an account that is not an administrator, on a real Windows Server 2025: the service runs and the WSMan drive
    # does not answer. Not read is not "nothing to report".
    standard = windows.parse(_raw("windows-server-2025-standard"), "lab", 1)
    assert standard["windows"]["winrm"] == {"status": "Running", "start_type": "Automatic", "settings": None, "listeners": None}
    found = _sharing(standard)
    assert not [rule for rule in found if rule.startswith("host-windows-winrm")]
    blind = found["not-tested:windows-winrm-settings"]
    assert blind.title == "Windows host: what the WinRM service accepts not looked at"
    assert "ItemNotFoundException: Cannot find path" in blind.description and "answers an administrator" in blind.description
    # that account reads the shares and the SMB server (measured on the same machine)
    assert len(standard["windows"]["share_access"]) == 12 and standard["windows"]["smb_server"]["signing_required"] is False
    assert "host-windows-smb-signing-not-required" in found
    # the service is stopped: nothing answers, nothing to say, and nothing called "not looked at"
    stopped = windows.parse(_raw("windows-server-2025-standard"), "lab", 1)
    stopped["windows"]["winrm"]["status"] = "Stopped"
    assert not [rule for rule in _sharing(stopped) if "winrm" in rule]
    # the service runs with no listener enabled: it listens nowhere
    quiet = windows.parse(_raw("windows-server-2025"), "lab", 1)
    for listener in quiet["windows"]["winrm"]["listeners"]:
        listener["enabled"] = False
    assert not [rule for rule in _sharing(quiet) if "winrm" in rule]
    # a value that is neither true nor false is not given a meaning
    odd = windows.parse(_raw("windows-server-2025"), "lab", 1)
    odd["windows"]["winrm"]["settings"].update(basic=None)
    found = _sharing(odd)
    assert "host-windows-winrm-basic-auth" not in found
    assert "neither true nor false for Basic" in found["not-tested:windows-winrm-settings"].description


# ------------------------------------------------- the comparison the CI makes over SSH (#410, #455)
def test_the_comparison_over_ssh_tells_a_host_that_moved_from_a_reading_that_differs(tmp_path, capsys, monkeypatch):
    """#455. A real Windows Server 2025 changed the program of its services between a reading on the host and one
    over SSH taken five minutes later, and the script printed 600 identical characters of each. A second reading of
    the host itself tells a machine that moved (exit 3: read again) from SSH that reads something else (exit 1)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("windows_remote_compare", FIXTURES.parents[1] / "scripts" / "windows_remote_compare.py")
    compare = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compare)

    def run(**files) -> tuple[int, str]:
        paths = []
        for name in ("remote", "local", "after"):
            if name in files:
                (tmp_path / f"{name}.json").write_text(json.dumps(files[name]))
                paths.append(str(tmp_path / f"{name}.json"))
        monkeypatch.setattr("sys.argv", ["windows_remote_compare.py", *paths])
        return compare.main(), capsys.readouterr().out

    inv = windows.parse(_raw("windows-server-2025"), "lab", 1)
    assert run(remote=inv, local=inv)[0] == 0 and run(remote=inv, local=inv, after=inv)[0] == 0
    # the machine replaced the program of a service between its own two readings: nothing is concluded
    moved = json.loads(json.dumps(inv))
    moved["windows"]["services"][0]["command"] = "C:\\Program Files\\New\\service.exe"
    code, said = run(remote=inv, local=inv, after=moved)
    assert code == 3 and "the host changed between two readings of itself: services" in said
    assert "services, after  : 1 entry the other does not have" in said and "New\\\\\\\\service.exe" in said
    assert "nothing is concluded from these three readings" in said
    # the host held still and SSH read something else: it fails, and the entry that differs is printed
    code, said = run(remote=moved, local=inv, after=inv)
    assert code == 1 and "DIFFERENT  services" in said and "not the same: services" in said
    assert "over SSH    : 1 entry the other does not have" in said and "New\\\\\\\\service.exe" in said
    # what moves by itself on a live machine is printed, not judged
    busy = json.loads(json.dumps(inv))
    busy["listening"].append({"proto": "tcp", "address": "0.0.0.0", "port": 50001, "pid": 4})
    code, said = run(remote=busy, local=inv, after=inv)
    assert code == 0 and "not in both: ['tcp/0.0.0.0:50001']" in said


# ------------------------------------------------- where the firewall lets a port in from (#468)
def test_the_firewall_of_githubs_own_machines_as_the_rules_in_effect_read_it():
    """Read on the three real machines as GitHub ships them: the profiles block by default, the network is Public,
    Remote Desktop and WinRM over HTTPS are let in from any address, WinRM over HTTP from the local subnet only,
    and no rule names the port of file sharing. SSH has a rule on Windows Server 2025 only."""
    for label, ssh in (("windows-server-2022", "none"), ("windows-server-2025", "any-public"), ("windows-11", "none")):
        inv = windows.parse(_raw(label), "lab", 1)
        w = inv["windows"]
        assert inv["not_read"] == []
        assert w["firewall_active"] == [{"profile": name, "enabled": "True", "default_inbound": "Block",
                                         "allow_inbound_rules": "True"} for name in ("Domain", "Private", "Public")]
        assert [n["category"] for n in w["networks"]] == ["Public"]
        rdp = next(r for r in w["firewall_rules"] if r["name"] == "RemoteDesktop-UserMode-In-TCP")
        assert rdp == {"name": "RemoteDesktop-UserMode-In-TCP", "group": "Remote Desktop", "action": "Allow",
                       "profiles": ["Domain", "Private", "Public"], "protocol": "TCP", "ports": ["3389"],
                       "remote": ["Any"], "program": "C:\\Windows\\system32\\svchost.exe", "package": "",
                       "package_family": "", "app_id": "", "service": "termservice",
                       "authentication": "NotRequired", "store": "Local"}
        # The rule Windows ships for one app, on every profile, with no port, no program and no service. Windows
        # Server 2022 says which app in the package of the rule, Windows Server 2025 and Windows 11 in its package
        # family, where the package reads empty: read without it, every port of those two was "let in from any
        # address" (the first run on real machines failed on it).
        app = next(r for r in w["firewall_rules"] if r["group"] == "Desktop App Web Viewer")
        assert (app["protocol"], app["ports"], app["remote"], app["program"], app["service"]) == ("Any", ["Any"], ["Any"], "Any", "Any")
        assert app["profiles"] == ["Domain", "Private", "Public"] and not host_access._no_limit(app)
        if label == "windows-server-2022":
            assert app["package"].startswith("S-1-15-2-") and app["package_family"] == ""
        else:
            assert app["package"] == "" and app["package_family"] == "Microsoft.Win32WebViewHost_cw5n1h2txyewy"
        got = {port: host_windows.reach(host_windows.let_in(w, port)) for port in (3389, 5985, 5986, 445, 22)}
        assert got == {3389: "any-public", 5985: "limited", 5986: "any-public", 445: "none", 22: ssh}
        assert host_windows.let_in(w, 5985)["limited"] == {"Public": ["LocalSubnet"]}
        said = host_windows.how_let_in(host_windows.let_in(w, 445), 445)
        assert said.startswith("No rule of Windows Firewall names port 445 on the Public profile, the profile in use, "
                               "and the default there is to block (")
        assert "rule(s) with no port, each limited to a program or a service, are not weighed" in said


def test_each_way_a_port_is_let_in_is_told_apart():
    def verdict(change, port=6379):
        w = windows.parse(_raw("windows-server-2025"), "lab", 1)["windows"]
        change(w)
        return host_windows.let_in(w, port)

    def rule(**values):
        return {"name": "test", "group": "", "action": "Allow", "profiles": ["Any"], "protocol": "TCP",
                "ports": ["6379"], "remote": ["Any"], "program": "Any", "service": "Any", "store": "Local", **values}

    # any address, one address, a range of ports, Windows' word for the endpoint mapper
    assert host_windows.reach(verdict(lambda w: w["firewall_rules"].append(rule()))) == "any-public"
    one = verdict(lambda w: w["firewall_rules"].append(rule(remote=["192.0.2.10"])))
    assert host_windows.reach(one) == "limited" and one["limited"] == {"Public": ["192.0.2.10"]}
    assert "from 192.0.2.10 only, on the Public profile" in host_windows.how_let_in(one, 6379)
    assert host_windows.reach(verdict(lambda w: w["firewall_rules"].append(rule(ports=["6000-7000"])))) == "any-public"
    assert host_windows.reach(verdict(lambda w: None, 135)) == "any-public"           # real rules of this host name 135
    assert host_access._names_port(rule(ports=["RPCEPMap"]), 135) and not host_access._names_port(rule(ports=["RPC"]), 135)
    # a rule that blocks wins over what allows: not decided for which addresses, and said
    both = verdict(lambda w: w["firewall_rules"].extend([rule(), rule(name="stop", action="Block")]))
    assert host_windows.reach(both) == "blocked" and "a rule of Windows Firewall blocks port 6379" in host_windows.how_let_in(both, 6379)
    # a rule for another profile than the one in use, another protocol, another port: none names it here
    for other in (rule(profiles=["Private"]), rule(protocol="UDP"), rule(ports=["6380"]), rule(ports=["Any"])):
        assert host_windows.reach(verdict(lambda w, other=other: w["firewall_rules"].append(other))) == "none"
    # the network on a Private profile: let in from any address, without the word Public
    private = verdict(lambda w: (w["networks"].__setitem__(0, {"interface": "Ethernet", "category": "Private"}),
                                 w["firewall_rules"].append(rule())))
    assert host_windows.reach(private) == "any" and "Public is how Windows" not in host_windows.how_let_in(private, 6379)
    # a domain network is the Domain profile; two networks are two profiles in use
    domain = verdict(lambda w: w["networks"].append({"interface": "Ethernet 2", "category": "DomainAuthenticated"}), 3389)
    assert domain["profiles"] == ["Domain", "Public"] and domain["any"] == ["Domain", "Public"]
    assert "a profile in use" in host_windows.how_let_in(domain, 3389)
    # the firewall off on the profile in use, or a profile that allows by default
    def off(w):
        w["firewall_active"][2]["enabled"] = "False"
    assert host_windows.reach(verdict(off)) == "off"
    def allows(w):
        w["firewall_active"][2]["default_inbound"] = "Allow"
    assert host_windows.reach(verdict(allows)) == "any-public"
    # a rule with no port, no program, no service and no app package is for every port ...
    everything = rule(name="all", protocol="Any", ports=["Any"], package="", package_family="", app_id="",
                      remote=["192.0.2.20"])
    opened = verdict(lambda w: w["firewall_rules"].append(everything), 445)
    assert host_windows.reach(opened) == "limited" and opened["limited"] == {"Public": ["192.0.2.20"]} and opened["rules"] == ["all"]
    assert host_windows.reach(verdict(lambda w: w["firewall_rules"].append({**everything, "remote": ["Any"]}), 445)) == "any-public"
    # ... one made for an app (its package), a program or a service is not, nor one whose package was not read
    # (the package is how Windows Server 2022 says it, the package family how Windows Server 2025 and 11 do)
    for limit in ({"package": "S-1-15-2-1"}, {"package_family": "Microsoft.Win32WebViewHost_cw5n1h2txyewy"},
                  {"app_id": "tag"}, {"program": "C:\\Windows\\system32\\svchost.exe"}, {"service": "rpcss"}):
        assert host_windows.reach(verdict(lambda w, limit=limit: w["firewall_rules"].append({**everything, **limit}), 445)) == "none"
    for missing in ("package", "package_family", "app_id"):
        unread = {key: value for key, value in everything.items() if key != missing}
        assert host_windows.reach(verdict(lambda w, unread=unread: w["firewall_rules"].append(unread), 445)) == "none"
    # a rule that requires authentication lets IPsec peers in, not any address
    secure = verdict(lambda w: w["firewall_rules"].append(rule(authentication="Required")))
    assert host_windows.reach(secure) == "limited" and secure["limited"] == {"Public": ["peers that authenticate with IPsec"]}
    assert "in from peers that authenticate with IPsec only, on the Public profile" in host_windows.how_let_in(secure, 6379)
    # a profile that ignores its rules: what its default says, for every port
    def ignores(w):
        w["firewall_active"][2]["allow_inbound_rules"] = "False"
    shut = verdict(ignores, 3389)
    assert host_windows.reach(shut) == "shut" and host_windows.closed(shut)
    assert "ignores every inbound rule and blocks what comes in (AllowInboundRules is False)" in host_windows.how_let_in(shut, 3389)
    def ignores_and_allows(w):
        w["firewall_active"][2].update(allow_inbound_rules="False", default_inbound="Allow")
    assert host_windows.reach(verdict(ignores_and_allows, 445)) == "any-public"


def test_what_cannot_be_told_of_the_firewall_is_said_with_its_reason():
    # an account that is not an administrator, on a real Windows Server 2025: the profiles and the network are read,
    # the rules are refused. Nothing is concluded, and the finding says why.
    standard = windows.parse(_raw("windows-server-2025-standard"), "lab", 1)
    assert standard["windows"]["firewall_rules"] is None and len(standard["windows"]["firewall_active"]) == 3
    unread = {e["what"]: e["error"] for e in standard["not_read"]}
    verdict = host_windows.let_in(standard["windows"], 3389, unread)
    assert verdict["known"] is False and host_windows.reach(verdict) == "unknown"
    assert host_windows.how_let_in(verdict, 3389).startswith(
        "Whether Windows Firewall lets it in is not known: its rules in effect were not read (CimException: Access is denied")
    desktop = _findings(standard)["host-windows-remote-desktop-enabled"]
    assert desktop.severity.label == "low" and "is not known: its rules in effect were not read" in desktop.description
    # ... and the signing finding keeps its level: not known is not "nothing reaches it"
    assert _sharing(standard)["host-windows-smb-signing-not-required"].severity.label == "medium"
    # an inventory written before the rules were read
    old = windows.parse(_raw("windows-server-2025"), "lab", 1)
    del old["windows"]["firewall_rules"]
    assert "one written before aisec read them" in host_windows.how_let_in(host_windows.let_in(old["windows"], 3389), 3389)
    # a category Windows does not document, no network at all, a profile that says neither on nor off
    for change in (lambda w: w["networks"].__setitem__(0, {"interface": "x", "category": "Other"}),
                   lambda w: w["networks"].clear(),
                   lambda w: w["firewall_active"][2].__setitem__("enabled", "NotConfigured")):
        w = windows.parse(_raw("windows-server-2025"), "lab", 1)["windows"]
        change(w)
        assert host_windows.let_in(w, 3389)["known"] is False


def test_the_findings_follow_where_the_port_is_let_in_from():
    def desktop(change):
        inv = windows.parse(_raw("windows-server-2025"), "lab", 1)
        change(inv["windows"])
        return _findings(inv)["host-windows-remote-desktop-enabled"]

    def only_from(w):
        for r in w["firewall_rules"]:
            if "3389" in r["ports"]:
                r["remote"] = ["198.51.100.0/24"]
    limited = desktop(only_from)
    assert limited.severity.label == "low" and "in from 198.51.100.0/24 only, on the Public profile" in limited.description

    def no_rule(w):
        w["firewall_rules"] = [r for r in w["firewall_rules"] if "3389" not in r["ports"]]
    closed = desktop(no_rule)
    assert closed.severity.label == "info" and closed.evidence == "fDenyTSConnections: 0; firewall: none"
    assert "No rule of Windows Firewall names port 3389 on the Public profile" in closed.description

    def private(w):
        w["networks"][0]["category"] = "Private"
    assert desktop(private).severity.label == "low"                # any address, on a network Windows classes as private
    # a sensitive port that listens everywhere and that no rule names: at most low; with a rule, its own level
    inv = windows.parse(_raw("windows-server-2025"), "lab", 1)
    inv["listening"].append({"proto": "tcp", "address": "0.0.0.0", "port": 6379, "pid": 4})
    redis = _findings(inv)["host-sensitive-port-public"]
    assert redis.severity.label == "low" and redis.evidence == "firewall: none"
    inv["windows"]["firewall_rules"].append({"name": "redis", "action": "Allow", "profiles": ["Any"], "protocol": "TCP",
                                             "ports": ["6379"], "remote": ["Any"]})
    opened = _findings(inv)["host-sensitive-port-public"]
    assert opened.severity > redis.severity and opened.evidence == "firewall: any-public"
    assert "Windows Firewall lets port 6379 in from any address on the Public profile" in opened.description


def test_the_rules_set_on_purpose_on_a_real_machine_are_each_told_apart():
    """A real Windows Server 2025 on which the CI made six rules: a port from any address, one from one address,
    one allowed and blocked, a range on the Private profile, one for IPsec peers, and a rule with no limit but
    its address (192.0.2.20, a documentation address)."""
    inv = windows.parse(_raw("windows-server-2025-firewall"), "lab", 1)
    w = inv["windows"]
    made = {r["name"]: r for r in w["firewall_rules"] if r["name"].startswith("aisec-")}
    assert sorted(made) == ["aisec-all", "aisec-allow", "aisec-any", "aisec-block", "aisec-ipsec", "aisec-one", "aisec-range"]
    assert made["aisec-ipsec"]["authentication"] == "Required" and made["aisec-any"]["authentication"] == "NotRequired"
    assert host_access._no_limit(made["aisec-all"]) and made["aisec-all"]["remote"] == ["192.0.2.20"]
    assert (made["aisec-range"]["ports"], made["aisec-range"]["profiles"]) == (["9200-9210"], ["Private"])

    def told(port):
        verdict = host_windows.let_in(w, port)
        return host_windows.reach(verdict), verdict["limited"].get("Public")

    # with the rule for every port: what no rule named is let in from its address
    assert told(6379) == ("any-public", None)
    assert told(6380) == ("limited", ["192.0.2.10", "192.0.2.20"])
    assert told(6381) == ("blocked", None)
    assert told(6382) == ("limited", ["192.0.2.20", "peers that authenticate with IPsec"])
    assert told(9205) == ("limited", ["192.0.2.20"]) and told(445) == ("limited", ["192.0.2.20"])
    # without it
    w["firewall_rules"] = [r for r in w["firewall_rules"] if r["name"] != "aisec-all"]
    assert told(6380) == ("limited", ["192.0.2.10"]) and told(6382) == ("limited", ["peers that authenticate with IPsec"])
    assert told(9205) == ("none", None) and told(445) == ("none", None) and told(3389) == ("any-public", None)


# ------------------------------------------------- hardening settings of the registry (#470, #471, #472)
CREDENTIALS = "wdigest|lsa-protection|lm-hash|ntlm-level|blank-passwords"


def _hardening(inv: dict, only: str = HARDENING) -> dict:
    return {rule: f for rule, f in _findings(inv, hardening=True).items() if re.search(HARDENING, rule) and re.search(only, rule)}


def _with(label: str, **values) -> dict:
    """A real inventory with registry settings changed: ``lsa__NoLMHash="0"`` sets one, ``None`` removes it."""
    inv = windows.parse(_raw(label), "lab", 1)
    for key, value in values.items():
        inv["windows"]["settings"][key.replace("__", ".")] = {"present": value is not None, "value": value, "error": None}
    return inv


def test_the_credential_settings_of_githubs_own_machines():
    """Read on the three real machines: WDigest is not set, the LM hash is not stored, the LAN Manager level is not
    set, blank passwords are limited to the console. LSASS is asked to run as a protected process on Windows 11
    only: a Windows Server ships without it."""
    for label, protected in (("windows-server-2022", None), ("windows-server-2025", None), ("windows-11", "2")):
        inv = windows.parse(_raw(label), "lab", 1)
        settings = inv["windows"]["settings"]
        assert settings["wdigest.UseLogonCredential"] == {"present": False, "value": None, "error": None}
        assert settings["lsa.NoLMHash"] == {"present": True, "value": "1", "error": None}
        assert settings["lsa.LmCompatibilityLevel"]["present"] is False and settings["lsa.LimitBlankPasswordUse"]["value"] == "1"
        assert host_windows.setting(inv["windows"], "lsa.RunAsPPL") == protected
        found = _hardening(inv, CREDENTIALS)
        assert sorted(found) == ([] if protected else ["host-windows-lsa-protection-off"])
        if not protected:
            lsa = found["host-windows-lsa-protection-off"]
            assert lsa.severity.label == "low" and lsa.evidence == "RunAsPPL: absent" and lsa.category == "identity"
            assert "a Windows Server ships without it, as real ones show" in lsa.description
    # an account that is not an administrator reads the same values, on a real Windows Server 2025
    standard = windows.parse(_raw("windows-server-2025-standard"), "lab", 1)
    assert standard["windows"]["settings"] == windows.parse(_raw("windows-server-2025"), "lab", 1)["windows"]["settings"]


def test_each_credential_setting_set_wrong_is_told_with_microsofts_text():
    found = _hardening(_with("windows-11", wdigest__UseLogonCredential="1", lsa__NoLMHash="0", lsa__LmCompatibilityLevel="1",
                             lsa__LimitBlankPasswordUse="0", lsa__RunAsPPL="0"), CREDENTIALS)
    assert {rule: f.severity.label for rule, f in found.items()} == {
        "host-windows-wdigest-cleartext": "high", "host-windows-lsa-protection-off": "low",
        "host-windows-lm-hash-stored": "medium", "host-windows-ntlm-level-low": "medium",
        "host-windows-blank-passwords-over-network": "medium"}
    wdigest = found["host-windows-wdigest-cleartext"]
    assert "WDigest will store credentials in memory" in wdigest.description and wdigest.evidence == "UseLogonCredential: 1"
    assert "LmCompatibilityLevel is 1" in found["host-windows-ntlm-level-low"].description
    assert found["host-windows-lm-hash-stored"].evidence == "NoLMHash: 0"
    # the documented defaults, set in so many words, are not findings; nor is LSA protection of either kind
    for safe in (dict(wdigest__UseLogonCredential="0", lsa__LmCompatibilityLevel="3", lsa__RunAsPPL="1"),
                 dict(lsa__LmCompatibilityLevel="5", lsa__RunAsPPL="2", lsa__NoLMHash="1", lsa__LimitBlankPasswordUse="1")):
        assert _hardening(_with("windows-server-2025", **safe), CREDENTIALS) == {}


def test_settings_that_were_not_read_are_said_and_decide_nothing():
    # an inventory written before the settings were read
    old = windows.parse(_raw("windows-server-2025"), "lab", 1)
    del old["windows"]["settings"]
    blind = _hardening(old)["not-tested:windows-settings"]
    assert blind.severity.label == "info" and "are not in the inventory (one written before aisec read them)" in blind.description
    assert _hardening(old, CREDENTIALS) == {}
    # the part failed on the host
    raw = _raw("windows-server-2025")
    raw["settings"] = {"ok": False, "error": "SecurityException: Requested registry access is not allowed."}
    failed = _hardening(windows.parse(raw, "lab", 1))
    assert "(SecurityException: Requested registry access is not allowed.)" in failed["not-tested:windows-settings"].description
    assert "host-windows-lsa-protection-off" not in failed
    # a key that could not be opened: its settings are not decided (not "absent"), the others are
    partial = windows.parse(_raw("windows-server-2025"), "lab", 1)
    partial["windows"]["settings"]["lsa.RunAsPPL"] = {"present": False, "value": None, "error": "SecurityException: denied"}
    found = _hardening(partial)
    assert "lsa.RunAsPPL (SecurityException: denied)" in found["not-tested:windows-settings"].description
    assert "host-windows-lsa-protection-off" not in found


ELEVATION = "uac-off|remote-uac|elevation-without|always-install"


def test_what_githubs_own_machines_have_set_for_elevation():
    """Read on the three real machines, and not what Windows ships: GitHub lifts the remote restriction on local
    accounts (LocalAccountTokenFilterPolicy 1) and lets administrators elevate without a prompt
    (ConsentPromptBehaviorAdmin 0). User Account Control itself is on, and no Windows Installer policy key exists."""
    for label in ("windows-server-2022", "windows-server-2025", "windows-11"):
        inv = windows.parse(_raw(label), "lab", 1)
        w = inv["windows"]
        assert [host_windows.setting(w, f"system.{name}") for name in (
            "EnableLUA", "ConsentPromptBehaviorAdmin", "LocalAccountTokenFilterPolicy", "FilterAdministratorToken")] == ["1", "0", "1", None]
        assert w["settings"]["installer_machine.AlwaysInstallElevated"]["present"] is False
        found = _hardening(inv, ELEVATION)
        assert {rule: f.severity.label for rule, f in found.items()} == {
            "host-windows-remote-uac-filter-off": "medium", "host-windows-elevation-without-prompt": "low"}
        remote = found["host-windows-remote-uac-filter-off"]
        assert remote.evidence == "LocalAccountTokenFilterPolicy: 1" and remote.category == "identity"
        assert "1 This value builds an elevated token." in remote.description
        assert "Use this option only in the most constrained environments" in found["host-windows-elevation-without-prompt"].description


def test_each_elevation_setting_is_told_apart():
    # Microsoft's defaults: nothing to report
    assert _hardening(_with("windows-server-2025", system__ConsentPromptBehaviorAdmin="5", system__LocalAccountTokenFilterPolicy="0"), ELEVATION) == {}
    assert _hardening(_with("windows-server-2025", system__ConsentPromptBehaviorAdmin=None, system__LocalAccountTokenFilterPolicy=None), ELEVATION) == {}
    # User Account Control off: said once, not also as "no prompt"
    off = _hardening(_with("windows-server-2025", system__EnableLUA="0", system__LocalAccountTokenFilterPolicy=None), ELEVATION)
    assert list(off) == ["host-windows-uac-off"] and off["host-windows-uac-off"].severity.label == "high"
    assert off["host-windows-uac-off"].evidence == "EnableLUA: 0"
    # AlwaysInstallElevated is in effect when both sides are 1: high then, half of a setting otherwise
    both = _hardening(_with("windows-server-2025", installer_machine__AlwaysInstallElevated="1", installer_user__AlwaysInstallElevated="1"),
                      "always-install")["host-windows-always-install-elevated"]
    assert both.severity.label == "high" and both.title == "Windows Installer installs any package with system rights"
    assert both.evidence == "machine: 1; user that ran the inventory: 1" and "under both" in both.description
    half = _hardening(_with("windows-server-2025", installer_machine__AlwaysInstallElevated="1"), "always-install")["host-windows-always-install-elevated"]
    assert half.severity.label == "low" and half.title == "AlwaysInstallElevated is set for the machine (half of the setting)"
    assert half.evidence == "machine: 1; user that ran the inventory: absent" and "the one of the other accounts is not read" in half.description
    # the user side alone, or the machine side at 0, is not the setting
    assert _hardening(_with("windows-server-2025", installer_user__AlwaysInstallElevated="1"), "always-install") == {}
    assert _hardening(_with("windows-server-2025", installer_machine__AlwaysInstallElevated="0", installer_user__AlwaysInstallElevated="1"), "always-install") == {}


def test_the_password_kept_for_automatic_logon_is_told_by_its_presence_and_never_read():
    """GitHub's own images log their account on automatically, with its password in the registry: read on the three
    real machines, as an administrator and as an account that is not one. The fixtures hold no value for it,
    because the script never read one."""
    for label in ("windows-server-2022", "windows-server-2025", "windows-11", "windows-server-2025-standard"):
        raw = _raw(label)
        stored = next(row for row in raw["settings"]["value"] if row["name"] == "DefaultPassword")
        assert stored == {"id": "winlogon", "name": "DefaultPassword", "key_found": True, "present": True, "value": None, "error": None}
        inv = windows.parse(raw, "lab", 1)
        assert inv["windows"]["settings"]["winlogon.DefaultPassword"] == {"present": True, "value": None, "error": None}
        assert host_windows.setting(inv["windows"], "winlogon.AutoAdminLogon") == "1"
        (finding,) = _hardening(inv, "autologon").values()
        assert finding.rule_id == "host-windows-autologon-password-stored" and finding.severity.label == "high"
        assert finding.evidence == "DefaultPassword: present (not read); AutoAdminLogon: 1"
        assert "can be remotely read by the Authenticated Users group" in finding.description
        assert "aisec did not read the value" in finding.description and finding.location == "registry: Winlogon"
    # a value left behind while automatic logon is off: still a password in clear, one level down
    left = _hardening(_with("windows-server-2025", winlogon__AutoAdminLogon="0"), "autologon")["host-windows-autologon-password-stored"]
    assert left.severity.label == "medium" and "it may be a password left behind" in left.description
    # automatic logon on and no such value: the password is kept elsewhere, which is not reported as a clear one
    inv = windows.parse(_raw("windows-server-2025"), "lab", 1)
    inv["windows"]["settings"]["winlogon.DefaultPassword"] = {"present": False, "value": None, "error": None}
    assert _hardening(inv, "autologon") == {}


# ------------------------------------------------------------------------------- Microsoft Defender (#473)
def _defender(inv: dict) -> list:
    return sorted((f.rule_id.replace("host-windows-defender-", ""), f.severity.label, f.location)
                  for f in host.parse(inv) if "defender" in f.rule_id)


def test_defender_as_githubs_own_machines_have_it():
    """Read on the three real machines. GitHub turns real-time protection off on its two server images and leaves
    it on, with tamper protection, on Windows 11, whose signatures were ten days old that day; the three exclude
    both drives from scanning."""
    drives = [("exclusion-wide", "medium", "Defender exclusion C:\\"), ("exclusion-wide", "medium", "Defender exclusion D:\\")]
    for label in ("windows-server-2022", "windows-server-2025"):
        inv = windows.parse(_raw(label), "lab", 1)
        status = inv["windows"]["defender"]
        assert (status["running_mode"], status["antivirus"], status["real_time"], status["tamper_protected"]) == ("Normal", "True", "False", "False")
        assert inv["windows"]["defender_preferences"] == {"disable_realtime": "True", "exclusion_paths": ["C:\\", "D:\\"],
                                                          "exclusion_extensions": [], "exclusion_processes": []}
        assert _defender(inv) == drives + [("realtime-off", "medium", "Microsoft Defender")]
        off = next(f for f in host.parse(inv) if f.rule_id == "host-windows-defender-realtime-off")
        assert off.evidence == "RealTimeProtectionEnabled: False; behaviour monitoring: False; tamper protection: False"
        assert "We recommend that you enable Windows Defender to use real-time protection" in off.description
    eleven = windows.parse(_raw("windows-11"), "lab", 1)
    assert (eleven["windows"]["defender"]["real_time"], eleven["windows"]["defender"]["tamper_protected"]) == ("True", "True")
    assert _defender(eleven) == drives + [("signatures-out-of-date", "low", "Microsoft Defender")]
    old = next(f for f in host.parse(eleven) if f.rule_id == "host-windows-defender-signatures-out-of-date")
    # Microsoft's own flag, with the age Defender gives: no threshold of aisec's
    assert old.evidence == "AntivirusSignatureAge: 10; DefenderSignaturesOutOfDate: True" and "10 day(s) old" in old.description
    drive = next(f for f in host.parse(eleven) if f.location == "Defender exclusion C:\\")
    assert drive.title == "Microsoft Defender excludes the whole drive C: from scanning"
    assert "You can specify a folder to exclude all the files under the folder" in drive.description


def test_what_an_account_that_is_not_an_administrator_reads_of_defender():
    """A real Windows Server 2025: the state is read, the exclusions are hidden ("N/A: Must be an administrator to
    view exclusions"). Said as not looked at, and no exclusion is concluded."""
    inv = windows.parse(_raw("windows-server-2025-standard"), "lab", 1)
    assert inv["windows"]["defender_preferences"]["exclusion_paths"] == ["N/A: Must be an administrator to view exclusions"]
    assert _defender(inv) == [("not-tested:windows-defender-preferences", "info", ""), ("realtime-off", "medium", "Microsoft Defender")]
    hidden = next(f for f in host.parse(inv) if f.rule_id == "not-tested:windows-defender-preferences")
    assert "does not show its exclusions to this account (N/A: Must be an administrator to view exclusions)" in hidden.description


def test_each_state_of_defender_is_told_apart():
    def changed(change) -> dict:
        inv = windows.parse(_raw("windows-server-2025"), "lab", 1)
        change(inv["windows"])
        return inv

    # in passive mode Defender stands beside another antivirus: its real-time protection being off is not a
    # finding, and which antivirus protects the host is said as not looked at. The same when it does not run.
    for mode in ("Passive", "EDR Block Mode", "Not running", ""):
        inv = changed(lambda w, mode=mode: w["defender"].update(running_mode=mode))
        assert ("realtime-off", "medium", "Microsoft Defender") not in _defender(inv)
        blind = next(f for f in host.parse(inv) if f.rule_id == "not-tested:windows-defender-status")
        assert f"(AMRunningMode: {mode or 'not given'})" in blind.description and "was not looked at" in blind.description
    # real-time protection on: nothing but the drives
    assert [rule for rule, _, _ in _defender(changed(lambda w: w["defender"].update(real_time="True")))] == ["exclusion-wide", "exclusion-wide"]
    # Defender did not answer, or the inventory was written before it was read: not looked at, never "no antivirus"
    raw = _raw("windows-server-2025")
    raw["defender_status"] = {"ok": False, "error": "CommandNotFoundException: Get-MpComputerStatus is not recognized"}
    assert _defender(windows.parse(raw, "lab", 1)) == [("not-tested:windows-defender-status", "info", "")]
    del raw["defender_status"]
    absent = windows.parse(raw, "lab", 1)
    assert _defender(absent) == [("not-tested:windows-defender-status", "info", "")]
    # an excluded folder: a finding when the groups any account is in can write it, none when they cannot
    def folder(rules):
        def change(w):
            w["defender_preferences"]["exclusion_paths"] = ["C:\\build cache"]
            w["defender_exclusions"] = [{"path": "C:\\build cache", "kind": "folder", "exists": True, "error": None, "rules": rules}]
        return change
    write = {"sid": "S-1-5-32-545", "type": "Allow", "rights": 1245631, "rights_text": "Modify, Synchronize", "inherited": True,
             "inheritance": "ContainerInherit, ObjectInherit", "propagation": "None"}
    open_folder = _defender(changed(folder([write])))
    assert open_folder == [("exclusion-wide", "medium", "Defender exclusion C:\\build cache"), ("realtime-off", "medium", "Microsoft Defender")]
    title = next(f.title for f in host.parse(changed(folder([write]))) if f.location == "Defender exclusion C:\\build cache")
    assert title == "Microsoft Defender excludes a folder that Users can write"
    read_only = dict(write, rights=1179817, rights_text="ReadAndExecute, Synchronize")
    assert _defender(changed(folder([read_only]))) == [("realtime-off", "medium", "Microsoft Defender")]
    assert _defender(changed(folder([write, dict(write, type="Deny")]))) == [("realtime-off", "medium", "Microsoft Defender")]


# ------------------------------------------------------ scheduled tasks that run with high rights (#474)
def _task_findings(inv: dict) -> list:
    return sorted((f.rule_id, f.severity.label, f.location) for f in host.parse(inv) if re.search("task-program|windows-task", f.rule_id))


def test_the_tasks_of_githubs_own_machines_and_who_may_write_their_programs():
    """Read on the three real machines: the tasks that run as SYSTEM or with the highest run level, their program
    resolved (an environment variable expanded, quotes removed), and nobody but administrators able to replace one.
    The fixtures keep the tasks whose program is outside the Windows folder and a few under it."""
    for label in ("windows-server-2022", "windows-server-2025", "windows-11"):
        inv = windows.parse(_raw(label), "lab", 1)
        tasks = {t["name"]: t for t in inv["windows"]["tasks"]}
        assert all(t["resolved"] and (t["sid"] in ("S-1-5-18", "S-1-5-19", "S-1-5-20") or t["run_level"] == "Highest") for t in tasks.values())
        # GitHub's own agent, as SYSTEM and as the account of the image (renamed in the fixture), both with the highest level
        assert (tasks["primer"]["user"], tasks["primer"]["sid"], tasks["primer"]["program"]) == (
            "SYSTEM", "S-1-5-18", "C:\\ProgramData\\GitHub\\Primer\\primer.exe")
        agent = tasks["HostedComputeAgent"]
        assert (agent["user"], agent["sid"], agent["run_level"]) == ("labadmin", "S-1-5-21-0-0-0-500", "Highest")
        # a quoted program is read without its quotes
        updater = next(t for t in tasks.values() if "GoogleUpdater" in t["path"])
        assert updater["execute"].startswith('"C:\\Program Files (x86)\\Google\\') and not updater["program"].startswith('"')
        # no argument of any task is in the inventory
        assert all(set(t) == {"path", "name", "user", "sid", "group", "run_level", "execute", "program", "resolved"} for t in tasks.values())
        known = {e["path"].lower(): e for e in inv["windows"]["task_paths"]}
        program = known["c:\\programdata\\github\\primer\\primer.exe"]
        assert program["exists"] and host_windows.who_may_write(program) == ([], False)
        # its folder lets Users create files, the program itself cannot be replaced: not a finding of this rule
        assert host_windows.who_may_write(known["c:\\programdata\\github\\primer"]) == (["Users"], False)
        assert _task_findings(inv) == []


def test_a_task_whose_program_can_be_replaced_is_a_way_up():
    def changed(change) -> dict:
        inv = windows.parse(_raw("windows-server-2025"), "lab", 1)
        change(inv["windows"])
        return inv

    write = {"sid": "S-1-5-11", "type": "Allow", "rights": 1245631, "rights_text": "Modify, Synchronize", "inherited": True,
             "inheritance": "None", "propagation": "None"}

    def entry(w, path):
        return next(e for e in w["task_paths"] if e["path"].lower() == path.lower())

    # the program of a task that runs as SYSTEM can be written by a group any account is in: high
    as_system = changed(lambda w: entry(w, "C:\\ProgramData\\GitHub\\Primer\\primer.exe")["rules"].append(write))
    assert _task_findings(as_system) == [("host-windows-task-program-writable", "high", "task \\primer")]
    finding = next(f for f in host.parse(as_system) if f.rule_id == "host-windows-task-program-writable")
    assert finding.title == "The program of the scheduled task \\primer can be replaced by Authenticated Users"
    assert "It runs as SYSTEM, with the highest run level." in finding.description
    assert finding.evidence == "C:\\ProgramData\\GitHub\\Primer\\primer.exe: Authenticated Users may write"
    # ... of a task that runs as an account with the highest run level: medium
    as_admin = changed(lambda w: entry(w, "C:\\ProgramData\\GitHub\\HostedComputeAgent\\hosted-compute-agent")["rules"].append(write))
    assert _task_findings(as_admin) == [("host-windows-task-program-writable", "medium", "task \\HostedComputeAgent")]
    # a deny rule beside the allow rule: not decided, and said
    denied = changed(lambda w: entry(w, "C:\\ProgramData\\GitHub\\Primer\\primer.exe")["rules"].extend([write, dict(write, type="Deny")]))
    assert _task_findings(denied) == [("not-tested:windows-task-paths", "info", "")]
    assert "a rule denies writing" in next(f.description for f in host.parse(denied) if f.rule_id == "not-tested:windows-task-paths")

    # the program is not there and its folder lets such a group create it
    def gone(w):
        entry(w, "C:\\ProgramData\\GitHub\\Primer\\primer.exe").update(exists=False, rules=[])
    missing = changed(gone)
    assert _task_findings(missing) == [("host-windows-task-program-missing", "high", "task \\primer")]
    assert "not found; its folder: Users may create files" in next(f.evidence for f in host.parse(missing) if "missing" in f.rule_id)
    # a real one: on each machine a task of Windows names a program that does not exist, in a folder nobody but
    # administrators can create in. Nothing to report.
    real = windows.parse(_raw("windows-server-2025"), "lab", 1)
    absent = [e["path"] for e in real["windows"]["task_paths"] if not e["exists"]]
    assert absent == ["C:\\Windows\\system32\\MusNotification.exe"] and _task_findings(real) == []

    # a program given as a name with no folder that is not in System32, rights that were not read: not decided
    def unresolved(w):
        w["tasks"][0].update(execute="helper.exe", program="helper.exe", resolved=False)
    blind = next(f for f in host.parse(changed(unresolved)) if f.rule_id == "not-tested:windows-task-paths")
    assert "its program, helper.exe, is a name with no folder that is not in System32" in blind.description
    unread = next(f for f in host.parse(changed(lambda w: w["task_paths"].clear())) if f.rule_id == "not-tested:windows-task-paths")
    assert "scheduled task(s) this rule could not decide" in unread.description and "were not read" in unread.description


def test_tasks_that_were_not_read_are_said():
    # an account that is not an administrator sees fewer tasks, on a real Windows Server 2025: what it sees is read
    standard = windows.parse(_raw("windows-server-2025-standard"), "lab", 1)
    assert standard["windows"]["tasks"] and "tasks" not in {e["what"] for e in standard["not_read"]}
    assert {t["user"] for t in standard["windows"]["tasks"]} == {"SYSTEM"} and _task_findings(standard) == []
    # an inventory written before the tasks were read; the part that failed; the rights that failed alone
    old = windows.parse(_raw("windows-server-2025"), "lab", 1)
    del old["windows"]["tasks"]
    assert _task_findings(old) == [("not-tested:windows-tasks", "info", "")]
    raw = _raw("windows-server-2025")
    raw["tasks"] = {"ok": False, "error": "CimException: Access is denied."}
    raw["task_paths"] = {"ok": False, "error": "RuntimeException: the scheduled tasks were not read"}
    failed = windows.parse(raw, "lab", 1)
    assert _task_findings(failed) == [("not-tested:windows-tasks", "info", "")]
    assert "(CimException: Access is denied.)" in next(f.description for f in host.parse(failed) if f.rule_id == "not-tested:windows-tasks")
    raw = _raw("windows-server-2025")
    raw["task_paths"] = {"ok": False, "error": "UnauthorizedAccessException: denied"}
    rights = windows.parse(raw, "lab", 1)
    assert _task_findings(rights) == [("not-tested:windows-task-paths", "info", "")]
    assert "was not read (UnauthorizedAccessException: denied)" in next(f.description for f in host.parse(rights) if "task-paths" in f.rule_id)


def test_every_hardening_rule_fires_on_the_real_machine_set_wrong_on_purpose():
    """A real Windows Server 2025 on which the CI set what no image has: WDigest, the LM hash, the LAN Manager
    level, blank passwords, User Account Control, AlwaysInstallElevated for the machine and the account, a
    scheduled task as SYSTEM whose program is in a folder made at the root of the drive, and that folder excluded
    from Defender's scans. The rest is how GitHub ships the image."""
    inv = windows.parse(_raw("windows-server-2025-misconfigured"), "lab", 1)
    w = inv["windows"]
    assert [host_windows.setting(w, key) for key in (
        "wdigest.UseLogonCredential", "lsa.NoLMHash", "lsa.LmCompatibilityLevel", "lsa.LimitBlankPasswordUse", "system.EnableLUA",
        "installer_machine.AlwaysInstallElevated", "installer_user.AlwaysInstallElevated")] == ["1", "0", "1", "0", "0", "1", "1"]
    found = [f for f in host.parse(inv) if re.search(HARDENING, f.rule_id)]
    assert sorted((f.rule_id.replace("host-windows-", ""), f.severity.label) for f in found) == [
        ("always-install-elevated", "high"), ("autologon-password-stored", "high"), ("blank-passwords-over-network", "medium"),
        ("defender-exclusion-wide", "medium"), ("defender-exclusion-wide", "medium"), ("defender-exclusion-wide", "medium"),
        ("defender-realtime-off", "medium"), ("lm-hash-stored", "medium"), ("lsa-protection-off", "low"),
        ("ntlm-level-low", "medium"), ("remote-uac-filter-off", "medium"), ("task-program-writable", "high"),
        ("uac-off", "high"), ("wdigest-cleartext", "high")]
    titles = {f.title for f in found}
    assert "Windows Installer installs any package with system rights" in titles
    assert "Microsoft Defender excludes a folder that Authenticated Users can write" in titles
    assert "The program of the scheduled task \\aisec-task can be replaced by Authenticated Users" in titles
    # User Account Control off is said once: not also as administrators elevated without a prompt, which this image has
    assert host_windows.setting(w, "system.ConsentPromptBehaviorAdmin") == "0" and "Administrators elevate without being asked" not in titles
    # the task and the exclusion as the machine holds them
    made = next(t for t in w["tasks"] if t["name"] == "aisec-task")
    assert (made["user"], made["sid"], made["run_level"], made["program"]) == ("SYSTEM", "S-1-5-18", "Highest", "C:\\aisec task dir\\task.exe")
    assert w["defender_preferences"]["exclusion_paths"] == ["C:\\", "C:\\aisec task dir", "D:\\"]
    folder = next(e for e in w["defender_exclusions"] if e["path"] == "C:\\aisec task dir")
    assert host_windows.who_may_write(folder) == (["Authenticated Users"], False)


# --- the program behind a listening port (#670) ---------------------------------------------------------------------------
def _port_finding(*sockets) -> object:
    inv = windows.parse(_raw("windows-server-2025"), "ci-windows", 1)
    inv["listening"] = [{"proto": "tcp", "address": "0.0.0.0", **s} for s in sockets]
    return _findings(inv)["host-sensitive-port-public"]


def test_the_script_reads_the_name_of_the_process_that_holds_each_socket_and_the_collector_keeps_it():
    text = windows.script()
    assert "Get-Process" in text and 'Process = $names["$($_.OwningProcess)"]' in text
    raw = _raw("windows-server-2025")
    raw["listening"] = {"ok": True, "value": [
        {"LocalAddress": "0.0.0.0", "LocalPort": 6379, "OwningProcess": 4242, "Process": "redis-server"},
        {"LocalAddress": "::", "LocalPort": 445, "OwningProcess": 4, "Process": "System"},
        {"LocalAddress": "0.0.0.0", "LocalPort": 9000, "OwningProcess": 77, "Process": None},      # ended meanwhile
        {"LocalAddress": "0.0.0.0", "LocalPort": 9001, "OwningProcess": 78}]}                      # an older script
    assert windows.parse(raw, "h", 1)["listening"] == [
        {"proto": "tcp", "address": "0.0.0.0", "port": 6379, "pid": 4242, "process": "redis-server"},
        {"proto": "tcp", "address": "::", "port": 445, "pid": 4, "process": "System"},
        {"proto": "tcp", "address": "0.0.0.0", "port": 9000, "pid": 77},
        {"proto": "tcp", "address": "0.0.0.0", "port": 9001, "pid": 78}]


@pytest.mark.parametrize("process, title, said", [
    # its own program: the service is named, as on Linux. Windows gives the name in the case of the file
    ("redis-server", "Redis listens on a public address (port 6379)", "The program that holds it is `redis-server`."),
    ("Redis-Server.EXE", "Redis listens on a public address (port 6379)", "The program that holds it is `redis-server`."),
    # another program: it is named, and the port is not the service it is known for
    ("aisec-listener", "Port 6379 listens on a public address, held by `aisec-listener` (usually: Redis)",
     "not the one this port is known for (Redis)"),
    # the kernel and the host of services hold ports for others: what answers behind them was not read
    ("System", "Port 6379 listens on a public address (usually: Redis)", "which holds ports for other programs"),
    ("svchost", "Port 6379 listens on a public address (usually: Redis)", "which holds ports for other programs"),
    # no name: an older inventory
    (None, "Port 6379 listens on a public address (usually: Redis)", "holds the id of the process and not its name"),
])
def test_a_port_is_named_as_its_service_only_when_its_own_program_holds_it(process, title, said):
    found = _port_finding({"port": 6379, "pid": 4242, **({"process": process} if process else {})})
    assert found.title == title and said in found.description, found.description


def test_a_port_held_by_another_program_is_medium_at_most_before_the_firewall_is_read():
    """The severity of the service does not go to a program that is not that service; the firewall then lowers what
    no rule lets in, as before."""
    claim = host.port_claim(6379, *host.SENSITIVE_PORTS[6379], {host_windows.program("Aisec-Listener.exe")})
    assert claim[1].label == "medium" and host_windows.program(" MONGOD.EXE ") == "mongod"
    own = host.port_claim(6379, *host.SENSITIVE_PORTS[6379], {host_windows.program("redis-server")})
    assert own[1].label == "high"


def test_the_script_of_the_ci_checks_what_holds_a_port_and_the_finding_made_of_it(tmp_path, capsys):
    import importlib.util

    spec = importlib.util.spec_from_file_location("windows_listener_check", "scripts/windows_listener_check.py")
    check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check)
    inv = windows.parse(_raw("windows-server-2025"), "ci-windows", 1)
    inv["listening"] = [{"proto": "tcp", "address": "0.0.0.0", "port": 6379, "pid": 1, "process": "redis-server"},
                        {"proto": "tcp", "address": "0.0.0.0", "port": 27017, "pid": 2, "process": "aisec-listener"},
                        {"proto": "tcp", "address": "0.0.0.0", "port": 5432, "pid": 3, "process": "svchost"},
                        {"proto": "tcp", "address": "::", "port": 445, "pid": 4, "process": "System"}]
    path = tmp_path / "host.json"
    path.write_text(json.dumps(inv))
    good = ["--expect", "6379=service:redis-server", "--expect", "27017=other:aisec-listener", "--expect", "5432=port:svchost"]
    assert check.main([str(path), *good]) == 0
    out = capsys.readouterr().out
    assert "listening sockets: 4, with the name of their process: 4" in out and "  System: 445" in out
    assert check.main([str(path), "--expect", "6379=other:redis-server"]) == 1
    assert "port 6379: the finding is 'Redis listens on a public address (port 6379)'" in capsys.readouterr().err
    assert check.main([str(path), "--expect", "5432=port:postgres"]) == 1
    assert "port 5432 is held by ['svchost'], expected postgres" in capsys.readouterr().err
