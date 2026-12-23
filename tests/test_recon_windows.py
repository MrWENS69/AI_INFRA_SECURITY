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
from aisec.ingest import host, host_windows

HOSTS = {"windows-server-2022": ("Windows Server 2022 Datacenter", "21H2", "20348.6019", 5),
         "windows-server-2025": ("Windows Server 2025 Datacenter", "24H2", "26100.34034", 3)}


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
    assert w["winrm"] == {"status": "Running", "start_type": "Automatic"}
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


def _findings(inv: dict, services: bool = False) -> dict:
    """The findings by rule. Those on the services (#412) have their own tests: left out unless asked for, so that
    a test on the firewall or on Remote Desktop reads as what it is about."""
    return {f.rule_id: f for f in host.parse(inv) if services or "service" not in f.rule_id}


@pytest.mark.parametrize("label", ["windows-server-2022", "windows-server-2025", "windows-11"])
def test_the_real_machines_as_github_ships_them_have_remote_desktop_on_and_nothing_else(label):
    """#408. Measured before the rules: those of a Linux host reported "No host firewall detected" on a Windows
    inventory whose three firewall profiles are on. On the three real machines the firewall is on, Guest is
    disabled, every enabled account requires a password, and Remote Desktop listens on every address."""
    (finding,) = _findings(windows.parse(_raw(label), "lab", 1)).values()
    assert finding.rule_id == "host-windows-remote-desktop-enabled" and finding.severity.label == "low"
    assert finding.location == "port 3389" and finding.public is True and finding.source == "recon-host"
    assert "the registry says Remote Desktop is enabled (fDenyTSConnections is 0)" in finding.description
    assert "Whether Windows Firewall lets it in from outside is not known: its rules are not read" in finding.description


def test_a_windows_host_set_wrong_is_told_so():
    inv = windows.parse(_raw("windows-server-2025"), "lab", 1)
    inv["windows"]["firewall"][2]["enabled"] = "False"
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
    assert "A firewall profile is off" in found["host-windows-remote-desktop-enabled"].description
    assert found["host-windows-guest-enabled"].severity.label == "medium" and found["host-windows-guest-enabled"].category == "identity"
    # the rule a Linux host has for a database bound to every address, with what Windows adds
    assert found["host-sensitive-port-public"].title == "Redis listens on a public address (port 6379)"
    assert "check that Windows Firewall does not let it in" in found["host-sensitive-port-public"].description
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
    odd["windows"]["firewall"][0]["enabled"] = "NotConfigured"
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
                        "Get-SmbShareAccess", "Get-SmbServerConfiguration", "Get-Item", "Get-ChildItem"}, commands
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
    monkeypatch.setattr("aisec.commands.recon.platform.system", lambda: "Windows")
    monkeypatch.setattr(windows.PowerShellRunner, "run_script", lambda self, script: (0, text))
    out = tmp_path / "host.json"
    assert main(["recon", "host", "--local", "--name", "srv-2022", "--out", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "host srv-2022: 3 finding(s)" in printed
    assert "[low] Remote Desktop is enabled and listens on every address" in printed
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
    is read. Windows does not give it the command line and the account of two system services."""
    raw = json.loads((FIXTURES / "host" / "windows-server-2025-standard-windows-raw.json").read_text())
    inv = windows.parse(raw, "srv", 1)
    assert inv["administrator"] is False and inv["not_read"] == []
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
