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
from aisec.ingest import host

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


def test_no_linux_rule_reads_a_windows_inventory():
    """Measured: the rules of a Linux host reported "No host firewall detected" on a Windows inventory, whose
    three firewall profiles are on. A Windows inventory gives one finding that says no rule reads it yet."""
    (finding,) = host.parse(windows.parse(_raw("windows-server-2022"), "lab", 1))
    assert finding.rule_id == "not-tested:windows-host" and finding.severity.label == "info"
    assert finding.tags == ["host", "not-tested"] and "says nothing about the host" in finding.description


def test_the_script_is_shipped_ascii_and_only_reads():
    text = windows.script()
    assert text.isascii() and '"aisec-windows-raw/1"' in text
    commands = set(re.findall(r"\b([A-Z][a-z]+-[A-Z][A-Za-z]+)\b", text))
    assert commands <= {"Get-ItemProperty", "Get-ComputerInfo", "Get-HotFix", "Get-CimInstance", "Get-LocalGroupMember",
                        "Get-LocalUser", "Get-NetFirewallProfile", "Get-SmbShare", "Get-NetTCPConnection", "Get-Service",
                        "Select-Object", "Where-Object", "ConvertTo-Json", "Read-Part"}, commands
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
    assert "host srv-2022: 1 finding(s)" in printed and "[info] Windows host: the inventory was read" in printed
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
