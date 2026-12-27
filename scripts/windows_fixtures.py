"""Reduce and clean the real outputs of aisec/data/windows_inventory.ps1 into test fixtures.

    uv run python scripts/windows_fixtures.py <folder of the workflow's artifacts> tests/fixtures/host

The outputs come from the "Windows probe" workflow, which runs the script on GitHub's Windows machines: three as
they are shipped, one as an account that is not an administrator, one set wrong on purpose, and inside Microsoft's
Server Core container image of two releases. Each artifact is
unpacked in a folder of its name. Nothing of a machine stays in a fixture: its name, its accounts, the machine part
of its identifiers and its addresses are replaced, and the lists are cut to a few entries. Values are not changed.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

SERVICES = {"Dhcp", "Dnscache", "EventLog", "LanmanServer", "LanmanWorkstation", "mpssvc", "Spooler", "TermService",
            "WinRM", "W32Time", "wuauserv", "WinDefend", "sshd", "RemoteRegistry", "Schedule",
            # what GitHub's images really hold (#412): a service whose program anyone can replace, one whose path
            # has a space and no quotes; and the service the job makes on the machine set wrong
            "Apache", "EpicOnlineServices", "aisec-unquoted"}
SYSTEM_ONLY = {"LSM", "NetSetupSvc"}     # their command line is not given to an account that is not an administrator
BUILTIN = {"Administrator", "DefaultAccount", "Guest", "WDAGUtilityAccount"}
MADE_BY_THE_JOB = {"aisec-std": "labuser", "aisec-nopw": "nopw-user", "aisec-pw": "pw-user"}
IP_LIKE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
SOURCES = (  # (artifact, file, fixture, keep the two system services)
    ("windows-inventory-windows-2022", "raw-windows-2022.json", "windows-server-2022", False),
    ("windows-inventory-windows-2025", "raw-windows-2025.json", "windows-server-2025", False),
    ("windows-inventory-windows-11-arm", "raw-windows-11-arm.json", "windows-11", False),
    ("windows-standard-account-windows-2025", "raw.json", "windows-server-2025-standard", True),
    ("windows-misconfigured", "raw-misconfigured.json", "windows-server-2025-misconfigured", True),
    ("windows-firewall", "raw-firewall.json", "windows-server-2025-firewall", False),
    # Microsoft's Server Core container image, where the script runs and aisec does not (#414)
    ("windows-server-core-windows-2022", "raw-server-core.json", "windows-server-2022-core", False),
    ("windows-server-core-windows-2025", "raw-server-core.json", "windows-server-2025-core", False),
)


def _texts(value) -> list[str]:
    return [str(item) for item in value] if isinstance(value, list) else [str(value)] if value not in (None, "") else []


def identifier(value) -> str:
    return re.sub(r"^S-1-5-21-\d+-\d+-\d+-", "S-1-5-21-0-0-0-", str(value))


def account(name: str) -> str:
    short = str(name).split("\\")[-1]
    return short if short in BUILTIN else MADE_BY_THE_JOB.get(short, "labadmin")


def clean(raw: dict, system_services: bool) -> tuple[dict, set[str]]:
    machines = {str(a["Name"]).split("\\")[0] for a in raw["administrators"]["value"] if "\\" in str(a["Name"])}
    for member in raw["administrators"]["value"]:
        member["Name"], member["SID"] = "WIN-LAB\\" + account(member["Name"]), identifier(member["SID"])
    for user in raw["users"]["value"]:
        user["Name"], user["SID"] = account(user["Name"]), identifier(user["SID"])
    kept = SERVICES | (SYSTEM_ONLY if system_services else set())
    raw["services"]["value"] = [s for s in raw["services"]["value"] if s["Name"] in kept]
    if isinstance(raw.get("service_paths"), dict) and raw["service_paths"].get("ok"):
        raw["service_paths"]["value"] = service_paths(raw["service_paths"]["value"], raw["services"]["value"])
    # who may reach the shares (#451): an account of the machine is renamed as the others are, a well-known group
    # ("BUILTIN\\Administrators", "Everyone") is kept as the host names it
    if isinstance(raw.get("share_access"), dict) and raw["share_access"].get("ok"):
        for entry in raw["share_access"]["value"]:
            if str(entry.get("account")).split("\\")[0] in machines:
                entry["account"] = "WIN-LAB\\" + account(entry["account"])
            if entry.get("sid"):
                entry["sid"] = identifier(entry["sid"])
    # the firewall rules (#468): the ones on the ports the rules of aisec look at, and a few with no port; a program
    # under a user's profile keeps its file name only
    if isinstance(raw.get("firewall_rules"), dict) and raw["firewall_rules"].get("ok"):
        wanted = {"3389", "5985", "5986", "445", "22", "135", "RPCEPMap"}
        rules = raw["firewall_rules"]["value"]
        # ... and the rule Windows ships for one app on every profile: with no port, no program and no service, it is
        # the one a real Windows Server 2025 showed to read like a rule with no limit when its app is not read
        on_ports = [r for r in rules if wanted & set(_texts(r.get("local_port"))) or str(r.get("name")).startswith("aisec-")
                    or r.get("group") == "Desktop App Web Viewer"]
        no_port = [r for r in rules if _texts(r.get("local_port")) == ["Any"] and r.get("protocol") in ("TCP", "Any")
                   and r not in on_ports][:4]
        for rule in on_ports + no_port:
            if "\\users\\" in str(rule.get("program")).lower():
                rule["program"] = str(rule["program"]).rsplit("\\", 1)[-1]
        raw["firewall_rules"]["value"] = sorted(on_ports + no_port, key=lambda r: str(r.get("name")))
    # the scheduled tasks with high rights (#474): the ones whose program is outside the Windows folder, the first
    # three under it, those whose program does not exist, and the ones a job makes; an account of the machine is
    # renamed and its identifier made neutral, as everywhere else. Who may write: their programs and the folders
    # above them.
    if isinstance(raw.get("tasks"), dict) and raw["tasks"].get("ok"):
        tasks = raw["tasks"]["value"]
        paths = raw["task_paths"]["value"] if isinstance(raw.get("task_paths"), dict) and raw["task_paths"].get("ok") else []
        missing = {str(e.get("path")).lower() for e in paths if not e.get("exists")}
        outside = [t for t in tasks if "\\windows\\" not in str(t.get("program")).lower() or str(t.get("name")).startswith("aisec-")
                   or str(t.get("program")).lower() in missing]
        inside = [t for t in tasks if t not in outside][:3]
        for task in outside + inside:
            if str(task.get("sid") or "").startswith("S-1-5-21-"):
                task["user"], task["sid"] = account(task["user"]), identifier(task["sid"])
        raw["tasks"]["value"] = sorted(outside + inside, key=lambda t: (str(t.get("path")), str(t.get("name"))))
        if paths:
            wanted = set()
            for task in raw["tasks"]["value"]:
                path = str(task.get("program") or "")
                while path and path.lower() not in wanted:
                    wanted.add(path.lower())
                    parent = path.rsplit("\\", 1)[0] if "\\" in path.rstrip("\\") else ""
                    path = parent + "\\" if parent.endswith(":") else parent
            raw["task_paths"]["value"] = sorted((e for e in paths if str(e.get("path") or "").lower() in wanted),
                                                key=lambda e: str(e["path"]).lower())
    software = [s for s in raw["software"]["value"] if s.get("DisplayVersion")
                and not IP_LIKE.match(str(s["DisplayVersion"])) and str(s["DisplayName"]).isascii()]
    raw["software"]["value"] = software[:8]
    seen, listening = set(), []
    for row in raw["listening"]["value"]:
        address = str(row["LocalAddress"])
        if address not in ("0.0.0.0", "::", "127.0.0.1", "::1"):
            address = "192.0.2.10" if "." in address else "2001:db8::10"
        if (address, row["LocalPort"]) not in seen and row["LocalPort"] < 49152:
            seen.add((address, row["LocalPort"]))
            listening.append({"LocalAddress": address, "LocalPort": row["LocalPort"], "OwningProcess": row["OwningProcess"]})
    raw["listening"]["value"] = sorted(listening, key=lambda r: (r["LocalPort"], r["LocalAddress"]))
    return raw, machines


def service_paths(entries: list[dict], services: list[dict]) -> list[dict]:
    """The entries of the kept services: their program, the folders above it, and for a path with a space and no
    quotes the folders of the files Windows tries first."""
    wanted = set()
    for service in services:
        command = str(service.get("PathName") or "")
        found = re.match(r'^\s*"([^"]+)"', command) or re.match(r"^\s*(.+?\.exe)(?:\s|$)", command, re.IGNORECASE)
        path = found.group(1) if found else ""
        while path:
            wanted.add(path.lower())
            parent = path.rsplit("\\", 1)[0] if "\\" in path.rstrip("\\") else ""
            path = parent + "\\" if parent.endswith(":") else parent
            if path.lower() in wanted:
                break
    return sorted((e for e in entries if str(e.get("path") or "").lower() in wanted), key=lambda e: str(e["path"]).lower())


def main(source: Path, target: Path) -> int:
    for artifact, file, fixture, system_services in SOURCES:
        path = source / artifact / file
        if not path.is_file():
            print(f"{fixture}: no {path}, left as it is")
            continue
        raw, machines = clean(json.loads(path.read_bytes().decode("utf-8-sig")), system_services)
        text = json.dumps(raw, indent=1, ensure_ascii=True) + "\n"
        left = [name for name in machines if name in text] + (["runner"] if "runner" in text.lower() else [])
        if left:
            print(f"{fixture}: something of the machine is still in the fixture: {left}", file=sys.stderr)
            return 1
        (target / f"{fixture}-windows-raw.json").write_text(text, encoding="utf-8")
        print(f"{fixture}: {len(text)} bytes,", {k: len(v['value']) for k, v in raw.items() if isinstance(v, dict) and 'value' in v})
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2])))
