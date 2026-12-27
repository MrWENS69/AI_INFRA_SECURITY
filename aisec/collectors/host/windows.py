"""Read-only inventory of a Windows host (#397, part of #393).

One script, ``aisec/data/windows_inventory.ps1``, is run with Windows PowerShell 5.1, which a Windows host has
without installing anything. It reads each part on its own and changes nothing. It was written from what a probe
returned on real Windows Server 2022 and 2025 machines (#395), and the inventory keeps what the host said:

* the full build of the system is two values of the registry, ``CurrentBuild`` and ``UBR``;
* an enumeration is kept as the text the host gives for it (``Enabled: "True"``, ``Status: "Running"``): Windows
  PowerShell writes it as a number in JSON, and no number is given a meaning here;
* ``Get-HotFix`` lists the updates of one servicing mechanism only: Microsoft documents that the class it reads
  "returns only the updates supplied by Component Based Servicing". The list is kept as what it is, marked as not
  complete, and is not what a missing update is told from (#398);
* a part the account could not read is listed in ``not_read`` with the error, not left out.

The output has the format of the other host inventories (``aisec-host-inventory``), with ``os.id`` "windows" and
what is specific to Windows under ``windows``.
"""
from __future__ import annotations

import json
import subprocess
import tempfile
import time
from importlib import resources
from pathlib import Path

FORMAT = "aisec-host-inventory"
RAW_FORMAT = "aisec-windows-raw/1"
PARTS = ("version", "system", "updates", "software", "services", "administrators", "users", "firewall",
         "firewall_active", "networks", "firewall_rules", "shares",
         "share_access", "share_paths", "smb_server", "listening", "remote_desktop", "remote_desktop_settings",
         "service_paths", "winrm", "winrm_settings", "winrm_listeners",
         "settings", "defender_status", "defender_preferences", "defender_exclusions", "tasks", "task_paths")


def script() -> str:
    """The PowerShell script, as shipped in the package."""
    return resources.files("aisec").joinpath("data/windows_inventory.ps1").read_text(encoding="ascii")


class PowerShellRunner:
    """Windows PowerShell on this machine (aisec running on the Windows host itself). The script is written to a
    file of its own and run with ``-File``: no quoting, no length limit. ``-ExecutionPolicy Bypass`` holds for
    that one process: the script only reads."""

    def __init__(self, timeout: int = 300):
        self.host, self.timeout = "localhost", timeout

    def run_script(self, text: str) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "aisec-inventory.ps1"
            path.write_text(text, encoding="ascii")
            proc = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                                   "-File", str(path)], capture_output=True, timeout=self.timeout)
        return proc.returncode, proc.stdout.decode("utf-8-sig", errors="replace")


# The one question that tells a Windows host over SSH. Windows sets OS to Windows_NT for every process: cmd.exe, the
# shell OpenSSH for Windows starts unless the registry says otherwise, writes it for %OS% ("Windows_NT $env:OS");
# Windows PowerShell, when the registry names it as that shell, for $env:OS ("%OS%" then "Windows_NT"); a Unix shell
# writes neither ("%OS% :OS"). Settled by the real hosts of the CI, under both shells, not guessed: `uname -s` does
# not tell, a Windows host where Git is installed answers it too ("MSYS_NT-10.0-26100"); `ver` answers under cmd.exe
# and is not a command for PowerShell; `cmd /c ver` answers under PowerShell and comes back from cmd.exe as
# "'ver"' is not recognized".
ASK_WINDOWS = "echo %OS% $env:OS"
# Microsoft's page of powershell.exe: "If the value of Command is -, the command text is read from standard input".
# Read on real hosts (#410), under cmd.exe and under PowerShell as the shell OpenSSH starts: this way returns the
# inventory; `-File -` does not, it answers as a console would, with its prompts. No quote and no special character
# in this line, so the shell that answers has nothing to change in it.
REMOTE_POWERSHELL = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -"


def is_windows(ssh) -> bool:
    """Does this host, reached over SSH, say it is Windows? One fixed command, which every shell can run."""
    return "Windows_NT" in ssh.run(ASK_WINDOWS)[1]


class RemotePowerShellRunner:
    """Windows PowerShell on a host reached over SSH (OpenSSH for Windows). The script travels on the standard input
    of ``powershell.exe``: nothing is written on the host. ``ssh`` is the runner of a Linux host, with its scope
    guard and its host key check; the key is the operator's, aisec stores none."""

    def __init__(self, ssh, timeout: int = 300):
        self.ssh, self.host, self.timeout = ssh, ssh.host, timeout

    def run_script(self, text: str) -> tuple[int, str]:
        code, out = self.ssh.run_with_input(REMOTE_POWERSHELL, text.encode("ascii"), timeout=self.timeout)
        return code, out.decode("utf-8-sig", errors="replace")


def _rows(part) -> list[dict]:
    """The objects of a part: ConvertTo-Json writes one object as an object and several as a list."""
    value = part.get("value") if isinstance(part, dict) else None
    if isinstance(value, dict):
        return [value]
    return [row for row in value or [] if isinstance(row, dict)]


def _list(value) -> list:
    """A value ConvertTo-Json may have written as one object, as a list or not at all."""
    return [value] if isinstance(value, dict) else list(value or []) if isinstance(value, list) else []


def _texts(value) -> list[str]:
    """The ports or the addresses of a firewall rule: ConvertTo-Json writes one of them as a text, several as a list."""
    return [str(item) for item in value] if isinstance(value, list) else [str(value)] if value not in (None, "") else []


def _system_name(os_name) -> str | None:
    """ "Microsoft Windows Server 2022 Datacenter" -> "Windows Server 2022 Datacenter"."""
    name = str(os_name or "").strip()
    return name.removeprefix("Microsoft ").strip() or None


def _read(raw: dict, part: str) -> bool:
    return isinstance(raw.get(part), dict) and bool(raw[part].get("ok"))


def _flag(value) -> bool | None:
    """A setting the WSMan drive gives as the text "true" or "false": anything else is not given a meaning."""
    return {"true": True, "false": False}.get(str(value).strip().lower())


def _path_entry(row: dict) -> dict:
    """What the groups anyone is in are granted or denied on a path, as Get-Acl gives it: the rights as their number
    and their text, and the flags that say whether an entry applies to the path itself or to what is created under
    it."""
    return {"path": row.get("path"), "kind": row.get("kind"), "exists": bool(row.get("exists")),
            "error": row.get("error"),
            "rules": [{"sid": rule.get("sid"), "type": rule.get("type"), "rights": rule.get("rights"),
                       "rights_text": rule.get("rights_text"), "inherited": rule.get("inherited"),
                       "inheritance": rule.get("inheritance"), "propagation": rule.get("propagation")}
                      for rule in _list(row.get("rules")) if isinstance(rule, dict)]}


def _one(raw: dict, part: str) -> dict | None:
    """The single object of a part that was read (the script writes it as a list of one), else None."""
    rows = _rows(raw.get(part)) if _read(raw, part) else []
    return rows[0] if rows else None


def _preferences(raw: dict) -> dict | None:
    value = _one(raw, "defender_preferences")
    if value is None:
        return None
    return {"disable_realtime": value.get("disable_realtime"),
            "exclusion_paths": _texts(value.get("exclusion_paths")),
            "exclusion_extensions": _texts(value.get("exclusion_extensions")),
            "exclusion_processes": _texts(value.get("exclusion_processes"))}


def parse(raw: dict, name: str, now: int | None = None) -> dict:
    """What the script returned -> a host inventory. ValueError when it is not the script's output."""
    if not isinstance(raw, dict) or raw.get("format") != RAW_FORMAT:
        raise ValueError("not the output of the Windows inventory script")
    not_read = [{"what": key, "error": str((raw.get(key) or {}).get("error") or "not in the output")}
                for key in PARTS if not (isinstance(raw.get(key), dict) and raw[key].get("ok"))]
    version = (_rows(raw.get("version")) or [{}])[0]
    system = (_rows(raw.get("system")) or [{}])[0]
    build, ubr = version.get("CurrentBuild"), version.get("UBR")
    desktop = (_rows(raw.get("remote_desktop")) or [{}])[0]
    winrm = (_rows(raw.get("winrm")) or [{}])[0]
    smb = (_rows(raw.get("smb_server")) or [{}])[0]
    accepts = (_rows(raw.get("winrm_settings")) or [{}])[0]
    # the name of the process that holds a socket is kept when the script read it (#670): an inventory made by an
    # older script, or a process that ended between the two readings, has the id alone
    listening = [{"proto": "tcp", "address": str(row.get("LocalAddress") or ""), "port": int(row["LocalPort"]),
                  "pid": row.get("OwningProcess"),
                  **({"process": str(row["Process"]).strip()} if str(row.get("Process") or "").strip() else {})}
                 for row in _rows(raw.get("listening")) if str(row.get("LocalPort", "")).isdigit()]
    return {
        "format": FORMAT, "host": name, "collected_at": int(now if now is not None else time.time()),
        # On a real Windows 11 the registry's ProductName says "Windows 10 Enterprise" and Get-ComputerInfo says
        # "Microsoft Windows 11 Enterprise" (#401): the second names the system, the first is kept as it is.
        "os": {"id": "windows", "name": _system_name(system.get("OsName")) or version.get("ProductName"),
               # DisplayVersion came with 20H2: before it, ReleaseId is the version ("1809"). After it, ReleaseId
               # stays at "2009" and is not the version (both read in Microsoft's Windows 10 images, #414)
               "product_name": version.get("ProductName"),
               "version": version.get("DisplayVersion") or version.get("ReleaseId"),
               # the full build is CurrentBuild.UBR; without UBR the build is not complete and is not made up
               "build": f"{build}.{ubr}" if build and ubr is not None else None,
               "current_build": build, "edition": version.get("EditionID"),
               "installation_type": version.get("InstallationType"), "os_version": system.get("OsVersion"),
               "architecture": system.get("OsArchitecture"),
               "processor_architecture": version.get("ProcessorArchitecture"), "product_type": system.get("OsProductType"),
               "part_of_domain": system.get("CsPartOfDomain"), "domain_role": system.get("CsDomainRole")},
        "administrator": bool(raw.get("administrator")),      # whether the account that read the host is one
        "powershell": raw.get("powershell"),
        "listening": listening if isinstance(raw.get("listening"), dict) and raw["listening"].get("ok") else None,
        "windows": {
            "updates": {"source": "Get-HotFix", "complete": False,
                        "installed": [{"id": row.get("HotFixID"), "description": row.get("Description"),
                                       "installed_on": row.get("InstalledOn")} for row in _rows(raw.get("updates"))]},
            "software": sorted(({"name": row.get("DisplayName"), "version": row.get("DisplayVersion"),
                                 "publisher": row.get("Publisher")} for row in _rows(raw.get("software"))),
                               key=lambda item: (str(item["name"]).lower(), str(item["version"]))),
            "services": [{"name": row.get("Name"), "display_name": row.get("DisplayName"), "state": row.get("State"),
                          "start_mode": row.get("StartMode"), "account": row.get("StartName"),
                          "command": row.get("PathName"),
                          # the process of a service that runs, to tell which one is behind a port (#413)
                          **({"pid": row["ProcessId"]} if row.get("ProcessId") else {})}
                         for row in _rows(raw.get("services"))],
            "administrators": [{"name": row.get("Name"), "class": row.get("ObjectClass"),
                                "source": row.get("PrincipalSource"), "sid": row.get("SID")}
                               for row in _rows(raw.get("administrators"))],
            "users": [{"name": row.get("Name"), "enabled": row.get("Enabled"),
                       "password_required": row.get("PasswordRequired"),
                       "password_last_set": row.get("PasswordLastSet"),
                       "password_expires": row.get("PasswordExpires"), "last_logon": row.get("LastLogon"),
                       "sid": row.get("SID")} for row in _rows(raw.get("users"))],
            "firewall": [{"profile": row.get("Name"), "enabled": row.get("Enabled"),
                          "default_inbound": row.get("DefaultInboundAction"),
                          "default_outbound": row.get("DefaultOutboundAction")} for row in _rows(raw.get("firewall"))],
            # the firewall in effect (#468), from the active store: its profiles, the category of each network of
            # the host, and the enabled inbound rules, those that allow and those that block. None when not read.
            "firewall_active": [{"profile": row.get("Name"), "enabled": row.get("Enabled"),
                                 "default_inbound": row.get("DefaultInboundAction"),
                                 "allow_inbound_rules": row.get("AllowInboundRules")}
                                for row in _rows(raw.get("firewall_active"))] if _read(raw, "firewall_active") else None,
            "networks": [{"interface": row.get("InterfaceAlias"), "category": row.get("NetworkCategory")}
                         for row in _rows(raw.get("networks"))] if _read(raw, "networks") else None,
            "firewall_rules": [
                {"name": row.get("name"), "group": row.get("group"), "action": row.get("action"),
                 "profiles": [name.strip() for name in str(row.get("profile") or "").split(",") if name.strip()],
                 "protocol": row.get("protocol"), "ports": _texts(row.get("local_port")),
                 "remote": _texts(row.get("remote_address")), "program": row.get("program"),
                 "package": row.get("package"), "package_family": row.get("package_family"),
                 "app_id": row.get("app_id"), "service": row.get("service"),
                 "authentication": row.get("authentication"), "store": row.get("store")}
                for row in _rows(raw.get("firewall_rules"))] if _read(raw, "firewall_rules") else None,
            "shares": [{"name": row.get("Name"), "path": row.get("Path"), "description": row.get("Description"),
                        "special": row.get("Special"), "type": row.get("ShareType")}
                       for row in _rows(raw.get("shares"))],
            # the registry value as the host has it: what each number means is Microsoft's to say, not guessed here
            "remote_desktop": {"fDenyTSConnections": desktop.get("fDenyTSConnections")},
            # Win32_TSGeneralSetting, one entry per listener ("RDP-Tcp"): the effective values, as the numbers the
            # class gives, and who sets each (0 the host, 1 a Group Policy, 2 the default, as Microsoft documents)
            "remote_desktop_settings": [
                {"terminal": row.get("TerminalName"),
                 "user_authentication_required": row.get("UserAuthenticationRequired"),
                 "security_layer": row.get("SecurityLayer"), "min_encryption_level": row.get("MinEncryptionLevel"),
                 "set_by": {"user_authentication_required": row.get("PolicySourceUserAuthenticationRequired"),
                            "security_layer": row.get("PolicySourceSecurityLayer"),
                            "min_encryption_level": row.get("PolicySourceMinEncryptionLevel")}}
                for row in _rows(raw.get("remote_desktop_settings"))],
            # who may reach each share (#451): the permissions of the share itself, each account by its name (in the
            # language of the host) and its SID; and what the groups anyone is in over the network may do on the
            # folder of each share that is not an administrative one
            "share_access": [{"share": row.get("share"), "account": row.get("account"), "sid": row.get("sid"),
                              "type": row.get("type"), "right": row.get("right")}
                             for row in _rows(raw.get("share_access"))],
            "share_paths": [_path_entry(row) for row in _rows(raw.get("share_paths"))],
            # how the SMB server is set (#452), as Get-SmbServerConfiguration gives it; None when it was not read
            "smb_server": {"smb1_enabled": smb.get("EnableSMB1Protocol"), "smb2_enabled": smb.get("EnableSMB2Protocol"),
                           "signing_required": smb.get("RequireSecuritySignature"),
                           "encrypt_data": smb.get("EncryptData"),
                           "reject_unencrypted_access": smb.get("RejectUnencryptedAccess")}
            if _read(raw, "smb_server") else None,
            # the WinRM service, then what it accepts and its listeners (#453), as the WSMan drive gives them: it
            # answers an administrator while the service runs, so each is None when it did not
            "winrm": {"status": winrm.get("Status"), "start_type": winrm.get("StartType"),
                      "settings": {"allow_unencrypted": _flag(accepts.get("AllowUnencrypted")),
                                   "allow_remote_access": _flag(accepts.get("AllowRemoteAccess")),
                                   "basic": _flag(accepts.get("Basic")), "kerberos": _flag(accepts.get("Kerberos")),
                                   "negotiate": _flag(accepts.get("Negotiate")),
                                   "certificate": _flag(accepts.get("Certificate")),
                                   "credssp": _flag(accepts.get("CredSSP")),
                                   "cbt_hardening_level": accepts.get("CbtHardeningLevel")}
                      if _read(raw, "winrm_settings") else None,
                      "listeners": [{"transport": row.get("Transport"), "address": row.get("Address"),
                                     "port": row.get("Port"), "enabled": _flag(row.get("Enabled"))}
                                    for row in _rows(raw.get("winrm_listeners"))]
                      if _read(raw, "winrm_listeners") else None},
            # who may write each service's program and the folders above it (#412): what four groups anyone is in
            # are granted or denied
            "service_paths": [_path_entry(row) for row in _rows(raw.get("service_paths"))],
            # Hardening settings of the registry (#470, #471, #472), by "<key>.<value>": present or not, and what it
            # holds. The value of a password kept for automatic logon is never read: present, and no value.
            "settings": {f"{row.get('id')}.{row.get('name')}": {"present": bool(row.get("present")),
                                                              "value": row.get("value"), "error": row.get("error")}
                         for row in _rows(raw.get("settings"))} if _read(raw, "settings") else None,
            # Microsoft Defender (#473): its state, then what is turned off and excluded, with who may write each
            # excluded folder
            "defender": _one(raw, "defender_status"),
            "defender_preferences": _preferences(raw),
            "defender_exclusions": [_path_entry(row) for row in _rows(raw.get("defender_exclusions"))]
            if _read(raw, "defender_exclusions") else None,
            # the scheduled tasks that run with high rights (#474), and who may write their programs
            "tasks": [dict(task) for task in _rows(raw.get("tasks"))] if _read(raw, "tasks") else None,
            "task_paths": [_path_entry(row) for row in _rows(raw.get("task_paths"))] if _read(raw, "task_paths") else None,
        },
        "not_read": not_read,
    }


class WindowsRecon:
    def __init__(self, runner, name: str):
        self.runner, self.name = runner, name

    def collect(self) -> dict:
        code, out = self.runner.run_script(script())
        start = out.find("{")
        try:
            raw = json.loads(out[start:]) if start >= 0 else None
        except ValueError:
            raw = None
        if raw is None:
            raise ConnectionError(f"the inventory script returned no JSON (exit code {code}): "
                                  f"{' '.join(out.split())[:300] or 'no output'}")
        try:
            return parse(raw, self.name)
        except ValueError as exc:       # JSON, and not the script's: the host answered something else (#410)
            raise ConnectionError(f"{exc} (exit code {code}): {' '.join(out.split())[:200]}") from exc


def remote(ssh, name: str | None = None, os: str = "auto") -> WindowsRecon | None:
    """The collection of a Windows host reached over SSH, or None when the host is not one. ``os`` is "windows",
    "linux", or "auto": the host is then asked what it is."""
    if os == "windows" or (os == "auto" and is_windows(ssh)):
        return WindowsRecon(RemotePowerShellRunner(ssh), name or ssh.host)
    return None
