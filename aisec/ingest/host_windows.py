"""Rules on the inventory of a Windows host (#408). Each reads a value the inventory holds and says what Microsoft
documents of that value; the three real machines of the CI and a machine set wrong on purpose check them.

* a firewall profile: ``Set-NetFirewallProfile -Enabled``, "False: Disables Windows Firewall with Advanced Security
  when the specified profile is active";
* Remote Desktop: "If the value of the fDenyTSConnections key is 0, then RDP is enabled. If the value of the
  fDenyTSConnections key is 1, then RDP is disabled" (General Remote Desktop connection troubleshooting). A second
  key, under ``SOFTWARE\\Policies``, is set by Group Policy and is not in the inventory: the rule starts from the
  port that listens, which is what the host does;
* the Guest account (its SID ends in 501): "Because the Guest account can provide anonymous access, it's considered
  a security risk. For this reason, it's a best practice to leave the Guest account disabled" (Local accounts);
* ``PasswordRequired`` of a local user: "Indicates whether the user must have a password (true) or not (false)"
  (PowerShell's LocalUser.cs); the flag behind it, UF_PASSWD_NOTREQD: "No password is required"; and ``net user
  /passwordreq``: "Specifies whether a user account must have a password".

* how Remote Desktop authenticates and encrypts (#411), from the class ``Win32_TSGeneralSetting``, which gives the
  effective values and who sets each. ``UserAuthenticationRequired``: "If set to 1, which means enabled, [it]
  requires user authentication at connection time to increase server protection against network attacks".
  ``MinEncryptionLevel`` 1: "data sent from the server to the client is not encrypted". The security layer is
  numbered 1, 2, 3 on the page of the class and 0, 1, 2 on the page of the method that sets it. A real machine
  settled it: after ``SetSecurityLayer(0)``, "RDP Security Layer", the property reads 0; the three machines of the
  CI read 2 as GitHub ships them. So 0 is the native RDP layer, 1 is negotiated and 2 is TLS.

* services an account without rights can take over (#412). ``CreateService``: "If the path contains a space, it
  must be quoted so that it is correctly interpreted". ``CreateProcess``, of "c:\\program files\\sub dir\\program
  name": "The system tries to interpret the possibilities in the following order: c:\\program.exe, c:\\program
  files\\sub.exe, c:\\program files\\sub dir\\program.exe". ``FileSystemRights``: ``WriteData`` and ``CreateFiles``
  are the same bit (2), "the right to open and write to a file or folder" and "the right to create a file". The
  LocalSystem account "has extensive privileges on the local computer". Read on real machines: the root of the
  system drive lets Authenticated Users create folders, not files, and a folder made there gives them Modify on
  itself and on what it holds; that is how GitHub's own images have a service whose program anyone can replace.

Severities are aisec's own. What the rules cannot see is said: the rules of the firewall are not read, so a port
that listens on every address may still be filtered; a part that could not be read gives a ``not-tested`` finding.
The rule on "other ports that listen publicly" of a Linux host is not applied: a Windows host always listens on
every address for RPC and file sharing, behind its firewall.
"""
from __future__ import annotations

import ntpath
import re
from typing import Callable

from aisec.core.models import Severity

RDP_PORT = 3389
NEEDED = {"firewall": "the firewall profiles", "users": "the local accounts", "listening": "the listening ports",
          "remote_desktop": "the Remote Desktop setting",
          "remote_desktop_settings": "how Remote Desktop authenticates and encrypts",
          "service_paths": "who may write the programs of the services"}
SET_BY = {0: "set on the host", 1: "set by a Group Policy", 2: "the default"}      # PolicySource..., as documented
# the groups any account of the host is in (Microsoft's "Security identifiers"); the script keeps the rights of these only
BROAD = {"S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-32-545": "Users", "S-1-5-4": "Interactive"}
WRITE = 2       # FileSystemRights: WriteData on a file, CreateFiles on a folder (the same bit)


def rules(inv: dict, add: Callable, not_tested: Callable, public: Callable[[str], bool], sensitive: dict) -> None:
    """Call ``add(rule, severity, title, description, location=, category=, public=, evidence=)`` for each finding,
    and ``not_tested(what, why)`` for each thing these rules could not look at."""
    windows = inv.get("windows") or {}
    unread = {str(entry.get("what")): str(entry.get("error") or "") for entry in inv.get("not_read") or []}
    for part, words in NEEDED.items():
        if part in unread:
            not_tested(part, f"{words} could not be read on the host ({unread[part]}): the rules that need them did "
                             "not run, which is not a host with nothing to report.")

    # the firewall profiles
    profiles = windows.get("firewall") or []
    off = [str(p.get("profile")) for p in profiles if str(p.get("enabled")) == "False"]
    undecided = [f"{p.get('profile')} ({p.get('enabled')})" for p in profiles if str(p.get("enabled")) not in ("True", "False")]
    if off:
        add("host-windows-firewall-off", Severity.MEDIUM,
            f"Windows Firewall is off for the {', '.join(off)} profile" + ("s" if len(off) > 1 else ""),
            "The firewall of the host does not filter anything when " + ("one of these profiles" if len(off) > 1 else "this profile")
            + " is the active one. Which profile each network uses is not in the inventory. Turn it back on "
            "(Set-NetFirewallProfile -Profile " + ",".join(off) + " -Enabled True) unless another filter replaces it.",
            category="network", evidence="enabled: False for " + ", ".join(off))
    if undecided and "firewall" not in unread:
        not_tested("firewall", "the state of the firewall profile(s) " + ", ".join(undecided) + " is neither True nor False "
                               "(a value Group Policy leaves to another setting): whether the firewall is on was not decided.")

    # the ports that listen on every address
    listening = inv.get("listening") or []
    open_ports = sorted({int(s["port"]) for s in listening if public(str(s.get("address") or ""))})
    for port in open_ports:
        if port in sensitive:
            name, severity = sensitive[port]
            add("host-sensitive-port-public", severity, f"{name} listens on a public address (port {port})",
                f"Port {port} is bound to all interfaces or a public address. Bind it to 127.0.0.1 or a private "
                "network, or check that Windows Firewall does not let it in: its rules are not read by the inventory.",
                f"port {port}", public=True)
    if RDP_PORT in open_ports:
        value = (windows.get("remote_desktop") or {}).get("fDenyTSConnections")
        said = {0: "the registry says Remote Desktop is enabled (fDenyTSConnections is 0)",
                1: "the registry says Remote Desktop is disabled (fDenyTSConnections is 1), yet the port listens: a "
                   "Group Policy can set it elsewhere"}.get(value, "the registry value fDenyTSConnections was not read")
        add("host-windows-remote-desktop-enabled", Severity.MEDIUM if off else Severity.LOW,
            "Remote Desktop is enabled and listens on every address",
            f"Port {RDP_PORT} listens on every address of the host; {said}. "
            + ("A firewall profile is off: nothing on the host filters it when that profile is active. " if off else
               "Whether Windows Firewall lets it in from outside is not known: its rules are not read. ")
            + "Remote Desktop is a common way in for password guessing: keep it to an administration network or a "
            "gateway, or turn it off where it is not used.",
            f"port {RDP_PORT}", category="network", public=True, evidence=f"fDenyTSConnections: {value}")
        _remote_desktop_settings(windows.get("remote_desktop_settings") or [], add, not_tested, "remote_desktop_settings" in unread)

    _services(windows, add, not_tested, "service_paths" in unread)

    # the local accounts
    users = windows.get("users") or []
    guests = [u for u in users if str(u.get("sid") or "").endswith("-501") and u.get("enabled") is True]
    if guests:
        add("host-windows-guest-enabled", Severity.MEDIUM, "The Guest account is enabled",
            "The built-in Guest account (the one whose identifier ends in 501) is enabled. Microsoft: it \"can provide "
            "anonymous access\" and \"it's a best practice to leave the Guest account disabled, unless its use is "
            "necessary\". Disable it (Disable-LocalUser).", category="identity",
            evidence=f"account {guests[0].get('name')}: enabled")
    # Read on a real Windows Server 2025: an account made with New-LocalUser and given a password still says that a
    # password is not required. So the flag alone is a weak sign; with no password ever set, it is a strong one.
    flagged = [u for u in users if u.get("enabled") is True and u.get("password_required") is False]
    if flagged:
        names = sorted(str(u.get("name")) for u in flagged)
        never = sorted(str(u.get("name")) for u in flagged if not u.get("password_last_set"))
        add("host-windows-account-without-password", Severity.MEDIUM if never else Severity.LOW,
            f"{len(names)} enabled local account" + ("s are" if len(names) > 1 else " is")
            + " not required to have a password",
            "Enabled local account(s) for which Windows does not require a password: " + ", ".join(names[:10])
            + (", ..." if len(names) > 10 else "") + ". "
            + (f"No password was ever set for: {', '.join(never[:10])}. " if never else
               "Each of them has had a password set, and the flag alone does not show that it is empty: an account "
               "made with New-LocalUser carries it even when it was given a password. ")
            + "Require a password (net user <name> /passwordreq:yes, which Microsoft documents as \"Specifies "
            "whether a user account must have a password\") or disable the account.", category="identity",
            evidence="password_required: False for " + ", ".join(names[:10])
                     + (f"; password never set: {', '.join(never[:10])}" if never else ""))


def _remote_desktop_settings(listeners: list[dict], add: Callable, not_tested: Callable, unread: bool) -> None:
    """How each listener of Remote Desktop authenticates and encrypts. Called only when the port listens."""
    if not listeners and not unread:
        not_tested("remote_desktop_settings", "how Remote Desktop authenticates and encrypts is not in the inventory (one "
                   "written before aisec read it): the rules on it did not run.")
    for listener in listeners:
        name = str(listener.get("terminal") or "RDP")
        set_by = listener.get("set_by") or {}

        def who(key: str) -> str:
            return SET_BY.get(set_by.get(key), "it is not known who sets it")

        odd = []
        nla = listener.get("user_authentication_required")
        if nla == 0:
            add("host-windows-remote-desktop-no-nla", Severity.MEDIUM,
                f"Remote Desktop does not require Network Level Authentication ({name})",
                "A remote session is established before the user is authenticated. Microsoft, of the setting when it "
                "is enabled: \"users must authenticate themselves before a remote session is established, reducing the "
                "risk of unauthorized access\". The value is " + who("user_authentication_required") + ". Require it "
                "(System Properties, Remote, or the method SetUserAuthenticationRequired of Win32_TSGeneralSetting).",
                f"port {RDP_PORT}", category="network", public=True,
                evidence=f"UserAuthenticationRequired: 0 ({who('user_authentication_required')})")
        elif nla != 1:
            odd.append(f"UserAuthenticationRequired is {nla!r}")
        layer = listener.get("security_layer")
        if layer == 0:
            add("host-windows-remote-desktop-security-layer", Severity.MEDIUM,
                f"Remote Desktop uses its native security layer, not TLS ({name})",
                "The security layer is \"RDP Security Layer\": Microsoft describes it as \"native RDP encryption\", "
                "and names TLS as the layer \"used for server authentication and for encrypting all data\". The value "
                "is " + who("security_layer") + ". Set it to negotiate or to TLS.",
                f"port {RDP_PORT}", category="network", public=True,
                evidence=f"SecurityLayer: 0 ({who('security_layer')})")
        elif layer not in (1, 2):
            odd.append(f"SecurityLayer is {layer!r}")
        level = listener.get("min_encryption_level")
        if level == 1:
            add("host-windows-remote-desktop-low-encryption", Severity.MEDIUM,
                f"Remote Desktop accepts its lowest encryption level ({name})",
                "The minimum encryption level is 1, \"Low\". Microsoft: \"Only data sent from the client to the "
                "server is encrypted using 56-bit encryption. [...] data sent from the server to the client is not "
                "encrypted.\" The value is " + who("min_encryption_level") + ". Set it to client compatible (2) or "
                "high (3).", f"port {RDP_PORT}", category="network", public=True,
                evidence=f"MinEncryptionLevel: 1 ({who('min_encryption_level')})")
        elif level not in (2, 3, 4):
            odd.append(f"MinEncryptionLevel is {level!r}")
        if odd:     # a value Microsoft does not document, or none: not given a meaning
            not_tested("remote_desktop_settings", f"{name}: " + ", ".join(odd) + ", which is not a value these rules "
                       "know the meaning of: it was not decided.")


def program_of(command) -> tuple[str | None, bool]:
    """(the program of a service's command line, whether it is quoted). As the inventory script reads it: what is
    between the first quotes, or what comes before the first ".exe" that ends a word."""
    quoted = re.match(r'^\s*"([^"]+)"', str(command or ""))
    if quoted:
        return quoted.group(1), True
    bare = re.match(r"^\s*(.+?\.exe)(?:\s|$)", str(command or ""), re.IGNORECASE)
    return (bare.group(1), False) if bare else (None, False)


def tried_first(program: str) -> list[str]:
    """The files Windows tries before a program whose path has a space and no quotes, in its order (CreateProcess):
    for "c:\\program files\\sub dir\\program.exe", c:\\program.exe then c:\\program files\\sub.exe."""
    return [program[:at] + ".exe" for at, char in enumerate(program) if char == " "]


def who_may_write(entry: dict | None) -> tuple[list[str], bool]:
    """(the broad groups allowed to write the file or to create a file in the folder, whether a rule denies it).
    An entry that applies only to what is created under a folder ("InheritOnly") says nothing of the folder."""
    allowed, denied = [], False
    for rule in (entry or {}).get("rules") or []:
        rights = rule.get("rights")
        if "InheritOnly" in str(rule.get("propagation") or "") or not isinstance(rights, int) or not rights & WRITE:
            continue
        if str(rule.get("type")) == "Allow":
            allowed.append(BROAD.get(str(rule.get("sid")), str(rule.get("sid"))))
        else:
            denied = True
    return sorted(set(allowed)), denied


def _services(windows: dict, add: Callable, not_tested: Callable, unread: bool) -> None:
    """Services whose program an account without rights can replace, or whose unquoted path lets it run its own."""
    paths = windows.get("service_paths")
    if paths is None and not unread:
        not_tested("service_paths", "who may write the programs of the services is not in the inventory (one written "
                   "before aisec read it): the rules on it did not run.")
    if not paths:
        return
    known = {str(entry.get("path") or "").lower(): entry for entry in paths}
    blind: list[str] = []          # services these rules could not decide, each with why
    for service in windows.get("services") or []:
        name, command = str(service.get("name")), service.get("command")
        program, quoted = program_of(command)
        if not program:
            blind.append(f"{name} ({'no command line was read' if not command else 'its program was not told from its command line'})")
            continue
        entry = known.get(program.lower())
        account, start = str(service.get("account") or ""), str(service.get("start_mode") or "")
        # a service that is disabled is not started; LocalSystem "has extensive privileges on the local computer"
        severity = (Severity.LOW if start.lower() == "disabled" else
                    Severity.HIGH if account.lower().lstrip(".\\") == "localsystem" else Severity.MEDIUM)
        runs = f"It runs as {account or 'an account that was not read'} (start: {start or 'not read'})."
        if entry is None or entry.get("error"):
            blind.append(f"{name} (the rights on {program} were not read"
                         + (f": {entry.get('error')}" if entry else "") + ")")
        elif not entry.get("exists"):
            folder = known.get(ntpath.dirname(program).lower())
            groups, denied = who_may_write(folder if folder and folder.get("exists") else None)
            if groups and not denied:
                add("host-windows-service-program-missing", severity,
                    f"The program of the service {name} does not exist and {_names(groups)} can create it",
                    f"{program} is not on the host, and its folder lets {_names(groups)} create files: the file put "
                    f"there is what the service runs. {runs} Remove the service or restrict the folder.",
                    f"service {name}", category="host", evidence=f"{program}: not found; its folder: {_names(groups)} may create files")
        else:
            groups, denied = who_may_write(entry)
            if denied:
                blind.append(f"{name} (a rule denies writing {program} to one of these groups: allow and deny rules "
                             "are not weighed against each other)")
            elif groups:
                add("host-windows-service-program-writable", severity,
                    f"The program of the service {name} can be replaced by {_names(groups)}",
                    f"{program} can be written by {_names(groups)}, the group(s) any account of the host is in: such "
                    f"an account can put its own program in its place, which the service then runs. {runs} Restrict "
                    "the rights on the file and on its folder to administrators and the service's account.",
                    f"service {name}", category="host", evidence=f"{program}: {_names(groups)} may write")
        if not quoted and " " in program:
            open_first = []
            for candidate in tried_first(program):
                folder = known.get(ntpath.dirname(candidate).lower())
                groups, denied = who_may_write(folder if folder and folder.get("exists") else None)
                if groups and not denied:
                    open_first.append((candidate, groups))
            where = "; ".join(f"{candidate} ({_names(groups)} may create it)" for candidate, groups in open_first[:3])
            add("host-windows-service-unquoted-path", severity if open_first else Severity.LOW,
                f"The path of the service {name} has a space and no quotes"
                + (", and a file Windows tries first can be created" if open_first else ""),
                f"The command line is {command}. Microsoft: \"If the path contains a space, it must be quoted so "
                "that it is correctly interpreted\"; without quotes Windows tries, in order, "
                + ", ".join(tried_first(program)[:4]) + " before the program. "
                + (f"Here {where}: that file would be run in place of the program. {runs} " if open_first else
                   "Here none of these can be created by the groups any account is in, from the rights that were "
                   "read: it is a weakness to correct, not a way in found. ")
                + "Put the path between quotes in the service's configuration.",
                f"service {name}", category="host",
                evidence=(where or f"tried first: {', '.join(tried_first(program)[:4])}"))
    if blind:
        not_tested("service_paths", f"{len(blind)} service(s) these rules could not decide: " + "; ".join(blind[:8])
                   + ("; ..." if len(blind) > 8 else "") + ".")


def _names(groups: list[str]) -> str:
    return " and ".join(groups)
