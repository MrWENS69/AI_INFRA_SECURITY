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

* shares a group anyone is in may reach (#451). What a share gives is what both its own permissions
  (``Get-SmbShareAccess``: Full, Change or Read, allowed or denied) and the permissions of its folder allow, so a
  share is called writable only when both say so. Over the network an account is in Everyone, Authenticated Users,
  Users and Network, a guest in Guests, and no account at all is Anonymous Logon (Microsoft's "Security
  identifiers"); Interactive is the group of who signs in on the machine itself. Read on real machines: every
  administrative share (ADMIN$, C$, IPC$) gives Full to Administrators, Backup Operators and Interactive, so those
  shares are left aside; and an account that is not an administrator reads the permissions of the shares.

* the SMB server (#452), from ``Get-SmbServerConfiguration``. Signing: "SMB 2.02 and later signing is controlled
  solely by being required or not", and ``RequireSecuritySignature``: "If the returned information is True, then SMB
  signing is enabled". Windows Server does not require it of its clients by default: read on real machines, False
  on Windows Server 2022 and 2025, True on Windows 11; what Windows Server 2025 changed is the other side, "SMB
  signing is now required by default for all SMB outbound connections". SMB 1: "To guarantee that SMB 3.1.1
  clients always use SMB Encryption to access encrypted shares, you must disable the SMB 1.0 server". No machine of
  the CI could have it turned on ("The specified service does not exist"): that rule rests on the documentation.

* WinRM (#453), from the WSMan drive, which gives the values in effect. The service's ``Basic``: "Allows the WinRM
  service to use Basic authentication. The default is False", a scheme where "the user name and password are sent
  in clear text to the server or proxy"; ``AllowUnencrypted``: "The default is False", and "Allowing unencrypted
  traffic isn't considered secure". Read on real machines: the drive answers an administrator while the service
  runs ("Cannot find path" otherwise, and the service is not started by the question); GitHub's own images accept
  Basic. The listeners are recorded, and the firewall is not judged: its rules are not read.

* where the firewall lets a port in from (#468). The rules are read from the active store, "the currently active
  policy, which is the sum of all policy stores that apply to the computer"; without a store the commands read
  the local one. "Explicitly defined allow rules take precedence over the default block setting. Explicit block
  rules take precedence over any conflicting allow rules" (Windows Firewall rules). Read on real machines: the
  three profiles block inbound traffic by default, the network of the host is Public, Remote Desktop is let in
  from any address, WinRM over HTTP from the local subnet only on a Public network, and no rule lets file sharing
  in. A port is judged on the rules that name it, and on a rule with no limit at all (no port, program, service
  or app), which lets every port in. A rule with no port, limited to a program, a service or an app (10 to 20
  of the rules of a real host are made for one app, and say so in two different places from one version of
  Windows to the next), is counted and not weighed: "no rule names this port" is not "blocked". A rule that requires authentication is for IPsec peers, not any address.
  A profile can ignore its rules: "False: All inbound firewall rules are ignored. All inbound traffic will use
  the DefaultInboundAction parameter value" (Set-NetFirewallProfile, AllowInboundRules). And Public is how
  Windows classes a network, not what reaches the host: a filter outside it is not seen.

* hardening settings of the registry, each read as present or absent. Most are absent on a real host, and the
  rule then follows the default Microsoft documents. Credentials (#470): WDigest "defaults to 0 when the registry
  entry is not present" since Windows 8.1 and Windows Server 2012 R2; the LAN Manager level of a server is "Send
  NTLMv2 response only"; "Do not store LAN Manager hash value" and "Limit local account use of blank passwords"
  are Enabled; LSASS runs as a protected process only where it was asked to (a Windows Server ships without it).
* settings that hand out administrator rights (#471). Read on real machines (GitHub's images): the remote
  restriction on local accounts is lifted (LocalAccountTokenFilterPolicy 1: "This value builds an elevated
  token") and administrators elevate without a prompt. AlwaysInstallElevated is "equivalent to granting full
  administrative rights" when set "under both" the machine key and the user key: the user key read is the one
  of the account that ran the inventory.
* a password kept for automatic logon (#472): "the password is stored in the registry in plain text ... can be
  remotely read by the Authenticated Users group". GitHub's images have one. It is never read: the script lists
  the names of the values of the key, and only says whether it is there.
* Microsoft Defender (#473): real-time protection off while Defender is the antivirus that runs (AMRunningMode
  Normal; in passive mode it stands beside another one), signatures out of date by Microsoft's own flag, and an
  exclusion that covers a drive or a folder any account can write. A host where Defender does not answer is not
  looked at, never "a host with no antivirus".
* scheduled tasks that run as SYSTEM, LOCAL SERVICE, NETWORK SERVICE or with the highest run level (#474), whose
  program the groups any account is in can replace: the same reading as the services. Their arguments are not
  read. An account that is not an administrator sees fewer tasks (27 of 37 on a real Windows Server 2025).

Severities are aisec's own. What the rules cannot see is said, and a part that could not be read gives a
``not-tested`` finding.
The rule on "other ports that listen publicly" of a Linux host is not applied: a Windows host always listens on
every address for RPC and file sharing, behind its firewall.
"""
from __future__ import annotations

import ntpath
import re
from typing import Callable

from aisec.core.models import Severity

RDP_PORT = 3389
SMB_PORT = 445
NEEDED = {"firewall": "the firewall profiles", "users": "the local accounts", "listening": "the listening ports",
          "remote_desktop": "the Remote Desktop setting",
          "remote_desktop_settings": "how Remote Desktop authenticates and encrypts",
          "service_paths": "who may write the programs of the services",
          "shares": "the shares", "smb_server": "how the SMB server is set",
          "settings": "the hardening settings of the registry",
          "defender_status": "the state of Microsoft Defender",
          "tasks": "the scheduled tasks that run with high rights"}
# parts a rule needs only on some hosts (a host that shares something, a host where WinRM runs): said by that rule
WORDS = {**NEEDED, "share_access": "who may reach the shares", "share_paths": "who may write the folders of the shares",
         "winrm_settings": "what the WinRM service accepts",
         "defender_preferences": "what Microsoft Defender excludes from scanning",
         "defender_exclusions": "who may write the folders Microsoft Defender excludes",
         "task_paths": "who may write the programs of the scheduled tasks"}
# the firewall profile a network of that category is on (Get-NetConnectionProfile, NetworkCategory)
CATEGORY = {"Public": "Public", "Private": "Private", "DomainAuthenticated": "Domain"}
NAMED = {135: "RPCEPMap"}       # a word Windows uses in a rule in place of a port number
FIREWALL_PARTS = ("firewall_active", "networks", "firewall_rules")
SET_BY = {0: "set on the host", 1: "set by a Group Policy", 2: "the default"}      # PolicySource..., as documented
# the groups any account of the host is in (Microsoft's "Security identifiers"); the script keeps the rights of these only
BROAD = {"S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-32-545": "Users", "S-1-5-4": "Interactive"}
# the groups an account is in when it comes over the network, and the ones of a guest and of no account at all
NETWORK = {"S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-32-545": "Users", "S-1-5-2": "Network",
           "S-1-5-32-546": "Guests", "S-1-5-7": "Anonymous Logon"}
DOMAIN = {"513": "Domain Users", "514": "Domain Guests", "515": "Domain Computers"}     # the end of their SID
WRITE = 2       # FileSystemRights: WriteData on a file, CreateFiles on a folder (the same bit)


def program(name: str) -> str:
    """The name of a Windows process as the table of programs has it: lower case, without `.exe`."""
    name = name.strip().lower()
    return name[:-4] if name.endswith(".exe") else name


def rules(inv: dict, add: Callable, not_tested: Callable, public: Callable[[str], bool], sensitive: dict,
          claim: Callable) -> None:
    """Call ``add(rule, severity, title, description, location=, category=, public=, evidence=)`` for each finding,
    and ``not_tested(what, why)`` for each thing these rules could not look at."""
    windows = inv.get("windows") or {}
    unread = {str(entry.get("what")): str(entry.get("error") or "") for entry in inv.get("not_read") or []}
    for part, words in NEEDED.items():
        if part in unread:
            not_tested(part, f"{words} could not be read on the host ({unread[part]}): the rules that need them did "
                             "not run, which is not a host with nothing to report.")

    # the firewall profiles
    # the profiles in effect when they were read (#468), the local store otherwise: on real machines they agree,
    # and a Group Policy only shows in the first
    profiles = windows.get("firewall_active") or windows.get("firewall") or []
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
            # the service is named when its own program holds the port (#663, #670). Windows gives the name of a
            # process without its extension; the table of programs is in lower case
            programs = {program(str(s["process"])) for s in listening
                        if int(s["port"]) == port and public(str(s.get("address") or "")) and s.get("process")}
            title, severity, held = claim(port, *sensitive[port], programs,
                                          "the inventory holds the id of the process and not its name: it was made by "
                                          "an older aisec, or the process ended while the host was read")
            verdict = let_in(windows, port, unread)
            if closed(verdict) and severity.value > Severity.LOW.value:
                severity = Severity.LOW              # it listens everywhere and no rule of the firewall names it
            add("host-sensitive-port-public", severity, title,
                f"Port {port} is bound to all interfaces or a public address. {held} {how_let_in(verdict, port)} "
                "Bind it to 127.0.0.1 or a private network, or keep it behind the firewall.",
                f"port {port}", public=True, evidence=f"firewall: {reach(verdict)}")
    if RDP_PORT in open_ports:
        value = (windows.get("remote_desktop") or {}).get("fDenyTSConnections")
        said = {0: "the registry says Remote Desktop is enabled (fDenyTSConnections is 0)",
                1: "the registry says Remote Desktop is disabled (fDenyTSConnections is 1), yet the port listens: a "
                   "Group Policy can set it elsewhere"}.get(value, "the registry value fDenyTSConnections was not read")
        verdict = let_in(windows, RDP_PORT, unread)
        way = reach(verdict)
        # one level up when nothing filters it or any address on a Public network is let in; one level down when no
        # rule of the firewall names the port; as before when the rules in effect were not read
        severity = Severity.MEDIUM if off or way in ("off", "any-public") else Severity.INFO if closed(verdict) else Severity.LOW
        add("host-windows-remote-desktop-enabled", severity,
            "Remote Desktop is enabled and listens on every address",
            f"Port {RDP_PORT} listens on every address of the host; {said}. "
            + ("A firewall profile is off: nothing on the host filters it when that profile is active. "
               if off and not verdict.get("known") else how_let_in(verdict, RDP_PORT) + " ")
            + "Remote Desktop is a common way in for password guessing: keep it to an administration network or a "
            "gateway, or turn it off where it is not used.",
            f"port {RDP_PORT}", category="network", public=True,
            evidence=f"fDenyTSConnections: {value}; firewall: {way}"
                     + (f" (rule {', '.join(verdict['rules'][:3])})" if verdict.get("rules") else ""))
        _remote_desktop_settings(windows.get("remote_desktop_settings") or [], add, not_tested, "remote_desktop_settings" in unread)

    _services(windows, add, not_tested, "service_paths" in unread)
    if _settings_read(windows, not_tested, unread):
        _credentials(windows, add)
        _elevation(windows, add)
        _autologon(windows, add)
    _defender(windows, add, not_tested, unread)
    _tasks(windows, add, not_tested, unread)
    _shares(windows, add, not_tested, unread)
    _smb_server(windows, add, not_tested, unread)
    _winrm(windows, add, not_tested, unread)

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
            allowed.append(BROAD.get(str(rule.get("sid"))) or network_group(rule.get("sid")) or str(rule.get("sid")))
        else:
            denied = True
    return sorted(set(allowed)), denied


IPSEC = "peers that authenticate with IPsec"


# What says a rule is made for one app. Read on real machines: the package of its application filter on Windows
# Server 2022, its own PackageFamilyName on Windows Server 2025 and Windows 11, where that package reads empty.
FOR_ONE_APP = ("package", "package_family", "app_id")


def _no_limit(rule: dict) -> bool:
    """A rule with no port, no program, no service and made for no app: it is for every port. An inventory that
    does not hold what tells a rule made for one app decides nothing here."""
    return (all(key in rule for key in FOR_ONE_APP) and str(rule.get("protocol")) in ("TCP", "Any")
            and (rule.get("ports") or ["Any"]) == ["Any"]
            and all(str(rule.get(key) or "Any") == "Any" for key in ("program", "service", *FOR_ONE_APP)))


def _names_port(rule: dict, port: int) -> bool:
    """Whether an inbound rule is for that TCP port: its number, a range that holds it, Windows' word for it, or a
    rule with no limit at all."""
    if _no_limit(rule):
        return True
    if str(rule.get("protocol")) != "TCP":
        return False
    for part in rule.get("ports") or []:
        low, _, high = str(part).partition("-")
        if part == str(port) or part == NAMED.get(port) or (low.isdigit() and high.isdigit() and int(low) <= port <= int(high)):
            return True
    return False


def let_in(windows: dict, port: int, unread: dict | None = None) -> dict:
    """Where Windows Firewall lets a TCP port in from, on each profile a network of the host is on.

    ``{"known": False, "why": ...}`` when the firewall in effect was not read or cannot be told. Otherwise the
    profiles in use, each in one of: ``off`` (the firewall is disabled there), ``any`` (a rule for the port allows
    any address, or the profile allows by default), ``limited`` (allowed from the addresses given, or from IPsec
    peers), ``blocked`` (a rule blocks the port: which addresses another rule still lets in is not compared),
    ``shut`` (the profile ignores its rules and blocks) or ``none`` (no rule names it). ``unweighed`` counts the
    rules that allow with no port and a program, a service or an app package: each may let the port in for its
    own."""
    unread = unread or {}
    for part in FIREWALL_PARTS:
        if windows.get(part) is None:
            return {"known": False, "why": f"its rules in effect were not read ({unread[part]})" if part in unread else
                    "its rules are not in the inventory (one written before aisec read them)"}
    in_use = sorted({CATEGORY.get(str(network.get("category"))) or "" for network in windows["networks"]})
    if not in_use or "" in in_use:
        return {"known": False, "why": "no network of the host with a category Windows documents was read"}
    verdict = {"known": True, "profiles": in_use, "off": [], "any": [], "limited": {}, "blocked": [], "shut": [],
               "none": [], "rules": [], "unweighed": 0}
    for profile in in_use:
        state = next((p for p in windows["firewall_active"] if str(p.get("profile")) == profile), None)
        if state is None or str(state.get("enabled")) not in ("True", "False") or \
                str(state.get("default_inbound")) not in ("Block", "Allow"):
            return {"known": False, "why": f"the {profile} profile in effect says neither on nor off, or neither block "
                                           "nor allow"}
        here = [r for r in windows["firewall_rules"] if profile in (r.get("profiles") or []) or "Any" in (r.get("profiles") or [])]
        named = [r for r in here if _names_port(r, port)]
        allows = [r for r in named if str(r.get("action")) == "Allow"]
        verdict["unweighed"] = max(verdict["unweighed"], len([r for r in here if str(r.get("action")) == "Allow"
                                                              and str(r.get("protocol")) in ("TCP", "Any")
                                                              and (r.get("ports") or ["Any"]) == ["Any"]
                                                              and not _no_limit(r)]))
        verdict["rules"] += [str(r.get("name")) for r in named if str(r.get("name")) not in verdict["rules"]]
        # a rule that requires authentication lets IPsec peers in, whatever its addresses say
        open_to = [r for r in allows if str(r.get("authentication") or "NotRequired") == "NotRequired"]
        if str(state["enabled"]) == "False":
            verdict["off"].append(profile)
        elif str(state.get("allow_inbound_rules")) == "False":
            # "All inbound firewall rules are ignored. All inbound traffic will use the DefaultInboundAction"
            verdict["any" if str(state["default_inbound"]) == "Allow" else "shut"].append(profile)
        elif [r for r in named if str(r.get("action")) == "Block"]:
            verdict["blocked"].append(profile)
        elif str(state["default_inbound"]) == "Allow" or [r for r in open_to if "Any" in (r.get("remote") or ["Any"])]:
            verdict["any"].append(profile)
        elif allows:
            verdict["limited"][profile] = sorted({str(a) for r in open_to for a in r.get("remote") or []}
                                                 | ({IPSEC} if len(open_to) < len(allows) else set()))
        else:
            verdict["none"].append(profile)
    return verdict


def how_let_in(verdict: dict, port: int) -> str:
    """One or two sentences for a finding, from what ``let_in`` returned."""
    if not verdict.get("known"):
        return f"Whether Windows Firewall lets it in is not known: {verdict.get('why')}."
    said = []
    use = "the profile in use" if len(verdict["profiles"]) == 1 else "a profile in use"
    if verdict["off"]:
        said.append(f"Windows Firewall is off on the {_names(verdict['off'])} profile, {use}: nothing on the host "
                    "filters it there.")
    if verdict["any"]:
        said.append(f"Windows Firewall lets port {port} in from any address on the {_names(verdict['any'])} profile, {use}.")
    for profile, addresses in sorted(verdict["limited"].items()):
        said.append(f"Windows Firewall lets port {port} in from {', '.join(addresses)} only, on the {profile} profile, {use}.")
    if verdict["blocked"]:
        said.append(f"On the {_names(verdict['blocked'])} profile, {use}, a rule of Windows Firewall blocks port {port}; "
                    "whether another rule lets some addresses in was not decided.")
    if verdict["shut"]:
        said.append(f"The {_names(verdict['shut'])} profile, {use}, ignores every inbound rule and blocks what comes "
                    "in (AllowInboundRules is False): nothing is let in.")
    if verdict["none"]:
        said.append(f"No rule of Windows Firewall names port {port} on the {_names(verdict['none'])} profile, {use}, and "
                    f"the default there is to block ({verdict['unweighed']} rule(s) with no port, each limited to a "
                    "program or a service, are not weighed).")
    if "Public" in verdict["profiles"] and (verdict["any"] or verdict["limited"]):
        said.append("Public is how Windows classes the network: a filter outside the host is not seen.")
    return " ".join(said)


def reach(verdict: dict) -> str:
    """The widest way in over the profiles in use: unknown, off, any-public, any, blocked, limited, none or shut."""
    if not verdict.get("known"):
        return "unknown"
    if verdict["off"]:
        return "off"
    if verdict["any"]:
        return "any-public" if "Public" in verdict["any"] else "any"
    return "blocked" if verdict["blocked"] else "limited" if verdict["limited"] else "none" if verdict["none"] else "shut"


def closed(verdict: dict) -> bool:
    """Nothing on the profiles in use lets the port in, as far as the rules that name it tell."""
    return reach(verdict) in ("none", "shut")


def network_group(sid) -> str | None:
    """The name of a group an account that comes over the network is in, for its SID; None for any other account."""
    sid = str(sid or "")
    domain = re.fullmatch(r"S-1-5-21-[0-9-]+-(51[345])", sid)
    return NETWORK.get(sid) or (DOMAIN[domain.group(1)] if domain else None)


def _shares(windows: dict, add: Callable, not_tested: Callable, unread: dict) -> None:
    """Shares a group anyone is in may reach: changed when the share and its folder both allow it, open otherwise."""
    shares = [s for s in windows.get("shares") or [] if not s.get("special")]
    if not shares:
        return
    if "share_access" in unread or "share_access" not in windows:
        why = unread.get("share_access") or "not in the inventory: one written before aisec read it"
        not_tested("share_access", f"who may reach the {len(shares)} share(s) of the host could not be read "
                                   f"({why}): the rules on shares did not run.")
        return
    folders = {str(e.get("path") or "").lower(): e for e in windows.get("share_paths") or []}
    blind = []
    for share in shares:
        name, path = str(share.get("name")), str(share.get("path") or "")
        entries = [e for e in windows.get("share_access") or [] if str(e.get("share")) == name]
        broad = [(network_group(e.get("sid")), str(e.get("type")), str(e.get("right")))
                 for e in entries if network_group(e.get("sid"))]
        if not [1 for _, kind, _ in broad if kind == "Allow"]:
            continue
        said = "; ".join(f"{e.get('account')}: {e.get('type')} {e.get('right')}" for e in entries)
        if any(kind != "Allow" or right not in ("Full", "Change", "Read") for _, kind, right in broad):
            blind.append(f"{name} (its permissions deny a group anyone is in, or give a right that is neither Full, "
                         f"Change nor Read: {said})")
            continue
        everyone = sorted({group for group, _, _ in broad})
        changers = sorted({group for group, _, right in broad if right in ("Full", "Change")})
        if not changers:
            add("host-windows-share-open-to-everyone", Severity.LOW,
                f"The share {name} can be read by {_names(everyone)}",
                f"The permissions of the share {name} ({path}) let {_names(everyone)} read it: any account that "
                "reaches the host over the network is in such a group. What they read is what the permissions of "
                "the folder give them. Keep it if the share is meant to be public; otherwise give it to the groups "
                "that need it (Grant-SmbShareAccess, Revoke-SmbShareAccess).",
                f"share {name}", category="exposure", evidence=said)
            continue
        folder = folders.get(path.lower())
        if "share_paths" in unread or folder is None or folder.get("error") or not folder.get("exists"):
            blind.append(f"{name} (the share lets {_names(changers)} change it, and who may write its folder {path} "
                         f"was not read: {unread.get('share_paths') or (folder or {}).get('error') or 'not in the inventory'})")
            continue
        writers, denied = who_may_write(folder)
        if denied:
            blind.append(f"{name} (the share lets {_names(changers)} change it; on its folder {path} a rule denies "
                         "writing to a group anyone is in and another may allow it)")
        elif writers:
            add("host-windows-share-writable-by-everyone", Severity.MEDIUM,
                f"The share {name} can be changed by {_names(changers)}",
                f"The permissions of the share {name} let {_names(changers)} change it, and its folder ({path}) can "
                f"be written by {_names(writers)}: both have to allow it, and both do. Any account that reaches the "
                "host over the network can add, replace or delete files there. Give the share and the folder to "
                "the groups that need them (Grant-SmbShareAccess, Revoke-SmbShareAccess; the Security tab of the "
                "folder).", f"share {name}", category="exposure",
                evidence=f"share: {said}; folder {path}: writable by {_names(writers)}")
        else:
            add("host-windows-share-open-to-everyone", Severity.LOW,
                f"The share {name} is open to {_names(everyone)}, and its folder is what limits them",
                f"The permissions of the share {name} let {_names(changers)} change it. The permissions of its "
                f"folder ({path}) do not let a group anyone is in write there, and they are what holds: a change "
                "of the folder's permissions would open the share. Give the share to the groups that need it "
                "(Grant-SmbShareAccess, Revoke-SmbShareAccess).",
                f"share {name}", category="exposure", evidence=f"share: {said}; folder {path}: no broad group may write")
    if blind:
        not_tested("share_access", f"{len(blind)} share(s) these rules could not decide: " + "; ".join(blind[:8])
                   + ("; ..." if len(blind) > 8 else "") + ".")


def _smb_server(windows: dict, add: Callable, not_tested: Callable, unread: dict) -> None:
    """SMB 1 enabled, and signing not required of the clients."""
    smb = windows.get("smb_server")
    if not isinstance(smb, dict):
        if "smb_server" not in unread:          # read and refused is said once, with the parts every host needs
            not_tested("smb_server", "how the SMB server is set is not in the inventory (one written before aisec "
                                     "read it): the rules on it did not run.")
        return
    server = [s for s in windows.get("services") or [] if str(s.get("name")).lower() == "lanmanserver"]
    if server and str(server[0].get("state")) != "Running":
        return                                  # the Server service does not run: nothing is shared
    smb1, signing = smb.get("smb1_enabled"), smb.get("signing_required")
    if smb1 is True:
        add("host-windows-smb1-enabled", Severity.MEDIUM, "The SMB server accepts SMB 1",
            "The SMB server of the host has SMB 1 enabled. That version has neither the encryption nor the "
            "protection against a downgrade of the later ones; Microsoft: \"To guarantee that SMB 3.1.1 clients "
            "always use SMB Encryption to access encrypted shares, you must disable the SMB 1.0 server\". Disable "
            "it (Set-SmbServerConfiguration -EnableSMB1Protocol $false) once no client needs it.",
            "SMB server", category="network", evidence="EnableSMB1Protocol: True")
    if signing is False:
        verdict = let_in(windows, SMB_PORT, unread)
        # one level down when no rule of the firewall names the port of file sharing: nothing reaches the server
        add("host-windows-smb-signing-not-required", Severity.LOW if closed(verdict) else Severity.MEDIUM,
            "The SMB server does not require signing",
            "The SMB server accepts sessions that are not signed (RequireSecuritySignature is False): someone "
            "placed between a client and this host can alter what they exchange, or relay a sign-in to it. It is "
            "how Windows Server is shipped: Windows Server 2025 requires signing of the connections it makes, not "
            "of the ones it receives, and Windows 11 requires both. " + how_let_in(verdict, SMB_PORT)
            + " Require it (Set-SmbServerConfiguration -RequireSecuritySignature $true); Microsoft notes that it "
            "\"also disables guest access to shares\".",
            "SMB server", category="network",
            evidence=f"RequireSecuritySignature: False; firewall, port {SMB_PORT}: {reach(verdict)}")
    undecided = [f"{name} ({value!r})" for name, value in (("EnableSMB1Protocol", smb1), ("RequireSecuritySignature", signing))
                 if not isinstance(value, bool)]
    if undecided:
        not_tested("smb_server", "the SMB server gave a value that is neither True nor False for "
                                 + ", ".join(undecided) + ": the rule on it did not decide.")


def _winrm(windows: dict, add: Callable, not_tested: Callable, unread: dict) -> None:
    """What the WinRM service accepts, on a host where it runs: unencrypted traffic, Basic authentication."""
    winrm = windows.get("winrm") or {}
    if str(winrm.get("status")) != "Running":
        return                                  # stopped, or not read: nothing answers, or said with the other parts
    listeners = winrm.get("listeners")
    if isinstance(listeners, list) and not [1 for item in listeners if item.get("enabled") is not False]:
        return                                  # the service runs and listens nowhere
    settings = winrm.get("settings")
    if not isinstance(settings, dict):
        why = unread.get("winrm_settings") or "not in the inventory: one written before aisec read it"
        not_tested("winrm_settings", f"the WinRM service runs and what it accepts could not be read ({why}). The "
                                     "WSMan drive, which gives it, answers an administrator. The rules on WinRM "
                                     "did not run.")
        return
    where = ", ".join(f"{item.get('transport')} {item.get('port')} on {item.get('address')}" for item in listeners or [])
    heard = f"; listeners: {where}" if where else ""
    # where the firewall lets each listener in from (#468)
    ports = sorted({int(str(item.get("port"))) for item in listeners or []
                    if str(item.get("port") or "").isdigit() and item.get("enabled") is not False})
    verdicts = {port: let_in(windows, port, unread) for port in ports}
    reached = " ".join(how_let_in(verdict, port) for port, verdict in verdicts.items())
    reached = reached + " " if reached else ""
    heard += "".join(f"; firewall, port {port}: {reach(verdict)}" for port, verdict in verdicts.items())
    basic, clear = settings.get("basic"), settings.get("allow_unencrypted")
    if clear is True:
        add("host-windows-winrm-unencrypted", Severity.HIGH if basic is True else Severity.MEDIUM,
            "WinRM accepts unencrypted traffic" + (" and Basic authentication" if basic is True else ""),
            "The WinRM service of the host accepts requests that are not encrypted (AllowUnencrypted is true; "
            "Microsoft's default is False, and \"Allowing unencrypted traffic isn't considered secure\"). "
            + ("It also accepts Basic authentication, where \"the user name and password are sent in clear "
               "text\": a password can cross the network as it is. " if basic is True else
               "What is sent to the host for remote management can be read and altered on the way. ")
            + reached + "Refuse it (Set-Item WSMan:\\localhost\\Service\\AllowUnencrypted $false).",
            "WinRM service", category="network", evidence=f"AllowUnencrypted: true; Basic: {str(basic).lower()}{heard}")
    if basic is True:
        add("host-windows-winrm-basic-auth", Severity.LOW, "WinRM accepts Basic authentication",
            "The WinRM service of the host accepts Basic authentication (Microsoft's default is False): the user "
            "name and the password themselves are sent, protected only by the encryption of the connection, and "
            "the passwords of local accounts can be tried against the service. "
            + ("" if clear is True else "This host refuses unencrypted traffic, which keeps them off the network "
               "in clear. ")
            + reached
            + "Turn it off where Kerberos or Negotiate is enough (Set-Item WSMan:\\localhost\\Service\\Auth\\Basic $false).",
            "WinRM service", category="identity", evidence=f"Basic: true; AllowUnencrypted: {str(clear).lower()}{heard}")
    undecided = [name for name, value in (("Basic", basic), ("AllowUnencrypted", clear)) if not isinstance(value, bool)]
    if undecided:
        not_tested("winrm_settings", "the WinRM service gave a value that is neither true nor false for "
                                     + ", ".join(undecided) + ": the rule on it did not decide.")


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


# ------------------------------------------------------------ hardening settings of the registry (#470, #471, #472)
def setting(windows: dict, key: str) -> str | None:
    """The value of a registry setting as text, None when it is absent (or was never read: a stored password)."""
    entry = (windows.get("settings") or {}).get(key) or {}
    return str(entry.get("value")) if entry.get("present") and entry.get("value") is not None else None


def _said(windows: dict, key: str) -> str:
    value = setting(windows, key)
    return f"{key.split('.', 1)[1]}: {value if value is not None else 'absent'}"


def _decided(windows: dict, key: str) -> bool:
    """Whether the setting was read: one whose key could not be opened is not an absent one."""
    return not ((windows.get("settings") or {}).get(key) or {}).get("error")


def _settings_read(windows: dict, not_tested: Callable, unread: dict) -> bool:
    """Whether the inventory holds the settings; what could not be read of them is said."""
    settings = windows.get("settings")
    if settings is None:
        if "settings" not in unread:
            not_tested("settings", "the hardening settings of the registry are not in the inventory (one written before "
                       "aisec read them): the rules on them did not run.")
        return False
    failed = sorted({f"{key} ({entry.get('error')})" for key, entry in settings.items() if entry.get("error")})
    if failed:
        not_tested("settings", "registry keys that could not be read, so their settings were not decided: " + "; ".join(failed) + ".")
    return True


def _credentials(windows: dict, add: Callable) -> None:
    """Settings that leave credentials easy to take once on the host (#470)."""
    if setting(windows, "wdigest.UseLogonCredential") == "1":
        add("host-windows-wdigest-cleartext", Severity.HIGH, "WDigest keeps the passwords of logged-on accounts in memory, in clear",
            "UseLogonCredential is 1 under SecurityProviders\\WDigest. Microsoft: \"If the UseLogonCredential value is "
            "set to 1, WDigest will store credentials in memory\"; it is off by default since Windows 8.1 and Windows "
            "Server 2012 R2 (\"defaults to 0 when the registry entry is not present\"), so someone turned it on here. "
            "Anyone who reads the memory of LSASS gets the passwords themselves, not their hashes. Set it to 0.",
            "registry: WDigest", category="identity", evidence=_said(windows, "wdigest.UseLogonCredential"))
    if _decided(windows, "lsa.RunAsPPL") and setting(windows, "lsa.RunAsPPL") in (None, "0"):
        add("host-windows-lsa-protection-off", Severity.LOW, "LSASS does not run as a protected process",
            "RunAsPPL is not set under Control\\Lsa: a process run by an administrator can read the memory of LSASS, "
            "where the credentials of logged-on accounts are. Microsoft documents the value as 1 (kept in a UEFI "
            "variable) or 2 (without one, \"only enforced on Windows 11 build 22H2 and later\"), and turns it on by "
            "default only on new, enterprise-joined installations of Windows 11 22H2: a Windows Server ships "
            "without it, as real ones show. It is a protection the host does not use, not a way in.",
            "registry: Lsa", category="identity", evidence=_said(windows, "lsa.RunAsPPL"))
    if setting(windows, "lsa.NoLMHash") == "0":
        add("host-windows-lm-hash-stored", Severity.MEDIUM, "The host stores the LM hash of passwords",
            "NoLMHash is 0: at the next change of a password, its LAN Manager hash is stored beside the NT hash. "
            "Microsoft's policy \"Do not store LAN Manager hash value on next password change\" is Enabled by "
            "default on every system; an LM hash is broken in hours whatever the password. Set NoLMHash to 1 and "
            "change the passwords set since.",
            "registry: Lsa", category="identity", evidence=_said(windows, "lsa.NoLMHash"))
    level = setting(windows, "lsa.LmCompatibilityLevel")
    if level is not None and level.isdigit() and int(level) < 3:
        add("host-windows-ntlm-level-low", Severity.MEDIUM, "The host still answers with LM or NTLM (version 1)",
            f"LmCompatibilityLevel is {level}. Microsoft's levels: 0 and 1 send LM and NTLM responses, 2 sends NTLM "
            "only, and from 3 the host sends \"NTLMv2 response only\", which is the default of a server (the value "
            "is absent on real machines). LM and NTLM version 1 responses are replayed and broken with public "
            "tools. Remove the value or set it to 3 or more, 5 where every peer allows it.",
            "registry: Lsa", category="identity", evidence=_said(windows, "lsa.LmCompatibilityLevel"))
    if setting(windows, "lsa.LimitBlankPasswordUse") == "0":
        add("host-windows-blank-passwords-over-network", Severity.MEDIUM,
            "An account with no password can be used over the network",
            "LimitBlankPasswordUse is 0. Microsoft's policy \"Accounts: Limit local account use of blank passwords to "
            "console logon only\" is Enabled by default: with it, an account that has no password cannot be used "
            "through Remote Desktop, a share or a remote command. Here it can. Set the value to 1.",
            "registry: Lsa", category="identity", evidence=_said(windows, "lsa.LimitBlankPasswordUse"))


def _elevation(windows: dict, add: Callable) -> None:
    """Settings that hand out administrator rights (#471)."""
    if setting(windows, "system.EnableLUA") == "0":
        add("host-windows-uac-off", Severity.HIGH, "User Account Control is turned off",
            "EnableLUA is 0 (\"Run all administrators in Admin Approval Mode\": 0 = Disabled, 1 (Default) = Enabled). "
            "Every program an administrator starts runs with full rights, with no elevation step for anything to "
            "stop at. Set EnableLUA to 1 (it takes effect after a restart).",
            "registry: Policies\\System", category="host", evidence=_said(windows, "system.EnableLUA"))
    elif setting(windows, "system.ConsentPromptBehaviorAdmin") == "0":
        add("host-windows-elevation-without-prompt", Severity.LOW, "Administrators elevate without being asked",
            "ConsentPromptBehaviorAdmin is 0, \"Elevate without prompting: Allows privileged accounts to perform an "
            "operation that requires elevation without requiring consent or credentials. Use this option only in the "
            "most constrained environments\" (Microsoft; the default is 5, a prompt for consent). A program run by "
            "an administrator gets full rights silently. Set it back to 5, or 2 for a prompt on the secure desktop.",
            "registry: Policies\\System", category="host", evidence=_said(windows, "system.ConsentPromptBehaviorAdmin"))
    if setting(windows, "system.LocalAccountTokenFilterPolicy") == "1":
        add("host-windows-remote-uac-filter-off", Severity.MEDIUM,
            "A local administrator who connects over the network gets full rights",
            "LocalAccountTokenFilterPolicy is 1. Microsoft: \"0 This value builds a filtered token. It's the default "
            "value. The administrator credentials are removed. 1 This value builds an elevated token.\" With the "
            "default, a local account of the Administrators group that connects remotely \"has no elevation "
            "potential on the remote computer\"; here its password, or its hash taken from another host that shares "
            "it, is enough to administer this one over the network. Remove the value unless a tool needs it, and "
            "give each host its own local administrator password.",
            "registry: Policies\\System", category="identity", evidence=_said(windows, "system.LocalAccountTokenFilterPolicy"))
    if setting(windows, "installer_machine.AlwaysInstallElevated") == "1":
        both = setting(windows, "installer_user.AlwaysInstallElevated") == "1"
        add("host-windows-always-install-elevated", Severity.HIGH if both else Severity.LOW,
            "Windows Installer installs any package with system rights" if both else
            "AlwaysInstallElevated is set for the machine (half of the setting)",
            "Microsoft: \"This option is equivalent to granting full administrative rights, which can pose a massive "
            "security risk\"; it is in effect when the value is 1 \"under both\" the machine key and the user key. "
            + ("Both are 1 for the account that ran the inventory: it can install a package of its own that runs as "
               "SYSTEM. " if both else
               "The machine side is 1; the user side is not set for the account that ran the inventory, and the one "
               "of the other accounts is not read. A user whose side is set, by a policy for instance, installs "
               "any package as SYSTEM. ")
            + "Remove the value from both keys.",
            "registry: Policies\\Microsoft\\Windows\\Installer", category="host",
            evidence=f"machine: {setting(windows, 'installer_machine.AlwaysInstallElevated')}; "
                     f"user that ran the inventory: {setting(windows, 'installer_user.AlwaysInstallElevated') or 'absent'}")


def _autologon(windows: dict, add: Callable) -> None:
    """A password kept for automatic logon (#472): told by the name of its value, which is never read."""
    if ((windows.get("settings") or {}).get("winlogon.DefaultPassword") or {}).get("present"):
        on = setting(windows, "winlogon.AutoAdminLogon") == "1"
        add("host-windows-autologon-password-stored", Severity.HIGH if on else Severity.MEDIUM,
            "A password is kept in the registry for automatic logon",
            "The Winlogon key holds a DefaultPassword value"
            + (" and automatic logon is on (AutoAdminLogon is 1)" if on else
               ", and automatic logon is not on (AutoAdminLogon is not 1): it may be a password left behind") + ". "
            "Microsoft: \"when autologon is turned on, the password is stored in the registry in plain text. The "
            "specific registry key that stores this value can be remotely read by the Authenticated Users group.\" "
            "An account that is not an administrator reads it too, as a real machine showed. aisec did not read the "
            "value. Remove it and change that password; where automatic logon is needed, a tool that keeps the "
            "password as an LSA secret (Sysinternals Autologon) takes it out of the reach of users.",
            "registry: Winlogon", category="identity",
            evidence=f"DefaultPassword: present (not read); {_said(windows, 'winlogon.AutoAdminLogon')}")


# ------------------------------------------------------------------------------------- Microsoft Defender (#473)
DRIVE = re.compile(r"^[A-Za-z]:\\?$")


def _defender(windows: dict, add: Callable, not_tested: Callable, unread: dict) -> None:
    status = windows.get("defender")
    if status is None:
        if "defender_status" not in unread:
            not_tested("defender_status", "the state of Microsoft Defender is not in the inventory (one written before "
                       "aisec read it): whether an antivirus runs was not looked at.")
        return
    mode = str(status.get("running_mode") or "")
    if mode != "Normal":
        # passive beside another antivirus, EDR in block mode, or not running: what protects the host is not known
        not_tested("defender_status", f"Microsoft Defender is not the antivirus that runs here (AMRunningMode: {mode or 'not given'}): "
                   "it stands beside another one, or does not run. Which antivirus protects the host, and how it is "
                   "set, was not looked at.")
    elif str(status.get("real_time")) == "False":
        add("host-windows-defender-realtime-off", Severity.MEDIUM, "Microsoft Defender's real-time protection is off",
            "Defender is the antivirus that runs on this host (AMRunningMode: Normal) and its real-time protection is "
            "off: a file is not looked at when it is written or run, only when a scan is asked for. Microsoft: \"We "
            "recommend that you enable Windows Defender to use real-time protection.\" Turn it back on "
            "(Set-MpPreference -DisableRealtimeMonitoring $false), and look for who turned it off: it is the first "
            "thing an intruder does, and what stays behind after a troubleshooting session.",
            "Microsoft Defender", category="host",
            evidence=f"RealTimeProtectionEnabled: False; behaviour monitoring: {status.get('behavior_monitor')}; "
                     f"tamper protection: {status.get('tamper_protected')}")
    if mode == "Normal" and str(status.get("signatures_out_of_date")) == "True":
        add("host-windows-defender-signatures-out-of-date", Severity.LOW, "Microsoft Defender's signatures are out of date",
            f"Defender itself reports its signatures as out of date (DefenderSignaturesOutOfDate), {status.get('signature_age')} "
            f"day(s) old, last updated {status.get('signatures_updated') or 'at a date that was not read'}. What "
            "appeared since is not recognised. Check that the host reaches its update source (Update-MpSignature).",
            "Microsoft Defender", category="host",
            evidence=f"AntivirusSignatureAge: {status.get('signature_age')}; DefenderSignaturesOutOfDate: True")

    preferences = windows.get("defender_preferences")
    if preferences is None:
        if "defender_preferences" not in unread:
            not_tested("defender_preferences", "what Microsoft Defender excludes from scanning is not in the inventory.")
        return
    paths = [str(path) for path in preferences.get("exclusion_paths") or []]
    hidden = [path for path in paths if path.startswith("N/A:")]
    if hidden:
        not_tested("defender_preferences", f"Microsoft Defender does not show its exclusions to this account ({hidden[0]}): "
                   "run the inventory as an administrator to have them looked at.")
    known = {str(entry.get("path") or "").lower(): entry for entry in windows.get("defender_exclusions") or []}
    for path in paths:
        if path in hidden:
            continue
        if DRIVE.match(path):
            add("host-windows-defender-exclusion-wide", Severity.MEDIUM,
                f"Microsoft Defender excludes the whole drive {path[:2]} from scanning",
                f"{path} is in ExclusionPath: \"You can specify a folder to exclude all the files under the folder\" "
                "(Microsoft), so nothing on that drive is scanned, in real time or on demand. Exclude the folders a "
                "program needs, not the drive.",
                f"Defender exclusion {path}", category="host", evidence=f"ExclusionPath: {path}")
            continue
        entry = known.get(path.lower())
        groups, denied = who_may_write(entry if entry and entry.get("exists") else None)
        if groups and not denied:
            add("host-windows-defender-exclusion-wide", Severity.MEDIUM,
                f"Microsoft Defender excludes a folder that {_names(groups)} can write",
                f"{path} is in ExclusionPath, and {_names(groups)}, the group(s) any account of the host is in, can "
                "create files in it: what is put there is never scanned. Remove the exclusion, or restrict the "
                "folder to the account of the program that needs it.",
                f"Defender exclusion {path}", category="host", evidence=f"ExclusionPath: {path}; {_names(groups)} may write")


# --------------------------------------------------------- scheduled tasks that run with high rights (#474)
def _tasks(windows: dict, add: Callable, not_tested: Callable, unread: dict) -> None:
    """Tasks whose program an account without rights can replace, read as the programs of the services are."""
    tasks, paths = windows.get("tasks"), windows.get("task_paths")
    if tasks is None:
        if "tasks" not in unread:
            not_tested("tasks", "the scheduled tasks that run with high rights are not in the inventory (one written "
                       "before aisec read them): the rule on them did not run.")
        return
    if paths is None:
        not_tested("task_paths", "who may write the programs of the scheduled tasks was not read"
                   + (f" ({unread['task_paths']})" if "task_paths" in unread else "") + ": the rule on them did not run.")
        return
    known = {str(entry.get("path") or "").lower(): entry for entry in paths}
    blind: list[str] = []
    for task in tasks:
        name = f"{task.get('path') or ''}{task.get('name') or ''}"
        program = str(task.get("program") or "")
        who = str(task.get("user") or task.get("group") or "an account that was not read")
        system = str(task.get("sid")) == "S-1-5-18"
        severity = Severity.HIGH if system else Severity.MEDIUM
        runs = f"It runs as {who}" + (", with the highest run level" if str(task.get("run_level")) == "Highest" else "") + "."
        if not task.get("resolved"):
            blind.append(f"{name} (its program, {task.get('execute')}, is a name with no folder that is not in System32)")
            continue
        entry = known.get(program.lower())
        if entry is None or entry.get("error"):
            blind.append(f"{name} (the rights on {program} were not read" + (f": {entry.get('error')}" if entry else "") + ")")
        elif not entry.get("exists"):
            folder = known.get(ntpath.dirname(program).lower())
            groups, denied = who_may_write(folder if folder and folder.get("exists") else None)
            if groups and not denied:
                add("host-windows-task-program-missing", severity,
                    f"The program of the scheduled task {name} does not exist and {_names(groups)} can create it",
                    f"{program} is not on the host, and its folder lets {_names(groups)} create files: the file put "
                    f"there is what the task runs. {runs} Remove the task or restrict the folder.",
                    f"task {name}", category="host", evidence=f"{program}: not found; its folder: {_names(groups)} may create files")
        else:
            groups, denied = who_may_write(entry)
            if denied:
                blind.append(f"{name} (a rule denies writing {program} to one of these groups: allow and deny rules are "
                             "not weighed against each other)")
            elif groups:
                add("host-windows-task-program-writable", severity,
                    f"The program of the scheduled task {name} can be replaced by {_names(groups)}",
                    f"{program} can be written by {_names(groups)}, the group(s) any account of the host is in: such "
                    f"an account can put its own program in its place, which the task then runs. {runs} Restrict the "
                    "rights on the file and on its folder to administrators and the account of the task.",
                    f"task {name}", category="host", evidence=f"{program}: {_names(groups)} may write")
    if blind:
        not_tested("task_paths", f"{len(blind)} scheduled task(s) this rule could not decide: " + "; ".join(blind[:8])
                   + ("; ..." if len(blind) > 8 else "") + ".")
