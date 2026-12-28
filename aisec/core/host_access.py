"""What a host inventory says of who can reach what on the host: which of its sockets the outside reaches, and what an
account can replace. Pure functions over the inventory, shared by the findings (``aisec.ingest``) and by the attack
paths (``aisec.paths.host``).
"""
from __future__ import annotations

import fnmatch
import ipaddress
import posixpath
import re

# ---------------------------------------------------------------------------------------- sockets of a Linux host
# the socket that gives orders to a container engine
ENGINE_SOCKET = re.compile(r"(docker|podman|containerd|crio)\.sock$")
# interpreters and application servers: what runs them as root runs the application as root
ROOT_RUNTIMES = re.compile(r"^(node|nodejs|python\d*(\.\d+)?|java|ruby|php|gunicorn|uvicorn|dotnet|deno|bun|perl)$")
# Programs that hold a port for another one (a container's published port, a socket systemd starts a service on, a
# forwarded or proxied port): the service behind them is not known from their name.
HOLDS_FOR_ANOTHER = {"docker-proxy", "rootlessport", "pasta", "slirp4netns", "systemd", "socat", "sshd", "ssh",
                     "haproxy", "nginx", "envoy", "xinetd", "inetd", "kube-proxy",
                     # on Windows (#670): `System` is the kernel, which listens for every web service registered
                     # with HTTP.sys and for the SMB server; `svchost` hosts the services of Windows, the port
                     # proxy of `netsh interface portproxy` among them. Both were read on real machines.
                     "system", "svchost"}
CONTAINER_PORTS = {"docker-proxy", "rootlessport", "pasta", "slirp4netns"}
# of these, the ones that never read what is sent to the port (a web server in front of another does read it)
TUNNELS = {"systemd", "socat", "sshd", "ssh", "xinetd", "inetd", "kube-proxy"}
WILDCARD = ("0.0.0.0", "::", "*")
# RFC 6598, the shared address space of carrier NAT, which mesh VPNs use too: not routed on the internet. Python's
# is_private leaves it out on purpose, so it is named here
SHARED = ipaddress.ip_network("100.64.0.0/10")
# not "is_private" either, which counts the addresses of documentation: they stand for public ones
_INSIDE = [ipaddress.ip_network(n) for n in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                                             "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


def inside(address: str) -> bool:
    """Whether an IP address is one of a private network, or of the machine itself. ValueError when it is a name."""
    ip = ipaddress.ip_address(address.strip("[]").split("%")[0])
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return any(ip in net for net in _INSIDE if net.version == ip.version)


def public_address(address: str) -> bool:
    if address in WILDCARD:
        return True
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_private or ip.is_link_local or (ip.version == 4 and ip in SHARED))


def socket_reach(inv: dict):
    """How each listening socket of a Linux host is reached, given the interfaces its owner declared private (#592).
    Returns ``judge(socket) -> (verdict, interface)`` with verdict ``private``, ``public`` or ``undeclared`` (an
    address of a private range, on an interface that was not declared private). Without a declaration a socket is
    judged by its address alone, as before."""
    declared = [str(p) for p in inv.get("private_interfaces") or []]
    interfaces = inv.get("interfaces") or []
    owner = {address: i["name"] for i in interfaces for address in i.get("addresses") or []}

    def private(name: str) -> bool:
        return name == "lo" or any(fnmatch.fnmatchcase(name, pattern) for pattern in declared)

    def judge(sock: dict) -> tuple[str, str]:
        address = sock["address"]
        name = sock.get("interface") or owner.get(address, "")
        if not declared:
            return ("public" if public_address(address) else "private"), name
        if address in WILDCARD:    # every interface of the host: private only when each of them was declared so
            return ("private" if interfaces and all(private(i["name"]) for i in interfaces) else "public"), ""
        if name and private(name):
            return "private", name
        if public_address(address):
            return "public", name
        return ("undeclared" if name else "private"), name

    return judge


# ----------------------------------------------------------------------- files another account can write, on Linux

def weak_links(path: str, files: dict, groups: dict) -> list[str]:
    """Why an account that is not root can replace what is at this path: the file, then each folder above it. A file
    or a folder is a weak link when another account owns it, when anyone may write it, or when a group that has
    members may. A folder with the sticky bit (/tmp) is not one for the last two: only the owner of a file may
    rename or remove it there. A group nobody is in can write nothing: Debian's /usr/local was long root:staff,
    group-writable, with no one in staff."""
    reasons = []
    while path.startswith("/"):
        entry = files.get(path)
        if entry and (entry["type"].startswith("regular") or entry["type"] == "directory"):
            mode = int(entry["mode"], 8)
            sticky = entry["type"] == "directory" and bool(mode & 0o1000)
            if entry["uid"] != 0:
                reasons.append(f"{path} is owned by {entry['owner']}")
            elif mode & 0o002 and not sticky:
                reasons.append(f"anyone can write {path} (mode {entry['mode']})")
            elif mode & 0o020 and entry["gid"] != 0 and not sticky:
                group = groups.get(str(entry["gid"]))
                if group is None:       # who is in it was not read: said as it is
                    reasons.append(f"the group {entry['group']} can write {path} (mode {entry['mode']})")
                elif group["members"] or group["primary"]:
                    who = ", ".join(group["members"][:5]) or f"{group['primary']} account(s) whose own group it is"
                    reasons.append(f"the group {entry['group']} ({who}) can write {path} (mode {entry['mode']})")
        if path == "/":
            break
        path = posixpath.dirname(path)
    return reasons


def reachable(path: str, files: dict) -> bool:
    """Can an account that is not root get to this file: every folder above it lets the others through (their
    search bit). A folder whose mode was not read is taken as open: what is not known is not a reason to say less."""
    folder = posixpath.dirname(path)
    while True:
        entry = files.get(folder)
        if entry is not None and not int(entry["mode"], 8) & 0o001:
            return False
        if folder == "/":
            return True
        folder = posixpath.dirname(folder)


def replaceable_by(path: str, files: dict, uid: int | None = None, gids: frozenset[int] | set[int] = frozenset()) -> tuple[str, str] | None:
    """(the file or the folder, why) by which this account, which is not root, can replace what is at this path: the
    first of the file and the folders above it that it may write, and get to. ``uid`` None is any account of the host: only what everyone may write
    counts. ``weak_links`` says that some account can; this says that this one can, which is what a path needs."""
    def allowed(entry: dict, bit: int) -> bool:
        mode = int(entry["mode"], 8)
        shift = 6 if uid is not None and entry["uid"] == uid else 3 if entry["gid"] in gids else 0
        return bool(mode >> shift & bit)

    def gets_to(at: str) -> bool:       # the search bit of each folder above; one that was not read is taken as open
        while at != "/":
            at = posixpath.dirname(at)
            entry = files.get(at)
            if entry and entry["type"] == "directory" and not allowed(entry, 1):
                return False
        return True

    while path.startswith("/"):
        entry = files.get(path)
        if entry and entry["uid"] is not None and (entry["type"].startswith("regular") or entry["type"] == "directory"):
            sticky = entry["type"] == "directory" and bool(int(entry["mode"], 8) & 0o1000)
            owns = uid is not None and entry["uid"] == uid      # the owner gives itself the right when it has not got it
            if (owns or allowed(entry, 2) and not sticky) and gets_to(path):
                by = f"its group {entry['group']}" if entry["gid"] in gids else "anyone"
                return path, (f"{path} is owned by {entry['owner']}" if owns else
                              f"{path} can be written by {by} (mode {entry['mode']})")
        if path == "/":
            break
        path = posixpath.dirname(path)
    return None


# --------------------------------------------------------------------------------------------------------- Windows
# the groups an account is in when it comes over the network, and the ones of a guest and of no account at all
NETWORK = {"S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-32-545": "Users", "S-1-5-2": "Network",
           "S-1-5-32-546": "Guests", "S-1-5-7": "Anonymous Logon"}
DOMAIN = {"513": "Domain Users", "514": "Domain Guests", "515": "Domain Computers"}     # the end of their SID
# the firewall profile a network of that category is on (Get-NetConnectionProfile, NetworkCategory)
CATEGORY = {"Public": "Public", "Private": "Private", "DomainAuthenticated": "Domain"}
NAMED = {135: "RPCEPMap"}       # a word Windows uses in a rule in place of a port number
FIREWALL_PARTS = ("firewall_active", "networks", "firewall_rules")
# the groups any account of the host is in (Microsoft's "Security identifiers"); the script keeps the rights of these only
BROAD = {"S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-32-545": "Users", "S-1-5-4": "Interactive"}
WRITE = 2       # FileSystemRights: WriteData on a file, CreateFiles on a folder (the same bit)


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


def network_group(sid) -> str | None:
    """The name of a group an account that comes over the network is in, for its SID; None for any other account."""
    sid = str(sid or "")
    domain = re.fullmatch(r"S-1-5-21-[0-9-]+-(51[345])", sid)
    return NETWORK.get(sid) or (DOMAIN[domain.group(1)] if domain else None)
