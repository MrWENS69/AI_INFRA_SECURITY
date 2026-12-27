"""Hosts in the attack-path graph (#413): from the internet to root (SYSTEM) on a Linux or Windows host, from what
``aisec recon host`` read. Every move is a judgement the findings of the host already make, put end to end:

    internet -> program    a TCP port of the host the outside reaches, and the program that holds it
    program -> account     the account that program runs as; root or SYSTEM with nothing else wrong is not a move
    account -> root        what root runs and this account can replace: the program or the unit file of a service, a
                           program or a script of cron, a folder searched first on root's PATH; or sudo without a
                           password. On Windows, a program that a service or a scheduled task runs as SYSTEM
    internet -> container -> root   a published port of a container that runs as root under a rootful engine and is
                           privileged, holds the engine's socket, or writes /, /etc or /root of the host
    internet -> Docker API -> root  port 2375, held by dockerd

A host is a machine of a cloud account when its owner says so (``aisec recon host --cloud-instance``); nothing is
asked of the cloud's metadata service. The internet then reaches the ports the cloud inventory shows open, whoever
is on the host reads the credentials of the instance, and what forwards to the instance reaches the host.

What could decide a move and was not read makes no move: it is said in ``overlays["not_drawn"]``.
"""
from __future__ import annotations

import ntpath
import re

from aisec.core.host_access import (
    CONTAINER_PORTS,
    ENGINE_SOCKET,
    ROOT_RUNTIMES,
    TUNNELS,
    let_in,
    program_of,
    replaceable_by,
    socket_reach,
    tried_first,
    who_may_write,
)
from aisec.paths.graph import INTERNET, AttackGraph

HOST_FORMAT = "aisec-host-inventory"
SYSTEM = {"localsystem", "system", "nt authority\\system"}
# the broad groups the account of a service is in; Interactive is for who signs in on the machine
SERVICE_GROUPS = {"Everyone", "Authenticated Users", "Users"}
FILTERS = ("ufw", "firewalld")      # they filter what comes in, whatever nftables shows of it
PERIODIC = re.compile(r"^/etc/(cron\.(hourly|daily|weekly|monthly)|periodic)(/|$)")
HOST_ROOT = re.compile(r"^/(etc|root)?/?$")
DOCKER_API = 2375
# the parts of a Windows inventory a step from an account to SYSTEM is read in
WINDOWS_WAYS = {"services": "the services", "service_paths": "who may write the programs of the services",
                "tasks": "the scheduled tasks", "task_paths": "who may write the programs of the scheduled tasks"}


def is_host(inv: dict) -> bool:
    return isinstance(inv, dict) and inv.get("format") == HOST_FORMAT


def _in_ranges(port: int, ranges: list[str]) -> bool:
    """Is the port in what the cloud shows open: "all", "443" or "8000-8100"?"""
    for shown in ranges:
        low, _, high = shown.partition("-")
        if shown == "all" or (low.isdigit() and int(low) <= port <= int(high or low)):
            return True
    return False


def declared_instance(g: AttackGraph, declared: str) -> list[str]:
    """The nodes the declared name is: an instance by its id or its name, in any letter case. Not by its other keys,
    which it shares with the rest of the account (a security group, a network tag)."""
    wanted = declared.strip().lower()
    return [nid for nid, d in g.nodes.items() if wanted in (str(n).lower() for n in d.get("names", []))]


class _Host:
    """One host being added to the graph."""

    def __init__(self, inv: dict, g: AttackGraph, clouds: bool):
        self.inv, self.g, self.name = inv, g, str(inv.get("host") or "host")
        self.windows = (inv.get("os") or {}).get("id") == "windows"
        self.notes: list[str] = []
        self.top = f"host:{self.name}"
        key = f"host {self.name}"           # the resource of every finding of the host
        g.add_node(self.top, "host", f"{'SYSTEM' if self.windows else 'root'} on host {self.name}", [key])
        self.any = f"{self.top}/any account"
        self.accounts: dict[str, dict] = {}
        self.entered = False                # a program the outside reaches runs as an account that is not root
        self.instance, self.open = None, None
        declared = str(inv.get("cloud_instance") or "")
        if declared:
            found = declared_instance(g, declared) if clouds else []
            if len(found) == 1:
                self.instance = found[0]
                self.open = g.nodes[self.instance].get("open_ports") or []
            else:
                self.open = []
                self.notes.append(f"it is the cloud instance {declared}, and " + (
                    f"{len(found)} instances of the cloud inventory have that name: give its id" if found else
                    "the cloud inventory has no instance of that name" if clouds else
                    "which ports the internet reaches on it is in the inventory of the cloud account: give both files "
                    "to `aisec paths`"))

    def any_account(self) -> str:
        if self.any not in self.g.nodes:
            self.g.add_node(self.any, "account", f"any account of host {self.name}")
        return self.any

    def account(self, name: str) -> str:
        self.entered = True
        nid = f"{self.top}/account {name}"
        if nid not in self.g.nodes:
            self.g.add_node(nid, "account", f"account {name} of host {self.name}")
            self.g.add_edge(nid, self.any_account(), "what any account of the host may do, it may do", 0, "")
        return nid

    def expose(self, nid: str, label: str, ports: list[int], keys: list[str]) -> None:
        shown = ", ".join(str(p) for p in ports)
        where = "in the firewall of the cloud account" if self.instance else "on a public address of the host"
        self.g.add_node(nid, "program", label, keys)
        self.g.add_edge(INTERNET, nid, f"exposed service (port {shown} open {where}): a flaw in it, or in what it "
                        "serves, runs code", 2,
                        f"Close port {shown} of host {self.name} to the internet, or put it behind authentication")

    def reached(self, port: int, public: bool, private: bool = False) -> bool:
        """Does the internet reach the port? On an instance, the port has to be open in the cloud's firewall; the
        address it listens on is a private one there, and the public address is translated to it: only an interface
        its owner declared private keeps it out."""
        return public if self.open is None else not private and _in_ranges(port, self.open)

    # ------------------------------------------------------------------------------------------------------ Linux
    def linux(self) -> None:
        inv, g = self.inv, self.g
        judge = socket_reach(inv)
        firewall = inv.get("firewall") or {}
        nft, services = firewall.get("nft") or {}, firewall.get("services") or {}
        filters = [name for name in FILTERS if services.get(name) == "active"]
        if not nft.get("readable"):         # the rules these two load were not read
            filters += [name for name in ("nftables", "netfilter-persistent") if services.get(name) == "active"]
        drops = nft.get("input_drop", nft.get("drop_policy"))       # an inventory written before #413 has the second
        filtered = f"{' and '.join(filters)} active" if filters else "its nftables rules drop what no rule lets in" if drops else ""
        listening = [s for s in inv.get("listening") or [] if s.get("proto") == "tcp"]
        declared = bool(inv.get("private_interfaces"))

        def public(address: dict, port: int) -> bool:
            if address["address"].startswith("127.") or address["address"] == "::1":
                return False
            verdict = judge(address)[0]
            return self.reached(port, verdict == "public", declared and verdict == "private")

        heard = [s for s in listening if public(s, s["port"])]
        if filtered and heard and self.instance:
            self.notes.append(f"the host filters what comes in too ({filtered}): its programs are shown as the firewall "
                              "of the cloud account lets them be reached")
        elif filtered and heard:
            self.notes.append(f"the host filters what comes in ({filtered}), and which ports it lets through is not "
                              "read: its programs are not shown as reached from the internet")
            heard = []
        # one node per program and account: two programs of one name that run as two accounts are two ways in (#413)
        by_program: dict[tuple[str, tuple[str, ...]], list[dict]] = {}
        unknown, for_another = set(), set()
        for sock in heard:
            if sock.get("process") in CONTAINER_PORTS:      # the port of a container, which is looked at below
                continue
            if not sock.get("process") or not sock.get("accounts"):
                unknown.add(sock["port"])
            elif sock["process"] in TUNNELS:                # what answers is not the program that holds the port
                if any(who["uid"] for who in sock["accounts"]):
                    for_another.add((sock["port"], sock["process"]))
            else:
                by_program.setdefault((sock["process"], tuple(sorted(who["name"] for who in sock["accounts"]))), []).append(sock)
        named = [program for program, _ in by_program]
        for (program, runs_as), sockets in sorted(by_program.items()):
            accounts = {who["name"]: who for s in sockets for who in s["accounts"]}
            others = {name: who for name, who in accounts.items() if who["uid"] != 0}
            ports = sorted({s["port"] for s in sockets})
            which = program if named.count(program) == 1 else f"{program} ({' and '.join(runs_as)})"
            nid = f"{self.top}/program {which}"
            label = f"{which} on host {self.name}"
            if program == "dockerd" and DOCKER_API in ports:
                self.expose(nid, label, [DOCKER_API], [])
                g.add_edge(nid, self.top, "the Docker API without TLS asks nothing of who calls it, and starts a "
                           "container that mounts the whole disk as root", 0,
                           f"Do not listen on port {DOCKER_API} of host {self.name}: use the socket, SSH, or TLS with "
                           "client certificates")
            elif others:        # a master that stays root and gives the work to another account (nginx): the second
                self.expose(nid, label, ports, [])
                for name, who in sorted(others.items()):
                    self.accounts[name] = who
                    g.add_edge(nid, self.account(name), f"it runs as {name}", 0, "")
            elif ROOT_RUNTIMES.match(program):
                self.expose(nid, label, ports, [])
                g.add_edge(nid, self.top, "the application runs as root", 0,
                           f"Run {program} on host {self.name} as an account of its own")
        if unknown:
            self.notes.append(f"the program behind port {', '.join(map(str, sorted(unknown)))}, or the account it runs "
                              "as, was not read (`ss` names the programs of other accounts to root alone)")
        for port, program in sorted(for_another):
            self.notes.append(f"port {port} is held by {program} for another program, which was not read")
        self.containers(public, filtered)
        self.to_root()

    def containers(self, public, filtered: str) -> None:
        for engine in ("podman", "docker"):
            info = self.inv.get(engine) or {}
            for c in info.get("containers") or []:
                name = c.get("name") or "?"
                ports = sorted({int(p["host_port"]) for p in c.get("ports") or [] if str(p.get("host_port") or "").isdigit()
                                and public({"address": str(p.get("host_ip") or "0.0.0.0")}, int(p["host_port"]))})
                # "root" of a rootless engine is the account that started it: what it holds is not the host
                ways = [] if info.get("rootless") else _out_of(c)
                if not ports or not ways or c.get("state") not in ("running", "", None):
                    continue
                # Docker: what goes to a container "gets diverted before it goes through the ufw firewall settings"
                if filtered and engine != "docker" and not self.instance:
                    continue
                nid = f"{self.top}/container {name}"
                self.expose(nid, f"container {name} on host {self.name}", ports, [])
                for technique, fix in ways:
                    self.g.add_edge(nid, self.top, technique, 1, fix)

    def to_root(self) -> None:
        """What each account on the way, and any account, can replace of what root runs."""
        hardening = self.inv.get("hardening") or {}
        files = hardening.get("files") or {}
        runs: list[tuple[str, str]] = []        # (path, what root does with it)
        for unit in (hardening.get("services") or {}).get("units") or []:
            runs += [(p, f"which root runs as {unit['unit']}") for p in unit.get("programs") or []]
            runs += [(p, f"which says what root runs as {unit['unit']}") for p in unit.get("unit_files") or []]
        cron = hardening.get("cron") or {}
        runs += [(line["program"], f"which cron runs as root ({line['file']})") for line in cron.get("programs") or []]
        # a script of these folders is run whoever owns it; a crontab another account may write, Debian's cron refuses
        runs += [(f.get("real") or f["path"], "which cron runs as root (run-parts)") for f in cron.get("files") or []
                 if PERIODIC.match(f["path"])]
        for source in (hardening.get("root_paths") or {}).get("sources") or []:
            for entry in source.get("folders") or []:       # the folders searched before the first safe one
                folder = entry.get("real") or entry["folder"]
                if not folder.startswith("/"):
                    continue
                weak = [who for who in (None, *self.accounts.values())
                        if replaceable_by(folder, files, **_ids(who))]
                if weak:
                    runs.append((folder, f"which is searched first for the commands of root ({source['source']})"))
                elif folder in files:
                    break
        sudo = hardening.get("sudo") or {}
        for rule in sudo.get("rules") or []:
            if rule["account"] in self.accounts and not rule["password"] and rule["commands"] == "ALL" \
                    and any(who in ("ALL", "root") for who in rule.get("runas") or []):
                self.g.add_edge(self.account(rule["account"]), self.top, "sudo runs every command as root for it, and "
                                "asks no password", 0, f"Ask {rule['account']} for a password in sudo on host "
                                f"{self.name}, or give it the few commands it needs")
        seen = set()
        for who in (None, *self.accounts.values()):
            for path, use in runs:
                weak, reason = replaceable_by(path, files, **_ids(who)) or ("", "")
                if not weak or (reason, use) in seen:
                    continue
                seen.add((reason, use))
                src = self.account(who["name"]) if who else self.any_account()
                self.g.add_edge(src, self.top, f"it can replace {path}, {use}: {reason}", 1,
                                f"Give {weak} of host {self.name} to root, writable by root alone")
        unread = []
        if not sudo or sudo.get("installed") and not sudo.get("asked"):
            unread.append("who becomes root with sudo" + (" (sudo answers that to root alone)" if sudo else ""))
        if hardening.get("services") is None:
            unread.append("what root runs as a service")
        self.not_read_from_here(unread)

    def not_read_from_here(self, unread: list[str]) -> None:
        """Somebody gets on the host and a way on was not read: no path is then not an answer."""
        if unread and (self.entered or self.instance):
            self.notes.append(f"{' and '.join(unread)} was not read: a step from an account of the host to "
                              f"{'SYSTEM' if self.windows else 'root'} may be missing")

    # ---------------------------------------------------------------------------------------------------- Windows
    def win(self) -> None:
        inv, windows = self.inv, self.inv.get("windows") or {}
        unread = {str(e.get("what")): str(e.get("error") or "") for e in inv.get("not_read") or []}
        services = windows.get("services") or []
        by_pid: dict[int, list[dict]] = {}
        for service in services:
            if service.get("pid"):
                by_pid.setdefault(service["pid"], []).append(service)
        ports: dict[str, tuple[dict, set[int]]] = {}
        unknown, unsaid = set(), ""
        for sock in inv.get("listening") or []:
            if sock["address"].startswith("127.") or sock["address"] == "::1":
                continue
            verdict = let_in(windows, sock["port"], unread)
            if not verdict["known"]:
                unsaid = verdict["why"]
                continue
            # on an instance the cloud says what comes from the internet: any address let in is enough on the host
            profiles = [*verdict["off"], *verdict["any"]]
            if not self.reached(sock["port"], "Public" in profiles) or not profiles:
                continue
            held = by_pid.get(sock.get("pid"))
            if held:
                name = " / ".join(sorted(str(s["name"]) for s in held))
                ports.setdefault(name, (held[0], set()))[1].add(sock["port"])
            elif sock.get("pid") != 4:      # 4 is the kernel's own process, which is SYSTEM
                unknown.add(sock["port"])
        for name, (service, reached) in sorted(ports.items()):
            account = str(service.get("account") or "")
            if account and account.lower().lstrip(".\\") not in SYSTEM:
                account = re.sub(r"(?i)^nt authority\\", "", account)
                nid = f"{self.top}/program {name}"
                self.expose(nid, f"service {name} on host {self.name}", sorted(reached), [])
                self.g.add_edge(nid, self.account(account), f"it runs as {account}", 0, "")
        if unsaid and inv.get("listening"):
            self.notes.append(f"where Windows Firewall lets its ports in from is not known: {unsaid}")
        if unknown:
            self.notes.append(f"the account behind port {', '.join(map(str, sorted(unknown)))} was not read (its process "
                              "is not the one of a service the inventory holds)")
        for kind, items, paths in (("service", services, windows.get("service_paths")),
                                   ("scheduled task", windows.get("tasks") or [], windows.get("task_paths"))):
            known = {str(entry.get("path") or "").lower(): entry for entry in paths or []}
            for item in items:
                self.windows_program(kind, item, known)
        self.not_read_from_here([words for part, words in WINDOWS_WAYS.items() if part in unread])

    def windows_program(self, kind: str, item: dict, known: dict[str, dict]) -> None:
        if kind == "service":
            program, quoted = program_of(item.get("command"))
            as_system = str(item.get("account") or "").lower().lstrip(".\\") in SYSTEM
            if str(item.get("start_mode") or "").lower() == "disabled":
                return
        else:
            program, quoted = item.get("program") if item.get("resolved") else None, True
            as_system = str(item.get("sid")) == "S-1-5-18"
        if not program or not as_system:
            return

        def writers(path: str) -> list[str]:
            groups, denied = who_may_write(known.get(path.lower()))
            return [] if denied else sorted(set(groups) & SERVICE_GROUPS)

        entry = known.get(program.lower()) or {}
        name = f"{item.get('path') or ''}{item.get('name')}" if kind != "service" else str(item.get("name"))
        ways = []
        if entry.get("exists") and writers(program):
            ways.append((f"can replace {program}", writers(program), program))
        elif entry and not entry.get("exists") and not entry.get("error") and writers(ntpath.dirname(program)):
            ways.append((f"can create {program}, which is missing", writers(ntpath.dirname(program)), ntpath.dirname(program)))
        for first in tried_first(program) if not quoted else []:
            if writers(ntpath.dirname(first)):
                ways.append((f"can create {first}, which Windows tries before {program} (no quotes)",
                             writers(ntpath.dirname(first)), ntpath.dirname(first)))
        for what, groups, where in ways:
            self.g.add_edge(self.any_account(), self.top, f"it {what}, and the {kind} {name} runs it as SYSTEM: "
                            f"{' and '.join(groups)} may write there", 1,
                            f"Restrict {where} of host {self.name} to administrators")

    # ------------------------------------------------------------------------------------------- the cloud instance
    def tie(self) -> None:
        """The host is this instance of the cloud account, its owner says so."""
        if not self.instance:
            return
        self.any_account()
        for e in [e for e in self.g.edges if e.dst == self.instance and e.src != INTERNET]:
            self.g.add_edge(e.src, self.any, e.technique, e.cost, e.fix, e.remedy, e.residual)
        said = "the host is this instance: its metadata service answers any software on it"
        self.g.add_edge(self.any, self.instance, said, 0, "")
        self.g.add_edge(self.top, self.instance, said, 0, "")


def _ids(who: dict | None) -> dict:
    return {"uid": who["uid"], "gids": frozenset(who["gids"])} if who else {}


def _out_of(c: dict) -> list[tuple[str, str]]:
    """How whoever runs code in this container of a rootful engine becomes root of the host: (technique, fix)."""
    name = c.get("name") or "?"
    if str(c.get("user") or "").partition(":")[0] not in ("", "0", "root"):
        return []       # its image or its command gives it another account: the ways below need root in the container
    ways = []
    if c.get("privileged"):
        ways.append(("it is privileged and runs as root: the disks of the host are its own",
                     f"Run container {name} without --privileged"))
    for m in c.get("mounts") or []:
        src = str(m.get("source") or "")
        if ENGINE_SOCKET.search(src):
            ways.append((f"it holds {src}, and the engine starts any container as root for it",
                         f"Do not mount {src} in container {name}"))
        elif m.get("rw") and HOST_ROOT.match(src):
            ways.append((f"it runs as root and writes {src} of the host", f"Do not mount {src} of the host in container {name}"))
    return ways


def _build_host(inv: dict, g: AttackGraph, clouds: bool = False) -> AttackGraph:
    host = _Host(inv, g, clouds)
    if host.windows:
        host.win()
    else:
        host.linux()
    host.tie()
    if host.notes:
        g.overlays.setdefault("not_drawn", {})[host.name] = host.notes
    return g
