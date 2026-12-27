"""Read-only inventory of a Linux host over SSH (``aisec recon host``, collector kind ``recon-host``).

What it reads (a fixed allowlist of commands, nothing written, nothing run through sudo):
- network exposure: listening sockets (``ss``), firewall services, the nftables ruleset when readable;
- SSH daemon settings (``/etc/ssh/sshd_config`` and its ``sshd_config.d`` drop-ins, first value wins);
- patching: pending updates and security updates (``apt-get -s``, a simulation), age of the package lists,
  reboot required, running kernel vs installed kernels;
- Nginx: enabled server blocks (TLS protocols and ciphers, security headers, admin areas, default vhost) and the
  expiry date of each certificate (public certificates only, never private keys);
- intrusion prevention: CrowdSec / Fail2ban / the CrowdSec firewall bouncer, age of the CrowdSec hub index;
- services: failed systemd units, application runtimes running as root;
- installed packages (dpkg, apk): source package names and versions, for ``aisec research versions``;
- hardening (``linux_hardening``): accounts with the identifier 0 or no password, kernel protections, whether
  anything installs security updates by itself, who may write what root runs (the programs and unit files of its
  services, the files and programs of cron, the folders of the PATHs its commands are found with), which
  set-user-ID programs of root no package installed, and, when the inventory is root, which accounts sudo makes
  root without a password.

The output is an inventory (format ``aisec-host-inventory``) of facts, no secrets: ``aisec.ingest.host`` turns it
into findings. Targets come from the config or the command line; credentials come from the SSH agent or an
identity file given at run time, never from this repository.
"""
from __future__ import annotations

import calendar
import json
import platform
import re
import shlex
import shutil
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

from aisec.collectors.base import Context, as_list, register
from aisec.collectors.host import linux_hardening
from aisec.core import components
from aisec.core.scope import confirmed
from aisec.core.targets import BadTarget

FORMAT = "aisec-host-inventory"

# name -> fixed command (run by the login shell of the SSH user). Nothing here takes outside input.
COMMANDS = {
    "os": "cat /etc/os-release",
    "kernel": "uname -r",
    "boot": "ls -1 /boot",
    "now": "date +%s",
    # -p names the program that holds each socket. An account without privilege gets it for its own programs only:
    # the others are sockets whose program is not known, and the rules say so (#663)
    "listening": "ss -H -tulnp",
    # one line per address of each interface: which interface a listening address belongs to (#592)
    "interfaces": "ip -o addr show 2>/dev/null",
    "firewall_services": "for s in nftables ufw firewalld netfilter-persistent; do "
                         "printf '%s %s\\n' \"$s\" \"$(systemctl is-active \"$s\" 2>/dev/null)\"; done",
    # its service is "active" on every Ubuntu, whether the firewall is enabled or not (a oneshot unit that remains
    # active): its own file says which, and ships with ENABLED=no (#413)
    "ufw_enabled": "sed -n 's/^ENABLED=//p' /etc/ufw/ufw.conf 2>/dev/null",
    "nft": "nft list ruleset 2>&1",
    "sshd_main": "cat /etc/ssh/sshd_config",
    "sshd_dropins": "for f in /etc/ssh/sshd_config.d/*.conf; do [ -f \"$f\" ] && "
                    "{ echo \"# FILE $f\"; cat \"$f\"; }; done",
    "apt_simulate": "LC_ALL=C apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null",
    "apt_lists_age": "stat -c %Y /var/lib/apt/lists/*_InRelease 2>/dev/null | sort -n | tail -1",
    "reboot": "test -f /var/run/reboot-required && echo REBOOT-REQUIRED; cat /var/run/reboot-required.pkgs 2>/dev/null",
    "nginx_version": "nginx -v 2>&1",
    "nginx_conf": "for f in /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/*; do "
                  "[ -f \"$f\" ] && { echo \"# FILE $f\"; cat \"$f\"; }; done",
    "ips_services": "for s in crowdsec crowdsec-firewall-bouncer fail2ban; do "
                    "printf '%s %s\\n' \"$s\" \"$(systemctl is-active \"$s\" 2>/dev/null)\"; done",
    "crowdsec_hub": "stat -c %Y /etc/crowdsec/hub/.index.json 2>/dev/null",
    "failed_units": "systemctl --failed --no-legend --plain 2>/dev/null",
    "processes": "ps -eo user=,comm=",
    "process_accounts": "ps -eo pid=,uid=,gid=,supgid:512=,user:64=",
    # SSH keys of the inspected user, one line per key: "<bits> (<TYPE>) restricted|plain". Key comments (names,
    # e-mail addresses) and fingerprints are not collected.
    "uid": "id -u",
    "ssh_keys": "grep -v -E '^[[:space:]]*(#|$)' ~/.ssh/authorized_keys 2>/dev/null | while IFS= read -r l; do "
                "k=$(printf '%s\\n' \"$l\" | ssh-keygen -lf /dev/stdin 2>/dev/null | awk '{print $1, $NF}'); "
                "r=$(printf '%s\\n' \"$l\" | awk '{o=\"\"; for (i = 1; i <= NF; i++) { if ($i ~ /^(ssh-|ecdsa-|sk-)/) "
                "break; o = o $i } print (o ~ /(^|,)(restrict|from=|command=)/) ? \"restricted\" : \"plain\"}'); "
                "echo \"${k:-0 (UNKNOWN)} $r\"; done",
    # backups: tools, systemd timers (system and user), cron jobs. Only tool names leave the host, never a cron
    # line (they often carry repository passwords).
    "tz_offset": "date +%z",
    "backup_tools": "for t in restic borg borgmatic rsnapshot duplicity kopia; do "
                    "command -v \"$t\" >/dev/null 2>&1 && echo \"$t\"; done",
    "backup_timers": "systemctl list-timers --all --no-legend --plain 2>/dev/null "
                     "| grep -i -E 'restic|borg|rsnapshot|duplicity|kopia|backup'",
    "backup_timers_user": "systemctl --user list-timers --all --no-legend --plain 2>/dev/null "
                          "| grep -i -E 'restic|borg|rsnapshot|duplicity|kopia|backup'",
    "backup_cron": "{ cat /etc/crontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* "
                   "/var/spool/cron/crontabs/* 2>/dev/null; crontab -l 2>/dev/null; } | grep -v '^[[:space:]]*#' "
                   "| grep -o -i -E 'restic|borg|rsnapshot|duplicity|kopia' | tr '[:upper:]' '[:lower:]' | sort -u",
    # Podman (rootless or not, for the SSH user): metadata only. The template prints the NAMES of the environment
    # variables, never their values, so secrets do not leave the host.
    "podman_rootless": "podman info --format '{{.Host.Security.Rootless}}' 2>/dev/null",
    "podman_containers": "podman ps -aq 2>/dev/null | xargs -r podman inspect --format "
                         "'{\"name\":{{json .Name}},\"image\":{{json .ImageName}},\"image_id\":{{json .Image}},"
                         "\"digest\":{{json .ImageDigest}},\"state\":{{json .State.Status}},"
                         "\"user\":{{json .Config.User}},"
                         "\"systemd_unit\":{{json (index .Config.Labels \"PODMAN_SYSTEMD_UNIT\")}},"
                         "\"host\":{{json .HostConfig}},\"ports\":{{json .NetworkSettings.Ports}},"
                         "\"mounts\":{{json .Mounts}},\"env\":[{{range $i, $e := .Config.Env}}{{if $i}},{{end}}"
                         "{{json (index (split $e \"=\") 0)}}{{end}}]}' 2>/dev/null",
    "podman_images": "podman images --format json 2>/dev/null",
    # Docker (needs access to the daemon: docker group, or rootless Docker): same metadata, Docker field names
    "docker_rootless": "docker info --format '{{json .SecurityOptions}}' 2>/dev/null",
    "docker_containers": "docker ps -aq 2>/dev/null | xargs -r docker inspect --format "
                         "'{\"name\":{{json .Name}},\"image\":{{json .Config.Image}},\"image_id\":{{json .Image}},"
                         "\"state\":{{json .State.Status}},\"user\":{{json .Config.User}},"
                         "\"host\":{{json .HostConfig}},\"ports\":{{json .NetworkSettings.Ports}},"
                         "\"mounts\":{{json .Mounts}},\"env\":[{{range $i, $e := .Config.Env}}{{if $i}},{{end}}"
                         "{{json (index (split $e \"=\") 0)}}{{end}}]}' 2>/dev/null",
    "docker_images": "docker images --digests --no-trunc --format '{{json .}}' 2>/dev/null",
    # installed packages as source package and version: what the distributions' security trackers are keyed by.
    # Names and versions only (from the apk database, the name, version and origin lines: not the maintainers;
    # from rpm, the name, the version and the source rpm each package was built from).
    "dpkg_packages": "dpkg-query -W -f='${db:Status-Abbrev}\\t${source:Package}\\t${source:Version}\\n' 2>/dev/null",
    "apk_packages": "grep -E '^(P|V|o):|^$' /lib/apk/db/installed 2>/dev/null",
    "rpm_packages": "rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{SOURCERPM}\\n' 2>/dev/null",
    # the module stream a package was built for (AppStream modules of release 8 and 9), as rpm records it for each
    # package: ``nodejs:20:8100020240826075257:e155f54d``. A query of its own: an rpm that does not know the tag
    # (release 7) then gives nothing here and still gives its package list above.
    "rpm_modules": "rpm -qa --qf '%{NAME}\\t%{MODULARITYLABEL}\\n' 2>/dev/null | grep -v '(none)$'",
    # the repositories dnf reads (DNF: "all *.repo files found under /etc/yum.repos.d"): the section names and
    # whether each is enabled, and no other line. A .repo file also holds URLs and the paths of the client
    # certificates of a subscription, which are not read.
    "dnf_repos": "grep -hsE '^[[:space:]]*(\\[[^]]+\\]|enabled[[:space:]]*=.*)$' /etc/yum.repos.d/*.repo 2>/dev/null",
    # Ubuntu Pro: is a subscription attached, which services are enabled. Two calls of Canonical's client that need
    # neither root nor the network ("Requires network access: No"); empty where the client is not installed
    "ubuntu_pro": "pro api u.pro.status.is_attached.v1 2>/dev/null; echo; "
                  "pro api u.pro.status.enabled_services.v1 2>/dev/null",
}
_SAFE_PATH = re.compile(r"^/[A-Za-z0-9._/@+-]{1,255}$")


# ---------------------------------------------------------------- transport
@dataclass
class SshRunner:
    """Runs one allowlisted command per SSH call. BatchMode: no password prompt, keys from the agent or -i."""
    target: str                     # ssh://user@host[:port]
    identity: str | None = None
    known_hosts: str | None = None  # default: the user's known_hosts, host key checked (no blind trust)
    timeout: int = 60

    authorized: bool = False        # the host is not a lab host: the owner confirms they may inspect it

    def __post_init__(self) -> None:
        from aisec.core.scope import ScopeError, is_lab_host

        u = urlparse(self.target)
        if u.scheme != "ssh" or not u.hostname:
            raise BadTarget("the target must look like ssh://user@host[:port]")
        self.host, self.user, self.port = u.hostname, u.username, u.port or 22
        if not is_lab_host(self.host.lower()) and not self.authorized:
            raise ScopeError(f"{self.host} is not a lab host: confirm you own it or may inspect it "
                             "(--authorized on the command line, authorized: true in the collector config)")

    def _ssh(self, command: str) -> list[str]:
        if not shutil.which("ssh"):
            raise ConnectionError("ssh is not on the PATH: install the OpenSSH client")
        cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-p", str(self.port)]
        if self.known_hosts:
            cmd += ["-o", f"UserKnownHostsFile={self.known_hosts}", "-o", "StrictHostKeyChecking=accept-new"]
        if self.identity:
            cmd += ["-i", self.identity, "-o", "IdentitiesOnly=yes"]
        return [*cmd, f"{self.user}@{self.host}" if self.user else self.host, "--", command]

    def _silent(self, command: str, seconds: int) -> ConnectionError:
        """A command the host did not answer in time: the host was not read (it is not a crash of aisec)."""
        return ConnectionError(f"ssh to {self.host}:{self.port}: no answer in {seconds} s to `{command[:60]}`")

    def run(self, command: str) -> tuple[int, str]:
        # the fixed commands read nothing: ssh is given an empty standard input, not the one of this process
        try:
            proc = subprocess.run(self._ssh(command), capture_output=True,
                                  encoding="utf-8", errors="replace", timeout=self.timeout,
                                  stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise self._silent(command, self.timeout) from None
        if proc.returncode == 255:
            raise ConnectionError(f"ssh to {self.host}:{self.port} failed: {proc.stderr.strip()[-300:]}")
        return proc.returncode, proc.stdout

    def run_with_input(self, command: str, data: bytes, timeout: int | None = None) -> tuple[int, bytes]:
        """One command with something on its standard input (a script for the interpreter the command starts):
        nothing is written on the host. Bytes in, bytes out: the caller knows how the host encodes."""
        try:
            proc = subprocess.run(self._ssh(command), input=data, capture_output=True,
                                  timeout=timeout or self.timeout)
        except subprocess.TimeoutExpired:
            raise self._silent(command, timeout or self.timeout) from None
        if proc.returncode == 255:
            raise ConnectionError(f"ssh to {self.host}:{self.port} failed: "
                                  f"{proc.stderr.decode('utf-8', 'replace').strip()[-300:]}")
        return proc.returncode, proc.stdout


LOCAL = "local"        # the target of a `recon-host` collector that reads the machine aisec runs on


class LocalRunner:
    """The same allowlisted commands on this machine (aisec running on the server itself, e.g. from a timer)."""

    def __init__(self, timeout: int = 60):
        self.host, self.timeout = "localhost", timeout

    def run(self, command: str) -> tuple[int, str]:
        proc = subprocess.run(["sh", "-c", command], capture_output=True,
                              encoding="utf-8", errors="replace", timeout=self.timeout)
        return proc.returncode, proc.stdout


# ---------------------------------------------------------------- parsers (raw output -> facts)
ESM_SERVICES = ("esm-infra", "esm-apps")     # Expanded Security Maintenance: the Main repository, Main and Universe


def parse_ubuntu_pro(text: str) -> dict | None:
    """What Canonical's client says of Ubuntu Pro on the host: attached or not, the contract still valid or not,
    and which of the two Expanded Security Maintenance services are enabled. Nothing else of the subscription is
    kept (no contract, no account, no number of days). None when the client did not answer."""
    attached = valid = None
    services: list[str] | None = None
    for line in text.splitlines():
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        if not isinstance(doc, dict) or doc.get("result") != "success":
            continue
        data = doc.get("data") or {}
        attrs = data.get("attributes") or {}
        if data.get("type") == "IsAttached" and isinstance(attrs.get("is_attached"), bool):
            attached, valid = attrs["is_attached"], bool(attrs.get("is_attached_and_contract_valid"))
        elif data.get("type") == "EnabledServices" and isinstance(attrs.get("enabled_services"), list):
            services = [s.get("name") for s in attrs["enabled_services"] if isinstance(s, dict)]
    if attached is None:
        return None
    return {"attached": attached, "contract_valid": bool(valid),
            # None: the client said whether a subscription is attached and not which services are enabled
            "services": None if services is None else [s for s in ESM_SERVICES if s in services]}


def parse_os(text: str) -> dict:
    kv = dict(re.findall(r'^([A-Z_]+)="?([^"\n]*)"?$', text, re.M))
    return {"id": kv.get("ID", ""), "version": kv.get("VERSION_ID", ""), "name": kv.get("PRETTY_NAME", "")}


def parse_enabled_repos(text: str) -> list[str]:
    """The ids of the enabled dnf repositories, from the section names and ``enabled`` lines of the .repo files.
    DNF: "The section name of the repository in brackets serve as repo ID reference", and of ``enabled``, "Include
    this repository as a package source. The default is True."."""
    repos: dict[str, bool] = {}
    current = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            repos.setdefault(current, True)
        elif current and re.match(r"enabled\s*=", line):
            repos[current] = line.split("=", 1)[1].strip().lower() not in ("0", "false", "no", "off")
    return sorted(repo for repo, enabled in repos.items() if enabled and repo != "main")


# Red Hat's own table of repositories (security.access.redhat.com/data/metrics/repository-to-cpe.json, read on
# 2026-12-22): the base repositories of a release are rhel-<release>-for-<arch>-(baseos|appstream)-rpms, and those
# of an extended support stream carry its marker before "rpms" (rhel-9-for-x86_64-baseos-eus-rpms), with "rhui"
# around them on a cloud image. marker -> the stream as it is declared (--stream, the keys of the package lookup).
RHEL_REPO_STREAMS = {"eus": "eus", "e4s": "e4s", "aus": "aus", "tus": "tus", "e6s": "e6s",
                     "extended-eus": "eus-long-life"}
_RHEL_BASE_REPO = re.compile(r"(?:rhui-)?rhel-\d+-for-[a-z0-9_]+-(?:baseos|appstream)-"
                             r"(?:(aus|e4s|e6s|eus|extended-eus|tus)-)?(?:rhui-)?rpms")


def rhel_stream(repos: list[str]) -> dict:
    """What the enabled repositories of a Red Hat host say of the stream it is on. ``{"stream": ...}`` when the
    base repositories of one extended support stream are enabled and the standard ones are not: Red Hat, "EUS can
    be activated for individual systems by subscribing them to the matching EUS repository(s)" and "The standard
    base repository [...] is mutually exclusive with any EUS repositories". ``{"streams_enabled": [...]}`` when
    several are enabled together (not decided). Nothing when only the standard ones are, or none is recognized."""
    found = set()
    for repo in repos:
        m = _RHEL_BASE_REPO.fullmatch(repo)
        if m:
            found.add(RHEL_REPO_STREAMS[m[1]] if m[1] else "standard")
    if len(found) == 1 and found != {"standard"}:
        return {"stream": found.pop()}
    return {"streams_enabled": sorted(found)} if len(found) > 1 else {}


def parse_dpkg(text: str) -> list[list[str]]:
    """[source package, version] of every installed package (``ii``), once per source."""
    found = set()
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0].startswith("ii") and parts[1].strip() and parts[2].strip():
            found.add((parts[1].strip(), parts[2].strip()))
    return [list(p) for p in sorted(found)]


def parse_apk(text: str) -> list[list[str]]:
    """[origin package, version] from the apk database (records of ``P:`` name, ``V:`` version, ``o:`` origin)."""
    found, record = set(), {}
    for line in [*text.splitlines(), ""]:
        if not line.strip():
            if record.get("V") and (record.get("o") or record.get("P")):
                found.add((record.get("o") or record["P"], record["V"]))
            record = {}
        elif line[:2] in ("P:", "V:", "o:"):
            record[line[0]] = line[2:].strip()
    return [list(p) for p in sorted(found)]


def _evr(epoch: str, version_release: str) -> str:
    """epoch:version-release as rpm compares it, without the epoch when it is 0."""
    return version_release if epoch in ("", "0", "(none)") else f"{epoch}:{version_release}"


def parse_rpm(text: str) -> tuple[list[list[str]], dict[str, list[list[str]]]]:
    """([source package, version] once per source, {source package: [[binary package, version], ...]}) from
    ``rpm -qa`` (name, epoch:version-release, source rpm). The source's version and release are those of its
    source rpm (a subpackage may carry its own), with the epoch of the binaries built at that version.
    Entries without a source rpm (the imported signing keys, ``gpg-pubkey``) are not packages."""
    built: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) != 3 or ":" not in parts[1]:
            continue
        name, (epoch, _, vr), srpm = parts[0].strip(), parts[1].strip().partition(":"), parts[2].strip()
        stem = re.sub(r"\.(?:no)?src\.rpm$", "", srpm)
        if not name or not vr or stem == srpm or stem.count("-") < 2:
            continue
        source, version, release = stem.rsplit("-", 2)
        built.setdefault((source, f"{version}-{release}"), []).append((name, epoch, vr))
    sources, binaries = [], {}
    for (source, vr), made in sorted(built.items()):
        same = [epoch for name, epoch, bvr in sorted(made, key=lambda m: m[0] != source) if bvr == vr]
        version = _evr(same[0] if same else "0", vr)
        if [source, version] not in sources:
            sources.append([source, version])
        binaries.setdefault(source, [])
        binaries[source] += sorted([name, _evr(epoch, bvr)] for name, epoch, bvr in made)
    return sources, binaries


def parse_rpm_modules(text: str) -> dict[str, str]:
    """{package: "module:stream"} from rpm's modularity label of each package (``name:stream:version:context``).
    A package that has none was not built for a module."""
    out = {}
    for line in text.splitlines():
        name, _, label = line.partition("\t")
        parts = label.strip().split(":")
        if name.strip() and len(parts) >= 2 and parts[0] and parts[1] and label.strip() != "(none)":
            out[name.strip()] = f"{parts[0]}:{parts[1]}"
    return out


def parse_packages(dpkg: str, apk: str, rpm: str = "", rpm_modules: str = "") -> dict | None:
    for manager, sources in (("dpkg", parse_dpkg(dpkg)), ("apk", parse_apk(apk))):
        if sources:
            return {"manager": manager, "sources": sources}
    sources, binaries = parse_rpm(rpm)
    installed = {name for made in binaries.values() for name, _ in made}
    modules = {name: stream for name, stream in parse_rpm_modules(rpm_modules).items() if name in installed}
    # advisories of rpm distributions name the source package or the binary ones, depending on the distribution
    return {"manager": "rpm", "sources": sources, "binaries": binaries,
            **({"modules": modules} if modules else {})} if sources else None


def _version_key(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else x for x in re.split(r"[.\-+~]", v))


def parse_kernels(running: str, boot: str) -> dict:
    installed = sorted({m.group(1) for m in re.finditer(r"^vmlinuz-(\S+)$", boot, re.M)}, key=_version_key)
    running = running.strip()
    newest = installed[-1] if installed else ""
    return {"running": running, "installed": installed,
            "outdated": bool(newest and running and newest != running and
                             _version_key(newest) > _version_key(running))}


def parse_process_accounts(text: str) -> dict[str, dict]:
    """``ps -eo pid=,uid=,gid=,supgid:512=,user:64=``: the account and the groups each process runs with, by pid. A
    process with no other group has "-" there."""
    out = {}
    for line in text.splitlines():
        p = line.split()
        if len(p) == 5 and all(re.fullmatch(r"\d+", v) for v in p[:3]):
            groups = {int(g) for g in p[3].split(",") if g.isdigit()}
            out[p[0]] = {"name": p[4], "uid": int(p[1]), "gids": sorted(groups | {int(p[2])})}
    return out


def parse_listening(text: str, accounts: str = "") -> list[dict]:
    """``ss -H -tulnp``. ``accounts`` is what ``ps`` says of each process: a socket keeps the accounts of the
    processes that hold it when each of them was read, which is what says who is behind a port (#413)."""
    owner = parse_process_accounts(accounts)
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto, local = parts[0], parts[4]
        addr, _, port = local.rpartition(":")
        addr, _, device = addr.partition("%")     # `127.0.0.53%lo`, `[fe80::1]%eth0`: a socket bound to a device
        if port.isdigit():
            entry = {"proto": proto, "address": addr.strip("[]"), "port": int(port)}
            if device:
                entry["interface"] = device
            program = re.search(r'users:\(\("([^"]+)"', line)     # `users:(("dockerd",pid=812,fd=4))`, with -p
            if program:
                entry["process"] = program.group(1)
                pids = re.findall(r"\bpid=(\d+)", line)
                if pids and all(pid in owner for pid in pids):
                    entry["accounts"] = sorted({json.dumps(owner[pid]): owner[pid] for pid in pids}.values(),
                                               key=lambda who: (who["uid"], who["gids"]))
            out.append(entry)
    return out


def parse_interfaces(text: str) -> list[dict] | None:
    """``ip -o addr show``, one line per address (``2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global
    eth0``): the addresses of each interface. None when the host did not answer (no ``ip`` program): its interfaces
    are not known, which is not a host without any."""
    found: dict[str, list[str]] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or not parts[0].rstrip(":").isdigit() or parts[2] not in ("inet", "inet6"):
            continue
        name = parts[1].rstrip(":").split("@")[0]        # `eth0@if12` in a container
        found.setdefault(name, []).append(parts[3].split("/")[0])
    return [{"name": name, "addresses": addresses} for name, addresses in found.items()] or None


def parse_states(text: str) -> dict[str, str]:
    return {p[0]: (p[1] if len(p) > 1 else "") for p in (line.split() for line in text.splitlines()) if p}


def firewall_states(services: str, ufw_enabled: str = "") -> dict[str, str]:
    """The state of each firewall service; "not enabled" for ufw when its own file says so."""
    states = parse_states(services)
    enabled = ufw_enabled.strip().strip("\"'")
    if states.get("ufw") == "active" and enabled and enabled not in ("yes", "YES"):     # the two words ufw-init takes
        states["ufw"] = "not enabled"
    return states


def parse_nft(text: str) -> dict:
    """What the nftables ruleset does with what comes to the host itself. Chains alone say nothing of it: Docker sets
    the forward chain to drop, for its containers (#413).

    ``input_drop``: what no rule lets in is dropped, by the policy of an input chain or by a rule without a condition
    at its end (in it, or in a chain it always goes through: firewalld and hand-written rulesets do that).
    ``input_rules``: how many rules the input chains have."""
    if re.search(r"Operation not permitted|Permission denied|command not found|not found", text):
        return {"readable": False, "chains": 0, "drop_policy": False, "input_drop": False, "input_rules": 0}
    chains: dict[tuple[str, str], list[str]] = {}
    table = current = ""
    for line in map(str.strip, text.splitlines()):
        if m := re.match(r"table (.+?) \{", line):
            table, current = m.group(1), ""
        elif m := re.match(r"chain (\S+) \{", line):
            current = m.group(1)
            chains[(table, current)] = []
        elif line == "}":
            current = ""
        elif current and line:
            chains[(table, current)].append(line)

    def drops_the_rest(key: tuple[str, str], seen: frozenset = frozenset()) -> bool:
        for rule in chains.get(key, []) if key not in seen else []:
            bare = re.sub(r'^counter( packets \d+ bytes \d+)? | comment ".*"$', "", rule)
            if re.fullmatch(r"drop|reject( with .+)?", bare):
                return True
            if (m := re.fullmatch(r"(?:jump|goto) (\S+)", bare)) and drops_the_rest((key[0], m.group(1)), seen | {key}):
                return True
        return False

    entries = {key: lines for key, lines in chains.items() if any(re.search(r"\bhook input\b", ln) for ln in lines)}
    return {"readable": True, "chains": len(re.findall(r"^\s*chain\s", text, re.M)),
            "drop_policy": bool(re.search(r"policy\s+drop", text)),
            "input_drop": any(any(re.search(r"\bhook input\b.*policy drop", ln) for ln in lines) or drops_the_rest(key)
                              for key, lines in entries.items()),
            "input_rules": sum(not re.match(r"type \w+ hook ", ln) for lines in entries.values() for ln in lines)}


def parse_sshd(main: str, dropins: str) -> dict:
    """Effective settings outside Match blocks: sshd keeps the first value it reads; the standard
    `Include /etc/ssh/sshd_config.d/*.conf` line inserts the drop-ins where it appears."""
    lines: list[str] = []
    for line in main.splitlines():
        if re.match(r"\s*Include\s+/etc/ssh/sshd_config\.d/", line, re.I):
            lines += dropins.splitlines()
        else:
            lines.append(line)
    settings: dict[str, str] = {}
    for line in lines:
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if re.match(r"Match\s", line, re.I):
            break  # Match blocks apply to some connections only: the global settings are before them
        key, _, value = line.partition(" ")
        settings.setdefault(key.lower(), value.strip().lower())
    return {k: settings[k] for k in ("passwordauthentication", "permitrootlogin", "kbdinteractiveauthentication",
                                    "challengeresponseauthentication", "permitemptypasswords", "usepam",
                                    "x11forwarding", "port", "listenaddress") if k in settings}


def parse_apt(simulate: str) -> dict:
    installs = re.findall(r"^Inst (\S+) (?:\[(\S+)\] )?\((\S+) ([^)]*)\)", simulate, re.M)
    security = sorted({name for name, _old, _new, origin in installs if "-security" in origin})
    return {"pending": len(installs), "security": security}


def parse_reboot(text: str) -> dict:
    return {"required": "REBOOT-REQUIRED" in text,
            "packages": sorted({line.strip() for line in text.splitlines() if line.strip() and
                                line.strip() != "REBOOT-REQUIRED"})}


def parse_processes(text: str) -> list[dict]:
    return [{"user": p[0], "command": p[1]} for p in (line.split(None, 1) for line in text.splitlines())
            if len(p) == 2]


GPU_DEVICES = ("/dev/nvidia", "/dev/dri", "/dev/kfd")


def _gpu(h: dict) -> bool:
    """GPU access: Docker --gpus (DeviceRequests with the gpu capability) or GPU device nodes passed through.
    Podman 4 does not record CDI devices (nvidia.com/gpu=all) in its inspect output, only in the create command,
    which aisec does not read: those are not seen."""
    if any("gpu" in cap for dr in h.get("DeviceRequests") or [] for caps in dr.get("Capabilities") or [] for cap in caps):
        return True
    return any(str(d.get(k, "")).startswith(GPU_DEVICES) for d in h.get("Devices") or []
               for k in ("PathOnHost", "PathInContainer"))


def _container(c: dict, created: int | None, digest: str = "") -> dict:
    h = c.get("host") or {}
    ports = []
    for cport, binds in (c.get("ports") or {}).items():
        for b in binds or []:
            ports.append({"container_port": cport, "host_ip": b.get("HostIp", ""),
                          "host_port": int(b["HostPort"]) if str(b.get("HostPort", "")).isdigit() else None})
    return {
        "name": c.get("name", "").lstrip("/"), "image": c.get("image", ""), "image_id": c.get("image_id", ""),
        "digest": c.get("digest") or digest, "state": c.get("state", ""), "user": c.get("user", ""),
        "systemd_unit": c.get("systemd_unit") or "",
        "privileged": bool(h.get("Privileged")), "cap_add": h.get("CapAdd") or [],
        "network_mode": h.get("NetworkMode", ""), "pid_mode": h.get("PidMode", ""),
        "ipc_mode": h.get("IpcMode", ""),
        "memory": h.get("Memory") or 0, "cpus": (h.get("NanoCpus") or 0) or (h.get("CpuQuota") or 0),
        "restart": (h.get("RestartPolicy") or {}).get("Name", ""),
        "ports": ports, "gpu": _gpu(h),
        "mounts": [{"source": m.get("Source", ""), "destination": m.get("Destination", ""),
                    "rw": bool(m.get("RW")), "type": m.get("Type", "")} for m in c.get("mounts") or []],
        "env_names": sorted(set(c.get("env") or [])),
        "image_created": created,
    }


def _lines(text: str) -> list[dict]:
    return [json.loads(line) for line in text.splitlines() if line.strip().startswith("{")]


def parse_podman(containers: str, images: str, rootless: str) -> dict | None:
    """Containers as metadata: published ports, privileges, namespaces, mounts, limits, restart policy, image,
    environment variable NAMES. None when Podman is not there."""
    lines = _lines(containers)
    if not lines and not images.strip().startswith("["):
        return None
    created = {}
    try:
        for img in json.loads(images or "[]"):
            created[img.get("Id", "")] = img.get("Created")
    except ValueError:
        pass
    return {"engine": "podman", "rootless": rootless.strip() == "true",
            "containers": [_container(c, created.get(c.get("image_id", ""))) for c in lines]}


def parse_docker(containers: str, images: str, info: str) -> dict | None:
    """The same for Docker: digest and creation date come from the image list (one JSON object per line)."""
    lines = _lines(containers)
    if not lines and not images.strip():
        return None
    known = {}
    for img in _lines(images):
        try:
            when = int(datetime.strptime(img.get("CreatedAt", ""), "%Y-%m-%d %H:%M:%S %z %Z").timestamp())
        except ValueError:
            when = None
        digest = img.get("Digest", "")
        known[img.get("ID", "")] = (when, digest if digest.startswith("sha256:") else "")
    return {"engine": "docker", "rootless": "rootless" in info,
            "containers": [_container(c, *known.get(c.get("image_id", ""), (None, ""))) for c in lines]}


def parse_ssh_keys(text: str) -> list[dict]:
    """Lines "<bits> (<TYPE>) restricted|plain"; bits 0 / UNKNOWN when ssh-keygen could not read the key."""
    out = []
    for line in text.splitlines():
        m = re.fullmatch(r"\s*(\d+) \(([A-Z0-9-]+)\) (restricted|plain)\s*", line)
        if m:
            out.append({"bits": int(m.group(1)), "type": m.group(2), "restricted": m.group(3) == "restricted"})
    return out


_DATETIME = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")
_TIMER = re.compile(r"(\S+\.timer)\s+(\S+\.service)\s*$")


def _offset_seconds(tz: str) -> int:
    m = re.fullmatch(r"\s*([+-])(\d{2})(\d{2})\s*", tz or "")
    return 0 if not m else (1 if m.group(1) == "+" else -1) * (int(m.group(2)) * 3600 + int(m.group(3)) * 60)


def parse_backup_timers(text: str, tz: str = "+0000", scope: str = "system") -> list[dict]:
    """systemctl list-timers --plain lines: NEXT LEFT LAST PASSED UNIT ACTIVATES. The LAST date is the one followed
    by "... ago" (NEXT is followed by "... left", and either can be "-" / "n/a"). last_run = None: never ran.
    Dates are in the host's local time; tz is its `date +%z` (a DST change shifts the result by an hour at most)."""
    out = []
    for line in text.splitlines():
        unit = _TIMER.search(line)
        if not unit:
            continue
        before = line[:unit.start()]
        dates = list(_DATETIME.finditer(before))
        last = None
        for i, m in enumerate(dates):
            segment = before[m.end():dates[i + 1].start() if i + 1 < len(dates) else len(before)]
            if re.search(r"\bago\b", segment):
                last = calendar.timegm(time.strptime(m.group(0), "%Y-%m-%d %H:%M:%S")) - _offset_seconds(tz)
        out.append({"timer": unit.group(1), "service": unit.group(2), "scope": scope, "last_run": last})
    return out


def parse_failed_units(text: str) -> list[str]:
    return [line.split()[0] for line in text.splitlines() if line.strip() and not line.startswith(" ")]


# ---------------------------------------------------------------- nginx
def _nginx_tokens(text: str):
    for m in re.finditer(r'#[^\n]*|"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|[{};]|[^\s{};"\'#]+', text):
        tok = m.group(0)
        if tok.startswith("#"):
            continue
        yield tok[1:-1] if tok[:1] in "\"'" else tok


def parse_nginx_blocks(text: str) -> list[dict]:
    """Nested directives: [{name, args, children}] (no includes resolved: enabled files are read directly)."""
    root: list[dict] = []
    stack = [root]
    current: list[str] = []
    for tok in _nginx_tokens(text):
        if tok == ";":
            if current:
                stack[-1].append({"name": current[0], "args": current[1:], "children": []})
            current = []
        elif tok == "{":
            block = {"name": current[0] if current else "", "args": current[1:], "children": []}
            stack[-1].append(block)
            stack.append(block["children"])
            current = []
        elif tok == "}":
            if len(stack) > 1:
                stack.pop()
            current = []
        else:
            current.append(tok)
    return root


def _directives(block: list[dict], name: str) -> list[list[str]]:
    return [d["args"] for d in block if d["name"] == name]


def parse_nginx(conf: str) -> list[dict]:
    """One entry per server block: listen, server_name, TLS settings (http-level values inherited),
    headers (add_header in a server replaces the http-level ones, like nginx), certificate paths, locations."""
    files = re.split(r"^# FILE (\S+)\n", conf, flags=re.M)
    servers: list[dict] = []
    http_level: dict = {"ssl_protocols": None, "ssl_ciphers": None, "headers": []}
    # nginx.conf first (http-level defaults), then the server blocks of every file
    for i in range(1, len(files), 2):
        path, body = files[i], files[i + 1]
        tree = parse_nginx_blocks(body)
        http = next((d["children"] for d in tree if d["name"] == "http"), None)
        scope = http if http is not None else tree  # conf.d / sites-enabled files are already inside http
        if http is not None:
            http_level["ssl_protocols"] = (_directives(http, "ssl_protocols") or [None])[0]
            http_level["ssl_ciphers"] = (_directives(http, "ssl_ciphers") or [[None]])[0][0]
            http_level["headers"] = [a[0].lower() for a in _directives(http, "add_header") if a]
        for server in (d for d in scope if d["name"] == "server"):
            body_s = server["children"]
            listens = [a for a in _directives(body_s, "listen")]
            headers = [a[0].lower() for a in _directives(body_s, "add_header") if a]
            locations = []
            for loc in (d for d in body_s if d["name"] == "location"):
                ch = loc["children"]
                locations.append({
                    "path": " ".join(loc["args"]),
                    "restricted": _restricted(ch),
                    "serves": any(d["name"] in ("root", "proxy_pass", "fastcgi_pass", "alias", "uwsgi_pass")
                                  for d in ch),
                })
            servers.append({
                "file": path,
                "listen": [" ".join(a) for a in listens],
                "ssl": any("ssl" in a or "443" in " ".join(a) for a in listens),
                "default": any("default_server" in a for a in listens),
                "local_only": bool(listens) and all(re.match(r"(127\.0\.0\.1|\[::1\]|localhost|unix:)", a[0])
                                                    for a in listens if a),
                "server_name": [n for a in _directives(body_s, "server_name") for n in a],
                "ssl_protocols": (_directives(body_s, "ssl_protocols") or [None])[0] or http_level["ssl_protocols"],
                "ssl_ciphers": ((_directives(body_s, "ssl_ciphers") or [[None]])[0][0]
                                or http_level["ssl_ciphers"]),
                "headers": headers or list(http_level["headers"]),
                "certificates": [a[0] for a in _directives(body_s, "ssl_certificate") if a],
                "restricted": _restricted(body_s),
                "returns": [" ".join(a) for a in _directives(body_s, "return")],
                "serves": any(d["name"] in ("root", "proxy_pass", "fastcgi_pass") for d in body_s)
                or any(loc["serves"] for loc in locations),
                "locations": locations,
            })
    return servers


def _restricted(block: list[dict]) -> bool:
    if any(a == ["all"] for a in _directives(block, "deny")):
        return True
    if any(a and a[0] != "off" for a in _directives(block, "auth_basic")):
        return True
    return bool(_directives(block, "auth_request"))


def parse_cert_enddate(text: str) -> int | None:
    m = re.search(r"notAfter=(.+)", text)
    if not m:
        return None
    try:
        return calendar.timegm(time.strptime(" ".join(m.group(1).replace("GMT", "").split()), "%b %d %H:%M:%S %Y"))
    except ValueError:
        return None


# ---------------------------------------------------------------- collection
class HostRecon:
    def __init__(self, runner, name: str, private_interfaces=()):
        self.runner, self.name = runner, name
        # the interfaces the owner of the host says are private: names or patterns (lo, wg0, tailscale*). Recorded
        # in the inventory, where the exposure rules read them; never sent to the host (#592)
        self.private_interfaces = sorted({str(p).strip() for p in private_interfaces if str(p).strip()})

    def _out(self, key: str) -> str:
        return self.runner.run(COMMANDS[key])[1]

    def collect(self) -> dict:
        # Any Linux host answers at least one of these two. A host that answers neither (not a Linux host, a shell
        # that runs no command) was not read: it is not an inventory with nothing in it, and it is not sent the rest.
        raw = {k: self._out(k) for k in ("os", "kernel")}
        if not any(text.strip() for text in raw.values()):
            raise ConnectionError(f"{self.name} answered neither `{COMMANDS['os']}` nor `{COMMANDS['kernel']}`: "
                                  "it is not a Linux host, or its shell runs no command")
        raw.update({k: self._out(k) for k in COMMANDS if k not in raw})
        nginx = parse_nginx(raw["nginx_conf"]) if raw["nginx_conf"].strip() else []
        certs = {}
        for path in sorted({c for s in nginx for c in s["certificates"]}):
            if _SAFE_PATH.match(path):  # paths come from the host's config: validated and quoted
                certs[path] = parse_cert_enddate(self.runner.run(
                    f"openssl x509 -noout -enddate -in {shlex.quote(path)} 2>/dev/null")[1])
        now = int(raw["now"].strip() or time.time())
        timers = (parse_backup_timers(raw["backup_timers"], raw["tz_offset"], "system")
                  + parse_backup_timers(raw["backup_timers_user"], raw["tz_offset"], "user"))
        for t in timers:  # did the last run of each backup service succeed? (unit names validated before use)
            if re.fullmatch(r"[A-Za-z0-9@._-]{1,200}\.service", t["service"]):
                user = "--user " if t["scope"] == "user" else ""
                state = self.runner.run(f"systemctl {user}show -p Result -p ExecMainStatus -p LoadState "
                                        f"{shlex.quote(t['service'])} 2>/dev/null")[1]
                t.update(dict(re.findall(r"^(Result|ExecMainStatus|LoadState)=(\S*)$", state, re.M)))
        lists_age = raw["apt_lists_age"].strip()
        hub = raw["crowdsec_hub"].strip()
        os_ = parse_os(raw["os"])
        if os_["id"] == "rhel":     # is it held on a minor release? what its enabled repositories say, nothing else
            os_ |= rhel_stream(parse_enabled_repos(raw["dnf_repos"]))
        if os_["id"] == "ubuntu" and (pro := parse_ubuntu_pro(raw["ubuntu_pro"])) is not None:
            os_["ubuntu_pro"] = pro     # without it, whether the host gets the fixes published for Ubuntu Pro is not known
        return {
            "format": FORMAT, "host": self.name, "collected_at": now,
            "os": os_,
            "kernel": parse_kernels(raw["kernel"], raw["boot"]),
            "listening": parse_listening(raw["listening"], raw.get("process_accounts", "")) if raw["listening"].strip() else None,
            "interfaces": parse_interfaces(raw["interfaces"]),
            "private_interfaces": self.private_interfaces,
            "firewall": {"services": firewall_states(raw["firewall_services"], raw.get("ufw_enabled", "")),
                         "nft": parse_nft(raw["nft"])},
            "sshd": parse_sshd(raw["sshd_main"], raw["sshd_dropins"]) if raw["sshd_main"].strip() else None,
            "apt": {**parse_apt(raw["apt_simulate"]),
                    "lists_age_days": (now - int(lists_age)) // 86400 if lists_age.isdigit() else None}
            if raw["apt_simulate"].strip() else None,
            "reboot": parse_reboot(raw["reboot"]),
            "nginx": {"version": (re.search(r"nginx/(\S+)", raw["nginx_version"]) or [None, ""])[1],
                      "servers": nginx, "certificates": certs} if nginx else None,
            "ips": {"services": parse_states(raw["ips_services"]),
                    "crowdsec_hub_age_days": (now - int(hub)) // 86400 if hub.isdigit() else None},
            "failed_units": parse_failed_units(raw["failed_units"]),
            "processes": parse_processes(raw["processes"]),
            "uid": int(raw["uid"].strip()) if raw["uid"].strip().isdigit() else None,
            "ssh_keys": parse_ssh_keys(raw["ssh_keys"]),
            "backups": {"tools": sorted({t.strip() for t in raw["backup_tools"].splitlines() if t.strip()}),
                        "timers": timers,
                        "cron": sorted({t.strip() for t in raw["backup_cron"].splitlines() if t.strip()})},
            "podman": parse_podman(raw["podman_containers"], raw["podman_images"], raw["podman_rootless"]),
            "docker": parse_docker(raw["docker_containers"], raw["docker_images"], raw["docker_rootless"]),
            "packages": parse_packages(raw["dpkg_packages"], raw["apk_packages"], raw.get("rpm_packages", ""),
                                       raw.get("rpm_modules", "")),
            # accounts, kernel settings, what root runs: each part as read, or None (#481 to #485)
            "hardening": linux_hardening.collect(lambda command: self.runner.run(command)[1]),
        }


def declare(inv: dict, cloud_instance: str | None) -> dict:
    """The inventory, with the instance of the cloud account its owner says it is: the attack paths go through both
    (#413). It is never asked of the host, nor of the cloud's metadata service."""
    said = str(cloud_instance or "").strip()
    return {**inv, "cloud_instance": said} if said else inv


def this_machine(name: str | None = None, private_interfaces: list[str] | tuple[str, ...] = ()):
    """What inventories the machine aisec runs on, Linux or Windows (#397)."""
    if platform.system() == "Windows":
        from aisec.collectors.host.windows import PowerShellRunner, WindowsRecon

        shell = PowerShellRunner()
        return WindowsRecon(shell, name or shell.host)
    runner = LocalRunner()
    return HostRecon(runner, name or runner.host, private_interfaces=private_interfaces)


@register("recon-host", keys={"target", "identity", "known_hosts", "authorized", "os", "cloud_instance", "private_interfaces"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``recon-host``: read-only host inventory over SSH (``authorized: true`` for hosts that are not lab hosts), or
    of the machine aisec runs on (``target: local``). In a container that is refused: it would read the container,
    and the host would look tested.
    ``os``: ``linux``, ``windows``, or ``auto`` (the default: the host is asked what it is).
    ``private_interfaces``: the interfaces of a Linux host that are private (``[lo, wg0, tailscale*]``); a sensitive
    service that listens elsewhere is reported.
    ``cloud_instance``: the instance of the cloud account this host is (its id or its name), for the attack paths."""
    from aisec.collectors.host import windows

    if spec["target"] == LOCAL:
        if components.in_container():
            raise ValueError("`target: local` in a container reads the container, not its host: give ssh://user@host")
        recon = this_machine(spec.get("name"), as_list(spec.get("private_interfaces")))
        ctx.out.write_text(json.dumps(declare(recon.collect(), spec.get("cloud_instance")), indent=1), encoding="utf-8")
        return ctx.out
    runner = SshRunner(spec["target"], identity=spec.get("identity"), known_hosts=spec.get("known_hosts"),
                       authorized=confirmed(spec.get("authorized")))
    name = spec.get("name") or runner.host
    recon = windows.remote(runner, name, str(spec.get("os") or "auto")) or HostRecon(
        runner, name, private_interfaces=as_list(spec.get("private_interfaces")))
    ctx.out.write_text(json.dumps(declare(recon.collect(), spec.get("cloud_instance")), indent=1), encoding="utf-8")
    return ctx.out
