"""What a Linux host shows of its own hardening (#481 to #485), part of ``aisec recon host``.

Read like the rest of the inventory: fixed commands, no ``sudo``, nothing written. Each part is reduced on the host,
so that only what a rule needs leaves it: of an account its name, its identifier and its shell, never its password
field or its comment field (it holds people's names). A part the host did not answer is ``None``: it was not read,
which is not the same as nothing to report. ``aisec.ingest.host_linux`` turns the parts into findings.
"""
from __future__ import annotations

import re
from collections.abc import Callable

# name -> fixed command (run by the login shell of the SSH user, or by ``sh`` on this machine). Nothing here takes
# outside input.
COMMANDS = {
    # accounts (#483). Of /etc/passwd: the number of accounts, and the line of each account that has the identifier
    # 0 or no password, reduced to its name, its identifier, where the empty field is, and its shell. /etc/shadow is
    # read when the account aisec runs as may read it (root, or the group shadow): only the names whose field is
    # empty are kept, never a field. passwd(5): "If the encrypted password, whether in /etc/passwd or in
    # /etc/shadow, is an empty string, login is allowed without even asking for a password."
    "accounts": "awk -F: 'BEGIN { while ((getline l < \"/etc/shadow\") > 0) { split(l, s, \":\"); "
                "if (s[2] == \"\") e[s[1]] = 1; r = 1 } if (r) print \"shadow-read\" } "
                "$3 ~ /^[0-9]+$/ { n++; f = ($2 == \"\") ? \"empty\" : ($2 == \"x\" && ($1 in e)) ? \"empty-shadow\" : \"set\"; "
                "if ($3 == 0 || f != \"set\") print \"account\\t\" $1 \"\\t\" $3 \"\\t\" f \"\\t\" $7 } "
                "END { print \"count\\t\" n + 0 }' /etc/passwd 2>/dev/null",
    # kernel settings (#484): five protections, each as the kernel answers it. One that the kernel does not have
    # (no Yama: no ptrace scope) answers nothing, which is not the value 0.
    "sysctl": "for k in kernel/randomize_va_space fs/protected_symlinks fs/protected_hardlinks fs/suid_dumpable "
              "kernel/yama/ptrace_scope; do printf '%s=%s\\n' \"$k\" \"$(cat /proc/sys/$k 2>/dev/null)\"; done",
    # is systemd the init of this host? sd_booted(3): "Internally, this function checks whether the directory
    # /run/systemd/system/ exists. A simple check like this can also be implemented trivially in shell".
    "systemd": "test -d /run/systemd/system && echo yes || echo no",
    # does anything install security updates by itself (#485)? For apt: the two periodic settings its daily script
    # reads, and whether the package unattended-upgrades is installed. For dnf: whether dnf-automatic is installed
    # and what its configuration says of apply_updates. Then the timers that start them.
    "updates": "if command -v apt-config >/dev/null 2>&1; then echo apt; "
               "apt-config dump 2>/dev/null | grep -E '^APT::Periodic::(Enable|Unattended-Upgrade) '; "
               "printf 'unattended-upgrades=%s\\n' \"$(dpkg-query -W -f='${db:Status-Abbrev}' unattended-upgrades 2>/dev/null)\"; fi; "
               "if command -v dnf >/dev/null 2>&1; then echo dnf; "
               "printf 'dnf-automatic=%s\\n' \"$(rpm -q --qf '%{NAME}' dnf-automatic 2>/dev/null)\"; "
               "grep -hsE '^[[:space:]]*apply_updates[[:space:]]*=' /etc/dnf/automatic.conf; fi; "
               "for u in apt-daily-upgrade.timer dnf-automatic.timer dnf-automatic-install.timer; do "
               "printf '%s=%s\\n' \"$u\" \"$(systemctl is-enabled \"$u\" 2>/dev/null | head -1)\"; done",
}
SYSCTL = ("kernel.randomize_va_space", "fs.protected_symlinks", "fs.protected_hardlinks", "fs.suid_dumpable",
          "kernel.yama.ptrace_scope")


def parse_accounts(text: str) -> dict | None:
    """The accounts a rule reads: those with the identifier 0 or no password. None when /etc/passwd was not read."""
    count, listed, shadow = None, [], False
    for line in text.splitlines():
        cells = line.split("\t")
        if cells[0] == "shadow-read":
            shadow = True
        elif cells[0] == "count" and len(cells) == 2 and cells[1].isdigit():
            count = int(cells[1])
        elif cells[0] == "account" and len(cells) == 5 and cells[2].isdigit() and cells[3] in ("empty", "empty-shadow", "set"):
            listed.append({"name": cells[1], "uid": int(cells[2]), "password": cells[3], "shell": cells[4]})
    if not count:       # a Linux host has accounts: none means the file was not read
        return None
    return {"count": count, "shadow_read": shadow, "listed": listed}


def parse_sysctl(text: str) -> dict | None:
    """Each setting as the kernel answered it, or None when it has no such setting. None for the whole when not one
    was answered (no /proc): the settings were not read."""
    values: dict[str, int | None] = dict.fromkeys(SYSCTL)
    for line in text.splitlines():
        name, _, value = line.partition("=")
        name = name.strip().replace("/", ".")
        if name in values and value.strip().lstrip("-").isdigit():
            values[name] = int(value.strip())
    return values if any(v is not None for v in values.values()) else None


def parse_systemd(text: str) -> bool | None:
    """Whether systemd is the init of the host; None when the question was not answered."""
    answer = text.strip()
    return {"yes": True, "no": False}.get(answer)


def parse_updates(text: str) -> dict | None:
    """What the host says of automatic updates: apt's part (None when the host has no apt), dnf's part (None when it
    has no dnf), and the state of the three timers. None when the command was not answered."""
    apt = dnf = None
    timers: dict[str, str] = {}
    for line in (raw.strip() for raw in text.splitlines()):
        if line == "apt":
            apt = {"periodic": {}, "unattended_upgrades": False}
        elif line == "dnf":
            dnf = {"automatic": False, "apply_updates": None}
        elif apt is not None and (setting := re.fullmatch(r'APT::Periodic::([A-Za-z-]+) "([^"]*)";', line)):
            apt["periodic"][setting[1]] = setting[2]
        elif apt is not None and line.startswith("unattended-upgrades="):
            apt["unattended_upgrades"] = line.partition("=")[2].startswith("ii")       # dpkg: installed, configured
        elif dnf is not None and line.startswith("dnf-automatic="):
            dnf["automatic"] = line.partition("=")[2] == "dnf-automatic"   # else rpm says the package is not installed
        elif dnf is not None and (setting := re.fullmatch(r"apply_updates\s*=\s*(\S+)", line)):
            # DNF Configuration Reference, boolean: "One of following options can be used: 1, 0, True, False, yes, no"
            dnf["apply_updates"] = setting[1].lower() in ("1", "true", "yes")
        elif timer := re.fullmatch(r"([a-z-]+\.timer)=(.*)", line):
            timers[timer[1]] = timer[2].strip() or "not-found"      # an older systemctl says nothing of a unit it lacks
    return {"apt": apt, "dnf": dnf, "timers": timers} if timers else None


def collect(run: Callable[[str], str]) -> dict | None:
    """The hardening parts of a host, each as read or None. None for the whole when the host answered none of the
    commands: it was not asked in a way it understands, and the inventory then says nothing of its hardening."""
    raw = {name: run(command) for name, command in COMMANDS.items()}
    if not any(text.strip() for text in raw.values()):
        return None
    return {"accounts": parse_accounts(raw["accounts"]), "sysctl": parse_sysctl(raw["sysctl"]),
            "systemd": parse_systemd(raw["systemd"]), "updates": parse_updates(raw["updates"])}
