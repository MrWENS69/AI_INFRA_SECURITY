"""What a Linux host shows of its own hardening (#481 to #485), part of ``aisec recon host``.

Read like the rest of the inventory: fixed commands, no ``sudo``, nothing written. Each part is reduced on the host,
so that only what a rule needs leaves it: of an account its name, its identifier and its shell, never its password
field or its comment field (it holds people's names). A part the host did not answer is ``None``: it was not read,
which is not the same as nothing to report. ``aisec.ingest.host_linux`` turns the parts into findings.
"""
from __future__ import annotations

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


def collect(run: Callable[[str], str]) -> dict | None:
    """The hardening parts of a host, each as read or None. None for the whole when the host answered none of the
    commands: it was not asked in a way it understands, and the inventory then says nothing of its hardening."""
    raw = {name: run(command) for name, command in COMMANDS.items()}
    if not any(text.strip() for text in raw.values()):
        return None
    return {"accounts": parse_accounts(raw["accounts"]), "sysctl": parse_sysctl(raw["sysctl"]),
            "systemd": parse_systemd(raw["systemd"])}
