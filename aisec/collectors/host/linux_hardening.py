"""What a Linux host shows of its own hardening (#481 to #485, #511 to #513), part of ``aisec recon host``.

Read like the rest of the inventory: fixed commands, nothing run with more rights than the inventory has, nothing
written. One part asks sudo a question, and only when the inventory is root already: which rules it has for each
account (``sudo -l``, which lists and runs nothing). Each part is reduced on the host, so that only what a rule
needs leaves it: of an account its name, its identifier and its shell, never its password field or its comment
field (it holds people's names); of a sudo rule, never a command. A part the host did not answer is ``None``: it was not read,
which is not the same as nothing to report. ``aisec.ingest.host_linux`` turns the parts into findings.
"""
from __future__ import annotations

import re
import shlex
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
    # services (#481): one line per service, "unit|user|dynamic user|load state|unit file|drop-ins|programs". Of
    # ExecStart only the path of the program is kept, on the host: its arguments, which can hold a password, never
    # leave it. Without a pattern `systemctl show` answers for the manager itself, hence '*.service'.
    "services": "timeout 30 systemctl show '*.service' --no-pager "
                "--property=Id,LoadState,User,DynamicUser,FragmentPath,DropInPaths,ExecStart 2>/dev/null | awk '"
                "function v() { return substr($0, index($0, \"=\") + 1) } "
                "function flush() { if (id != \"\") print id \"|\" user \"|\" dynamic \"|\" load \"|\" fragment \"|\" dropins "
                "\"|\" programs; id = user = dynamic = load = fragment = dropins = programs = \"\" } "
                "/^$/ { flush(); next } /^Id=/ { id = v() } /^User=/ { user = v() } /^DynamicUser=/ { dynamic = v() } "
                "/^LoadState=/ { load = v() } /^FragmentPath=/ { fragment = v() } /^DropInPaths=/ { dropins = v() } "
                "/^ExecStart=/ { if (match($0, /path=[^ ;]+/)) programs = programs (programs == \"\" ? \"\" : \" \") "
                "substr($0, RSTART + 5, RLENGTH - 5) } END { flush() }'",
    # cron (#482): the names of the files cron runs as root, those that exist. System crontabs, the folders whose
    # scripts run-parts starts, root's own crontab where each account has a file (busybox), Alpine's periodic folders.
    "cron_files": "for f in /etc/crontab /etc/anacrontab /etc/cron.d /etc/cron.d/* /etc/cron.hourly /etc/cron.hourly/* "
                  "/etc/cron.daily /etc/cron.daily/* /etc/cron.weekly /etc/cron.weekly/* /etc/cron.monthly "
                  "/etc/cron.monthly/* /etc/crontabs /etc/crontabs/root /etc/periodic /etc/periodic/*/*; do "
                  "if [ -e \"$f\" ] || [ -L \"$f\" ]; then printf '%s\\n' \"$f\"; fi; done",
    # of each line of a system crontab: the file, the user it runs as, and the first word of its command only when
    # that word is a plain absolute path ("-" otherwise). A cron line is never read out: it can hold a password,
    # and so can its first word (PASSWORD=... command). Root's own crontab has no user field.
    "cron_programs": "for f in /etc/crontab /etc/cron.d/* /etc/crontabs/root; do [ -f \"$f\" ] && "
                     "awk -v f=\"$f\" 'BEGIN { own = (f == \"/etc/crontabs/root\") } "
                     "/^[ \\t]*(#|$)/ { next } /^[ \\t]*[A-Za-z_][A-Za-z0-9_]*[ \\t]*=/ { next } "
                     "{ at = ($1 ~ /^@/); user = own ? \"root\" : (at ? $2 : $6); "
                     "word = own ? (at ? $2 : $6) : (at ? $3 : $7); if (user == \"\" || word == \"\") next; "
                     "print f \"|\" user \"|\" ((word ~ /^\\/[A-Za-z0-9._\\/@+:-]+$/) ? word : \"-\") }' \"$f\" 2>/dev/null; done",
    # sudo (#511): who becomes root by asking. sudo itself is asked, as root, for each account of /etc/passwd
    # (`sudo -ll -U account`): its parser, not ours, and a rule given to a group is answered for its members. Of a
    # rule only this leaves the host: the account, the file of the rule, who it runs as, whether a password is asked,
    # and whether the commands are ALL or how many they are (and how many are excluded). Never a command line.
    # Root alone may ask for another account; asked by anyone else, sudo would also report the attempt.
    "sudo": "if ! command -v sudo >/dev/null 2>&1; then echo no-sudo; elif [ \"$(id -u)\" != 0 ]; then echo not-root; else "
            "awk -F: '$3 ~ /^[0-9]+$/ && $1 ~ /^[A-Za-z0-9._-]+$/ { print $1 }' /etc/passwd 2>/dev/null | head -n 300 | "
            "{ n=0; while IFS= read -r u; do n=$((n+1)); sudo -n -ll -U \"$u\" 2>/dev/null | awk -v u=\"$u\" '"
            "function flush() { if (open) print \"rule|\" u \"|\" file \"|\" runas \"|\" (nopass ? \"no-password\" : \"password\") "
            "\"|\" (all ? \"ALL\" : n) \"|\" neg; open = 0 } "
            "/^Sudoers entry:/ { flush(); open = 1; file = $3; runas = \"\"; nopass = all = n = neg = cmds = 0; next } "
            "/^    RunAsUsers:/ { runas = substr($0, index($0, \":\") + 2); next } "
            "/^    Options:/ { if ($0 ~ /!authenticate/) nopass = 1; next } "
            "/^    Commands:/ { cmds = 1; next } "
            "cmds && /^\\t/ { if ($1 == \"ALL\") all = 1; else if (substr($1, 1, 1) == \"!\") neg++; else n++; next } "
            "/secure_path=/ { if (match($0, /secure_path=[^,]+/)) { v = substr($0, RSTART + 12, RLENGTH - 12); "
            "gsub(/\\\\:/, \":\", v); print \"secure_path|\" u \"|\" v } } "
            "END { flush() }'; done; echo \"asked|$n\"; }; fi",
    # the PATHs root's commands are found with (#512), each as its file gives it: the PATH of the superuser at login
    # (login.defs(5), ENV_SUPATH), the one pam_env gives every session (/etc/environment), and the PATH line of each
    # system crontab (crontab(5)). Only a line that sets PATH is read. sudo's secure_path comes with the part above.
    "path_sources": "awk '$1 == \"ENV_SUPATH\" { print \"/etc/login.defs|\" $2 }' /etc/login.defs 2>/dev/null; "
                    "for f in /etc/environment /etc/crontab /etc/cron.d/*; do [ -f \"$f\" ] && "
                    "awk -v f=\"$f\" '/^[ \\t]*(export[ \\t]+)?PATH[ \\t]*=/ { print f \"|\" substr($0, index($0, \"=\") + 1) }' "
                    "\"$f\" 2>/dev/null; done",
    # set-user-ID programs of root (#513), in three searches that each say how they ended and after how many
    # seconds: the folders of the PATH, where a program is started by its name (done in a second on every machine
    # measured); the library folders, where the system keeps its helpers (large on some images: they did not finish
    # in 15 seconds on GitHub's); then the rest of the disks and memory filesystems that honour the bit (mount(8),
    # nosuid: "Do not honor set-user-ID and set-group-ID bits"), without crossing into another filesystem and
    # without the stores of container images and of snaps, whose files are those of images. Each has a time limit:
    # a search that did not finish is not a search that found nothing. Each program is written as soon as it is
    # found (-exec printf, not -print, whose lines stay in a buffer that is lost when the limit stops find).
    "suid": "{ s=$(date +%s); timeout 10 find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /bin /sbin "
            "-xdev -type f -perm -4000 -user root -exec printf '%s\\n' {} \\; 2>/dev/null; "
            "echo \"usual|$?|$(( $(date +%s) - s ))\"; "
            "timeout 15 find /usr/lib /usr/lib64 /usr/libexec "
            "-xdev -type f -perm -4000 -user root -exec printf '%s\\n' {} \\; 2>/dev/null; "
            "echo \"libraries|$?|$(( $(date +%s) - s ))\"; "
            "timeout 20 find $(awk '$3 ~ /^(ext[234]|xfs|btrfs|zfs|f2fs|tmpfs)$/ && $4 !~ /(^|,)nosuid(,|$)/ && "
            "$2 ~ /^\\/[A-Za-z0-9._\\/@+:-]*$/ { print $2 }' /proc/mounts 2>/dev/null) -xdev "
            "\\( -path /usr/bin -o -path /usr/sbin -o -path /usr/local/bin -o -path /usr/local/sbin -o -path /bin "
            "-o -path /sbin -o -path /usr/lib -o -path /usr/lib64 -o -path /usr/libexec "
            "-o -path /var/lib/docker -o -path /var/lib/containerd -o -path /var/lib/containers -o -path /var/lib/kubelet "
            "-o -path /var/lib/lxc -o -path /var/lib/lxd -o -path /var/lib/snapd -o -path /snap -o -path /var/lib/flatpak "
            "\\) -prune -o -type f -perm -4000 -user root -exec printf '%s\\n' {} \\; 2>/dev/null; "
            "echo \"end|$?|$(( $(date +%s) - s ))\"; } | head -n 504",
}
SYSCTL = ("kernel.randomize_va_space", "fs.protected_symlinks", "fs.protected_hardlinks", "fs.suid_dumpable",
          "kernel.yama.ptrace_scope")

# Two commands are built from what the host answered, never from outside input: the paths of the programs and unit
# files to look at, and the identifiers of the groups that may write one of them. A path is used only when it is a
# plain absolute path, and is quoted; an identifier only when it is a number.
SAFE_PATH = re.compile(r"/[A-Za-z0-9._/@+:-]{1,255}")
# for each path: where it really is once every symbolic link is followed (readlink -f), who owns the name itself,
# then the mode and owner of that file and of each folder above it, up to the root
OWNERS = ("for p in {paths}; do r=$(readlink -f -- \"$p\" 2>/dev/null); case \"$r\" in /*) ;; *) continue ;; esac; "
          "printf 'P|%s|%s|%s\\n' \"$p\" \"$(stat -c %u -- \"$p\" 2>/dev/null)\" \"$r\"; "
          "while :; do stat -c 'S|%a|%u|%U|%g|%G|%F|%n' -- \"$r\" 2>/dev/null; [ \"$r\" = / ] && break; "
          "r=$(dirname -- \"$r\"); done; done")
# who is in a group: its members in /etc/group, and how many accounts have it as their own group
GROUPS = ("for g in {gids}; do printf 'G|%s|%s|%s\\n' \"$g\" "
          "\"$(awk -F: -v g=\"$g\" '$3 == g {{ print $4 }}' /etc/group 2>/dev/null | head -1)\" "
          "\"$(awk -F: -v g=\"$g\" '$4 == g {{ n++ }} END {{ print n + 0 }}' /etc/passwd 2>/dev/null)\"; done")
# which package installed each of these files, asked of the package manager the host has: dpkg (the name as given,
# then without /usr, as a package of a system whose /bin is a link to /usr/bin lists it), rpm, apk, pacman. An empty
# third field is a file no package installed; the first line names the managers that answered at all.
PACKAGES = ("printf 'M|%s\\n' \"$(for m in dpkg-query rpm apk pacman; do command -v $m >/dev/null 2>&1 && printf '%s ' $m; done)\"; "
            "for p in {paths}; do o=''; "
            "if command -v dpkg-query >/dev/null 2>&1; then o=$(dpkg-query -S -- \"$p\" 2>/dev/null | head -1 | cut -d: -f1); "
            "case \"$o$p\" in /usr/*) o=$(dpkg-query -S -- \"${{p#/usr}}\" 2>/dev/null | head -1 | cut -d: -f1) ;; esac; fi; "
            # rpm prints "file ... is not owned by any package" where a name would be, and says so by its exit status
            "if [ -z \"$o\" ] && command -v rpm >/dev/null 2>&1; then o=$(rpm -qf --qf '%{{NAME}}\\n' -- \"$p\" 2>/dev/null) "
            "&& o=$(printf '%s\\n' \"$o\" | head -1) || o=''; fi; "
            "if [ -z \"$o\" ] && command -v apk >/dev/null 2>&1; then o=$(apk info -W -- \"$p\" 2>/dev/null | sed -n 's/.* is owned by //p' | head -1); fi; "
            "if [ -z \"$o\" ] && command -v pacman >/dev/null 2>&1; then o=$(pacman -Qoq -- \"$p\" 2>/dev/null | head -1); fi; "
            "printf 'O|%s|%s\\n' \"$p\" \"$o\"; done")
MAX_PATHS, CHUNK = 600, 100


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


def parse_services(text: str) -> list[dict]:
    """The services systemd listed, one per line of the reduced output."""
    units = []
    for line in text.splitlines():
        cells = line.split("|")
        if len(cells) != 7 or not cells[0].endswith(".service"):
            continue
        units.append({"unit": cells[0], "user": cells[1], "dynamic": cells[2] == "yes", "load": cells[3],
                      "unit_file": cells[4], "drop_ins": cells[5].split(), "programs": cells[6].split()})
    return units


def runs_as_root(unit: dict) -> bool:
    """systemd.exec(5), User=: "For system services (services run by the system service manager, i.e. managed by
    PID 1) [...] the default is "root"". A service with DynamicUser= gets an account of its own."""
    return unit["load"] == "loaded" and not unit["dynamic"] and unit["user"] in ("", "root", "0")


def parse_owners(text: str) -> tuple[dict[str, dict], dict[str, dict]]:
    """(where each asked path really is and who owns the name, the mode and owner of each file and folder met)."""
    resolved: dict[str, dict] = {}
    files: dict[str, dict] = {}
    for line in text.splitlines():
        cells = line.split("|")
        if cells[0] == "P" and len(cells) >= 4:
            resolved[cells[1]] = {"real": "|".join(cells[3:]), "link_uid": int(cells[2]) if cells[2].isdigit() else None}
        elif cells[0] == "S" and len(cells) >= 8 and cells[2].isdigit() and cells[4].isdigit():
            files["|".join(cells[7:])] = {"mode": cells[1], "uid": int(cells[2]), "owner": cells[3],
                                          "gid": int(cells[4]), "group": cells[5], "type": cells[6]}
    return resolved, files


def parse_groups(text: str) -> dict[str, dict]:
    groups = {}
    for line in text.splitlines():
        cells = line.split("|")
        if cells[0] == "G" and len(cells) == 4 and cells[1].isdigit():
            groups[cells[1]] = {"members": [m for m in cells[2].split(",") if m],
                                "primary": int(cells[3]) if cells[3].isdigit() else 0}
    return groups


def parse_cron_programs(text: str) -> list[dict]:
    """What each line of a system crontab runs: the file, the user, and the program when it is a plain absolute path
    (None otherwise: a shell builtin, a word that is not a path, a variable given before the command)."""
    lines = []
    for line in text.splitlines():
        cells = line.split("|")
        if len(cells) == 3 and cells[0].startswith("/") and cells[1]:
            lines.append({"file": cells[0], "user": cells[1], "program": cells[2] if cells[2].startswith("/") else None})
    return lines


def parse_sudo(text: str) -> dict | None:
    """What sudo answered: None when the command answered nothing, ``installed`` False when the host has no sudo,
    ``asked`` False when the inventory did not run as root. Otherwise the number of accounts asked, the rules sudo
    listed for them and the values of ``secure_path`` it applies."""
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return None
    if lines[0] == "no-sudo":
        return {"installed": False}
    if lines[0] == "not-root":
        return {"installed": True, "asked": False}
    rules, secure, accounts = [], [], None
    for line in lines:
        cells = line.split("|")
        if cells[0] == "rule" and len(cells) == 7:
            rules.append({"account": cells[1], "file": cells[2],
                          "runas": [who.strip() for who in cells[3].split(",") if who.strip()],
                          "password": cells[4] != "no-password",
                          "commands": "ALL" if cells[5] == "ALL" else int(cells[5]) if cells[5].isdigit() else 0,
                          "excluded": int(cells[6]) if cells[6].isdigit() else 0})
        elif cells[0] == "secure_path" and len(cells) >= 3:
            value = "|".join(cells[2:]).strip().strip('"')
            if value and value not in secure:
                secure.append(value)
        elif cells[0] == "asked" and len(cells) == 2 and cells[1].isdigit():
            accounts = int(cells[1])
    if accounts is None:        # the answer was cut before its last line: not a list to judge
        return None
    return {"installed": True, "asked": True, "accounts": accounts, "rules": rules, "secure_path": secure}


def parse_path_sources(text: str, secure_path: list[str]) -> list[dict]:
    """Each PATH with where it is set and its folders in order. A value keeps its empty and relative folders: they
    mean the folder root happens to be in. Quotes around a value are those of the file, not of the PATH."""
    sources = []
    for line in text.splitlines():
        where, _, value = line.partition("|")
        value = value.strip()
        if where == "/etc/login.defs":      # ENV_SUPATH is written `PATH=...`
            value = value.removeprefix("PATH=")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if where.startswith("/") and value:
            sources.append({"source": where, "folders": value.split(":")})
    sources += [{"source": "sudo secure_path", "folders": value.split(":")} for value in secure_path]
    return sources


def parse_suid(text: str) -> dict | None:
    """What the three searches answered: the programs they printed, whether each finished, and after how many
    seconds the last one ended. None when nothing was answered (a host that was not asked in a way it understands).
    A search finished when `find` ended with 0, or with 1 (it met a folder it may not enter, the rule for an
    account without rights, or a starting folder this system does not have). Any other end is a list that is
    partial or was never made: the time limit (timeout(1) exits with 124), a missing `timeout` or `find` (127),
    a last line that is not there because the list was cut. ``finished`` is True when all three did."""
    lines = text.splitlines()
    if not any(line.strip() for line in lines):
        return None
    ends: dict[str, tuple[bool, int | None]] = {}
    for line in lines:
        cells = line.split("|")
        if cells[0] in ("usual", "libraries", "end") and len(cells) == 3:
            ends[cells[0]] = (cells[1] in ("0", "1"), int(cells[2]) if cells[2].isdigit() else None)
    done = {name: ends.get(name, (False, None))[0] for name in ("usual", "libraries", "end")}
    seconds = next((ends[name][1] for name in ("end", "libraries", "usual") if name in ends), None)
    return {"usual": done["usual"], "libraries": done["libraries"], "finished": all(done.values()),
            "seconds": seconds, "programs": list(dict.fromkeys(line for line in lines if line.startswith("/")))}


def packages(run: Callable[[str], str], paths: list[str]) -> tuple[list[str], dict[str, str | None]]:
    """(the package managers the host has, the package that installed each path: None when none did)."""
    managers: list[str] = []
    owner: dict[str, str | None] = {}
    asked = sorted({p for p in paths if SAFE_PATH.fullmatch(p)})[:MAX_PATHS]
    for start in range(0, len(asked), CHUNK):
        for line in run(PACKAGES.format(paths=" ".join(shlex.quote(p) for p in asked[start:start + CHUNK]))).splitlines():
            cells = line.split("|")
            if cells[0] == "M":
                managers = cells[1].split() if len(cells) > 1 else []
            elif cells[0] == "O" and len(cells) >= 3:
                owner[cells[1]] = "|".join(cells[2:]).strip() or None
    return managers, owner


def owners(run: Callable[[str], str], paths: list[str]) -> dict:
    """Who may write each of these paths and the folders above them: ``resolved``, ``files`` and ``groups`` as the
    parsers give them, and ``not_judged``, the number of paths left out (not a plain absolute path, or past the
    limit)."""
    wanted = sorted({p for p in paths if SAFE_PATH.fullmatch(p)})
    asked = wanted[:MAX_PATHS]
    resolved: dict[str, dict] = {}
    files: dict[str, dict] = {}
    for start in range(0, len(asked), CHUNK):
        found, met = parse_owners(run(OWNERS.format(paths=" ".join(shlex.quote(p) for p in asked[start:start + CHUNK]))))
        resolved |= found
        files |= met
    gids = sorted({f["gid"] for f in files.values() if f["gid"] != 0 and int(f["mode"], 8) & 0o020})
    groups = parse_groups(run(GROUPS.format(gids=" ".join(str(g) for g in gids)))) if gids else {}
    return {"resolved": resolved, "files": files, "groups": groups, "not_judged": len(set(paths)) - len(asked)}


def collect(run: Callable[[str], str]) -> dict | None:
    """The hardening parts of a host, each as read or None. None for the whole when the host answered none of the
    commands: it was not asked in a way it understands, and the inventory then says nothing of its hardening."""
    raw = {name: run(command) for name, command in COMMANDS.items()}
    if not any(text.strip() for text in raw.values()):
        return None
    systemd = parse_systemd(raw["systemd"])
    units = parse_services(raw["services"]) if systemd else []
    root = [unit for unit in units if runs_as_root(unit)]
    # what root runs: the program of each service, its unit file and its drop-ins
    service_paths = [p for unit in root for p in (*unit["programs"], unit["unit_file"], *unit["drop_ins"]) if p.startswith("/")]
    # and what cron runs as root: its files, and the programs its lines name
    cron_files = [line for line in raw["cron_files"].splitlines() if line.startswith("/")]
    cron_lines = [line for line in parse_cron_programs(raw["cron_programs"]) if line["user"] in ("root", "0")]
    paths = [*service_paths, *cron_files, *(line["program"] for line in cron_lines if line["program"])]
    looked = owners(run, paths) if paths else {"resolved": {}, "files": {}, "groups": {}, "not_judged": 0}

    def real(path: str) -> str | None:
        return (looked["resolved"].get(path) or {}).get("real")

    services = None if not units else {
        "count": len(units), "as_root": len(root),
        # a program systemd finds by itself (systemd-tmpfiles, journalctl): counted, not judged
        "not_absolute": sum(1 for unit in root for p in unit["programs"] if not p.startswith("/")),
        # a path with a space or a shell character is never sent back to the host
        "not_judged": sum(1 for p in set(service_paths) if not SAFE_PATH.fullmatch(p)),
        "units": [{"unit": unit["unit"],
                   "programs": sorted({r for p in unit["programs"] if (r := real(p))}),
                   "unit_files": sorted({r for p in (unit["unit_file"], *unit["drop_ins"]) if (r := real(p))})}
                  for unit in root]}
    cron = None if not cron_files else {
        # each file with where it really is, and who owns the name itself when it is a symbolic link
        "files": [{"path": p, **looked["resolved"][p]} for p in cron_files if p in looked["resolved"]],
        "programs": sorted({(line["file"], r) for line in cron_lines if line["program"] and (r := real(line["program"]))}),
        "lines": len(cron_lines),
        # a line whose command starts with a shell builtin or a word that is not a plain absolute path
        "not_judged": sum(1 for line in cron_lines if not line["program"]),
        "files_not_judged": sum(1 for p in set(cron_files) if not SAFE_PATH.fullmatch(p))}
    if cron:
        cron["programs"] = [{"file": file, "program": program} for file, program in cron["programs"]]
    # who becomes root by asking, and the folders root's commands are found in: asked for apart from the paths
    # above, so that what an older inventory asked the host stays what it asked
    sudo = parse_sudo(raw["sudo"])
    sources = parse_path_sources(raw["path_sources"], (sudo or {}).get("secure_path") or [])
    folders = [folder for source in sources for folder in source["folders"] if folder.startswith("/")]
    found = owners(run, folders) if folders else {"resolved": {}, "files": {}, "groups": {}, "not_judged": 0}
    root_paths = None if not sources else {
        "sources": [{"source": source["source"],
                     "folders": [{"folder": folder, "real": (found["resolved"].get(folder) or {}).get("real")}
                                 for folder in source["folders"]]} for source in sources],
        "not_judged": found["not_judged"]}
    # set-user-ID programs of root: which package installed each, and who can get to it
    searched = parse_suid(raw["suid"])
    suid, reached = None, {"resolved": {}, "files": {}, "groups": {}, "not_judged": 0}
    if searched is not None:
        managers, owner = packages(run, searched["programs"]) if searched["programs"] else ([], {})
        reached = owners(run, searched["programs"]) if searched["programs"] else reached
        suid = {"usual": searched["usual"], "libraries": searched["libraries"], "finished": searched["finished"],
                "seconds": searched["seconds"],
                "found": len(searched["programs"]), "managers": managers,
                "programs": [{"path": path, "package": owner[path]} for path in searched["programs"] if path in owner],
                # a path with a space or a shell character is never sent back to the host
                "not_judged": sum(1 for path in searched["programs"] if path not in owner)}
    return {"accounts": parse_accounts(raw["accounts"]), "sysctl": parse_sysctl(raw["sysctl"]),
            "systemd": systemd, "updates": parse_updates(raw["updates"]), "services": services, "cron": cron,
            "sudo": sudo, "root_paths": root_paths, "suid": suid,
            "files": looked["files"] | found["files"] | reached["files"],
            "groups": looked["groups"] | found["groups"] | reached["groups"],
            "over_limit": max(0, len(set(paths)) - MAX_PATHS)}
