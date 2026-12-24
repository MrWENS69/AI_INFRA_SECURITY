"""Findings from the hardening parts of a Linux host inventory (#481 to #485, #511 to #513).

The parts are read by ``aisec.collectors.host.linux_hardening``. Each rule stands on the manual page or the kernel
documentation it quotes, and on what real systems answered (GitHub's Ubuntu machines and the official images of five
distributions): a system as its distribution ships it is not an alarm. A part that was not read gives no finding.
"""
from __future__ import annotations

import posixpath
import re
from collections.abc import Callable

from aisec.core.models import Severity

# what the shell field holds for an account that cannot log in. passwd(5), of that field: "This is the program to
# run at login (if empty, use /bin/sh)": an empty one is a shell.
NO_LOGIN = re.compile(r"(?:^|/)(nologin|false|sync|shutdown|halt)$")
# Where the protection is on as the distribution ships it, each read in a file of a real system. The kernel's own
# default for the protected links is off, and a distribution turns them on with a file ("fs.protected_hardlinks = 1",
# "fs.protected_symlinks = 1"): Ubuntu in /usr/lib/sysctl.d/99-protect-links.conf, which also says "Debian kernels
# have both set to 1"; Alpine in /usr/lib/sysctl.d/00-alpine.conf; Arch and openSUSE Leap in systemd's
# /usr/lib/sysctl.d/50-default.conf. The image of AlmaLinux holds no such line: not read there, so not reported.
# Ubuntu ships /etc/sysctl.d/10-ptrace.conf ("kernel.yama.ptrace_scope = 1"); AlmaLinux ships
# /usr/lib/sysctl.d/10-default-yama-scope.conf with "kernel.yama.ptrace_scope = 0": there, 0 is the distribution's
# choice.
LINKS_ON_AS_SHIPPED = {"debian", "ubuntu", "alpine", "arch", "opensuse-leap"}
LINKS_FILE = {"alpine": "/usr/lib/sysctl.d/00-alpine.conf", "arch": "/usr/lib/sysctl.d/50-default.conf",
              "opensuse-leap": "/usr/lib/sysctl.d/50-default.conf"}
PTRACE_ON_AS_SHIPPED = {"ubuntu"}
# the systems whose way of installing updates by itself the rule knows (#485): apt with unattended-upgrades, and dnf
# with dnf-automatic on Red Hat Enterprise Linux and its rebuilds
APT_FAMILY = {"debian", "ubuntu"}
DNF_FAMILY = {"rhel", "almalinux", "rocky", "centos", "ol"}


def rules(inv: dict, add: Callable, not_looked_at: Callable) -> None:
    hardening = inv.get("hardening")
    if not hardening:       # an inventory made before these parts, or a host that answered none of their commands
        return
    _accounts(hardening.get("accounts"), add)
    os_id = str((inv.get("os") or {}).get("id") or "")
    _kernel(hardening.get("sysctl"), os_id, add)
    _updates(hardening.get("updates"), hardening.get("systemd"), os_id, add, not_looked_at)
    files, groups = hardening.get("files") or {}, hardening.get("groups") or {}
    _services(hardening.get("services"), hardening.get("systemd"), files, groups, add, not_looked_at)
    _cron(hardening.get("cron"), files, groups, add)
    _sudo(hardening.get("sudo"), add, not_looked_at)
    _root_paths(hardening.get("root_paths"), files, groups, add)
    _suid(hardening.get("suid"), files, add, not_looked_at)


def _accounts(accounts: dict | None, add: Callable) -> None:
    """#483. passwd(5): "If the encrypted password, whether in /etc/passwd or in /etc/shadow, is an empty string,
    login is allowed without even asking for a password. Note that this functionality may be intentionally disabled
    in applications, or configurable (for example using the "nullok" or "nonull" arguments to pam_unix.so)."."""
    for account in (accounts or {}).get("listed") or []:
        name, uid, shell = account["name"], account["uid"], account["shell"]
        login = not NO_LOGIN.search(shell)
        if account["password"] != "set":
            where = "/etc/shadow" if account["password"] == "empty-shadow" else "/etc/passwd"
            severity = Severity.CRITICAL if uid == 0 and login else Severity.HIGH if login else Severity.MEDIUM
            add("host-account-empty-password", severity, f"The account {name} has no password",
                f"The password field of {name} is empty in {where}: passwd(5) documents that as a login that asks "
                "for no password, unless the application or PAM (nullok) refuses it. "
                + ("It has a login shell" if login else "Its shell is not a login shell, so it cannot open a session")
                + (", and its identifier is 0: it is root." if uid == 0 else ".")
                + f" Lock it (passwd -l {name}) or give it a password.",
                where, category="iam", evidence=f"account {name}, uid {uid}, shell {shell or '(empty: /bin/sh)'}")
        if uid == 0 and name != "root":
            add("host-account-second-uid0", Severity.HIGH, f"The account {name} is root under another name (UID 0)",
                f"{name} has the user identifier 0 in /etc/passwd: whatever it is called, it is root, and it is "
                "not what a review of root's access looks at. Give it an identifier of its own, or remove it.",
                "/etc/passwd", category="iam", evidence=f"account {name}, uid 0, shell {shell or '(empty: /bin/sh)'}")


def _kernel(sysctl: dict | None, os_id: str, add: Callable) -> None:
    """#484. A protection the kernel has and that is turned off. Texts quoted from the kernel documentation
    (admin-guide/sysctl/kernel, admin-guide/sysctl/fs, admin-guide/LSM/Yama). A setting the kernel does not have
    (None) is not a finding, and neither is a part that was not read."""
    if not sysctl:
        return
    where = "/proc/sys"
    aslr = sysctl.get("kernel.randomize_va_space")
    # "0 Turn the process address space randomization off." "1 Make the addresses of mmap base, stack and VDSO page
    # randomized." "2 Additionally enable heap randomization. This is the default if CONFIG_COMPAT_BRK is disabled."
    if aslr is not None and aslr < 2:
        add("host-kernel-aslr-weakened", Severity.MEDIUM if aslr == 0 else Severity.LOW,
            "Address space randomisation is off" if aslr == 0 else "The heap is not randomised",
            f"kernel.randomize_va_space is {aslr}. The kernel documentation: 0 turns \"the process address space "
            "randomization off\", 1 randomises the stack, the mmap base and the VDSO page, and 2 \"additionally\" "
            "the heap. A program that reads an address once then knows where the rest is. Set it to 2 "
            "(sysctl -w kernel.randomize_va_space=2, and a file under /etc/sysctl.d to keep it).",
            where, category="host", evidence=f"kernel.randomize_va_space = {aslr}")
    # protected_symlinks: "When set to "0", symlink following behavior is unrestricted." protected_hardlinks: "When
    # set to "0", hardlink creation behavior is unrestricted." Both are off in the kernel's own default.
    for name, rule, what, harm in (
            ("fs.protected_symlinks", "host-kernel-symlinks-unprotected", "Symbolic links in shared folders are not protected",
             "a program of root that follows a link another account left in a folder like /tmp can be made to write "
             "where that account chose"),
            ("fs.protected_hardlinks", "host-kernel-hardlinks-unprotected", "Hard links to other accounts' files are not restricted",
             "an account can make a hard link to a file it may not read or write, and keep a set-user-ID program "
             "from being replaced by its update")):
        if sysctl.get(name) == 0 and os_id in LINKS_ON_AS_SHIPPED:
            add(rule, Severity.MEDIUM, what,
                f"{name} is 0: {harm}. This distribution ships it at 1 "
                f"({LINKS_FILE.get(os_id, '/usr/lib/sysctl.d/99-protect-links.conf')}): "
                f"something on this host turned it off. Set it back (sysctl -w {name}=1) and look under "
                "/etc/sysctl.d for the file that sets it.", where, category="host", evidence=f"{name} = 0")
    # "1 (debug) All processes dump core when possible. [...] This is insecure as it allows regular users to examine
    # the memory contents of privileged processes." 2 (suidsafe, a pipe handler) is what Ubuntu's machines have.
    if sysctl.get("fs.suid_dumpable") == 1:
        add("host-kernel-suid-dumpable", Severity.MEDIUM, "Set-user-ID programs dump their memory where any account reads it",
            "fs.suid_dumpable is 1, the debug mode: the kernel documentation calls it \"insecure as it allows regular "
            "users to examine the memory contents of privileged processes\". Set it to 0, or to 2 with a pipe handler "
            "(systemd-coredump).", where, category="host", evidence="fs.suid_dumpable = 1")
    # Yama: "0 - classic ptrace permissions: a process can PTRACE_ATTACH to any other process running under the same
    # uid". Reported where the distribution ships 1 and a real machine was read with it.
    if sysctl.get("kernel.yama.ptrace_scope") == 0 and os_id in PTRACE_ON_AS_SHIPPED:
        add("host-kernel-ptrace-unrestricted", Severity.LOW, "Any process can read the memory of the others of its account",
            "kernel.yama.ptrace_scope is 0, the classic permissions: a process attaches to any other process of the "
            "same account, so one compromised program reads the keys and passwords the others hold in memory (an SSH "
            "agent, a browser). Ubuntu ships it at 1 (/etc/sysctl.d/10-ptrace.conf). Set it back unless this host is "
            "one where people debug running programs.", where, category="host", evidence="kernel.yama.ptrace_scope = 0")


def _updates(updates: dict | None, systemd: bool | None, os_id: str, add: Callable, not_looked_at: Callable) -> None:
    """#485. Does anything install security updates by itself? A low finding: a host updated by other means (a
    configuration manager, an image rebuilt every week) is not at fault, and the finding says what it looked at.

    apt, from its own daily script (/usr/lib/apt/apt.systemd.daily): APT::Periodic::Enable ("default is yes");
    'APT::Periodic::Unattended-Upgrade "0"; - Run the "unattended-upgrade" security upgrade script every n-days
    (0=disabled) Requires the package "unattended-upgrades"'; the script is started by apt-daily-upgrade.timer.
    DNF Automatic: "apply_updates boolean, default: False"; "The systemd timer unit dnf-automatic.timer will behave
    as the configuration file specifies"; of the timers that override it, dnf-automatic-install "will download and
    install them"."""
    if updates is None:     # the part was not read
        return
    title = "Linux host: whether security updates install by themselves was not looked at"
    family = ("apt" if os_id in APT_FAMILY and updates.get("apt") else
              "dnf" if os_id in DNF_FAMILY and updates.get("dnf") else None)
    if family is None:
        not_looked_at("updates", title, "The rule knows unattended-upgrades on Debian and Ubuntu, and dnf-automatic on "
                      f"Red Hat Enterprise Linux and its rebuilds. This host says it is \"{os_id or 'unknown'}\": how it "
                      "installs updates by itself, if it does, was not read.")
        return
    if systemd is not True:
        not_looked_at("updates", title, "systemd is not the init of this host (a container, or another init): the "
                      "timers that start the updates cannot be read there.")
        return
    timers = updates.get("timers") or {}

    def enabled(timer: str) -> bool:
        return timers.get(timer) in ("enabled", "enabled-runtime")

    missing: list[str] = []
    if family == "apt":
        periodic = updates["apt"].get("periodic") or {}
        if not updates["apt"].get("unattended_upgrades"):
            missing.append("the package unattended-upgrades is not installed")
        if periodic.get("Enable") == "0":
            missing.append('APT::Periodic::Enable is "0" (apt\'s daily script does nothing)')
        if periodic.get("Unattended-Upgrade", "0") == "0":
            missing.append('APT::Periodic::Unattended-Upgrade is not set, or is "0" (disabled)')
        if not enabled("apt-daily-upgrade.timer"):
            missing.append(f"apt-daily-upgrade.timer is {timers.get('apt-daily-upgrade.timer', 'not-found')}")
        fix = ("Install unattended-upgrades, set APT::Periodic::Unattended-Upgrade \"1\" (dpkg-reconfigure "
               "unattended-upgrades writes /etc/apt/apt.conf.d/20auto-upgrades) and enable apt-daily-upgrade.timer.")
    else:
        dnf = updates["dnf"]
        if not dnf.get("automatic"):
            missing.append("the package dnf-automatic is not installed")
        elif enabled("dnf-automatic-install.timer"):
            pass        # this timer installs, whatever the configuration file says
        elif not enabled("dnf-automatic.timer"):
            missing.append("neither dnf-automatic-install.timer nor dnf-automatic.timer is enabled")
        elif dnf.get("apply_updates") is not True:
            missing.append("dnf-automatic.timer is enabled, and apply_updates is not yes in /etc/dnf/automatic.conf "
                           "(its default is False): updates are looked for, not installed")
        fix = "Install dnf-automatic and enable dnf-automatic-install.timer (or set apply_updates = yes)."
    if missing:
        add("host-no-automatic-security-updates", Severity.LOW, "Nothing installs security updates automatically",
            "On this host: " + "; ".join(missing) + ". A security update then waits for someone to install it. "
            "If the host is updated by other means (a configuration manager, an image rebuilt on a schedule), "
            "accept this finding. " + fix,
            "/etc/apt/apt.conf.d" if family == "apt" else "/etc/dnf/automatic.conf", category="vuln",
            evidence="; ".join(missing))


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


def _grouped(items: list[dict], key: str, files: dict, groups: dict) -> dict[tuple[str, ...], list[str]]:
    """The names of the items (services, cron files) that share the same weak links, by those links."""
    shared: dict[tuple[str, ...], list[str]] = {}
    for item in items:
        reasons = [reason for path in item.get(key) or [] for reason in weak_links(path, files, groups)]
        if reasons:
            shared.setdefault(tuple(dict.fromkeys(reasons)), []).append(item["name"])
    return shared


def _names(names: list[str]) -> str:
    return names[0] if len(names) == 1 else f"{names[0]} and {len(names) - 1} other(s)"


def _services(services: dict | None, systemd: bool | None, files: dict, groups: dict, add: Callable,
              not_looked_at: Callable) -> None:
    """#481. A service that root runs, whose program or unit file an account that is not root can replace: that
    account is root at the next start of the service. systemd.exec(5), User=: "For system services (services run by
    the system service manager, i.e. managed by PID 1) [...] the default is "root""."""
    title = "Linux host: the services root runs were not looked at"
    if systemd is False:
        not_looked_at("services", title, "systemd is not the init of this host (a container, or another init): its "
                      "services cannot be listed with systemctl.")
        return
    if systemd is None:     # the question was not answered: nothing is known
        return
    if services is None:
        not_looked_at("services", title, "systemd is the init of this host and systemctl listed no service: the list "
                      "was not read.")
        return
    units = [{"name": unit["unit"], **unit} for unit in services.get("units") or []]
    for key, rule, what, harm in (
            ("programs", "host-service-program-writable", "the program root runs as the service",
             "It can put its own program there, which systemd then runs as root at the next start of the service."),
            ("unit_files", "host-service-unit-writable", "the unit file of the service",
             "It can change what the service runs (ExecStart=), and systemd runs that as root at the next start.")):
        for reasons, names in _grouped(units, key, files, groups).items():
            add(rule, Severity.HIGH, f"Another account than root can replace {what} {_names(names)}",
                "; ".join(reasons[:6]) + f". {harm} Give the file and each folder above it to root, writable by "
                "root alone (chown root:root, chmod go-w)."
                + (f" Services concerned: {', '.join(names[:10])}." if len(names) > 1 else ""),
                f"service {names[0]}", category="host", evidence="; ".join(reasons[:6]))


# the folders whose scripts run-parts starts as root, whatever their owner and mode
PERIODIC = re.compile(r"^/etc/(cron\.(hourly|daily|weekly|monthly)|periodic)(/|$)")


def _cron(cron: dict | None, files: dict, groups: dict, add: Callable) -> None:
    """#482. What cron runs as root, and that an account which is not root can replace. Debian's cron(8):
    "/etc/crontab and the files in /etc/cron.d must be owned by root, and must not be group- or other-writable.
    [...] the files under /etc/cron.d or the files under /etc/cron.hourly, /etc/cron.daily, /etc/cron.weekly and
    /etc/cron.monthly may also be symlinks, provided that both the symlink and the file it points to are owned by
    root." The mode of a symbolic link says nothing: the file it points to is what runs."""
    if not cron:
        return
    shared: dict[tuple[str, ...], list[str]] = {}
    for item in cron.get("files") or []:
        path, real = item["path"], item.get("real") or item["path"]
        reasons = weak_links(real, files, groups)
        if real != path:        # a symbolic link: the folder it is in counts too, and who owns the link
            reasons += weak_links(posixpath.dirname(path), files, groups)
            if item.get("link_uid") not in (0, None):
                reasons.append(f"the symbolic link {path} is owned by the account {item['link_uid']}")
        if reasons:
            shared.setdefault(tuple(dict.fromkeys(reasons)), []).append(path if real == path else f"{path} -> {real}")
    for reasons, names in shared.items():
        scripts = any(PERIODIC.match(name) for name in names)
        add("host-cron-file-writable", Severity.HIGH,
            f"Another account than root can replace what cron runs as root: {_names(names)}",
            "; ".join(reasons[:6]) + ". "
            + ("run-parts starts every script of these folders as root, whoever owns it: that account is root at "
               "the next run. " if scripts else
               "That account can put its own job there. Debian's cron then refuses a crontab that is not root's or "
               "that group or other may write, and the jobs it held stop without a word; another cron runs it. ")
            + "Give the file and each folder above it to root, writable by root alone (chown root:root, chmod go-w)."
            + (f" Concerned: {', '.join(names[:10])}." if len(names) > 1 else ""),
            names[0].split(" -> ")[0], category="host", evidence="; ".join(reasons[:6]))
    programs = [{"name": f"{line['program']} (run by {line['file']})", "paths": [line["program"]]}
                for line in cron.get("programs") or []]
    for reasons, names in _grouped(programs, "paths", files, groups).items():
        add("host-cron-program-writable", Severity.HIGH,
            f"Another account than root can replace a program cron runs as root: {_names(names)}",
            "; ".join(reasons[:6]) + ". A line of a system crontab runs this program as root: that account is root "
            "at the next run. Give the file and each folder above it to root, writable by root alone."
            + (f" Concerned: {', '.join(names[:10])}." if len(names) > 1 else ""),
            names[0].split(" (")[0], category="host", evidence="; ".join(reasons[:6]))


def _sudo(sudo: dict | None, add: Callable, not_looked_at: Callable) -> None:
    """#511. An account that may run every command as root with sudo, and is asked no password for it, is root for
    whoever holds its session. sudo itself listed the rules (`sudo -ll -U account`); of a rule the inventory holds
    the account, the file, who it runs as, whether a password is asked, and ALL or a number of commands.
    Of exclusions, sudoers(5), SECURITY NOTES: "It is generally not effective to “subtract” commands from ALL using
    the ‘!’ operator. A user can trivially circumvent this by copying the desired command to a different name and
    then executing that.": a rule that gives ALL but a few commands gives ALL."""
    if not sudo or not sudo.get("installed"):       # not asked, or a host without sudo: nothing to say
        return
    if not sudo.get("asked"):
        not_looked_at("sudo", "Linux host: who becomes root with sudo was not looked at",
                      "The rules of sudo are readable by root alone, and sudo answers for another account to root "
                      "alone: the inventory did not run as root.")
        return
    by_file: dict[str, list[dict]] = {}
    for rule in sudo.get("rules") or []:
        as_root = any(who in ("ALL", "root") for who in rule.get("runas") or [])
        if rule["account"] != "root" and not rule["password"] and rule["commands"] == "ALL" and as_root:
            by_file.setdefault(rule.get("file") or "", []).append(rule)
    for file, rules in by_file.items():
        excluded = {rule["account"]: rule.get("excluded") or 0 for rule in rules}
        names = list(excluded)
        where = f"a rule of {file}" if file else "a rule of sudo"
        listed = ", ".join(name + (f" (less {excluded[name]} excluded command(s))" if excluded[name] else "")
                           for name in names[:10])
        evidence = f"{where}: {listed}: every command (ALL) as root, no password asked"
        excluded = any(excluded.values())
        title = (f"The account {names[0]} becomes" if len(names) == 1 else f"{len(names)} accounts become")
        add("host-sudo-root-without-password", Severity.MEDIUM, f"{title} root with sudo without a password",
            f"{evidence}. Whoever holds a session of that account (a stolen key, a compromised service running as "
            "it) is root on this host: sudo asks nothing more."
            + (" The excluded commands do not change that: sudoers(5) says it is generally not effective to "
               "subtract commands from ALL, a user copies the command to another name." if excluded else "")
            + " Ask for the password (remove NOPASSWD), or give that account the few commands it needs instead of "
            "ALL." + (f" Accounts concerned: {', '.join(names[:20])}." if len(names) > 1 else ""),
            file or "sudo", category="iam", evidence=evidence)


def _root_paths(root_paths: dict | None, files: dict, groups: dict, add: Callable) -> None:
    """#512. A command root runs by its name alone is looked for in the folders of a PATH, in their order. A folder
    of that PATH another account can write, or an empty or relative folder (the folder root happens to be in), lets
    that account choose what root runs. The PATHs read are the superuser's at login (login.defs(5), ENV_SUPATH: "If
    set, it will be used to define the PATH environment variable when the superuser login."), the one of every
    command run through sudo (sudoers(5), secure_path: "If set, sudo will use this value in place of the user's PATH
    environment variable."), the one a system crontab sets for its jobs (crontab(5): "An environment setting is of
    the form: name = value"), and /etc/environment, which pam_env(8) reads for every session.
    A weak folder placed before the first folder root alone can write shadows every command; placed after, only the
    commands that are found nowhere before it."""
    for source in (root_paths or {}).get("sources") or []:
        where, weak, relative, first_safe = source["source"], [], [], None
        for position, entry in enumerate(source.get("folders") or []):
            folder = entry["folder"]
            if not folder.startswith("/"):
                relative.append((position, folder or "(empty)"))
                continue
            reasons = weak_links(entry.get("real") or folder, files, groups)
            if reasons:
                weak.append((position, folder, reasons))
            elif first_safe is None and (entry.get("real") or folder) in files:
                first_safe = position
        for rule, found, what in (("host-root-path-writable", weak, "a folder another account can write"),
                                  ("host-root-path-relative", relative, "a folder that is empty or relative")):
            if not found:
                continue
            before = first_safe is None or found[0][0] < first_safe
            if rule == "host-root-path-writable":
                evidence = "; ".join(f"{folder}: {'; '.join(reasons[:3])}" for _, folder, reasons in found[:4])
                fix = ("Give each of these folders and the folders above them to root, writable by root alone, or "
                       "take them out of that PATH.")
            else:
                evidence = ", ".join(f"folder {position + 1}: {folder}" for position, folder in found[:6])
                fix = "Write every folder of that PATH as an absolute path, and remove the empty ones (a doubled colon)."
            add(rule, Severity.HIGH if before else Severity.MEDIUM,
                f"The PATH root's commands are found with holds {what} ({where})",
                f"{evidence}. " + ("It comes before the first folder root alone can write: it is searched first, for "
                                   "every command root runs by its name." if before else
                                   "It comes after a folder root alone can write: it is searched for the commands "
                                   "found nowhere before it.") + f" {fix}",
                where, category="host", evidence=evidence)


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


def _suid(suid: dict | None, files: dict, add: Callable, not_looked_at: Callable) -> None:
    """#513. A program that has the set-user-ID bit and belongs to root runs as root for whoever starts it. The
    package manager installed those of the system and knows each; one it does not know is a tool put there by hand,
    by an installer outside the packages, or by someone who wanted a way back. Not reported: a program only root
    can get to (a folder above it does not let the others through), which is no way to root for another account.
    The folders of the PATH are searched first, then the library folders, then the rest of the disks; each search
    has a time limit, and the filesystems mounted nosuid are left out: the bit has no effect there (mount(8): "Do
    not honor set-user-ID and set-group-ID bits")."""
    if suid is None:
        return
    seen = f"{suid.get('found') or 0} program(s) were seen"
    after = f" after {suid['seconds']} s" if suid.get("seconds") is not None else ""
    if not suid.get("usual"):
        not_looked_at("suid", "Linux host: the set-user-ID programs were not looked at",
                      "The search of the folders of the PATH (/usr/bin, /usr/sbin, /usr/local/bin, /usr/local/sbin, "
                      f"/bin, /sbin) did not finish (its time limit, or a host without find or timeout): {seen}, and "
                      "others may exist.")
    elif not suid.get("finished"):
        done = "the folders of the PATH" + (" and the library folders (/usr/lib, /usr/lib64, /usr/libexec)"
                                            if suid.get("libraries") else "")
        rest = "the rest of the disks" if suid.get("libraries") else "the library folders and the rest of the disks"
        not_looked_at("suid", "Linux host: the set-user-ID programs were looked for in the folders of the PATH, not "
                      "on the whole disk", f"Searched: {done}. The search of {rest} did not finish within its time "
                      f"limit (stopped{after}): {seen}, and one placed elsewhere was not looked for.")
    if not suid.get("managers"):
        if suid.get("programs"):
            not_looked_at("suid-packages", "Linux host: which package installed the set-user-ID programs was not "
                          "looked at", "The host has none of the package managers that can be asked (dpkg, rpm, apk, "
                          "pacman).")
        return
    outside = [program["path"] for program in suid.get("programs") or []
               if program.get("package") is None and reachable(program["path"], files)]
    if not outside:
        return

    def shown(path: str) -> str:
        entry = files.get(path)
        return f"{path} (mode {entry['mode']}, {entry['owner']}:{entry['group']})" if entry else path

    evidence = "; ".join(shown(path) for path in outside[:10])
    one = len(outside) == 1
    add("host-suid-outside-packages", Severity.MEDIUM,
        (f"A set-user-ID program of root was installed by no package: {outside[0]}" if one
         else f"{len(outside)} set-user-ID programs of root were installed by no package"),
        f"{evidence}. " + ("It runs" if one else "Each runs") + " as root for whoever starts it, and the package "
        "manager does not know where it comes from: a tool put there by hand, by an installer outside the packages, "
        "or left by someone. Check " + ("it" if one else "each") + ": take the bit off what does not need it (chmod "
        "u-s), remove what nobody knows." + (f" {len(outside) - 10} more are in the inventory." if len(outside) > 10 else ""),
        outside[0], category="host", evidence=evidence)

