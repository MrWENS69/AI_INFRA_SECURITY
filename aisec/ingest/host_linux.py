"""Findings from the hardening parts of a Linux host inventory (#481 to #485).

The parts are read by ``aisec.collectors.host.linux_hardening``. Each rule stands on the manual page or the kernel
documentation it quotes, and on what real systems answered (GitHub's Ubuntu machines and the official images of five
distributions): a system as its distribution ships it is not an alarm. A part that was not read gives no finding.
"""
from __future__ import annotations

import re
from collections.abc import Callable

from aisec.core.models import Severity

# what the shell field holds for an account that cannot log in. passwd(5), of that field: "This is the program to
# run at login (if empty, use /bin/sh)": an empty one is a shell.
NO_LOGIN = re.compile(r"(?:^|/)(nologin|false|sync|shutdown|halt)$")
# Where a real system was read with the protection on, as its distribution ships it. The kernel's own default for
# the protected links is off, and a distribution turns them on with a file: Debian and Ubuntu ship
# /usr/lib/sysctl.d/99-protect-links.conf ("fs.protected_hardlinks = 1", "fs.protected_symlinks = 1"). Ubuntu ships
# /etc/sysctl.d/10-ptrace.conf ("kernel.yama.ptrace_scope = 1"); the Red Hat family ships a file that sets its own
# default for that one, so 0 there is the distribution's choice.
LINKS_ON_AS_SHIPPED = {"debian", "ubuntu"}
PTRACE_ON_AS_SHIPPED = {"ubuntu"}


def rules(inv: dict, add: Callable, not_looked_at: Callable) -> None:
    hardening = inv.get("hardening")
    if not hardening:       # an inventory made before these parts, or a host that answered none of their commands
        return
    _accounts(hardening.get("accounts"), add)
    _kernel(hardening.get("sysctl"), str((inv.get("os") or {}).get("id") or ""), add)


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
                f"{name} is 0: {harm}. Debian and Ubuntu ship it at 1 (/usr/lib/sysctl.d/99-protect-links.conf): "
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
