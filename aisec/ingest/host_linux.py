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


def rules(inv: dict, add: Callable, not_looked_at: Callable) -> None:
    hardening = inv.get("hardening")
    if not hardening:       # an inventory made before these parts, or a host that answered none of their commands
        return
    _accounts(hardening.get("accounts"), add)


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
