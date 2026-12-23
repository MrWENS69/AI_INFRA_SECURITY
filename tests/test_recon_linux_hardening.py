"""Hardening parts of the Linux host inventory (#481 to #485): accounts, kernel settings, what root runs.

Fixtures under ``fixtures/host/linux-hardening`` are the outputs of the collector's own fixed commands on real
systems: ``as-shipped`` an Ubuntu 24.04 as it is, ``set-wrong`` the same system set wrong on purpose and read as
root, ``set-wrong-standard-account`` the same read as an account without rights. The accounts made for that are
named ``aisec-*`` and were removed afterwards.
"""
import shutil
import subprocess
from pathlib import Path

import pytest

from aisec.collectors.host import linux_hardening
from aisec.ingest import host

FIX = Path(__file__).resolve().parent / "fixtures" / "host" / "linux-hardening"
BY_COMMAND = {command: name for name, command in linux_hardening.COMMANDS.items()}


class Answers:
    """Answers each fixed command with what the real system answered; a command with no recorded answer gets
    nothing, as from a host that does not have the tool. Records every command it is asked to run."""

    def __init__(self, case: str):
        self.folder, self.commands = FIX / case, []

    def __call__(self, command: str) -> str:
        self.commands.append(command)
        name = BY_COMMAND.get(command)
        assert name, f"command outside the allowlist: {command}"
        path = self.folder / f"{name}.txt"
        return path.read_text() if path.exists() else ""


def _inventory(case: str) -> dict:
    return {"format": host.FORMAT, "host": "ci-linux", "os": {"id": "ubuntu", "version": "24.04"},
            "hardening": linux_hardening.collect(Answers(case))}


def _findings(case: str, prefix: str = "host-") -> dict[str, list]:
    found: dict[str, list] = {}
    for finding in host.parse(_inventory(case)):
        if finding.rule_id.startswith(prefix) or finding.rule_id.startswith("not-tested:linux-"):
            found.setdefault(finding.rule_id, []).append(finding)
    return found


# ---------------------------------------------------------------- accounts (#483)
def test_a_system_as_shipped_has_no_account_finding():
    accounts = _inventory("as-shipped")["hardening"]["accounts"]
    assert accounts == {"count": 58, "shadow_read": True,
                        "listed": [{"name": "root", "uid": 0, "password": "set", "shell": "/bin/bash"}]}
    assert not [rule for rule in _findings("as-shipped") if rule.startswith("host-account-")]


def test_a_second_uid_0_and_an_account_with_no_password_are_reported():
    found = _findings("set-wrong")
    (second,) = found["host-account-second-uid0"]
    assert second.severity.label == "high" and "aisec-uid0" in second.title and second.location == "/etc/passwd"
    by_name = {f.title.split()[2]: f for f in found["host-account-empty-password"]}
    assert set(by_name) == {"aisec-nopass", "aisec-nofield"}
    # emptied with `passwd -d`: the field is in /etc/shadow, and the account has a login shell
    assert by_name["aisec-nopass"].severity.label == "high" and by_name["aisec-nopass"].location == "/etc/shadow"
    # emptied in /etc/passwd itself, on an account whose shell is nologin: it opens no session
    assert by_name["aisec-nofield"].severity.label == "medium" and by_name["aisec-nofield"].location == "/etc/passwd"
    assert "not a login shell" in by_name["aisec-nofield"].description
    assert all(f.category == "iam" and "passwd(5)" in f.description for f in by_name.values())


def test_an_account_without_rights_does_not_see_what_is_in_shadow():
    """Read as `nobody`: /etc/shadow is closed, so the account emptied with `passwd -d` is not seen. The inventory
    says the file was not read; what /etc/passwd shows is still reported."""
    accounts = _inventory("set-wrong-standard-account")["hardening"]["accounts"]
    assert accounts["shadow_read"] is False and accounts["count"] == 61
    found = _findings("set-wrong-standard-account")
    assert [f.title.split()[2] for f in found["host-account-empty-password"]] == ["aisec-nofield"]
    assert len(found["host-account-second-uid0"]) == 1


def test_root_itself_with_no_password_is_critical_and_an_empty_shell_is_a_shell():
    """Hand-written lines, for the two cases no machine was set to: root's own field emptied, and an account whose
    shell field is empty (passwd(5): "if empty, use /bin/sh")."""
    parsed = linux_hardening.parse_accounts("account\troot\t0\tempty\t/bin/bash\naccount\tguest\t1001\tempty\t\ncount\t2\n")
    inv = {"format": host.FORMAT, "host": "h", "hardening": {"accounts": parsed}}
    by_name = {f.title.split()[2]: f for f in host.parse(inv) if f.rule_id == "host-account-empty-password"}
    assert by_name["root"].severity.label == "critical" and "it is root" in by_name["root"].description
    assert by_name["guest"].severity.label == "high" and "(empty: /bin/sh)" in by_name["guest"].evidence
    assert not [f for f in host.parse(inv) if f.rule_id == "host-account-second-uid0"]      # root is root


def test_a_file_that_was_not_read_is_not_an_empty_list_of_accounts():
    assert linux_hardening.parse_accounts("") is None and linux_hardening.parse_accounts("count\t0\n") is None
    assert linux_hardening.collect(lambda command: "") is None     # the host answered nothing: no part at all
    inv = {"format": host.FORMAT, "host": "h", "hardening": None}
    assert host.parse(inv) == []


@pytest.mark.skipif(shutil.which("awk") is None, reason="awk is not installed")
def test_of_an_account_only_its_name_identifier_and_shell_leave_the_host(tmp_path):
    """The fixed command, run for real on files made for the test: the password field of /etc/shadow, a hash left
    in /etc/passwd and the comment field (people's names) are in neither its output nor the inventory."""
    passwd, shadow = tmp_path / "passwd", tmp_path / "shadow"
    passwd.write_text("root:x:0:0:The Administrator:/root:/bin/bash\n"
                      "legacy:$6$saltsalt$HASHINPASSWD:1000:1000:Somebody Real,,,:/home/legacy:/bin/bash\n"
                      "open:x:1001:1001:Another Person:/home/open:/bin/sh\n"
                      "+::::::\n")
    shadow.write_text("root:$y$j9T$SECRETHASH:19000:0:99999:7:::\nlegacy:!:19000::::::\nopen::19000:0:99999:7:::\n")
    command = linux_hardening.COMMANDS["accounts"]
    assert command.count("/etc/passwd") == 1 and command.count("/etc/shadow") == 1
    command = command.replace("/etc/passwd", str(passwd)).replace("/etc/shadow", str(shadow))
    out = subprocess.run(["sh", "-c", command], capture_output=True, text=True, check=True).stdout
    assert out == "shadow-read\naccount\troot\t0\tset\t/bin/bash\naccount\topen\t1001\tempty-shadow\t/bin/sh\ncount\t3\n"
    for secret in ("SECRETHASH", "HASHINPASSWD", "Administrator", "Somebody", "Another Person"):
        assert secret not in out
    shadow.unlink()     # a file that cannot be read: what /etc/passwd shows is still answered
    out = subprocess.run(["sh", "-c", command], capture_output=True, text=True, check=True).stdout
    assert out == "account\troot\t0\tset\t/bin/bash\ncount\t3\n"
