"""Hardening parts of the Linux host inventory (#481 to #485): accounts, kernel settings, what root runs.

Fixtures under ``fixtures/host/linux-hardening`` are the outputs of the collector's own fixed commands on real
systems, one folder per system:

- ``ubuntu-container``: an Ubuntu 24.04 in a small virtual machine without systemd, as it is (its kernel has no Yama,
  and nothing applied the sysctl files: the protected symbolic links are off there);
- ``ubuntu-container-set-wrong``: the same, set wrong on purpose and read as root; ``-standard-account``: read as an
  account without rights. The accounts made for that are named ``aisec-*``; they were removed and the kernel
  settings put back;
- ``github-ubuntu-24.04``: what GitHub's Ubuntu 24.04 machine answered to the read-only probe
  (``scripts/linux_probe.sh``), which asks the same files and prints the same lines.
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


def _inventory(case: str, os_id: str = "ubuntu") -> dict:
    return {"format": host.FORMAT, "host": "ci-linux", "os": {"id": os_id, "version": "24.04"},
            "hardening": linux_hardening.collect(Answers(case))}


def _findings(case: str, prefix: str = "host-", os_id: str = "ubuntu") -> dict[str, list]:
    found: dict[str, list] = {}
    for finding in host.parse(_inventory(case, os_id)):
        if finding.rule_id.startswith(prefix) or finding.rule_id.startswith("not-tested:linux-"):
            found.setdefault(finding.rule_id, []).append(finding)
    return found


# ---------------------------------------------------------------- accounts (#483)
def test_a_system_as_shipped_has_no_account_finding():
    accounts = _inventory("ubuntu-container")["hardening"]["accounts"]
    assert accounts == {"count": 58, "shadow_read": True,
                        "listed": [{"name": "root", "uid": 0, "password": "set", "shell": "/bin/bash"}]}
    assert not [rule for rule in _findings("ubuntu-container") if rule.startswith("host-account-")]


def test_a_second_uid_0_and_an_account_with_no_password_are_reported():
    found = _findings("ubuntu-container-set-wrong")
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
    accounts = _inventory("ubuntu-container-set-wrong-standard-account")["hardening"]["accounts"]
    assert accounts["shadow_read"] is False and accounts["count"] == 61
    found = _findings("ubuntu-container-set-wrong-standard-account")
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


# ---------------------------------------------------------------- kernel settings (#484)
def _kernel(sysctl: dict, os_id: str = "ubuntu") -> dict:
    inv = {"format": host.FORMAT, "host": "h", "os": {"id": os_id}, "hardening": {"sysctl": sysctl}}
    return {f.rule_id: f for f in host.parse(inv) if f.rule_id.startswith("host-kernel-")}


def test_the_kernel_settings_of_a_real_ubuntu_machine_are_not_a_finding():
    hardening = _inventory("github-ubuntu-24.04")["hardening"]
    assert hardening["sysctl"] == {"kernel.randomize_va_space": 2, "fs.protected_symlinks": 1, "fs.protected_hardlinks": 1,
                                   "fs.suid_dumpable": 2, "kernel.yama.ptrace_scope": 1}
    assert hardening["systemd"] is True
    # suid_dumpable 2 is the documented safe mode (a pipe handler), not the debug mode
    assert not [rule for rule in _findings("github-ubuntu-24.04") if rule.startswith("host-kernel-")]


def test_a_setting_the_kernel_does_not_have_is_not_a_setting_that_is_off():
    """The small virtual machine as it is: its kernel has no Yama (the ptrace scope answers nothing), and the
    protected symbolic links are off, which is reported: Ubuntu ships a file that turns them on."""
    hardening = _inventory("ubuntu-container")["hardening"]
    assert hardening["sysctl"]["kernel.yama.ptrace_scope"] is None and hardening["sysctl"]["fs.protected_symlinks"] == 0
    assert hardening["systemd"] is False
    found = _findings("ubuntu-container")
    assert [rule for rule in found if rule.startswith("host-kernel-")] == ["host-kernel-symlinks-unprotected"]
    (finding,) = found["host-kernel-symlinks-unprotected"]
    assert finding.severity.label == "medium" and finding.evidence == "fs.protected_symlinks = 0"


def test_each_protection_turned_off_on_purpose_is_reported():
    found = _findings("ubuntu-container-set-wrong")
    kernel = {rule: findings[0] for rule, findings in found.items() if rule.startswith("host-kernel-")}
    assert set(kernel) == {"host-kernel-aslr-weakened", "host-kernel-symlinks-unprotected",
                           "host-kernel-hardlinks-unprotected", "host-kernel-suid-dumpable"}
    assert kernel["host-kernel-aslr-weakened"].severity.label == "medium"
    assert kernel["host-kernel-aslr-weakened"].title == "Address space randomisation is off"
    assert "insecure as it allows regular users" in kernel["host-kernel-suid-dumpable"].description
    assert all(f.category == "host" and f.location == "/proc/sys" for f in kernel.values())


def test_the_rules_follow_what_each_distribution_ships():
    """Hand-written values, for what no machine here could be set to. The heap alone not randomised is a low
    finding. The ptrace scope at 0 is reported on Ubuntu, which ships 1, and not on the Red Hat family, which
    ships a file that sets its own default. The protected links are reported where a real system was read with
    them on: another family gives no finding rather than a guess."""
    assert _kernel({"kernel.randomize_va_space": 1})["host-kernel-aslr-weakened"].severity.label == "low"
    assert _kernel({"kernel.randomize_va_space": 1})["host-kernel-aslr-weakened"].title == "The heap is not randomised"
    off = {"fs.protected_symlinks": 0, "fs.protected_hardlinks": 0, "kernel.yama.ptrace_scope": 0}
    assert set(_kernel(off)) == {"host-kernel-symlinks-unprotected", "host-kernel-hardlinks-unprotected",
                                 "host-kernel-ptrace-unrestricted"}
    assert _kernel(off)["host-kernel-ptrace-unrestricted"].severity.label == "low"
    assert set(_kernel(off, "debian")) == {"host-kernel-symlinks-unprotected", "host-kernel-hardlinks-unprotected"}
    assert _kernel(off, "almalinux") == {} and _kernel(off, "alpine") == {}
    assert set(_kernel({"kernel.randomize_va_space": 0, "fs.suid_dumpable": 1}, "almalinux")) == {
        "host-kernel-aslr-weakened", "host-kernel-suid-dumpable"}      # these two are the kernel's own, on any system


def test_kernel_settings_that_were_not_read_give_no_finding():
    assert linux_hardening.parse_sysctl("") is None
    assert linux_hardening.parse_sysctl("kernel/randomize_va_space=\nfs/protected_symlinks=\n") is None    # no /proc
    assert linux_hardening.parse_systemd("") is None and linux_hardening.parse_systemd("yes\n") is True
    assert _kernel(None) == {}


# ---------------------------------------------------------------- automatic security updates (#485)
ON = {"apt-daily-upgrade.timer": "enabled", "dnf-automatic.timer": "not-found", "dnf-automatic-install.timer": "not-found"}


def _updates(updates: dict, os_id: str = "ubuntu", systemd: bool | None = True) -> dict:
    inv = {"format": host.FORMAT, "host": "h", "os": {"id": os_id}, "hardening": {"updates": updates, "systemd": systemd}}
    return {f.rule_id: f for f in host.parse(inv)}


def test_what_the_host_says_of_automatic_updates_is_read_as_it_is():
    """The small virtual machine: apt with its periodic script turned off (an image made for containers), the
    package not installed. systemd is not its init: the rule says it did not look, it does not guess."""
    updates = _inventory("ubuntu-container")["hardening"]["updates"]
    assert updates == {"apt": {"periodic": {"Enable": "0"}, "unattended_upgrades": False}, "dnf": None,
                       "timers": {"apt-daily-upgrade.timer": "enabled", "dnf-automatic.timer": "not-found",
                                  "dnf-automatic-install.timer": "not-found"}}
    found = _findings("ubuntu-container")
    assert "host-no-automatic-security-updates" not in found
    (note,) = found["not-tested:linux-updates"]
    assert note.severity.label == "info" and "systemd is not the init" in note.description


def test_a_github_machine_as_shipped_installs_no_security_update_by_itself():
    """What GitHub's Ubuntu machines answered to the probe, in the lines of the collector's command: the package
    list is refreshed, the package unattended-upgrades is not installed, the timer is disabled. Nothing installs
    updates there (these machines live for one job): the finding is expected on them, and it is true."""
    parsed = linux_hardening.parse_updates('apt\nunattended-upgrades=un \napt-daily-upgrade.timer=disabled\n'
                                           'dnf-automatic.timer=\ndnf-automatic-install.timer=\n')
    assert parsed["timers"]["dnf-automatic.timer"] == "not-found"       # Ubuntu 22.04 says nothing of a unit it lacks
    finding = _updates(parsed)["host-no-automatic-security-updates"]
    assert finding.severity.label == "low" and finding.category == "vuln"
    assert finding.evidence == ("the package unattended-upgrades is not installed; APT::Periodic::Unattended-Upgrade is "
                                'not set, or is "0" (disabled); apt-daily-upgrade.timer is disabled')


def test_apt_installs_by_itself_only_when_the_four_conditions_hold():
    """Hand-written facts, one condition removed at a time: the package, the periodic script not turned off, the
    setting that runs unattended-upgrade, and the timer that starts the script."""
    good = {"apt": {"periodic": {"Unattended-Upgrade": "1"}, "unattended_upgrades": True}, "dnf": None, "timers": ON}
    assert "host-no-automatic-security-updates" not in _updates(good) and "not-tested:linux-updates" not in _updates(good)
    assert "host-no-automatic-security-updates" not in _updates(good, "debian")
    for change, words in (({"unattended_upgrades": False}, "is not installed"),
                          ({"periodic": {"Unattended-Upgrade": "0"}}, 'is "0" (disabled)'),
                          ({"periodic": {}}, "is not set"),
                          ({"periodic": {"Unattended-Upgrade": "1", "Enable": "0"}}, "daily script does nothing")):
        finding = _updates({**good, "apt": {**good["apt"], **change}})["host-no-automatic-security-updates"]
        assert words in finding.evidence and finding.evidence.count(";") == 0
    off = {**good, "timers": {**ON, "apt-daily-upgrade.timer": "masked"}}
    assert "apt-daily-upgrade.timer is masked" in _updates(off)["host-no-automatic-security-updates"].evidence


def test_dnf_installs_by_itself_with_the_install_timer_or_with_apply_updates():
    """Hand-written facts, from DNF Automatic's documentation: the install timer installs whatever the file says;
    the plain timer follows the file, whose default is not to install."""
    def dnf(automatic=True, apply_updates=None, plain="disabled", install="disabled"):
        return {"apt": None, "dnf": {"automatic": automatic, "apply_updates": apply_updates},
                "timers": {"apt-daily-upgrade.timer": "not-found", "dnf-automatic.timer": plain,
                           "dnf-automatic-install.timer": install}}
    rule = "host-no-automatic-security-updates"
    assert "is not installed" in _updates(dnf(automatic=False), "almalinux")[rule].evidence
    assert "neither" in _updates(dnf(), "rhel")[rule].evidence
    assert "its default is False" in _updates(dnf(plain="enabled"), "rocky")[rule].evidence
    assert "its default is False" in _updates(dnf(plain="enabled", apply_updates=False), "ol")[rule].evidence
    assert rule not in _updates(dnf(plain="enabled", apply_updates=True), "almalinux")
    assert rule not in _updates(dnf(install="enabled"), "centos")
    parsed = linux_hardening.parse_updates("dnf\ndnf-automatic=dnf-automatic\napply_updates = yes\n"
                                           "apt-daily-upgrade.timer=not-found\ndnf-automatic.timer=enabled\n"
                                           "dnf-automatic-install.timer=disabled\n")
    assert parsed["dnf"] == {"automatic": True, "apply_updates": True} and rule not in _updates(parsed, "almalinux")
    # rpm answers in words for a package that is not there
    assert linux_hardening.parse_updates("dnf\ndnf-automatic=package dnf-automatic is not installed\n"
                                         "dnf-automatic.timer=not-found\n")["dnf"]["automatic"] is False


def test_a_system_the_rule_does_not_know_is_said_as_not_looked_at():
    facts = {"apt": None, "dnf": None, "timers": ON}
    for os_id in ("alpine", "opensuse-leap", "arch", "fedora", ""):
        found = _updates(facts, os_id)
        assert "host-no-automatic-security-updates" not in found
        assert "was not read" in found["not-tested:linux-updates"].description
    # Fedora has dnf, and its own plugin for this since dnf 5: not the package the rule knows
    assert "not-tested:linux-updates" in _updates({**facts, "dnf": {"automatic": False, "apply_updates": None}}, "fedora")
    # a part that was not read says nothing at all
    assert linux_hardening.parse_updates("") is None and _updates(None) == {}
