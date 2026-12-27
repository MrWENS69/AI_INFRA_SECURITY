"""Hardening parts of the Linux host inventory (#481 to #485): accounts, kernel settings, what root runs.

Fixtures under ``fixtures/host/linux-hardening`` are the outputs of the collector's own fixed commands on real
systems, one folder per system:

- ``ubuntu-container``: an Ubuntu 24.04 in a small virtual machine without systemd, as it is (its kernel has no Yama,
  and nothing applied the sysctl files: the protected symbolic links are off there);
- ``ubuntu-container-set-wrong``: the same, set wrong on purpose and read as root; ``-standard-account``: read as an
  account without rights. The accounts made for that are named ``aisec-*``; they were removed and the kernel
  settings put back;
- ``github-ubuntu-24.04`` and ``github-ubuntu-22.04``: what GitHub's Ubuntu machines answered, as they are shipped,
  recorded by ``scripts/linux_fixtures.py`` in the CI (#494): a real systemd with more than sixty services, and a
  folder ``/opt`` anyone can write, which explains every finding on them;
- ``github-ubuntu-24.04-set-wrong``: the same machine set wrong on purpose by the CI (a second account with the
  identifier 0, the kernel protections off, a service and cron files made for that under ``/srv/aisec-lab`` and
  named ``aisec-lab*``), read as the account of the job, which cannot read ``/etc/shadow``. Each of these folders
  also holds ``hardening.json``, the inventory that machine built from those answers;
- ``ubuntu-container-services``: the same small virtual machine, where systemd does not run: the list of services
  is written by hand (services named ``aisec-*``), and every command built from it was run for real on a tree of
  real files made for that under ``/opt/aisec-lab`` (a program anyone can write, one owned by another account,
  one in a folder of a group with a member, one in a folder of a group nobody is in, one in a sticky folder, one
  behind a symbolic link, a unit file anyone can write);
- ``ubuntu-container-root`` and ``ubuntu-container-root-set-wrong`` (#511, #512): the same machine as it is, then
  with a sudo file checked by ``visudo`` (rules for the system accounts ``games``, ``daemon``, ``news``, ``lp``,
  ``uucp`` and the group ``mail``), a PATH set wrong in ``/etc/environment`` and a crontab ``aisec-lab-path`` with a
  PATH of its own, the folders made for that under ``/opt/aisec-lab`` and ``/srv/aisec-lab``. All of it was removed
  and the files put back. The lines sudo answered for the machine's own two accounts are not kept;
- ``ubuntu-container-suid`` and ``ubuntu-container-suid-set-wrong`` (#513): the same machine as it is, then with
  two set-user-ID copies of ``/bin/true`` made on purpose and removed: ``/usr/local/bin/aisec-lab-suid``, and one
  under a folder only root can enter. Both ``dpkg`` and ``rpm`` are on that machine;
- ``ubuntu-container-cron``: the same machine with cron files made on purpose under ``/etc/cron.d`` and
  ``/etc/cron.daily`` (named ``aisec-lab*``, removed afterwards): a crontab anyone can write, a script anyone can
  write, a symbolic link to a program anyone can write, and a crontab whose lines hold a password.

A folder holds ``<part>.txt`` for each fixed command and ``built.json`` for the commands built from their answers,
as ``scripts/linux_fixtures.py`` records them.
"""
import importlib.util
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from aisec.collectors.host import linux_hardening
from aisec.ingest import host, host_linux

FIX = Path(__file__).resolve().parent / "fixtures" / "host" / "linux-hardening"
BY_COMMAND = {command: name for name, command in linux_hardening.COMMANDS.items()}


class Answers:
    """Answers each fixed command with what the real system answered; a command with no recorded answer gets
    nothing, as from a host that does not have the tool. Records every command it is asked to run."""

    def __init__(self, case: str):
        self.folder, self.commands = FIX / case, []
        built = self.folder / "built.json"
        self.built = json.loads(built.read_text()) if built.exists() else {}

    def __call__(self, command: str) -> str:
        self.commands.append(command)
        if command in self.built:       # a command built from the answers, as it was sent to the real system
            return self.built[command]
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


@pytest.mark.posix("the commands of a Linux host, run by its shell")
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
    links = {"host-kernel-symlinks-unprotected", "host-kernel-hardlinks-unprotected"}
    # the systems whose own file turns the links on, each read in the image of that distribution
    for os_id, file in (("debian", "99-protect-links.conf"), ("alpine", "00-alpine.conf"), ("arch", "50-default.conf"),
                        ("opensuse-leap", "50-default.conf")):
        found = _kernel(off, os_id)
        assert set(found) == links and all(file in f.description for f in found.values()), os_id
    # the image of AlmaLinux holds no such line, and ships the ptrace scope at 0: nothing is reported there
    assert _kernel(off, "almalinux") == {} and _kernel(off, "fedora") == {}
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
    return {f.rule_id: f for f in host.parse(inv) if "updates" in f.rule_id}       # the rules of this part alone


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


# ---------------------------------------------------------------- services root runs (#481)
def test_a_service_whose_program_or_unit_file_another_account_can_replace_is_reported():
    hardening = _inventory("ubuntu-container-services")["hardening"]
    services = hardening["services"]
    # ten services listed; the one of another user, the one with a dynamic user and the masked one are not root's
    assert (services["count"], services["as_root"], services["not_absolute"], services["not_judged"]) == (10, 7, 1, 0)
    assert "aisec-other-user.service" not in {unit["unit"] for unit in services["units"]}
    # the program behind a symbolic link is the file the link points to
    link = next(unit for unit in services["units"] if unit["unit"] == "aisec-link.service")
    assert link["programs"] == ["/opt/aisec-lab/tool/daemon"]
    found = _findings("ubuntu-container-services")
    programs = {f.location: f for f in found["host-service-program-writable"]}
    assert set(programs) == {"service aisec-anyone.service", "service aisec-owned.service", "service aisec-adm.service"}
    anyone = programs["service aisec-anyone.service"]
    # one finding for the two services that run the same file: the one that names it and the one behind the link
    assert anyone.title.endswith("aisec-anyone.service and 1 other(s)") and "aisec-link.service" in anyone.description
    assert anyone.evidence == ("anyone can write /opt/aisec-lab/tool/daemon (mode 777); "
                               "anyone can write /opt/aisec-lab/tool (mode 777)")
    assert programs["service aisec-owned.service"].evidence == "/opt/aisec-lab/owned/daemon is owned by nobody"
    assert programs["service aisec-adm.service"].evidence == "the group adm (ubuntu) can write /opt/aisec-lab/adm (mode 775)"
    assert all(f.severity.label == "high" and f.category == "host" for f in programs.values())
    (unit,) = found["host-service-unit-writable"]
    assert unit.location == "service aisec-unit.service"
    assert unit.evidence == "anyone can write /opt/aisec-lab/units/aisec-unit.service (mode 666)"
    assert "not-tested:linux-services" not in found


def test_a_group_nobody_is_in_and_a_sticky_folder_are_not_a_way_in():
    """The two services that are not reported: a program in a folder the group staff may write, with nobody in
    staff (Debian's /usr/local was long like that), and a program root owns in a sticky folder anyone may write
    (only the owner of a file may rename or remove it there)."""
    hardening = _inventory("ubuntu-container-services")["hardening"]
    files, groups = hardening["files"], hardening["groups"]
    assert files["/opt/aisec-lab/staff"]["mode"] == "2775" and groups["50"] == {"members": [], "primary": 0}
    assert files["/opt/aisec-lab/sticky"]["mode"] == "1777"
    assert host_linux.weak_links("/opt/aisec-lab/staff/daemon", files, groups) == []
    assert host_linux.weak_links("/opt/aisec-lab/sticky/daemon", files, groups) == []
    assert host_linux.weak_links("/opt/aisec-lab/good/daemon", files, groups) == []
    # the same folder, were someone in the group, or were its members not read
    assert host_linux.weak_links("/opt/aisec-lab/staff/daemon", files, {"50": {"members": [], "primary": 2}}) == [
        "the group staff (2 account(s) whose own group it is) can write /opt/aisec-lab/staff (mode 2775)"]
    assert host_linux.weak_links("/opt/aisec-lab/staff/daemon", files, {}) == [
        "the group staff can write /opt/aisec-lab/staff (mode 2775)"]
    # a sticky folder that another account owns is one: its owner may remove any file in it
    owned = {**files, "/opt/aisec-lab/sticky": {**files["/opt/aisec-lab/sticky"], "uid": 1000, "owner": "someone"}}
    assert host_linux.weak_links("/opt/aisec-lab/sticky/daemon", owned, groups) == ["/opt/aisec-lab/sticky is owned by someone"]


def test_a_host_without_systemd_is_said_as_not_looked_at():
    found = _findings("ubuntu-container")
    (note,) = found["not-tested:linux-services"]
    assert note.severity.label == "info" and "systemd is not the init" in note.description
    assert not [rule for rule in found if rule.startswith("host-service-")]
    # systemd runs the host and listed nothing: the list was not read, which is said too
    inv = {"format": host.FORMAT, "host": "h", "hardening": {"systemd": True, "services": None}}
    assert [f.description for f in host.parse(inv) if f.rule_id == "not-tested:linux-services"] == [
        "systemd is the init of this host and systemctl listed no service: the list was not read."]
    # and a host that did not say whether systemd runs it: nothing is known, nothing is said
    assert host.parse({"format": host.FORMAT, "host": "h", "hardening": {"systemd": None, "services": None}}) == []


@pytest.mark.posix("the commands of a Linux host, run by its shell")
@pytest.mark.skipif(shutil.which("awk") is None, reason="awk is not installed")
def test_of_a_service_only_the_path_of_its_program_leaves_the_host(tmp_path):
    """The reduction the fixed command does on the host, run for real on what `systemctl show` prints (written by
    hand in systemd's own form): the arguments of ExecStart, where a password can be, are not in its output."""
    shown = tmp_path / "show.txt"
    shown.write_text(
        "Id=backup.service\nLoadState=loaded\nUser=\nDynamicUser=no\nFragmentPath=/etc/systemd/system/backup.service\n"
        "DropInPaths=/etc/systemd/system/backup.service.d/override.conf /run/systemd/system/backup.service.d/x.conf\n"
        "ExecStart={ path=/usr/local/bin/backup ; argv[]=/usr/local/bin/backup --password=S3CRET --to=host ; "
        "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"
        "ExecStart={ path=/bin/sh ; argv[]=/bin/sh -c echo TOKEN=abc ; ignore_errors=no ; start_time=[n/a] ; pid=0 }\n"
        "\n"
        "Id=web.service\nLoadState=loaded\nUser=www-data\nDynamicUser=no\nFragmentPath=/usr/lib/systemd/system/web.service\n"
        "DropInPaths=\nExecStart={ path=/usr/sbin/web ; argv[]=/usr/sbin/web -D ; ignore_errors=no }\n")
    command = linux_hardening.COMMANDS["services"]
    head, pipe, program = command.partition(" | awk ")
    assert head.startswith("timeout 30 systemctl show '*.service' ") and pipe
    out = subprocess.run(["sh", "-c", f"cat {shown} | awk {program}"], capture_output=True, text=True, check=True).stdout
    assert out == ("backup.service||no|loaded|/etc/systemd/system/backup.service|/etc/systemd/system/backup.service.d/"
                   "override.conf /run/systemd/system/backup.service.d/x.conf|/usr/local/bin/backup /bin/sh\n"
                   "web.service|www-data|no|loaded|/usr/lib/systemd/system/web.service||/usr/sbin/web\n")
    assert "S3CRET" not in out and "TOKEN" not in out and "argv" not in out
    backup, web = linux_hardening.parse_services(out)
    assert linux_hardening.runs_as_root(backup) and not linux_hardening.runs_as_root(web)
    assert backup["programs"] == ["/usr/local/bin/backup", "/bin/sh"] and len(backup["drop_ins"]) == 2


def test_only_plain_absolute_paths_are_sent_back_to_the_host_and_in_chunks():
    """The second command is built from what the host answered: a path with a space, a quote or a shell character
    is left out and counted, never sent. Many paths go in several commands."""
    sent = []

    def run(command: str) -> str:
        sent.append(command)
        return ""

    hostile = ["/usr/bin/ok", "/tmp/a b", "/tmp/$(id)", "/tmp/x;id", "/tmp/`id`", "relative/path", "/tmp/quote'x", "/tmp/new\nline"]
    looked = linux_hardening.owners(run, hostile)
    assert looked["not_judged"] == 7 and len(sent) == 1
    assert sent[0].startswith("for p in /usr/bin/ok; do ") and "id" not in sent[0].split("; do ")[0]
    sent.clear()
    many = [f"/opt/app{i}/bin/run" for i in range(linux_hardening.CHUNK * 2 + 5)]
    assert linux_hardening.owners(run, many)["not_judged"] == 0 and len(sent) == 3
    sent.clear()
    over = [f"/opt/app{i}/bin/run" for i in range(linux_hardening.MAX_PATHS + 40)]
    assert linux_hardening.owners(run, over)["not_judged"] == 40      # past the limit: counted as not looked at


# ---------------------------------------------------------------- what cron runs as root (#482)
def test_the_cron_files_of_a_system_as_it_is_are_not_a_finding():
    cron = _inventory("ubuntu-container")["hardening"]["cron"]
    assert [item["path"] for item in cron["files"]] == [
        "/etc/cron.d", "/etc/cron.d/e2scrub_all", "/etc/cron.d/php", "/etc/cron.daily", "/etc/cron.daily/apt-compat",
        "/etc/cron.daily/dpkg"]
    # the three lines root runs start with a shell builtin (test, [): there is no program to judge
    assert (cron["lines"], cron["not_judged"], cron["programs"]) == (3, 3, [])
    assert not [rule for rule in _findings("ubuntu-container") if rule.startswith("host-cron-")]


def test_a_cron_file_or_program_another_account_can_replace_is_reported():
    hardening = _inventory("ubuntu-container-cron")["hardening"]
    cron = hardening["cron"]
    # eight lines run as root (the one of another user is left out); five start with something that is not a path
    assert (cron["lines"], cron["not_judged"]) == (8, 5)
    assert cron["programs"] == [{"file": "/etc/cron.d/aisec-lab", "program": "/opt/aisec-lab/good/daemon"},
                                {"file": "/etc/cron.d/aisec-lab", "program": "/opt/aisec-lab/tool/daemon"},
                                {"file": "/etc/cron.d/aisec-lab-open", "program": "/opt/aisec-lab/good/daemon"}]
    found = _findings("ubuntu-container-cron")
    files = {f.location: f for f in found["host-cron-file-writable"]}
    assert set(files) == {"/etc/cron.d/aisec-lab-open", "/etc/cron.daily/aisec-lab-script", "/etc/cron.daily/aisec-lab-link"}
    crontab = files["/etc/cron.d/aisec-lab-open"]
    assert crontab.evidence == "anyone can write /etc/cron.d/aisec-lab-open (mode 666)"
    assert "refuses a crontab" in crontab.description and "run-parts" not in crontab.description
    script = files["/etc/cron.daily/aisec-lab-script"]
    assert script.evidence == "anyone can write /etc/cron.daily/aisec-lab-script (mode 777)"
    assert "run-parts starts every script" in script.description
    # the mode of a symbolic link says nothing: the file it points to is what is judged, and named
    link = files["/etc/cron.daily/aisec-lab-link"]
    assert link.title.endswith("/etc/cron.daily/aisec-lab-link -> /opt/aisec-lab/tool/daemon")
    assert link.evidence == ("anyone can write /opt/aisec-lab/tool/daemon (mode 777); "
                             "anyone can write /opt/aisec-lab/tool (mode 777)")
    (program,) = found["host-cron-program-writable"]
    assert program.location == "/opt/aisec-lab/tool/daemon" and "(run by /etc/cron.d/aisec-lab)" in program.title
    assert all(f.severity.label == "high" and f.category == "host" for f in (*files.values(), program))


def test_a_symbolic_link_another_account_owns_is_reported_with_the_file_it_points_to():
    """Hand-written facts, for a case no file here was made for. Debian's cron(8): a file of these folders may be a
    symbolic link "provided that both the symlink and the file it points to are owned by root"."""
    root = {"mode": "755", "uid": 0, "owner": "root", "gid": 0, "group": "root"}
    files = {path: {**root, "type": "directory"} for path in ("/", "/etc", "/etc/cron.daily", "/usr", "/usr/bin")}
    files["/usr/bin/tool"] = {**root, "type": "regular file"}
    cron = {"files": [{"path": "/etc/cron.daily/job", "real": "/usr/bin/tool", "link_uid": 1000}], "programs": []}
    inv = {"format": host.FORMAT, "host": "h", "hardening": {"cron": cron, "files": files, "groups": {}}}
    (finding,) = [f for f in host.parse(inv) if f.rule_id == "host-cron-file-writable"]
    assert finding.evidence == "the symbolic link /etc/cron.daily/job is owned by the account 1000"
    cron["files"][0]["link_uid"] = 0
    assert not [f for f in host.parse(inv) if f.rule_id.startswith("host-cron-")]
    # a host with no cron file at all: nothing to judge, and nothing said
    assert not [f for f in host.parse({"format": host.FORMAT, "host": "h", "hardening": {"cron": None}})]


@pytest.mark.posix("the commands of a Linux host, run by its shell")
@pytest.mark.skipif(shutil.which("awk") is None, reason="awk is not installed")
def test_of_a_cron_line_only_the_user_and_a_plain_path_leave_the_host(tmp_path):
    """The reduction the fixed command does on the host, run for real on a crontab made for the test: a line is
    never read out, and neither is a first word that is not a plain absolute path."""
    crontab = tmp_path / "crontab"
    crontab.write_text("# m h dom mon dow user command\nSHELL=/bin/sh\nPASSWORD = topsecret\n\n"
                       "* * * * * root /usr/local/bin/sync --token=TOKEN123\n"
                       "*/5 * * * * root DB_PASSWORD=hunter2 /usr/bin/dump\n"
                       "@daily backup /usr/bin/restic -r sftp:user@host --password-file /root/pw\n"
                       "\t0 1 * * * root cd /srv && ./run --key=K3Y\n"
                       "@reboot root /opt/tool/start;rm\n")
    command = linux_hardening.COMMANDS["cron_programs"]
    assert command.startswith("for f in /etc/crontab /etc/cron.d/* /etc/crontabs/root; do ")
    out = subprocess.run(["sh", "-c", command.replace("/etc/crontab /etc/cron.d/* /etc/crontabs/root", str(crontab), 1)],
                         capture_output=True, text=True, check=True).stdout
    assert out == (f"{crontab}|root|/usr/local/bin/sync\n{crontab}|root|-\n{crontab}|backup|/usr/bin/restic\n"
                   f"{crontab}|root|-\n{crontab}|root|-\n")
    for secret in ("TOKEN123", "hunter2", "topsecret", "K3Y", "password-file", "sftp"):
        assert secret not in out
    lines = linux_hardening.parse_cron_programs(out)
    assert [line["program"] for line in lines] == ["/usr/local/bin/sync", None, "/usr/bin/restic", None, None]
    # root's own crontab, where each account has a file (busybox): no user field, the command comes one word earlier
    own = tmp_path / "root"
    own.write_text("*/15 * * * * run-parts /etc/periodic/15min\n0 2 * * * /usr/local/bin/nightly --quiet\n")
    program = command.split("awk -v f=\"$f\" ", 1)[1].rsplit(" \"$f\" 2>/dev/null; done", 1)[0]
    out = subprocess.run(["sh", "-c", f"awk -v f=/etc/crontabs/root {program} {own}"], capture_output=True, text=True,
                         check=True).stdout
    assert out == "/etc/crontabs/root|root|-\n/etc/crontabs/root|root|/usr/local/bin/nightly\n"



# ---------------------------------------------------------------- who becomes root by asking (#511)
def test_on_a_machine_as_it_is_sudo_and_the_paths_of_root_are_not_a_finding():
    hardening = _inventory("ubuntu-container-root")["hardening"]
    sudo = hardening["sudo"]
    assert sudo["installed"] and sudo["asked"] and sudo["accounts"] == 58
    assert sudo["rules"] == [{"account": "root", "file": "/etc/sudoers", "runas": ["ALL"], "password": True,
                              "commands": "ALL", "excluded": 0}]
    # the three PATHs this machine has: the superuser's at login, pam_env's, and the one sudo runs commands with
    sources = {source["source"]: [entry["folder"] for entry in source["folders"]] for source in hardening["root_paths"]["sources"]}
    assert list(sources) == ["/etc/login.defs", "/etc/environment", "sudo secure_path"]
    assert sources["/etc/login.defs"] == ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"]
    assert sources["sudo secure_path"][-1] == "/snap/bin" and sources["/etc/environment"][-3:-1] == ["/usr/games", "/usr/local/games"]
    assert not [rule for rule in _findings("ubuntu-container-root") if rule.startswith(("host-sudo-", "host-root-path-"))]
    assert "not-tested:linux-sudo" not in _findings("ubuntu-container-root")


def test_an_account_that_becomes_root_without_a_password_is_reported_and_only_that():
    """What sudo answered for rules made on purpose. Reported: every command, as root, no password (given to an
    account, to a group for its member, and with one command excluded). Not reported: a password is asked (news),
    the rule runs as another account than root (lp), or it gives two chosen commands (daemon)."""
    rules = {rule["account"]: rule for rule in _inventory("ubuntu-container-root-set-wrong")["hardening"]["sudo"]["rules"]}
    assert rules["daemon"] == {"account": "daemon", "file": "/etc/sudoers.d/aisec-lab-sudo", "runas": ["root"],
                               "password": False, "commands": 2, "excluded": 0}
    assert rules["lp"]["runas"] == ["www-data"] and rules["news"]["password"] is True and rules["uucp"]["excluded"] == 1
    (finding,) = _findings("ubuntu-container-root-set-wrong")["host-sudo-root-without-password"]
    assert finding.severity.label == "medium" and finding.category == "iam"
    assert finding.title == "3 accounts become root with sudo without a password"
    assert finding.evidence == ("a rule of /etc/sudoers.d/aisec-lab-sudo: games, mail, uucp (less 1 excluded command(s)): "
                                "every command (ALL) as root, no password asked")
    assert "generally not effective to subtract commands from ALL" in finding.description
    assert finding.location == "/etc/sudoers.d/aisec-lab-sudo"


def _sudo(text: str) -> dict:
    found: dict[str, list] = {}
    host_linux._sudo(linux_hardening.parse_sudo(text), lambda rule, *rest, **more: found.setdefault(rule, []).append(rest),
                     lambda what, title, why: found.setdefault(f"not-tested:linux-{what}", []).append(why))
    return found


def test_an_inventory_that_did_not_run_as_root_says_so_and_a_host_without_sudo_says_nothing():
    (why,) = _sudo("not-root\n")["not-tested:linux-sudo"]
    assert "to root alone" in why
    assert _sudo("no-sudo\n") == {} and linux_hardening.parse_sudo("no-sudo\n") == {"installed": False}
    # no answer at all, and an answer cut before its last line: nothing is known, nothing is judged
    assert linux_hardening.parse_sudo("") is None and _sudo("") == {}
    assert linux_hardening.parse_sudo("rule|games|/etc/sudoers|ALL|no-password|ALL|0\n") is None
    # one account, one rule: named in the title
    (one,) = _sudo("rule|deploy|/etc/sudoers.d/90-deploy|root|no-password|ALL|0\nasked|3\n")["host-sudo-root-without-password"]
    assert one[1] == "The account deploy becomes root with sudo without a password"
    # root itself, and an older sudo that does not name the file of a rule
    assert _sudo("rule|root|/etc/sudoers|ALL|no-password|ALL|0\nasked|1\n") == {}
    (old,) = _sudo("rule|deploy||ALL|no-password|ALL|0\nasked|1\n")["host-sudo-root-without-password"]
    assert "a rule of sudo: deploy" in old[2]


@pytest.mark.posix("the commands of a Linux host, run by its shell")
def test_of_a_sudo_rule_no_command_line_leaves_the_host(tmp_path):
    """The reduction the fixed command does on the host, run for real on what `sudo -ll -U account` prints (the
    answer of sudo 1.9.15 for rules made on purpose, with a password added on a command line): of the commands only
    ALL or their number is in its output."""
    answer = tmp_path / "answer.txt"
    answer.write_text(
        "Matching Defaults entries for daemon on vm:\n"
        "    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin, use_pty\n"
        "\n"
        "User daemon may run the following commands on vm:\n"
        "\n"
        "Sudoers entry: /etc/sudoers.d/aisec-lab-sudo\n"
        "    RunAsUsers: root\n"
        "    Options: !authenticate\n"
        "    Commands:\n"
        "\t/usr/bin/id\n"
        "\t/usr/bin/backup --password=S3CRET --to=host\n"
        "\n"
        "Sudoers entry: /etc/sudoers.d/aisec-lab-sudo\n"
        "    RunAsUsers: ALL\n"
        "    RunAsGroups: ALL\n"
        "    Commands:\n"
        "\tALL\n"
        "\t!/usr/bin/su\n")
    command = linux_hardening.COMMANDS["sudo"]
    head, pipe, rest = command.partition(" | awk -v u=\"$u\" ")
    program, end, tail = rest.partition("; done; ")
    assert 'sudo -n -ll -U "$u" 2>/dev/null' in head and pipe and end and tail.startswith('echo "asked|$n"')
    out = subprocess.run(["sh", "-c", f"cat {answer} | awk -v u=daemon {program}"], capture_output=True, text=True, check=True).stdout
    assert out == ("secure_path|daemon|/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin\n"
                   "rule|daemon|/etc/sudoers.d/aisec-lab-sudo|root|no-password|2|0\n"
                   "rule|daemon|/etc/sudoers.d/aisec-lab-sudo|ALL|password|ALL|1\n")
    assert "S3CRET" not in out and "backup" not in out and "/usr/bin/su" not in out
    # sudo is asked for another account by root alone, and an account name is used only when it is a plain one
    assert command.startswith('if ! command -v sudo >/dev/null 2>&1; then echo no-sudo; elif [ "$(id -u)" != 0 ]; then echo not-root;')
    assert "$1 ~ /^[A-Za-z0-9._-]+$/" in command


# ---------------------------------------------------------------- the folders root's commands are found in (#512)
def test_a_folder_of_a_path_of_root_that_another_account_can_write_or_that_is_relative_is_reported():
    findings = _findings("ubuntu-container-root-set-wrong")
    writable = {finding.location: finding for finding in findings["host-root-path-writable"]}
    assert set(writable) == {"/etc/environment", "/etc/cron.d/aisec-lab-path"}
    # the folder anyone can write comes first in that PATH: it is searched before every other
    env = writable["/etc/environment"]
    assert env.severity.label == "high" and "It comes before the first folder root alone can write" in env.description
    assert env.evidence == ("/opt/aisec-lab/bin: anyone can write /opt/aisec-lab/bin (mode 777); "
                            "/opt/aisec-lab/late: anyone can write /opt/aisec-lab/late (mode 777)")
    assert writable["/etc/cron.d/aisec-lab-path"].evidence == "/srv/aisec-lab/cronbin: /srv/aisec-lab/cronbin is owned by games"
    # an empty folder and a relative one, after the system's own: the folder root happens to be in
    (relative,) = findings["host-root-path-relative"]
    assert relative.severity.label == "medium" and relative.evidence == "folder 8: (empty), folder 10: relative/bin"
    assert relative.location == "/etc/environment"
    # the superuser's PATH at login and sudo's are as shipped: nothing on them
    assert all(f.location not in ("/etc/login.defs", "sudo secure_path") for group in findings.values() for f in group)


def test_what_a_weak_folder_shadows_depends_on_where_it_is_in_the_path():
    files = {"/usr/bin": {"mode": "755", "uid": 0, "owner": "root", "gid": 0, "group": "root", "type": "directory"},
             "/usr": {"mode": "755", "uid": 0, "owner": "root", "gid": 0, "group": "root", "type": "directory"},
             "/": {"mode": "755", "uid": 0, "owner": "root", "gid": 0, "group": "root", "type": "directory"},
             "/data/tools": {"mode": "777", "uid": 0, "owner": "root", "gid": 0, "group": "root", "type": "directory"},
             "/data": {"mode": "755", "uid": 0, "owner": "root", "gid": 0, "group": "root", "type": "directory"}}

    def judged(folders: list[str]) -> dict:
        found = {}
        host_linux._root_paths({"sources": [{"source": "/etc/environment", "folders": [
            {"folder": folder, "real": folder if folder.startswith("/") else None} for folder in folders]}]}, files, {},
            lambda rule, severity, *rest, **more: found.__setitem__(rule, severity.label))
        return found

    assert judged(["/usr/bin", "/data/tools"]) == {"host-root-path-writable": "medium"}
    assert judged(["/data/tools", "/usr/bin"]) == {"host-root-path-writable": "high"}
    assert judged([".", "/usr/bin"]) == {"host-root-path-relative": "high"}
    assert judged(["/usr/bin", ""]) == {"host-root-path-relative": "medium"}
    # a folder that does not exist under folders of root alone: nobody but root can make it
    assert judged(["/usr/bin", "/usr/missing"]) == {}
    assert judged(["/usr/bin"]) == {} and judged([]) == {}


def test_each_path_is_read_as_its_file_writes_it():
    """login.defs(5) of ENV_SUPATH: the value "can be preceded by PATH=". crontab(5): "the white spaces around the
    equal-sign (=) are optional", and "The value string may be placed in quotes (single or double, but matching)"."""
    sources = linux_hardening.parse_path_sources(
        "/etc/login.defs|PATH=/usr/sbin:/usr/bin\n/etc/login.defs|/sbin:/bin\n"
        '/etc/environment|"/usr/local/bin:/usr/bin"\n/etc/crontab| /usr/bin:/bin\n'
        "/etc/cron.d/job|'/opt/job/bin::bin'\n/etc/cron.d/empty|\nnot a line\n", ["/usr/sbin:/snap/bin"])
    assert [(source["source"], source["folders"]) for source in sources] == [
        ("/etc/login.defs", ["/usr/sbin", "/usr/bin"]), ("/etc/login.defs", ["/sbin", "/bin"]),
        ("/etc/environment", ["/usr/local/bin", "/usr/bin"]), ("/etc/crontab", ["/usr/bin", "/bin"]),
        ("/etc/cron.d/job", ["/opt/job/bin", "", "bin"]), ("sudo secure_path", ["/usr/sbin", "/snap/bin"])]
    # only a line that sets PATH is read from those files, and nothing else of them
    command = linux_hardening.COMMANDS["path_sources"]
    assert command.count("PATH") == 2 and "ENV_SUPATH" in command and "cat " not in command


# ---------------------------------------------------------------- set-user-ID programs no package installed (#513)
def test_on_a_machine_as_it_is_every_set_user_id_program_of_root_comes_from_a_package():
    suid = _inventory("ubuntu-container-suid")["hardening"]["suid"]
    assert suid["usual"] and suid["libraries"] and suid["finished"] and suid["found"] == 12 and suid["not_judged"] == 0
    assert suid["managers"] == ["dpkg-query", "rpm"] and suid["seconds"] == 6
    owners = {program["path"]: program["package"] for program in suid["programs"]}
    assert owners["/usr/bin/sudo"] == "sudo" and owners["/usr/bin/su"] == "util-linux" and all(owners.values())
    assert not [rule for rule in _findings("ubuntu-container-suid") if "suid" in rule]


def test_a_set_user_id_program_no_package_installed_is_reported_when_another_account_can_get_to_it():
    hardening = _inventory("ubuntu-container-suid-set-wrong")["hardening"]
    outside = [program["path"] for program in hardening["suid"]["programs"] if program["package"] is None]
    assert outside == ["/usr/local/bin/aisec-lab-suid", "/opt/aisec-lab/hidden-suid"]
    # the second is under a folder only root can enter: no way to root for another account
    assert hardening["files"]["/opt/aisec-lab"]["mode"] == "700"
    assert host_linux.reachable("/usr/local/bin/aisec-lab-suid", hardening["files"])
    assert not host_linux.reachable("/opt/aisec-lab/hidden-suid", hardening["files"])
    (finding,) = _findings("ubuntu-container-suid-set-wrong")["host-suid-outside-packages"]
    assert finding.severity.label == "medium" and finding.location == "/usr/local/bin/aisec-lab-suid"
    assert finding.title == "A set-user-ID program of root was installed by no package: /usr/local/bin/aisec-lab-suid"
    assert finding.evidence == "/usr/local/bin/aisec-lab-suid (mode 4755, root:root)" and "hidden-suid" not in finding.description
    # on that run the search of the rest of the disk was stopped by its limit: what it had found was kept, the
    # finding stands, and what was not searched is said
    assert (hardening["suid"]["usual"], hardening["suid"]["libraries"], hardening["suid"]["finished"]) == (True, True, False)
    (said,) = _findings("ubuntu-container-suid-set-wrong")["not-tested:linux-suid"]
    assert said.description == ("Searched: the folders of the PATH and the library folders (/usr/lib, /usr/lib64, "
                                "/usr/libexec). The search of the rest of the disks did not finish within its time "
                                "limit (stopped after 20 s): 14 program(s) were seen, and one placed elsewhere was "
                                "not looked for.")


def _suid(suid: dict | None, files: dict | None = None) -> dict:
    found: dict[str, list] = {}
    host_linux._suid(suid, files or {}, lambda rule, *rest, **more: found.setdefault(rule, []).append(rest),
                     lambda what, title, why: found.setdefault(f"not-tested:linux-{what}", []).append(why))
    return found


def test_a_search_that_did_not_finish_is_not_a_search_that_found_nothing():
    parse = linux_hardening.parse_suid
    whole = parse("/usr/bin/sudo\nusual|0|0\n/usr/lib/openssh/ssh-keysign\nlibraries|0|1\n/opt/tool/helper\nend|0|12\n")
    assert whole == {"usual": True, "libraries": True, "finished": True, "seconds": 12,
                     "programs": ["/usr/bin/sudo", "/usr/lib/openssh/ssh-keysign", "/opt/tool/helper"]}
    # find ends with 1 when it met a folder it may not enter, or was given a folder this system does not have
    assert parse("/usr/bin/sudo\nusual|1|0\nlibraries|1|0\nend|1|9\n")["finished"] is True
    # what GitHub's x86 machines answered: the library folders and the rest stopped by their limits
    limit = parse("/usr/bin/sudo\n/usr/bin/su\nusual|0|1\nlibraries|124|16\nend|124|36\n")
    assert (limit["usual"], limit["libraries"], limit["finished"], limit["seconds"]) == (True, False, False, 36)
    # a host without timeout or find, and a list cut before its last lines
    for answer in ("usual|127|0\nlibraries|127|0\nend|127|0\n", "/usr/bin/sudo\n/usr/bin/su\n", "/usr/bin/sudo\nusual|124|10\n"):
        got = parse(answer)
        assert (got["usual"], got["finished"]) == (False, False), answer
    assert parse("") is None and _suid(None) == {}
    # a program found by two searches is one program
    assert parse("/bin/su\nusual|0|0\nlibraries|0|0\n/bin/su\nend|0|3\n")["programs"] == ["/bin/su"]


def test_what_a_search_did_not_reach_is_said_and_what_it_saw_is_judged():
    programs = [{"path": "/usr/bin/sudo", "package": "sudo"}, {"path": "/usr/local/bin/tool", "package": None}]
    base = {"found": 2, "managers": ["dpkg-query"], "not_judged": 0, "programs": programs}
    partial = _suid({"usual": True, "libraries": False, "finished": False, "seconds": 36, **base})
    (why,) = partial["not-tested:linux-suid"]
    assert why.startswith("Searched: the folders of the PATH. The search of the library folders and the rest of the disks did not finish")
    assert "stopped after 36 s" in why and "2 program(s) were seen" in why
    assert partial["host-suid-outside-packages"][0][1].endswith("/usr/local/bin/tool")
    # not even the folders of the PATH: said more strongly
    nothing = _suid({"usual": False, "libraries": False, "finished": False, "seconds": 10, "found": 0, "managers": [],
                     "not_judged": 0, "programs": []})
    assert list(nothing) == ["not-tested:linux-suid"] and "did not finish" in nothing["not-tested:linux-suid"][0]
    # no package manager that can be asked: nothing is judged, and that is said
    nobody = _suid({"usual": True, "libraries": True, "finished": True, "seconds": 2, "found": 1, "managers": [],
                    "not_judged": 1, "programs": [{"path": "/bin/x", "package": None}]})
    assert list(nobody) == ["not-tested:linux-suid-packages"]
    # several: one finding, the first ten named
    many = _suid({"usual": True, "libraries": True, "finished": True, "seconds": 2, "found": 12, "managers": ["rpm"],
                  "not_judged": 0, "programs": [{"path": f"/usr/local/bin/tool{n}", "package": None} for n in range(12)]})
    ((severity, title, description, *_),) = many["host-suid-outside-packages"]
    assert title == "12 set-user-ID programs of root were installed by no package" and "2 more are in the inventory" in description


@pytest.mark.posix("the commands of a Linux host, run by its shell")
def test_the_search_stays_on_the_filesystems_that_honour_the_bit(tmp_path):
    """The mount points the fixed command gives to its last search, chosen by the awk program of the command
    itself, run for real on the lines of a /proc/mounts: a filesystem mounted nosuid, the image of a snap
    (squashfs), the merged tree of a container (overlay), /proc, and a mount point with a space are left out."""
    mounts = tmp_path / "mounts"
    mounts.write_text(
        "/dev/sda1 / ext4 rw,relatime 0 0\n"
        "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
        "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
        "tmpfs /tmp tmpfs rw,relatime 0 0\n"
        "/dev/sdb1 /data xfs rw,nosuid 0 0\n"
        "/dev/sdc1 /srv/store btrfs rw,noatime 0 0\n"
        "/dev/loop3 /snap/core22/1564 squashfs ro,nodev,relatime 0 0\n"
        "overlay /var/lib/docker/overlay2/abc/merged overlay rw,relatime 0 0\n"
        "/dev/sdd1 /mnt/my\\040disk ext4 rw 0 0\n")
    command = linux_hardening.COMMANDS["suid"]
    head, opening, rest = command.partition("timeout 20 find $(awk ")
    program, closing, tail = rest.partition(" /proc/mounts 2>/dev/null)")
    assert opening and closing
    out = subprocess.run(["sh", "-c", f"awk {program} {mounts}"], capture_output=True, text=True, check=True).stdout
    assert out.split() == ["/", "/tmp", "/srv/store"]
    # the folders of the PATH first, then the library folders, each with its own limit and its own last line
    assert head.startswith("{ s=$(date +%s); timeout 10 find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /bin /sbin -xdev ")
    assert 'echo "usual|$?|$(( $(date +%s) - s ))"; timeout 15 find /usr/lib /usr/lib64 /usr/libexec -xdev ' in head
    assert head.rstrip().endswith('echo "libraries|$?|$(( $(date +%s) - s ))";')
    # the last does not cross into another filesystem, and leaves out what the two others searched and the stores of images
    assert tail.startswith(" -xdev \\( -path /usr/bin ") and "-path /usr/lib " in tail
    assert "-path /var/lib/docker " in tail and "-path /snap " in tail
    assert tail.endswith('echo "end|$?|$(( $(date +%s) - s ))"; } | head -n 504')
    # a program is written as soon as it is found: a line kept in a buffer is lost when the limit stops find
    assert command.count("-exec printf '%s\\n' {} \\;") == 3 and "-print" not in command


@pytest.mark.posix("the commands of a Linux host, run by its shell")
def test_the_package_that_installed_a_program_is_asked_of_each_manager_the_host_has(tmp_path):
    """The command built from the paths found, run for real against stand-ins for dpkg-query and rpm that answer as
    the real ones do: dpkg-query knows a file of a merged /usr under its name without /usr, and rpm prints a
    sentence where a name would be for a file it does not own, with a failing exit status."""
    tools = tmp_path / "bin"
    tools.mkdir()
    (tools / "dpkg-query").write_text('#!/bin/sh\ncase "$3" in /usr/bin/sudo) echo "sudo: $3";; /bin/mount) echo "mount: $3";; '
                                      '*) echo "dpkg-query: no path found matching pattern $3" >&2; exit 1;; esac\n')
    (tools / "rpm").write_text('#!/bin/sh\nfor last; do :; done\ncase "$last" in /opt/agent/helper) echo agent;; '
                               '*) echo "file $last is not owned by any package"; exit 1;; esac\n')
    for tool in tools.iterdir():
        tool.chmod(0o755)

    def run(command: str) -> str:
        return subprocess.run(["sh", "-c", command], capture_output=True, text=True, timeout=60,
                              env={"PATH": f"{tools}:/usr/bin:/bin"}).stdout

    managers, owner = linux_hardening.packages(run, ["/usr/bin/sudo", "/usr/bin/mount", "/opt/agent/helper",
                                                     "/usr/local/bin/tool", "/opt/with space/x"])
    assert managers == ["dpkg-query", "rpm"]
    assert owner == {"/usr/bin/sudo": "sudo", "/usr/bin/mount": "mount", "/opt/agent/helper": "agent",
                     "/usr/local/bin/tool": None}      # and the path with a space was never sent to the host


# ---------------------------------------------------------------- GitHub's own machines, as recorded (#494)
GITHUB = ("github-ubuntu-24.04", "github-ubuntu-22.04", "github-ubuntu-24.04-set-wrong")
UNDER_OPT = re.compile(r"anyone can write /opt(/\S+)? \(mode 777\)")


@pytest.mark.parametrize("case", GITHUB)
def test_the_recorded_answers_of_a_github_machine_give_back_the_inventory_that_machine_built(case):
    """Each folder holds what the machine answered to every command, the fixed ones and those built from their
    answers, and the inventory it built from them. Replaying the answers gives that inventory back, key for key:
    a change of the parsing that would read a real machine differently shows here."""
    replayed = json.loads(json.dumps(linux_hardening.collect(Answers(case))))
    recorded = json.loads((FIX / case / "hardening.json").read_text())
    # a part added after the recording was not asked of that machine: it is not in what it built
    assert {part: replayed[part] for part in recorded} == recorded
    assert all(replayed[part] is None for part in set(replayed) - set(recorded))


@pytest.mark.parametrize("case, services, programs", [
    ("github-ubuntu-24.04", (64, 58, 5), {"primer.service", "initialize-volume.service"}),
    ("github-ubuntu-22.04", (66, 62, 7), {"primer.service"}),
])
def test_on_a_github_machine_as_shipped_every_weak_link_is_under_the_folder_anyone_can_write(case, services, programs):
    hardening = _inventory(case)["hardening"]
    listed = hardening["services"]
    # the services as a real systemd lists them: all of them judged, none left over
    assert (listed["count"], listed["as_root"], listed["not_absolute"]) == services and listed["not_judged"] == 0
    assert hardening["over_limit"] == 0 and hardening["cron"]["files_not_judged"] == 0
    findings = _findings(case)
    assert set(findings) == {"host-service-program-writable", "host-cron-file-writable",
                             "host-no-automatic-security-updates"}
    # /opt is mode 777 on these machines: every link named, of every finding, is under it
    for rule in ("host-service-program-writable", "host-cron-file-writable"):
        for finding in findings[rule]:
            assert all(UNDER_OPT.fullmatch(link) for link in finding.evidence.split("; ")), finding.evidence
    assert {finding.title.rsplit(" ", 1)[1] for finding in findings["host-service-program-writable"]} == programs
    (cron,) = findings["host-cron-file-writable"]       # a symbolic link, followed to the file it points to
    assert cron.title.endswith("/etc/cron.daily/microsoft-edge -> /opt/microsoft/msedge/cron/microsoft-edge")


def test_on_a_github_machine_set_wrong_on_purpose_every_rule_an_account_without_rights_can_judge_fires():
    case = "github-ubuntu-24.04-set-wrong"
    accounts = _inventory(case)["hardening"]["accounts"]
    assert accounts["shadow_read"] is False and accounts["count"] == 41
    findings = _findings(case)
    assert set(findings) == {
        "host-account-second-uid0", "host-kernel-aslr-weakened", "host-kernel-symlinks-unprotected",
        "host-kernel-hardlinks-unprotected", "host-kernel-suid-dumpable", "host-kernel-ptrace-unrestricted",
        "host-no-automatic-security-updates", "host-service-program-writable", "host-service-unit-writable",
        "host-cron-file-writable", "host-cron-program-writable"}
    # the one rule that needs /etc/shadow says nothing: that account could not read it
    assert "host-account-empty-password" not in findings
    assert findings["host-account-second-uid0"][0].evidence == "account aisec-uid0, uid 0, shell /bin/bash"
    # what the job made is found, next to what the machine already had
    services = {finding.title.rsplit(" ", 1)[1]: finding.evidence for finding in findings["host-service-program-writable"]}
    assert services["aisec-lab.service"] == ("anyone can write /srv/aisec-lab/daemon (mode 777); "
                                             "anyone can write /srv/aisec-lab (mode 777)")
    assert services["unattended-upgrades.service"] == "anyone can write /usr/share (mode 777)" and "primer.service" in services
    (unit,) = findings["host-service-unit-writable"]
    assert unit.evidence == "anyone can write /etc/systemd/system/aisec-lab-unit.service (mode 666)"
    (program,) = findings["host-cron-program-writable"]
    assert "/srv/aisec-lab/daemon (run by /etc/cron.d/aisec-lab-program" in program.title
    assert any(f.title.endswith("/etc/cron.daily/aisec-lab-script") for f in findings["host-cron-file-writable"])
    # the job wrote a password on the command line of that service and on that cron line: none of it was recorded
    for path in sorted((FIX / case).iterdir()):
        assert "S3CRET" not in path.read_text(), path.name


# ---------------------------------------------------------------- the checks the CI runs on real machines
def _script(name: str):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1] / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _check(tmp_path, case: str, *args: str, capsys=None) -> tuple[int, str]:
    module = _script("linux_rules_check")
    inventory = tmp_path / "host.json"
    inventory.write_text(json.dumps(_inventory(case)))
    code = module.main([str(inventory), *args])
    return code, capsys.readouterr().err if capsys else ""


def test_the_check_of_the_ci_weighs_the_hardening_rules_and_nothing_else(tmp_path, capsys):
    """scripts/linux_rules_check.py, on the services case: a rule that fired and was not named fails the check, a
    rule that must fire and did not fails it, and --under asks that a folder explain every weak link."""
    wrong = "ubuntu-container-services"
    # on that machine the protected symbolic links are off and nothing installs updates: both are true, and named
    both = ("--allow", "host-service-program-writable", "--allow", "host-service-unit-writable",
            "--allow", "host-kernel-symlinks-unprotected", "--allow", "host-no-automatic-security-updates")
    assert _check(tmp_path, wrong, *both, capsys=capsys) == (0, "")
    code, err = _check(tmp_path, wrong, "--allow", "host-service-program-writable", capsys=capsys)
    assert code == 1 and "fired and was not expected: host-service-unit-writable" in err
    code, err = _check(tmp_path, wrong, *both, "--expect", "host-account-second-uid0", capsys=capsys)
    assert code == 1 and "did not fire: host-account-second-uid0" in err
    code, err = _check(tmp_path, wrong, *both, "--absent", "host-service-unit-writable", capsys=capsys)
    assert code == 1 and "fired and must not: host-service-unit-writable" in err
    # every weak link of these findings is under /opt/aisec-lab; one is not under /opt/aisec-lab/tool
    assert _check(tmp_path, wrong, *both, "--under", "/opt/aisec-lab", capsys=capsys)[0] == 0
    code, err = _check(tmp_path, wrong, *both, "--under", "/opt/aisec-lab/tool", capsys=capsys)
    assert code == 1 and "a weak link that /opt/aisec-lab/tool does not explain: /opt/aisec-lab/owned/daemon is owned by nobody" in err
    # a prefix is a folder, not the start of a name: /opt/aisec is not above /opt/aisec-lab
    assert _check(tmp_path, wrong, *both, "--under", "/opt/aisec", capsys=capsys)[0] == 1
    # several folders may each explain a part: on a GitHub runner, /opt and /usr/share are both mode 777
    assert _check(tmp_path, wrong, *both, "--under", "/opt/aisec-lab/tool", "--under", "/opt/aisec-lab/owned",
                  "--under", "/opt/aisec-lab/adm", "--under", "/opt/aisec-lab/units", capsys=capsys)[0] == 0
    assert _check(tmp_path, wrong, *both, "--expect-evidence", "is owned by nobody", capsys=capsys)[0] == 0
    code, err = _check(tmp_path, wrong, *both, "--expect-evidence", "is owned by root", "--forbid-text", "aisec-adm", capsys=capsys)
    assert code == 1 and 'no finding whose evidence holds "is owned by root"' in err and '"aisec-adm" is in the inventory' in err


def test_two_readings_of_one_host_must_report_the_same(tmp_path, capsys):
    """scripts/linux_ssh_check.py: a finding or a whole part that only one of the two readings has fails the check;
    a value that moved does not; a search that reached its time limit once is not compared."""
    check = _script("linux_ssh_check").main

    def run(case="ubuntu-container-services", **changed) -> tuple[int, str]:
        first = {**_inventory(case), "packages": {"manager": "dpkg", "installed": [["bash", "5.2"]]}}
        second = json.loads(json.dumps(first))
        second["collected_at"] = 1
        for part, value in changed.items():
            holder = second if part in second else second["hardening"]
            assert part in holder
            holder[part] = value
        files = [tmp_path / "local.json", tmp_path / "ssh.json"]
        for file, inv in zip(files, (first, second), strict=True):
            file.write_text(json.dumps(inv))
        code = check([str(f) for f in files])
        return code, capsys.readouterr().err

    assert run() == (0, "")
    code, err = run(services=None)
    assert code == 1 and "hardening.services was read on the host only" in err
    assert "reported on the host only: host-service-unit-writable" in err
    code, err = run(packages=None)
    assert code == 1 and "packages was read on the host only" in err
    suid = {**_inventory("ubuntu-container-suid-set-wrong")["hardening"]["suid"], "programs": []}
    code, err = run("ubuntu-container-suid-set-wrong", suid=suid)
    assert code == 1 and "reported on the host only: host-suid-outside-packages" in err
    assert run("ubuntu-container-suid-set-wrong", suid={**suid, "finished": not suid["finished"]}) == (0, "")

