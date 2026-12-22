"""Host packages -> the distribution's own advisories in OSV (answers recorded for real package sets)."""
import json
from pathlib import Path

from aisec.collectors.host import linux
from aisec.collectors.intel import packages, versions
from aisec.core import advisories, package_versions
from aisec.core.models import Severity
from aisec.core.osv import OsvClient

FIX = Path(__file__).resolve().parent / "fixtures"
RECORDED = json.loads((FIX / "correlate" / "osv-distro-recorded.json").read_text())
DPKG = (FIX / "host" / "ubuntu-24.04-dpkg_packages.txt").read_text()
APK = (FIX / "host" / "alpine-3.19.1-apk_packages.txt").read_text()   # from the Alpine 3.19.1 mini root filesystem
# `rpm -qa` on the Rocky Linux 9.3 minimal container image (its rpm database read with rpm itself), a part of it
RPM = (FIX / "host" / "rocky-9.3-rpm_packages.txt").read_text()


class _Resp:
    def __init__(self, data):
        self.data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self.data


class Recorded:
    """api.osv.dev as recorded; keeps every query, to check what leaves the machine."""

    def __init__(self):
        self.queries, self.fetched = [], []

    def post(self, url, json=None, timeout=None):
        self.queries += json["queries"]
        results = []
        for q in json["queries"]:
            ids = RECORDED["ecosystems"].get(q["package"]["ecosystem"], {}).get(f"{q['package']['name']}\t{q['version']}", [])
            results.append({"vulns": [{"id": i} for i in ids]})
        return _Resp({"results": results})

    def get(self, url, timeout=None):
        self.fetched.append(url.rsplit("/", 1)[-1])
        return _Resp(RECORDED["vulns"][url.rsplit("/", 1)[-1]])


def _host(os_, dpkg="", apk="", rpm="", rpm_modules=""):
    return {"format": "aisec-host-inventory", "host": "web-1", "os": os_,
            "packages": linux.parse_packages(dpkg, apk, rpm, rpm_modules)}


UBUNTU = {"id": "ubuntu", "version": "24.04", "name": "Ubuntu 24.04.5 LTS"}
ALPINE = {"id": "alpine", "version": "3.19.1", "name": "Alpine Linux v3.19"}
# nine packages of the openSUSE Leap 15.6 release repository, as rpm describes them (what a host installed from the
# release media and never updated lists)
LEAP_RPM = (FIX / "host" / "opensuse-leap-15.6-rpm_packages.txt").read_text()
LEAP = {"id": "opensuse-leap", "version": "15.6", "name": "openSUSE Leap 15.6"}
ROCKY = {"id": "rocky", "version": "9.3", "name": "Rocky Linux 9.3 (Blue Onyx)"}
ALMA = {"id": "almalinux", "version": "9.3", "name": "AlmaLinux 9.3 (Shamrock Pampas Cat)"}


def test_package_lists_are_source_names_and_versions():
    assert linux.parse_dpkg(DPKG) == [["adduser", "3.137ubuntu1"], ["curl", "8.5.0-2ubuntu10.16"],
                                      ["openssl", "3.0.13-0ubuntu3.16"], ["shadow", "1:4.13+dfsg1-4ubuntu3.2"],
                                      ["slang2", "2.3.3-3build2"]]   # once per source; a removed package (rc) is not installed
    apk = linux.parse_apk(APK)
    assert ["openssl", "3.1.4-r5"] in apk and ["busybox", "1.36.1-r15"] in apk and ["musl", "1.2.4_git20230717-r4"] in apk
    assert len(apk) == 10   # 15 packages of 10 origins: libssl3 and libcrypto3 are openssl
    assert "@" not in APK                                       # the maintainers' lines never leave the host
    assert linux.parse_packages("", "") is None and linux.parse_packages(DPKG, APK)["manager"] == "dpkg"
    assert "dpkg_packages" in linux.COMMANDS and "apk_packages" in linux.COMMANDS
    assert packages.ecosystem(UBUNTU) == "Ubuntu:24.04:LTS" and packages.ecosystem(ALPINE) == "Alpine:v3.19"
    assert packages.ecosystem({"id": "ubuntu", "version": "24.10"}) == "Ubuntu:24.10"
    assert packages.ecosystem({"id": "debian", "version": "12"}) == "Debian:12"
    assert packages.ecosystem({"id": "rhel", "version": "7.9"}) is None and packages.ecosystem(None) is None


def test_ubuntu_host_what_to_update_and_what_has_no_fix():
    session = Recorded()
    found, summary = packages.host_findings(_host(UBUNTU, dpkg=DPKG), OsvClient(session=session))
    by_rule = {}
    for f in found:
        by_rule.setdefault(f.rule_id, []).append(f)
    assert summary == {"host": "web-1", "ecosystem": "Ubuntu:24.04:LTS", "packages": 5, "with_advisories": 4,
                       "to_update": 4, "no_fix": 3, "not_examined": 0}
    # one finding for the package whose worst fixable vulnerability is high for Ubuntu itself
    [shadow] = by_rule["host-package-vulnerable"]
    assert shadow.resource == "host web-1 shadow@1:4.13+dfsg1-4ubuntu3.2" and shadow.severity == Severity.HIGH
    assert shadow.source == "osv" and shadow.category == "sca" and not shadow.public and shadow.fix_available
    assert shadow.remediation.startswith("Update shadow to 1:4.13+dfsg1-4ubuntu3.") and shadow.cves
    assert "host-package" in shadow.tags and "Ubuntu:24.04:LTS" in shadow.tags
    # the rest of what has a fix to install: one finding, with the version to reach
    [routine] = by_rule["host-packages-updates"]
    assert routine.title.startswith("Host web-1: 3 more packages with a security fix to install")
    assert routine.severity == Severity.MEDIUM and "none above medium" in routine.title
    assert "curl 8.5.0-2ubuntu10.16 -> 8.5.0-2ubuntu10.17" in routine.description
    assert {p["name"] for p in routine.raw["packages"]} == {"curl", "openssl", "slang2"}
    # Ubuntu's priority, not the CVSS base score: a 9.1 for curl in general is "low" for Ubuntu's package
    assert "CVE-2026-8926" in routine.cves and all(p["severity"] in ("medium", "low") for p in routine.raw["packages"])
    # what Ubuntu has not fixed yet is counted, not listed one by one
    [waiting] = by_rule["host-packages-no-fix"]
    assert waiting.severity == Severity.LOW and not waiting.fix_available and "no fix yet in Ubuntu:24.04:LTS" in waiting.title
    assert {p["name"] for p in waiting.raw["packages"]} <= {"openssl", "shadow", "slang2", "curl"}
    # only names, versions and the ecosystem left the machine
    assert all(set(q) == {"package", "version"} and set(q["package"]) == {"name", "ecosystem"} for q in session.queries)
    assert "web-1" not in json.dumps(session.queries)


def test_exploited_in_the_wild_gets_its_own_finding():
    found, _ = packages.host_findings(_host(UBUNTU, dpkg=DPKG), OsvClient(session=Recorded()), kev={"CVE-2026-8926"})
    curl = next(f for f in found if f.resource.startswith("host web-1 curl@"))
    assert curl.rule_id == "host-package-vulnerable" and curl.severity == Severity.CRITICAL and "kev" in curl.tags
    assert "exploited in the wild (CISA KEV)" in curl.title
    routine = next(f for f in found if f.rule_id == "host-packages-updates")
    assert "curl" not in {p["name"] for p in routine.raw["packages"]}


def test_alpine_host_and_distributions_not_covered():
    found, summary = packages.host_findings(_host(ALPINE, apk=APK), OsvClient(session=Recorded()))
    assert summary["ecosystem"] == "Alpine:v3.19" and summary["packages"] == 10 and summary["with_advisories"] == 3
    names = {f.raw.get("package") for f in found if f.rule_id == "host-package-vulnerable"} | \
        {p["name"] for f in found if f.rule_id == "host-packages-updates" for p in f.raw["packages"]}
    assert names == {"busybox", "musl", "openssl"} and summary["to_update"] == 3   # all three have a fixed -r release
    fixed = [f for f in found if f.rule_id in ("host-package-vulnerable", "host-packages-updates")]
    assert all("Alpine:v3.19" in f.tags for f in fixed)
    # a distribution OSV has no ecosystem for here: said, not guessed
    amazon = {"format": "aisec-host-inventory", "host": "db-1", "os": {"id": "amzn", "version": "2023"},
              "packages": {"manager": "rpm", "sources": [["openssl", "1:3.0.8-1.amzn2023.0.12"]]}}
    # (its own repository is read with aisec research versions: tests/test_research_updateinfo.py)
    found, summary = packages.host_findings(amazon, OsvClient(session=Recorded()))
    assert found == [] and summary["ecosystem"] is None and summary["packages"] == 1
    assert summary["reason"].startswith("OSV has no advisories for this distribution; the advisories of its own repository")
    assert packages.host_findings({"format": "aisec-host-inventory", "host": "x", "os": UBUNTU}, OsvClient(session=Recorded())) == ([], None)


def test_a_package_with_many_advisories_is_capped(monkeypatch):
    monkeypatch.setattr(packages, "MAX_DETAILS", 2)
    session = Recorded()
    found, summary = packages.host_findings(_host(UBUNTU, dpkg=DPKG), OsvClient(session=session), kev={"CVE-2026-84786"})
    assert summary["not_examined"] > 0
    assert len([i for i in session.fetched if "UBUNTU-CVE-2026-84786" in i]) == 1   # a KEV advisory is always read
    openssl = next(f for f in found if f.resource.startswith("host web-1 openssl@"))
    assert "kev" in openssl.tags and "most recent of" in openssl.description


def test_research_versions_includes_host_packages(tmp_path, capsys, monkeypatch):
    from aisec import ingest
    from aisec.cli import main

    inv = tmp_path / "host.json"
    inv.write_text(json.dumps(_host(UBUNTU, dpkg=DPKG)))
    monkeypatch.setattr(versions, "OsvClient", lambda cache_dir=None: OsvClient(session=Recorded()))
    out = tmp_path / "versions.json"
    assert main(["research", "versions", str(inv), "--intel", str(tmp_path / "none"), "--out", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "host web-1 (Ubuntu:24.04:LTS): 5 source packages, 4 with a fix to install or exploited in the wild, 3 with " \
           "vulnerabilities that have no fix yet" in printed
    assert "[HIGH] shadow 1:4.13+dfsg1-4ubuntu3.2" in printed
    doc = json.loads(out.read_text())
    assert doc["hosts"][0]["to_update"] == 4
    assert {f.rule_id for f in ingest.load_file(out)} == {"host-package-vulnerable", "host-packages-updates", "host-packages-no-fix"}
    assert main(["research", "versions", str(inv), "--intel", str(tmp_path / "none"), "--fail-on", "high"]) == 1


# ---------------------------------------------------------------- rpm: Rocky Linux and AlmaLinux
def test_rpm_packages_by_source_with_the_epoch_and_the_binaries_built_from_it():
    assert "rpm_packages" in linux.COMMANDS and "%{SOURCERPM}" in linux.COMMANDS["rpm_packages"]
    sources, binaries = linux.parse_rpm(RPM)
    assert sources == [["acl", "2.3.1-3.el9"], ["bash", "5.1.8-6.el9_1"],
                       ["ca-certificates", "2023.2.60_v7.0.306-90.1.el9_2"], ["chkconfig", "1.24-1.el9"],
                       ["curl", "7.76.1-26.el9_3.2.0.1"], ["gmp", "1:6.2.0-13.el9"], ["krb5", "1.21.1-1.el9"],
                       ["openssl", "1:3.0.7-24.el9"], ["shadow-utils", "2:4.9-8.el9"], ["sqlite", "3.34.1-6.el9_1"],
                       ["zlib", "1.2.11-40.el9"]]          # an epoch of 0 is not written; others are part of the version
    assert binaries["openssl"] == [["openssl", "1:3.0.7-24.el9"], ["openssl-libs", "1:3.0.7-24.el9"]]
    assert binaries["chkconfig"] == [["alternatives", "1.24-1.el9"]] and binaries["krb5"] == [["krb5-libs", "1.21.1-1.el9"]]
    # the signing keys rpm lists as packages are not packages; a subpackage with its own version keeps it
    keys = "gpg-pubkey\t0:350d275d-6279464b\t(none)\n"
    perl = ("perl-interpreter\t4:5.32.1-481.el9\tperl-5.32.1-481.el9.src.rpm\n"
            "perl-Errno\t0:1.30-481.el9\tperl-5.32.1-481.el9.src.rpm\n")
    sources, binaries = linux.parse_rpm(keys + perl + "not a package line\n")
    assert sources == [["perl", "4:5.32.1-481.el9"]]
    assert binaries == {"perl": [["perl-Errno", "1.30-481.el9"], ["perl-interpreter", "4:5.32.1-481.el9"]]}
    assert linux.parse_packages("", "", RPM)["manager"] == "rpm" and linux.parse_packages("", "", keys) is None
    assert linux.parse_packages(DPKG, "", RPM)["manager"] == "dpkg"   # a Debian host that also has rpm installed


def test_rpm_distributions_that_are_covered_and_those_that_are_not():
    assert packages.ecosystem(ROCKY) == "Rocky Linux:9" and packages.ecosystem(ALMA) == "AlmaLinux:9"
    assert packages.ecosystem({"id": "rocky", "version": "8.10"}) == "Rocky Linux:8"
    for other in ("centos", "fedora", "amzn", "ol", "sles", "opensuse-tumbleweed"):
        assert packages.ecosystem({"id": other, "version": "9.3"}) is None, other
    session = Recorded()
    findings, summary = packages.host_findings(_host({"id": "rhel", "version": "7.9"}, rpm=RPM), OsvClient(session=session))
    assert findings == [] and session.queries == []        # nothing is asked for a release that is not covered
    assert summary["ecosystem"] is None and summary["packages"] == 11
    assert summary["reason"].startswith("of Red Hat Enterprise Linux, releases 8, 9 and 10 are looked up")
    # each one says why: no advisories in OSV at all, or advisories split in a way the package list does not give
    reasons = {os_id: packages.host_findings(_host({"id": os_id, "version": "2023"}, rpm=RPM), OsvClient(session=Recorded()))[1]["reason"]
               for os_id in ("amzn", "ol", "centos", "fedora", "sles", "unknown-linux")}
    assert reasons["centos"].startswith("OSV has no advisories for this distribution, and the repositories of CentOS Stream")
    assert reasons["amzn"] == reasons["ol"] == reasons["fedora"]
    assert reasons["amzn"].startswith("OSV has no advisories for this distribution; the")
    assert reasons["sles"].startswith("of SUSE Linux Enterprise Server, 12 SP5, 15 with a service pack and 16 are looked up")
    assert reasons["unknown-linux"] == "distribution not covered"


def test_rocky_linux_packages_under_their_source_and_binary_names():
    session = Recorded()
    findings, summary = packages.host_findings(_host(ROCKY, rpm=RPM), OsvClient(session=session))
    assert summary == {"host": "web-1", "ecosystem": "Rocky Linux:9", "packages": 11, "with_advisories": 7,
                       "to_update": 7, "no_fix": 0, "not_examined": 0}
    asked = {(q["package"]["name"], q["version"]) for q in session.queries}
    assert {q["package"]["ecosystem"] for q in session.queries} == {"Rocky Linux:9"}
    # the source package and the binaries built from it, with the epoch: without it every older advisory matches
    assert {("openssl", "1:3.0.7-24.el9"), ("openssl-libs", "1:3.0.7-24.el9"), ("krb5", "1.21.1-1.el9"),
            ("krb5-libs", "1.21.1-1.el9"), ("chkconfig", "1.24-1.el9"), ("alternatives", "1.24-1.el9")} <= asked
    assert len(asked) == len(session.queries) == 17        # 11 sources and 6 binaries with another name, each once
    by_package = {f.raw.get("package"): f for f in findings if f.rule_id == packages.RULE}
    assert set(by_package) == {"acl", "ca-certificates", "curl", "krb5", "openssl", "sqlite"}
    openssl = by_package["openssl"]
    assert openssl.title == "openssl 1:3.0.7-24.el9: 12 known vulnerabilities (6 high, 5 medium, 1 low)"
    assert openssl.remediation.startswith("Update openssl to 1:3.5.10-1.el9_9 or later")   # the epoch is kept
    assert openssl.severity == Severity.HIGH and "CVE-2024-6119" in openssl.cves and openssl.fix_available
    # krb5: six advisories under the source name and one that Rocky Linux only files under the binary, krb5-libs
    assert by_package["krb5"].title.startswith("krb5 1.21.1-1.el9: 7 known vulnerabilities")
    assert by_package["curl"].remediation.startswith("Update curl to 7.76.1-44.el9_9.1 or later")   # no "0:"
    # the distribution's rating, the first word of its advisory ("Critical: ca-certificates security update")
    assert by_package["ca-certificates"].severity == Severity.CRITICAL
    rollup = next(f for f in findings if f.rule_id == packages.RULE_UPDATES)
    assert rollup.title == "Host web-1: 1 more package with a security fix to install (1 vulnerability, none above medium)"
    assert "shadow-utils 2:4.9-8.el9" in rollup.description and "dnf upgrade --security" in rollup.remediation
    sent = json.dumps(session.queries)
    assert "web-1" not in sent and "Blue Onyx" not in sent    # names and versions only


def test_almalinux_files_its_advisories_under_the_binary_packages():
    session = Recorded()
    findings, summary = packages.host_findings(_host(ALMA, rpm=RPM), OsvClient(session=session))
    assert summary["ecosystem"] == "AlmaLinux:9" and summary["with_advisories"] == 7
    by_package = {f.raw.get("package"): f for f in findings if f.rule_id == packages.RULE}
    # krb5 is a source package only: nothing answers under that name, everything under krb5-libs
    assert "krb5\t1.21.1-1.el9" not in RECORDED["ecosystems"]["AlmaLinux:9"]
    assert len(RECORDED["ecosystems"]["AlmaLinux:9"]["krb5-libs\t1.21.1-1.el9"]) == 7
    assert by_package["krb5"].title.startswith("krb5 1.21.1-1.el9: 7 known vulnerabilities")
    assert by_package["krb5"].remediation.startswith("Update krb5 to 1.21.1-")   # the fix, read from the binary's entry
    assert all(f.source == "osv" and "AlmaLinux:9" in f.tags for f in findings)


def test_a_rocky_host_in_research_versions(tmp_path, monkeypatch):
    monkeypatch.setattr(versions, "OsvClient", lambda cache_dir=None: OsvClient(session=Recorded()))
    inv = tmp_path / "host.json"
    inv.write_text(json.dumps(_host(ROCKY, rpm=RPM)))
    doc = versions.run([inv])
    assert doc["hosts"] == [{"host": "web-1", "ecosystem": "Rocky Linux:9", "packages": 11, "with_advisories": 7,
                             "to_update": 7, "no_fix": 0, "not_examined": 0}]
    assert sum(1 for f in doc["findings"] if f["rule_id"] == packages.RULE) == 6


def test_opensuse_leap_by_source_package_without_a_severity(tmp_path):
    assert packages.ecosystem(LEAP) == "openSUSE:Leap 15.6" and packages.ecosystem({"id": "opensuse-leap", "version": "15"}) is None
    sources, binaries = linux.parse_rpm(LEAP_RPM)
    assert ["openssl-3", "3.1.4-150600.3.6"] in sources and binaries["openssl-3"] == [
        ["libopenssl3", "3.1.4-150600.3.6"], ["openssl-3", "3.1.4-150600.3.6"]]
    assert binaries["zlib"] == [["libz1", "1.2.13-150500.4.3.1"]] and len(sources) == 7
    session = Recorded()
    findings, summary = packages.host_findings(_host(LEAP, rpm=LEAP_RPM), OsvClient(session=session))
    assert summary == {"host": "web-1", "ecosystem": "openSUSE:Leap 15.6", "packages": 7, "with_advisories": 6,
                       "to_update": 6, "no_fix": 0, "not_examined": 0}
    # openSUSE files its advisories under the source package: nothing answers for libcurl4 or libopenssl3
    recorded = RECORDED["ecosystems"]["openSUSE:Leap 15.6"]
    assert "curl\t8.6.0-150600.2.2" in recorded and not any(key.startswith(("libcurl4", "libopenssl3")) for key in recorded)
    # no rating and no score in OSV for this distribution: one finding, which says so instead of "none above medium"
    assert [f.rule_id for f in findings] == [packages.RULE_UPDATES]
    rollup = findings[0]
    assert rollup.title == ("Host web-1: 6 more packages with a security fix to install (37 vulnerabilities, not rated "
                            "by the distribution in OSV)")
    assert "curl 8.6.0-150600.2.2 -> 8.14.1-150600.4.40.1" in rollup.description     # the version an updated system has
    assert "CVE-2024-6197" in rollup.cves and "openSUSE:Leap 15.6" in rollup.tags
    # a vulnerability exploited in the wild still gets its own finding, whatever the rating
    exploited, _ = packages.host_findings(_host(LEAP, rpm=LEAP_RPM), OsvClient(session=Recorded()), kev={"CVE-2024-6197"})
    curl = next(f for f in exploited if f.rule_id == packages.RULE)
    assert curl.raw["package"] == "curl" and "kev" in curl.tags and curl.severity == Severity.CRITICAL


# ---------------------------------------------------------------- Red Hat Enterprise Linux and SLES (#243)
# a part of the packages of Red Hat's UBI 9.3 minimal image and of SUSE's SLE BCI 15 SP6 base image, as rpm lists them
RHEL_RPM = (FIX / "host" / "rhel-9.3-rpm_packages.txt").read_text()
SLES_RPM = (FIX / "host" / "sles-15.6-rpm_packages.txt").read_text()
RHEL, SLES = {"id": "rhel", "version": "9.3"}, {"id": "sles", "version": "15.6"}


def test_red_hat_is_asked_per_repository_by_binary_package():
    assert packages.ecosystem(RHEL) == "Red Hat:enterprise_linux:9" and packages.ecosystem({"id": "rhel", "version": "8.10"}) == \
        "Red Hat:enterprise_linux:8"
    asked = packages.repositories(RHEL)
    assert asked[:3] == ["Red Hat:enterprise_linux:9::baseos", "Red Hat:enterprise_linux:9::appstream",
                         "Red Hat:enterprise_linux:9::crb"] and len(asked) == len(packages.RHEL_REPOSITORIES) == 12
    assert packages.repositories(UBUNTU) == ["Ubuntu:24.04:LTS", "Ubuntu:Pro:24.04:LTS"]
    assert packages.repositories({"id": "rhel", "version": "7.9"}) == []
    session = Recorded()
    findings, summary = packages.host_findings(_host(RHEL, rpm=RHEL_RPM), OsvClient(session=session))
    assert summary == {"host": "web-1", "ecosystem": "Red Hat:enterprise_linux:9", "packages": 9, "with_advisories": 7,
                       "to_update": 7, "no_fix": 0, "not_examined": 0}
    assert {q["package"]["ecosystem"] for q in session.queries} == set(asked)             # every repository of the release
    # Red Hat files an advisory under the source package and under each binary package built from it
    recorded = RECORDED["ecosystems"]["Red Hat:enterprise_linux:9::baseos"]
    assert {"krb5\t1.21.1-1.el9", "krb5-libs\t1.21.1-1.el9", "libcurl-minimal\t7.76.1-26.el9_3.3"} <= set(recorded)
    assert recorded["krb5\t1.21.1-1.el9"] == recorded["krb5-libs\t1.21.1-1.el9"]
    by_name = {f.raw.get("package"): f for f in findings if f.rule_id == packages.RULE}
    assert set(by_name) == {"curl", "krb5", "libxml2", "openssl", "sqlite"}
    curl = by_name["curl"]
    assert curl.title == "curl 7.76.1-26.el9_3.3: 7 known vulnerabilities (5 high, 2 medium)"       # CVSS: Red Hat's own vector
    # the version to install is the one the current UBI 9 image ships
    assert curl.remediation.startswith("Update curl to 7.76.1-44.el9_9.1 or later")
    assert "CVE-2024-2398" in curl.cves and "Red Hat:enterprise_linux:9" in curl.tags
    # the stream that was assumed is said in every finding
    assert all("standard stream of the release" in f.description and "Extended Update Support" in f.description for f in findings)
    assert by_name["openssl"].title.startswith("openssl 1:3.0.7-25.el9_3: ")                       # the epoch is kept
    rollup = next(f for f in findings if f.rule_id == packages.RULE_UPDATES)
    assert rollup.title == "Host web-1: 2 more packages with a security fix to install (4 vulnerabilities, none above medium)"


def test_sles_is_asked_per_module_and_says_when_a_fix_needs_long_term_support():
    assert packages.ecosystem(SLES) == "SUSE:Linux Enterprise 15 SP6"
    assert packages.ecosystem({"id": "sles", "version": "15"}) is None and packages.ecosystem({"id": "sles", "version": "12.4"}) is None
    asked = packages.repositories(SLES)
    assert "SUSE:Linux Enterprise Module for Basesystem 15 SP6" in asked and "SUSE:Linux Enterprise Server 15 SP6-LTSS" in asked
    assert len(asked) == len(packages.SUSE_PRODUCTS) + len(packages.SUSE_EXTENDED) == 24
    session = Recorded()
    findings, summary = packages.host_findings(_host(SLES, rpm=SLES_RPM), OsvClient(session=session))
    assert summary == {"host": "web-1", "ecosystem": "SUSE:Linux Enterprise 15 SP6", "packages": 9, "with_advisories": 6,
                       "to_update": 6, "no_fix": 0, "not_examined": 0, "extended_support_only": 30}
    # on this image (frozen when the general support of SP6 ended) every pending fix is in the long-term support
    answered = {eco for eco, table in RECORDED["ecosystems"].items() if eco.startswith("SUSE:") and "15 SP6" in eco and table}
    assert answered == {"SUSE:Linux Enterprise Server 15 SP6-LTSS", "SUSE:Linux Enterprise Server for SAP Applications 15 SP6"}
    assert [f.rule_id for f in findings] == [packages.RULE_UPDATES]         # no severity from SUSE in OSV: one finding
    rollup = findings[0]
    assert rollup.title == ("Host web-1: 6 more packages with a security fix to install (30 vulnerabilities, not rated "
                            "by the distribution in OSV)")
    assert "curl 8.14.1-150600.4.31.1 -> " in rollup.description
    assert "30 of the fixes are published for the long-term support of this service pack only (LTSS, or SLES for SAP)" in rollup.description
    assert "a release that is still in general support" in rollup.description and "zypper patch" in rollup.remediation
    # an advisory filed under a module of the service pack is in its general support: not counted as long-term
    detail = {"id": "SUSE-SU-0000:1-1", "affected": [
        {"package": {"ecosystem": "SUSE:Linux Enterprise Server 15 SP6-LTSS", "name": "curl"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.14.1-150600.4.40.1"}]}]},
        {"package": {"ecosystem": "SUSE:Linux Enterprise Module for Basesystem 15 SP6", "name": "curl"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.14.1-150600.4.40.1"}]}]}]}
    assert packages._fixed(detail, tuple(asked), "curl") == ("8.14.1-150600.4.40.1", False)
    del detail["affected"][1]
    assert packages._fixed(detail, tuple(asked), "curl") == ("8.14.1-150600.4.40.1", True)
    assert packages._fixed(detail, ("SUSE:Linux Enterprise Module for Basesystem 15 SP7",), "curl") == ("", False)


# ---------------------------------------------------------------- Red Hat Enterprise Linux 10 (#262)
# a part of the packages of two of Red Hat's UBI 10 images, as rpm lists them: the 10.0 one, and the current one
# (10.3), built a few months later
RHEL10_RPM = (FIX / "host" / "rhel-10.0-rpm_packages.txt").read_text()
RHEL103_RPM = (FIX / "host" / "rhel-10.3-rpm_packages.txt").read_text()
RHEL10, RHEL103 = {"id": "rhel", "version": "10.0"}, {"id": "rhel", "version": "10.3"}


def test_red_hat_10_is_asked_per_minor_release():
    assert packages.ecosystem(RHEL10) == packages.ecosystem(RHEL103) == "Red Hat:enterprise_linux:10"
    asked = packages.repositories(RHEL10)
    # no repository in the name, and every minor release whatever the host's own: it moves forward to get their fixes
    assert asked == [f"Red Hat:enterprise_linux:10.{minor}" for minor in range(11)] == packages.repositories(RHEL103)
    assert packages.ecosystem({"id": "rhel", "version": "7.9"}) is None and "releases 8, 9 and 10" in packages.NOT_COVERED["rhel"]
    session = Recorded()
    findings, summary = packages.host_findings(_host(RHEL10, rpm=RHEL10_RPM), OsvClient(session=session))
    assert summary == {"host": "web-1", "ecosystem": "Red Hat:enterprise_linux:10", "packages": 9, "with_advisories": 7,
                       "to_update": 7, "no_fix": 0, "not_examined": 0}
    assert {q["package"]["ecosystem"] for q in session.queries} == set(asked)
    # each fix is filed under the minor release it came out in: none is left in 10.0 for the last 10.0 image
    answered = {eco for eco in asked if RECORDED["ecosystems"].get(eco)}
    assert answered == {"Red Hat:enterprise_linux:10.1", "Red Hat:enterprise_linux:10.2", "Red Hat:enterprise_linux:10.3"}
    by_name = {f.raw.get("package"): f for f in findings if f.rule_id == packages.RULE}
    assert set(by_name) == {"curl", "expat", "gnutls", "krb5", "ncurses", "openssl", "sqlite"}
    assert by_name["openssl"].severity == Severity.CRITICAL
    assert by_name["openssl"].title == "openssl 1:3.2.2-16.el10_0.4: 10 known vulnerabilities (2 critical, 4 high, 4 medium)"
    # the version to install is the one the current image ships, where it has the fix
    current = {line.split("\t")[2].rsplit("-", 2)[0]: line.split("\t")[1].removeprefix("0:") for line in RHEL103_RPM.splitlines()}
    for name in ("curl", "expat", "krb5", "openssl"):
        assert by_name[name].remediation.startswith(f"Update {name} to {current[name]} or later"), name
    assert by_name["ncurses"].remediation.startswith("Update ncurses to 6.4-15.20240127.el10_1 or later")   # a fix of 10.1
    assert all("every minor release together" in f.description and "Extended Update Support" in f.description for f in findings)
    # the current image: one fix came out since it was built, and nothing else is reported
    findings, summary = packages.host_findings(_host(RHEL103, rpm=RHEL103_RPM), OsvClient(session=Recorded()))
    assert summary["with_advisories"] == summary["to_update"] == 1
    assert [f.title for f in findings] == ["sqlite 3.46.1-7.el10_3: 1 known vulnerability (1 high)"]
    assert findings[0].remediation.startswith("Update sqlite to 3.46.1-8.el10_3 or later")
    # releases 8 and 9 are still told that their repositories were read together
    nine, _ = packages.host_findings(_host(RHEL, rpm=RHEL_RPM), OsvClient(session=Recorded()))
    assert all("every repository together" in f.description for f in nine)


# ---------------------------------------------------------------- SLES 16 and SLES 12 SP5 (#265)
# a part of the packages of SUSE's public images, as rpm lists them: the first SLE 16.0 base image and the current
# one, an early SLES 12 SP5 image and the current one
SLES16_RPM = (FIX / "host" / "sles-16.0-rpm_packages.txt").read_text()
SLES16_NOW_RPM = (FIX / "host" / "sles-16.0-current-rpm_packages.txt").read_text()
SLES12_RPM = (FIX / "host" / "sles-12.5-rpm_packages.txt").read_text()
SLES12_NOW_RPM = (FIX / "host" / "sles-12.5-current-rpm_packages.txt").read_text()
SLES16, SLES12 = {"id": "sles", "version": "16.0"}, {"id": "sles", "version": "12.5"}


def _versions(rpm):
    """source package -> version, of an rpm fixture."""
    return {line.split("\t")[2].rsplit("-", 2)[0]: line.split("\t")[1].removeprefix("0:") for line in rpm.splitlines()}


def test_sles_16_is_one_ecosystem_at_the_hosts_own_minor_release():
    assert packages.ecosystem(SLES16) == "SUSE:Linux Enterprise Server 16.0"
    assert packages.repositories(SLES16) == ["SUSE:Linux Enterprise Server 16.0"]            # no modules in release 16
    # a fix of 16.1 has a release number of its own: a 16.0 host is not asked 16.1, nor the other way round
    assert packages.repositories({"id": "sles", "version": "16.1"}) == ["SUSE:Linux Enterprise Server 16.1"]
    session = Recorded()
    findings, summary = packages.host_findings(_host(SLES16, rpm=SLES16_RPM), OsvClient(session=session))
    assert summary == {"host": "web-1", "ecosystem": "SUSE:Linux Enterprise Server 16.0", "packages": 9, "with_advisories": 8,
                       "to_update": 8, "no_fix": 0, "not_examined": 0}                       # no long-term support here
    assert {q["package"]["ecosystem"] for q in session.queries} == {"SUSE:Linux Enterprise Server 16.0"}
    assert [f.rule_id for f in findings] == [packages.RULE_UPDATES]         # no severity from SUSE in OSV: one finding
    assert findings[0].title == ("Host web-1: 8 more packages with a security fix to install (29 vulnerabilities, not "
                                 "rated by the distribution in OSV)")
    # for six of the eight, the version proposed is the one the current image has; for curl and libxml2 the image
    # has a later build than the last security advisory, and the older one is what is proposed ("or later")
    old, now = _versions(SLES16_RPM), _versions(SLES16_NOW_RPM)
    for name in ("acl", "ca-certificates-mozilla", "glibc", "openssl-3", "sqlite3", "zstd"):
        assert f"{name} {old[name]} -> {now[name]}" in findings[0].description, name
    assert "libxml2 2.13.8-160000.2.2 -> 2.13.8-160000.5.1" in findings[0].description and now["libxml2"] == "2.13.8-160000.6.1"
    assert "long-term support" not in findings[0].description
    # the current image: nothing pending, nothing reported
    findings, summary = packages.host_findings(_host(SLES16, rpm=SLES16_NOW_RPM), OsvClient(session=Recorded()))
    assert findings == [] and summary["with_advisories"] == summary["to_update"] == 0 and summary["packages"] == 9


def test_sles_12_sp5_is_asked_per_product_and_says_what_needs_long_term_support():
    assert packages.ecosystem(SLES12) == "SUSE:Linux Enterprise 12 SP5"
    asked = packages.repositories(SLES12)
    assert len(asked) == len(packages.SLES12_PRODUCTS) + len(packages.SLES12_EXTENDED) == 9
    assert {"SUSE:Linux Enterprise Server 12 SP5", "SUSE:Linux Enterprise Software Development Kit 12 SP5",
            "SUSE:Linux Enterprise Server 12 SP5-LTSS", "SUSE:Linux Enterprise Server LTSS Extended Security 12 SP5",
            "SUSE:Linux Enterprise Server for SAP Applications 12 SP5"} <= set(asked)
    assert packages.repositories({"id": "sles", "version": "12.4"}) == []                     # only SP5 was read
    session = Recorded()
    findings, summary = packages.host_findings(_host(SLES12, rpm=SLES12_RPM), OsvClient(session=session))
    assert summary == {"host": "web-1", "ecosystem": "SUSE:Linux Enterprise 12 SP5", "packages": 5, "with_advisories": 3,
                       "to_update": 3, "no_fix": 0, "not_examined": 0, "extended_support_only": 29}
    assert {q["package"]["ecosystem"] for q in session.queries} == set(asked)
    rollup = findings[0]
    assert [f.rule_id for f in findings] == [packages.RULE_UPDATES] and rollup.title == (
        "Host web-1: 3 more packages with a security fix to install (70 vulnerabilities, not rated by the distribution in OSV)")
    assert "29 of the fixes are published for the long-term support of this service pack only (LTSS, or SLES for SAP)" in rollup.description
    assert "a release that is still in general support" in rollup.description
    # the current image is where the general support of SP5 stopped: every fix since then needs the long-term support
    findings, summary = packages.host_findings(_host(SLES12, rpm=SLES12_NOW_RPM), OsvClient(session=Recorded()))
    assert summary["with_advisories"] == 3 and summary["extended_support_only"] == 27
    assert findings[0].title.startswith("Host web-1: 3 more packages with a security fix to install (27 vulnerabilities")
    # the three names of the long-term support count as such
    assert all(packages._extended(f"SUSE:{name.format(sp='12 SP5')}") for name in packages.SLES12_EXTENDED)
    assert not any(packages._extended(f"SUSE:{name.format(sp='12 SP5')}") for name in packages.SLES12_PRODUCTS)


# ---------------------------------------------------------------- a host held on an extended support stream (#266)
# a part of the packages of Red Hat's UBI 9.4 image, as rpm lists them: what a host held on 9.4 has
RHEL94_RPM = (FIX / "host" / "rhel-9.4-rpm_packages.txt").read_text()
HELD, NOT_HELD = {"id": "rhel", "version": "9.4", "stream": "eus"}, {"id": "rhel", "version": "9.4"}


def test_a_red_hat_host_declared_on_an_extended_stream_is_asked_that_stream():
    assert packages.ecosystem(HELD) == "Red Hat:rhel_eus:9.4"
    asked = packages.repositories(HELD)
    assert asked[:2] == ["Red Hat:rhel_eus:9.4::baseos", "Red Hat:rhel_eus:9.4::appstream"] and len(asked) == 12
    assert packages.repositories({**HELD, "stream": "E4S"})[0] == "Red Hat:rhel_e4s:9.4::baseos"       # case does not matter
    # release 10 files its extended stream as one name, and has no other
    assert packages.repositories({"id": "rhel", "version": "10.0", "stream": "eus"}) == ["Red Hat:enterprise_linux_eus:10.0"]
    session = Recorded()
    findings, summary = packages.host_findings(_host(HELD, rpm=RHEL94_RPM), OsvClient(session=session))
    assert summary == {"host": "web-1", "ecosystem": "Red Hat:rhel_eus:9.4", "packages": 8, "with_advisories": 6,
                       "to_update": 6, "no_fix": 0, "not_examined": 0}
    assert {q["package"]["ecosystem"] for q in session.queries} == set(asked)          # the standard stream is not asked
    held = {f.raw["package"]: f for f in findings if f.rule_id == packages.RULE}
    assert held["openssl"].title == "openssl 1:3.0.7-28.el9_4: 3 known vulnerabilities (1 critical, 2 medium)"
    # the versions proposed are builds of the host's own minor release
    assert held["openssl"].remediation.startswith("Update openssl to 1:3.0.7-29.el9_4.2 or later")
    assert all(".el9_4" in f.remediation.split(" or later")[0] for f in held.values())
    assert all("extended support stream declared for this host (eus, release 9.4)" in f.description
               and "standard stream are not proposed" in f.description for f in findings)
    # the same packages on the standard stream: more advisories, and versions of later minor releases
    findings, summary = packages.host_findings(_host(NOT_HELD, rpm=RHEL94_RPM), OsvClient(session=Recorded()))
    standard = {f.raw["package"]: f for f in findings if f.rule_id == packages.RULE}
    assert summary["ecosystem"] == "Red Hat:enterprise_linux:9" and set(standard) == set(held)
    assert standard["openssl"].title == "openssl 1:3.0.7-28.el9_4: 12 known vulnerabilities (2 critical, 5 high, 5 medium)"
    assert not any(".el9_4" in f.remediation.split(" or later")[0] for f in standard.values())


def test_a_stream_that_the_release_does_not_have_is_said_not_guessed():
    for os_ in ({"id": "rhel", "version": "10.0", "stream": "e4s"},       # release 10 has one extended stream
                {"id": "rhel", "version": "9", "stream": "eus"},          # no minor release to hold on
                {"id": "rhel", "version": "9.4", "stream": "lts"}):       # not a stream of Red Hat's
        assert packages.ecosystem(os_) is None and packages.repositories(os_) == []
        session = Recorded()
        findings, summary = packages.host_findings(_host(os_, rpm=RHEL94_RPM), OsvClient(session=session))
        assert findings == [] and session.queries == [] and summary["ecosystem"] is None      # the standard stream is not asked instead
        assert summary["reason"].startswith(f"the stream declared for this host ({os_['stream']}) is not one")
    # a stream on a distribution that has none is ignored: the declaration is about Red Hat hosts
    assert packages.ecosystem({**ROCKY, "stream": "eus"}) == "Rocky Linux:9"


def test_the_stream_option_applies_to_red_hat_hosts_that_do_not_say_theirs(tmp_path):
    held = _host({"id": "rhel", "version": "9.4"}, rpm=RHEL94_RPM)
    said = _host({"id": "rhel", "version": "9.4", "stream": "e4s"}, rpm=RHEL94_RPM)
    other = _host(UBUNTU, dpkg=DPKG)
    doc = versions.correlate([held, said, other], OsvClient(session=Recorded()), stream="eus")
    assert [h["ecosystem"] for h in doc["hosts"]] == ["Red Hat:rhel_eus:9.4", "Red Hat:rhel_e4s:9.4", "Ubuntu:24.04:LTS"]
    # without the option nothing changes
    doc = versions.correlate([held], OsvClient(session=Recorded()))
    assert [h["ecosystem"] for h in doc["hosts"]] == ["Red Hat:enterprise_linux:9"]
    from aisec.cli import build_parser
    args = build_parser().parse_args(["research", "versions", "inv.json", "--stream", "eus"])
    assert args.stream == "eus"


# ---------------------------------------------------------------- the version proposed is the highest fix (#283)
def _proposals(monkeypatch, os_, **lists):
    """(package, the fixes it had to choose from, the version the finding proposes) for a host."""
    seen = []
    build = advisories.component_finding

    def spy(what, version, where, found, *args, **kwargs):
        finding = build(what, version, where, found, *args, **kwargs)
        seen.append((what, [a["fixed"] for a in found if a["fixed"]], finding.remediation))
        return finding
    monkeypatch.setattr(packages, "component_finding", spy)
    inv = _host(os_, **lists)
    packages.host_findings(inv, OsvClient(session=Recorded()))
    return inv["packages"]["manager"], seen


def test_the_version_proposed_for_a_package_is_its_highest_fix(monkeypatch):
    hosts = [(RHEL, {"rpm": RHEL_RPM}), (RHEL10, {"rpm": RHEL10_RPM}), (HELD, {"rpm": RHEL94_RPM}), (ROCKY, {"rpm": RPM}),
             (ALMA, {"rpm": RPM}), (SLES, {"rpm": SLES_RPM}), (SLES16, {"rpm": SLES16_RPM}), (SLES12, {"rpm": SLES12_RPM}),
             (LEAP, {"rpm": LEAP_RPM}), (UBUNTU, {"dpkg": DPKG}), (ALPINE, {"apk": APK})]
    chosen_among_several = {}
    for os_, lists in hosts:
        manager, seen = _proposals(monkeypatch, os_, **lists)
        assert seen, os_
        for what, fixes, remediation in seen:
            highest = package_versions.highest(fixes, manager)
            assert f"Update {what} to {highest} or later" in remediation, (os_, what, fixes)
            # no other fix of the package is above the one proposed
            assert all(package_versions.COMPARE[manager](highest, other) >= 0 for other in fixes), (os_, what)
            if len(set(fixes)) > 1:
                chosen_among_several[(os_["id"], os_["version"], what)] = highest
    assert len(chosen_among_several) >= 40
    # the three where a key on the first four numbers kept the first fix it met
    assert chosen_among_several[("rhel", "9.3", "libxml2")] == "2.9.13-18.el9_9.2"
    assert chosen_among_several[("rhel", "9.4", "krb5")] == "1.21.1-2.el9_4.2"
    assert chosen_among_several[("alpine", "3.19.1", "busybox")] == "1.36.1-r21"
    assert chosen_among_several[("alpine", "3.19.1", "openssl")] == "3.1.8-r1"
    # the summary of routine updates names the same version
    found, _ = packages.host_findings(_host(ALPINE, apk=APK), OsvClient(session=Recorded()))
    named = {p["name"]: p["fixed"] for f in found if f.rule_id == "host-packages-updates" for p in f.raw["packages"]}
    named |= {f.raw["package"]: f.remediation.split(" to ")[1].split(" or later")[0] for f in found if f.rule_id == "host-package-vulnerable"}
    assert named["busybox"] == "1.36.1-r21" and named["musl"] == "1.2.4_git20230717-r6"


# ---------------------------------------------------------------- SUSE Linux Micro 6 and SLE Micro 5.5 (#279)
# five source packages of SUSE's public images, the oldest and the latest of each, as rpm describes them
MICRO = [("sl-micro-6.0", {"id": "sl-micro", "version": "6.0"}, "SUSE:Linux Micro 6.0", {"curl", "expat", "glibc", "krb5", "zlib"}),
         ("sl-micro-6.1", {"id": "sl-micro", "version": "6.1"}, "SUSE:Linux Micro 6.1", {"curl", "expat", "krb5"}),
         ("sle-micro-5.5", {"id": "sle-micro-rancher", "version": "5.5"}, "SUSE:Linux Enterprise Micro 5.5",
          {"curl", "expat", "glibc", "krb5", "zlib"})]


def test_suse_micro_hosts_are_looked_up_under_their_own_product():
    for name, os_, eco, with_a_fix in MICRO:
        session = Recorded()
        old = _host(os_, rpm=(FIX / "host" / f"{name}-rpm_packages.txt").read_text())
        found, summary = packages.host_findings(old, OsvClient(session=session))
        assert packages.ecosystem(os_) == eco and packages.repositories(os_) == [eco]
        assert {q["package"]["ecosystem"] for q in session.queries} == {eco}          # one name, the product's own
        assert summary["ecosystem"] == eco and summary["packages"] == 5 and summary["no_fix"] == 0
        proposed = {p["name"]: p["fixed"] for f in found if f.rule_id == "host-packages-updates" for p in f.raw["packages"]}
        assert set(proposed) == with_a_fix and summary["to_update"] == len(with_a_fix), name
        assert all(eco in f.tags for f in found) and "extended_support_only" not in summary
        # the latest image of the same product: nothing pending, and at or above every version proposed
        current = _host(os_, rpm=(FIX / "host" / f"{name}-current-rpm_packages.txt").read_text())
        now, summary = packages.host_findings(current, OsvClient(session=Recorded()))
        assert now == [] and summary["to_update"] == 0, name
        installed = dict(map(tuple, current["packages"]["sources"]))
        for package, fix in proposed.items():
            if package in installed:        # krb5 is not in the latest 6.0 image any more
                assert package_versions.rpm_compare(installed[package], fix) >= 0, (name, package, installed[package], fix)
    # SLE Micro 5.5: every version proposed to the oldest image is exactly what the latest one has
    assert proposed == installed == {"curl": "8.14.1-150400.5.98.1", "expat": "2.10.0-150400.3.48.1", "glibc": "2.31-150300.112.1",
                                     "krb5": "1.20.1-150500.3.31.1", "zlib": "1.2.13-150500.4.6.1"}


def test_suse_micro_releases_whose_identity_was_not_seen_say_so():
    # the public image of SL Micro 6.2 says it is SLES 16.0, and is looked up as that; "sl-micro 6.2" was never seen
    session = Recorded()
    for os_, why in (({"id": "sl-micro", "version": "6.2"}, "of SUSE Linux Micro, 6.0 and 6.1 are looked up"),
                     ({"id": "sl-micro", "version": "7.0"}, "of SUSE Linux Micro, 6.0 and 6.1 are looked up"),
                     ({"id": "sle-micro", "version": "5.5"}, "of SUSE Linux Enterprise Micro, 5.x images that say they are sle-micro-rancher"),
                     ({"id": "sle-micro-rancher", "version": "6.0"}, "of SUSE Linux Enterprise Micro, 5.x images"),
                     ({"id": "sles_sap", "version": "15.6"}, "distribution not covered")):
        assert packages.ecosystem(os_) is None, os_
        found, summary = packages.host_findings(_host(os_, rpm=SLES_RPM), OsvClient(session=session))
        assert found == [] and summary["ecosystem"] is None and summary["reason"].startswith(why), os_
    assert session.queries == []             # nothing is asked under a name that was not checked
    assert packages.ecosystem({"id": "sles", "version": "16.0"}) == "SUSE:Linux Enterprise Server 16.0"


# ---------------------------------------------------------------- a source whose epoch is not known (#289)
# four lines of the AlmaLinux 8 image: device-mapper and device-mapper-libs are built from lvm2, which is not installed
ALMA8_RPM = (FIX / "host" / "almalinux-8.10-rpm_packages.txt").read_text()
ALMA8 = {"id": "almalinux", "version": "8.10"}


def test_a_source_package_whose_epoch_is_not_known_is_not_compared_as_epoch_0(monkeypatch):
    inv = _host(ALMA8, rpm=ALMA8_RPM)
    # rpm gives the source rpm of a binary, lvm2-2.03.14-15.el8_10.3.src.rpm: no epoch. The installed binaries have
    # another version (1.02.181) and epoch 8, so the source is written without one
    assert ["lvm2", "2.03.14-15.el8_10.3"] in inv["packages"]["sources"]
    assert inv["packages"]["binaries"]["lvm2"] == [["device-mapper", "8:1.02.181-15.el8_10.3"],
                                                   ["device-mapper-libs", "8:1.02.181-15.el8_10.3"]]
    built = {src: [tuple(b) for b in made] for src, made in inv["packages"]["binaries"].items()}
    sources = [tuple(p) for p in inv["packages"]["sources"]]
    assert packages._epoch_unknown(sources, built) == {"lvm2"}

    session = Recorded()
    found, summary = packages.host_findings(inv, OsvClient(session=session))
    asked = {(q["package"]["name"], q["version"]) for q in session.queries}
    # lvm2 is not asked by its own name; its installed binaries are, with their exact version
    assert ("lvm2", "2.03.14-15.el8_10.3") not in asked
    assert {("device-mapper", "8:1.02.181-15.el8_10.3"), ("device-mapper-libs", "8:1.02.181-15.el8_10.3")} <= asked
    proposed = {p["name"]: p["fixed"] for f in found if f.rule_id == "host-packages-updates" for p in f.raw["packages"]}
    proposed |= {f.raw["package"]: f.remediation for f in found if f.rule_id == "host-package-vulnerable"}
    assert "lvm2" not in proposed and summary["sources_epoch_unknown"] == 1 and summary["packages"] == 3
    # the packages whose epoch is known are looked up as before
    assert {"expat", "sqlite"} <= set(proposed) and {("expat", "2.5.0-6.el8_10"), ("sqlite", "3.26.0-21.el8_10")} <= asked

    # what was reported before: the source asked as 0:2.03.14-15, and a fix of epoch 8 that is older than what the host
    # has (8:2.03.14-3 is below 8:2.03.14-15) put above it
    monkeypatch.setattr(packages, "_epoch_unknown", lambda sources, built: set())
    before, _ = packages.host_findings(inv, OsvClient(session=Recorded()))
    wrong = {p["name"]: p["fixed"] for f in before if f.rule_id == "host-packages-updates" for p in f.raw["packages"]}
    wrong |= {f.raw["package"]: f.remediation.split(" to ")[1].split(" or later")[0] for f in before if f.rule_id == "host-package-vulnerable"}
    assert wrong["lvm2"] == "8:2.03.14-3.el8"
    assert package_versions.rpm_compare("8:2.03.14-15.el8_10.3", wrong["lvm2"]) == 1     # the host is already above it
    monkeypatch.undo()

    # a source that has a binary at its own version keeps the epoch of that binary, and is asked by name
    known = _host(ROCKY, rpm=RPM)
    built = {src: [tuple(b) for b in made] for src, made in known["packages"]["binaries"].items()}
    assert packages._epoch_unknown([tuple(p) for p in known["packages"]["sources"]], built) == set()
    assert "sources_epoch_unknown" not in packages.host_findings(known, OsvClient(session=Recorded()))[1]
    # a package list without binaries (dpkg, apk): nothing to say
    assert packages._epoch_unknown([("glibc", "2.39-0ubuntu8")], {}) == set()


# ---------------------------------------------------------------- Ubuntu fixes published for Ubuntu Pro only (#296)
# six source packages of the current Ubuntu 18.04 image, as dpkg describes them: a release past its standard support
U1804_DPKG = (FIX / "host" / "ubuntu-18.04-dpkg_packages.txt").read_text()
U1804 = {"id": "ubuntu", "version": "18.04"}


def test_ubuntu_fixes_published_for_ubuntu_pro_are_asked_and_counted_apart(monkeypatch):
    # OSV: "Ubuntu:Pro:18.04:LTS" refers to fixes that landed in Ubuntu 18.04 LTS (bionic) under Ubuntu Pro/ESM
    assert packages.repositories(U1804) == ["Ubuntu:18.04:LTS", "Ubuntu:Pro:18.04:LTS"]
    assert packages.repositories({"id": "ubuntu", "version": "23.10"}) == ["Ubuntu:23.10"]       # not an LTS: one name
    session = Recorded()
    found, summary = packages.host_findings(_host(U1804, dpkg=U1804_DPKG), OsvClient(session=session))
    assert {q["package"]["ecosystem"] for q in session.queries} == {"Ubuntu:18.04:LTS", "Ubuntu:Pro:18.04:LTS"}
    assert summary == {"host": "web-1", "ecosystem": "Ubuntu:18.04:LTS", "packages": 6, "with_advisories": 5, "to_update": 5,
                       "no_fix": 1, "not_examined": 0, "extended_support_only": 6}
    apt = next(f for f in found if f.rule_id == "host-package-vulnerable")
    assert apt.title == "apt 1.6.17: 1 known vulnerability (1 high)" and apt.severity == Severity.HIGH
    assert apt.remediation.startswith("Update apt to 1.6.19+esm1 or later")
    # the finding says what such a fix takes, and what is not known of the host
    assert "of the fixes are published for Ubuntu Pro only (Expanded Security Maintenance)" in apt.description
    assert apt.description.endswith("Whether this host has Ubuntu Pro is not read.")
    assert "Ubuntu:18.04:LTS" in apt.tags
    routine = next(f for f in found if f.rule_id == "host-packages-updates")
    fixes = {p["name"]: (p["fixed"], p.get("extended", 0)) for p in routine.raw["packages"]}
    assert set(fixes) == {"bzip2", "dpkg", "gzip", "sed"}
    assert all("esm" in fixed and late >= 1 for fixed, late in fixes.values()), fixes
    assert "published for Ubuntu Pro only" in routine.description
    assert next(f for f in found if f.rule_id == "host-packages-no-fix").raw["packages"] == [
        {"name": "dpkg", "version": "1.19.0.5ubuntu2.4", "advisories": 1}]

    # under the name of the release alone, which is all that was asked before: nothing to install on this host
    monkeypatch.setattr(packages, "repositories", lambda os_: ["Ubuntu:18.04:LTS"])
    before, summary = packages.host_findings(_host(U1804, dpkg=U1804_DPKG), OsvClient(session=Recorded()))
    assert summary["to_update"] == 0 and "extended_support_only" not in summary
    assert not [f for f in before if f.rule_id in ("host-package-vulnerable", "host-packages-updates")]
    monkeypatch.undo()

    # a release in its standard support: asked under both names, reported as before
    session = Recorded()
    found, summary = packages.host_findings(_host(UBUNTU, dpkg=DPKG), OsvClient(session=session))
    assert {q["package"]["ecosystem"] for q in session.queries} == {"Ubuntu:24.04:LTS", "Ubuntu:Pro:24.04:LTS"}
    assert summary["ecosystem"] == "Ubuntu:24.04:LTS" and "extended_support_only" not in summary
    assert not any("Ubuntu Pro" in f.description for f in found)



def test_ubuntu_pro_fixes_follow_what_the_host_says_of_ubuntu_pro():
    """#297: the same six packages, on hosts that say different things of Ubuntu Pro (os.ubuntu_pro, read by
    aisec recon host from Canonical's client)."""
    def run(pro):
        return packages.host_findings(_host({**U1804, **({"ubuntu_pro": pro} if pro is not None else {})}, dpkg=U1804_DPKG),
                                      OsvClient(session=Recorded()))

    def said(found) -> str:
        return next(f for f in found if f.rule_id == "host-package-vulnerable").description

    not_read, base = run(None)
    assert "ubuntu_pro" not in base and said(not_read).endswith("Whether this host has Ubuntu Pro is not read.")
    # no subscription: the same counts, and what it takes
    found, summary = run({"attached": False, "contract_valid": False, "services": []})
    assert summary == {**base, "ubuntu_pro": "not attached"} and summary["extended_support_only"] == 6
    assert "this host has no Ubuntu Pro subscription attached. It gets them by attaching one (pro attach)" in said(found)
    assert "is not read" not in said(found)
    # attached, valid, both services: the fixes are ordinary fixes to install, and nothing is counted apart
    found, summary = run({"attached": True, "contract_valid": True, "services": ["esm-infra", "esm-apps"]})
    assert summary == {**{k: v for k, v in base.items() if k != "extended_support_only"}, "ubuntu_pro": "delivered"}
    assert summary["to_update"] == base["to_update"]
    assert not any("Ubuntu Pro" in f.description for f in found)
    assert next(f for f in found if f.rule_id == "host-package-vulnerable").remediation.startswith("Update apt to 1.6.19+esm1 or later")
    routine = next(f for f in found if f.rule_id == "host-packages-updates")
    assert all("extended" not in p for p in routine.raw["packages"])
    # attached with one of the two services: said, with the one to enable
    found, summary = run({"attached": True, "contract_valid": True, "services": ["esm-infra"]})
    assert summary["ubuntu_pro"] == "without esm-apps" and summary["extended_support_only"] == 6
    assert "this host has Ubuntu Pro attached, without esm-apps enabled." in said(found) and "(pro enable esm-apps)" in said(found)
    assert run({"attached": True, "contract_valid": True, "services": []})[1]["ubuntu_pro"] == "without esm-infra and esm-apps"
    # a contract that is no longer valid delivers nothing; services that were not read decide nothing
    found, summary = run({"attached": True, "contract_valid": False, "services": ["esm-infra", "esm-apps"]})
    assert summary["ubuntu_pro"] == "contract not valid" and "its contract is no longer valid, so they are not delivered" in said(found)
    found, summary = run({"attached": True, "contract_valid": True, "services": None})
    assert summary["ubuntu_pro"] == "services not read" and "whether it gets them is not known" in said(found)
    # another distribution is not concerned
    assert packages.pro_state(None) == "" and packages._late("SUSE:Linux Enterprise Server 15 SP5-LTSS", {"attached": False}) == packages._LATE
    # the line of the command, for every state the report can give
    from aisec.commands.scan import ubuntu_pro_line

    assert ubuntu_pro_line("") == "" and ubuntu_pro_line("something newer") == ""
    assert ubuntu_pro_line("not attached") == "; no Ubuntu Pro subscription is attached on this host"
    assert ubuntu_pro_line("without esm-apps") == "; Ubuntu Pro is attached without esm-apps enabled"
    assert "counted as fixes to install" in ubuntu_pro_line("delivered")
    for pro in ({"attached": False}, {"attached": True, "contract_valid": False}, {"attached": True, "contract_valid": True, "services": None},
                {"attached": True, "contract_valid": True, "services": []}, {"attached": True, "contract_valid": True, "services": ["esm-infra", "esm-apps"]}):
        assert ubuntu_pro_line(packages.pro_state(pro)).startswith("; "), pro


# ---------------------------------------------------------------- packages of a module stream, asked to OSV (#284)
# the nodejs:20 module build AlmaLinux 8.9 shipped, from its own repository metadata (modules.yaml of the 8.9 vault:
# module nodejs:20:8090020240409064740:9edba152 and the packages it lists), written in the shape rpm gives them
NODE20_RPM = (FIX / "host" / "almalinux-8.9-nodejs20-rpm_packages.txt").read_text()
NODE20_MODULES = (FIX / "host" / "almalinux-8.9-nodejs20-rpm_modules.txt").read_text()
NODE20 = "1:20.11.1-1.module_el8.9.0+3775+d8460d35"
STREAM_20 = ["ALSA-2024:2778", "ALSA-2024:5814", "ALSA-2025:1351", "ALSA-2025:4461", "ALSA-2025:8514", "ALSA-2026:8339"]


def _told(found):
    (finding,) = [f for f in found if f.rule_id == "host-package-vulnerable"]
    return finding.title, finding.remediation.split(" to ")[1].split(" or later")[0], sorted(a["id"] for a in finding.raw["advisories"])


def test_a_package_of_a_module_stream_is_told_the_advisories_of_its_stream_only(monkeypatch):
    alma = {"id": "almalinux", "version": "8.9"}
    # OSV answers for a nodejs of the stream 20 with the advisories of five streams: only their title says which
    answered = {i for asked, ids in RECORDED["ecosystems"]["AlmaLinux:8"].items() if asked.split("\t")[1].endswith("d8460d35") for i in ids}
    by_stream: dict[str, list[str]] = {}
    for i in answered:
        by_stream.setdefault(RECORDED["vulns"][i]["summary"].split(": ", 1)[1].split(" ")[0], []).append(i)
    assert {stream: len(ids) for stream, ids in by_stream.items()} == {
        "nodejs:18": 3, "nodejs:20": 6, "nodejs:22": 14, "nodejs:24": 11, "nodejs:26": 1}
    assert sorted(by_stream["nodejs:20"]) == STREAM_20

    inv = _host(alma, rpm=NODE20_RPM, rpm_modules=NODE20_MODULES)
    assert inv["packages"]["modules"]["npm"] == "nodejs:20"
    found, summary = packages.host_findings(inv, OsvClient(session=Recorded()))
    title, fix, ids = _told(found)
    assert title == f"nodejs {NODE20}: 6 known vulnerabilities (4 high, 2 medium)"
    assert ids == STREAM_20 and fix == "1:20.20.2-1.module_el8.10.0+4165+3f200bda"       # a build of its own stream
    assert summary["module_streams_compared"] == 1 and summary["to_update"] == 1
    assert "module_streams_not_compared" not in summary and "module_advisories_without_stream" not in summary

    # what the same host was told before: every stream's advisories, and a build of the stream 26 to install
    monkeypatch.setattr(packages, "_module_streams", lambda *a: None)
    title, fix, ids = _told(packages.host_findings(inv, OsvClient(session=Recorded()))[0])
    assert title == f"nodejs {NODE20}: 35 known vulnerabilities (31 high, 4 medium)"
    assert fix == "1:26.13.1-1.module_el8.10.0+4401+d0946b35" and len(ids) <= 35 and set(STREAM_20) < answered
    monkeypatch.undo()

    # a host that does not say the stream of its packages: they are not asked at all, and counted
    session = Recorded()
    found, summary = packages.host_findings(_host(alma, rpm=NODE20_RPM), OsvClient(session=session))
    assert found == [] and session.queries == [] and summary["module_streams_not_compared"] == 1
    assert "module_streams_compared" not in summary

    # an advisory whose title names no stream cannot be given to one (6 of 490 on AlmaLinux 8 when this was
    # written, none of them for nodejs): here one of the six has its title rewritten that way. It is left out,
    # and counted
    class Untitled(Recorded):
        def get(self, url, timeout=None):
            answer = super().get(url, timeout)
            if url.endswith("/ALSA-2026:8339"):
                answer.data = {**answer.data, "summary": "Important: nodejs security update"}
            return answer

    found, summary = packages.host_findings(inv, OsvClient(session=Untitled()))
    title, fix, ids = _told(found)
    assert ids == STREAM_20[:-1] and summary["module_advisories_without_stream"] == 1
    assert title.startswith(f"nodejs {NODE20}: 5 known vulnerabilities")

    # the title is read as a whole word: "nodejs:20" is not in "nodejs:200" nor in "xnodejs:20"
    assert packages._STREAM_NAMED.findall("Important: nodejs:20 security update") == ["nodejs:20"]
    assert packages._STREAM_NAMED.findall("Moderate: virt:rhel and virt-devel:rhel security update") == ["virt:rhel", "virt-devel:rhel"]
    assert packages._STREAM_NAMED.findall("Important: nodejs security update") == []
    assert "nodejs:20" not in packages._STREAM_NAMED.findall("Important: nodejs:200 security update")


# ---------------------------------------------------------------- advisories of a module whose title names no stream (#352)
MODULEMD = FIX / "modulemd"
UNNAMED = json.loads((MODULEMD / "osv-unnamed.json").read_text())


class ModuleRepositories:
    """The AppStream repositories of AlmaLinux 8 and Rocky Linux 8, as files: their real module metadata of
    2026-12-22, cut down by scripts/modules_fixture.py. Keeps every URL asked."""

    def __init__(self):
        from aisec.collectors.intel.updateinfo import MODULE_REPOS

        self.asked, self.files = [], {}
        for distribution, name in (("almalinux", "almalinux8-appstream"), ("rocky", "rocky8-appstream")):
            base = MODULE_REPOS[distribution].format(major="8")
            self.files[base + "repodata/repomd.xml"] = (MODULEMD / f"{name}-repomd.xml").read_bytes()
            self.files[base + f"repodata/{name}-modules.yaml.gz"] = (MODULEMD / f"{name}-modules.yaml.gz").read_bytes()

    def get(self, url, timeout=None):
        self.asked.append(url)
        body = self.files.get(url)
        return type("Answer", (), {"status_code": 200 if body is not None else 404, "content": body or b""})()


def test_the_stream_of_an_advisory_that_names_none_is_read_from_the_build_of_its_fix():
    """Measured on OSV on 2026-12-22, over 32 module package names: 6 of 484 module advisories of AlmaLinux 8 and 7
    of 423 of Rocky Linux 8 name no stream in their title, and nothing else in the record names it. The build tag of
    a fixed package does, through the module builds the distribution's repository lists."""
    from aisec.collectors.intel.updateinfo import Repositories

    session = ModuleRepositories()
    repos = Repositories(session=session)
    alma = repos.module_builds({"id": "almalinux", "version": "8.10"})
    rocky = repos.module_builds({"id": "rocky", "version": "8.9"})
    a, r = UNNAMED["AlmaLinux:8"], UNNAMED["Rocky Linux:8"]
    assert all(not packages._STREAM_NAMED.findall(v["summary"]) for v in [*a.values(), *r.values()])
    assert a["ALSA-2024:4499"]["summary"] == "Moderate: ruby security update"
    stream = packages._fix_streams
    assert stream(a["ALSA-2024:4237"], {"delve", "go-toolset"}, alma) == {"go-toolset:rhel8"}
    assert stream(a["ALSA-2024:4499"], {"ruby", "ruby-devel"}, alma) == {"ruby:2.5"}
    # a package whose fix is an older build, which the repository's metadata no longer lists: not decided
    assert stream(a["ALSA-2024:4499"], {"rubygem-bson"}, alma) is None
    assert stream(a["ALSA-2024:1690"], {"varnish"}, alma) is None          # none of its builds is listed
    # the same advisory on Rocky Linux covers two streams: each package has the build of its own
    assert stream(r["RLSA-2024:4499"], {"ruby"}, rocky) == {"ruby:2.5"}
    assert stream(r["RLSA-2024:4499"], {"rubygem-abrt"}, rocky) == {"ruby:2.6"}
    assert stream(r["RLSA-2024:1690"], {"varnish"}, rocky) == {"varnish:6"}
    # one package shipped by the builds of two modules: not decided
    assert stream(r["RLSA-2024:4367"], {"jss"}, rocky) == {"pki-core:10.6"}
    assert stream(r["RLSA-2024:4367"], {"resteasy"}, rocky) is None
    # not decided without the metadata, nor for a name the advisory does not fix
    assert stream(a["ALSA-2024:4237"], {"delve"}, None) is None
    assert stream(a["ALSA-2024:4237"], {"nodejs"}, alma) is None
    # each repository is read once, and what is asked says nothing of the host
    assert repos.module_builds({"id": "almalinux", "version": "8.9"}) is alma and len(session.asked) == 4
    assert all(url.startswith(("https://repo.almalinux.org/almalinux/8/AppStream/", "https://dl.rockylinux.org/pub/rocky/8/AppStream/"))
               for url in session.asked)
    # Red Hat's repositories need an entitlement, and a release without a number has no repository: not read
    assert repos.module_builds({"id": "rhel", "version": "8.10"}) is None
    assert repos.module_builds({"id": "almalinux", "version": ""}) is None and len(session.asked) == 4
    # a file that is not the one the repository's index names is not read, and it is said
    broken = ModuleRepositories()
    name = next(url for url in broken.files if url.endswith("almalinux8-appstream-modules.yaml.gz"))
    broken.files[name] = broken.files[name][:-10] + b"0123456789"
    bad = Repositories(session=broken)
    assert bad.module_builds({"id": "almalinux", "version": "8.10"}) is None
    assert bad.errors == ["repo.almalinux.org: the module metadata does not have the checksum its repository gives for it: not read"]


def test_a_host_package_gets_the_advisory_that_names_no_stream_when_its_fix_is_a_build_of_its_stream():
    from aisec.collectors.intel.updateinfo import Repositories

    alma = {"id": "almalinux", "version": "8.9"}
    inv = _host(alma, rpm=NODE20_RPM, rpm_modules=NODE20_MODULES)

    def retitled(advisory, title):
        class Untitled(Recorded):
            def get(self, url, timeout=None):
                answer = super().get(url, timeout)
                if url.endswith("/" + advisory):
                    answer.data = {**answer.data, "summary": title}
                return answer
        return Untitled()

    # an advisory of the host's own stream whose title is rewritten without the stream: its fix is a build of
    # nodejs:20 in the repository's metadata, so it is kept (it was left out, and counted)
    repos = Repositories(session=ModuleRepositories())
    found, summary = packages.host_findings(inv, OsvClient(session=retitled("ALSA-2026:8339", "Important: nodejs security update")),
                                            repos=repos)
    title, fix, ids = _told(found)
    assert ids == STREAM_20 and title.startswith(f"nodejs {NODE20}: 6 known vulnerabilities")
    assert fix == "1:20.20.2-1.module_el8.10.0+4165+3f200bda"
    assert summary["module_advisories_stream_from_build"] == 1 and "module_advisories_without_stream" not in summary
    # an advisory of another stream, rewritten the same way: its fix is a build of nodejs:22, so it is not this
    # package's, and that is a decision, not something left out
    found, summary = packages.host_findings(inv, OsvClient(session=retitled("ALSA-2025:11803", "Important: nodejs security update")),
                                            repos=Repositories(session=ModuleRepositories()))
    assert _told(found)[2] == STREAM_20 and summary["module_advisories_stream_from_build"] == 1
    assert "module_advisories_without_stream" not in summary
    # a build the repository's metadata does not list: not decided, counted as before
    found, summary = packages.host_findings(inv, OsvClient(session=retitled("ALSA-2025:1611", "Important: nodejs security update")),
                                            repos=Repositories(session=ModuleRepositories()))
    assert _told(found)[2] == STREAM_20 and summary["module_advisories_without_stream"] == 1
    assert "module_advisories_stream_from_build" not in summary
    # the repository cannot be read: as before too, and the titles that name a stream need no metadata at all
    nothing = type("Offline", (), {"asked": [], "get": lambda self, url, timeout=None: type("A", (), {"status_code": 404, "content": b""})()})()
    found, summary = packages.host_findings(inv, OsvClient(session=retitled("ALSA-2026:8339", "Important: nodejs security update")),
                                            repos=Repositories(session=nothing))
    assert _told(found)[2] == STREAM_20[:-1] and summary["module_advisories_without_stream"] == 1
    quiet = ModuleRepositories()
    packages.host_findings(inv, OsvClient(session=Recorded()), repos=Repositories(session=quiet))
    assert quiet.asked == []
