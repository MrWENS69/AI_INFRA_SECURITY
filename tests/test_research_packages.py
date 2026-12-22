"""Host packages -> the distribution's own advisories in OSV (answers recorded for real package sets)."""
import json
from pathlib import Path

from aisec.collectors.host import linux
from aisec.collectors.intel import packages, versions
from aisec.core.models import Severity
from aisec.core.osv import OsvClient

FIX = Path(__file__).resolve().parent / "fixtures"
RECORDED = json.loads((FIX / "correlate" / "osv-distro-recorded.json").read_text())
DPKG = (FIX / "host" / "ubuntu-24.04-dpkg_packages.txt").read_text()
APK = (FIX / "host" / "alpine-3.19.1-apk_packages.txt").read_text()   # from the Alpine 3.19.1 mini root filesystem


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


def _host(os_, dpkg="", apk=""):
    return {"format": "aisec-host-inventory", "host": "web-1", "os": os_, "packages": linux.parse_packages(dpkg, apk)}


UBUNTU = {"id": "ubuntu", "version": "24.04", "name": "Ubuntu 24.04.5 LTS"}
ALPINE = {"id": "alpine", "version": "3.19.1", "name": "Alpine Linux v3.19"}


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
    assert packages.ecosystem({"id": "rocky", "version": "9.3"}) is None and packages.ecosystem(None) is None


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
    rocky = {"format": "aisec-host-inventory", "host": "db-1", "os": {"id": "rocky", "version": "9.3"},
             "packages": {"manager": "dpkg", "sources": [["openssl", "1:3.0.7-16.el9_2"]]}}
    assert packages.host_findings(rocky, OsvClient(session=Recorded())) == (
        [], {"host": "db-1", "ecosystem": None, "packages": 1, "reason": "distribution not covered"})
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
