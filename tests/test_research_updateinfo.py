"""Host packages of Amazon Linux and Oracle Linux: the security advisories of their own repositories.

Fixtures: a part of the real package lists of public images (read with rpm itself) and the real advisories of the
public repositories that ship those packages, cut down by scripts/updateinfo_fixture.py."""
import gzip
import hashlib
from pathlib import Path

from aisec.collectors.host import linux
from aisec.collectors.intel import packages, updateinfo, versions
from aisec.collectors.intel.updateinfo import AMAZON_2, AMAZON_2023, FEDORA, ORACLE_7, Repositories
from aisec.core import package_versions
from aisec.core.models import Severity

FIX = Path(__file__).resolve().parent / "fixtures"
AL_BASE = "https://cdn.amazonlinux.com/al2023/core/guids/" + "0" * 64 + "/x86_64/"
AL2_BASE = "https://cdn.amazonlinux.com/2/core/2.0/x86_64/" + "0" * 64 + "/"
DAY = 86400
# the fixtures were read on 2026-12-22: a host inventory collected that day
READ_ON = 1797897600
OL = "https://yum.oracle.com/repo/OracleLinux/OL{}/{}/x86_64/"
AMAZON = {"id": "amzn", "version": "2023", "name": "Amazon Linux 2023"}
NOTE = ("Read from the security advisories of the distribution's own repository and compared on this machine; a "
        "vulnerability that has no fix yet is not in that source.")


class _Resp:
    def __init__(self, body):
        self.status_code, self.content = (200 if body is not None else 404), body or b""


class Published:
    """The public repositories, as files: what is not there answers 404. Keeps every URL asked."""

    def __init__(self):
        self.files, self.asked = {AMAZON_2023: (AL_BASE + "\n").encode(), AMAZON_2: (AL2_BASE + "\n").encode()}, []
        self.add(AL_BASE, "al2023-core")
        self.add(AL2_BASE, "al2-core")
        self.add(ORACLE_7[0], "ol7-latest")
        self.add(FEDORA.format(major="43"), "fedora43-updates")
        for major in ("8", "9", "10"):
            self.add(OL.format(major, "baseos/latest"), f"ol{major}-baseos")
            self.add(OL.format(major, "appstream"), f"ol{major}-appstream")

    def add(self, base, name):
        self.files[base + "repodata/repomd.xml"] = (FIX / "updateinfo" / f"{name}-repomd.xml").read_bytes()
        self.files[base + f"repodata/{name}-updateinfo.xml.gz"] = (FIX / "updateinfo" / f"{name}-updateinfo.xml.gz").read_bytes()

    def get(self, url, timeout=None):
        self.asked.append(url)
        return _Resp(self.files.get(url))


def _host(os_, name, extra="", labels=True):
    """``labels``: with the module stream of each package, where the fixture has rpm's answer for it."""
    modules = FIX / "host" / f"{name}-rpm_modules.txt"
    return {"format": "aisec-host-inventory", "host": "web-1", "os": os_, "collected_at": READ_ON,
            "packages": linux.parse_packages("", "", (FIX / "host" / f"{name}-rpm_packages.txt").read_text() + extra,
                                             modules.read_text() if labels and modules.exists() else "")}


def _look(os_, name, session=None, extra="", **kw):
    session = session or Published()
    repos = Repositories(session=session, **kw)
    found, summary = packages.host_findings(_host(os_, name, extra), None, repos=repos)
    return found, summary, session, repos


def _proposed(found):
    """source package -> the version its finding proposes."""
    out = {p["name"]: p["fixed"] for f in found if f.rule_id == "host-packages-updates" for p in f.raw["packages"]}
    return out | {f.raw["package"]: f.remediation.split(" to ")[1].split(" or later")[0]
                  for f in found if f.rule_id == "host-package-vulnerable"}


def test_amazon_linux_2023_packages_are_compared_with_the_advisories_of_its_repository():
    # the image of October 2024: fourteen source packages of it
    found, summary, session, repos = _look(AMAZON, "amzn-2023")
    assert summary == {"host": "web-1", "ecosystem": "Amazon Linux 2023", "packages": 14, "with_advisories": 10,
                       "to_update": 10, "no_fix": 0, "not_examined": 0, "advisories_until": "2026-12-18"}
    assert repos.errors == []
    by_package = {f.raw["package"]: f for f in found if f.rule_id == "host-package-vulnerable"}
    assert sorted(by_package) == ["curl", "expat", "glibc", "gnupg2", "krb5", "libcap", "libxml2", "openssl", "sqlite"]
    openssl = by_package["openssl"]
    assert openssl.title == "openssl 1:3.0.8-1.amzn2023.0.16: 11 known vulnerabilities (7 high, 3 medium, 1 low)"
    assert openssl.severity == Severity.HIGH and openssl.source == "updateinfo" and openssl.fix_available
    assert openssl.remediation == "Update openssl to 1:3.5.8-1.amzn2023.0.5 or later."       # the epoch is kept
    assert openssl.tags == ["host-package", "Amazon Linux 2023"] and len(openssl.cves) == 66
    assert all(c.startswith("CVE-") for c in openssl.cves) and "ALAS2023-" in openssl.description
    assert openssl.description.endswith(NOTE) and openssl.resource == "host web-1 openssl@1:3.0.8-1.amzn2023.0.16"
    # two builds of the same version: .0.22 is above .0.6, as rpm orders them
    assert by_package["libxml2"].remediation == "Update libxml2 to 2.10.4-1.amzn2023.0.22 or later."
    routine = [f for f in found if f.rule_id == "host-packages-updates"]
    assert len(routine) == 1 and [p["name"] for p in routine[0].raw["packages"]] == ["ca-certificates"]
    assert routine[0].severity == Severity.MEDIUM and routine[0].description.endswith(NOTE)
    assert not [f for f in found if f.rule_id == "host-packages-no-fix"]      # that source only has what is fixed
    # the same request for everyone: the mirror list, the index, the advisories. Nothing about the host leaves
    assert session.asked == [AMAZON_2023, AL_BASE + "repodata/repomd.xml", AL_BASE + "repodata/al2023-core-updateinfo.xml.gz"]
    assert session.asked == repos.requests

    # the current image: nothing to install, and it is at or above every version proposed to the older one
    current = _host(AMAZON, "amzn-2023-current")
    assert packages.host_findings(current, None, repos=Repositories(session=Published())) == ([], {
        "host": "web-1", "ecosystem": "Amazon Linux 2023", "packages": 14, "with_advisories": 0, "to_update": 0,
        "no_fix": 0, "not_examined": 0, "advisories_until": "2026-12-18"})
    installed = dict(map(tuple, current["packages"]["sources"]))
    proposed = _proposed(found)
    assert len(proposed) == 10
    for name, fix in proposed.items():
        assert package_versions.rpm_compare(installed[name], fix) >= 0, (name, installed[name], fix)


def test_oracle_linux_packages_are_compared_with_the_advisories_of_its_two_repositories():
    found, summary, session, repos = _look({"id": "ol", "version": "8.6"}, "ol-8.6")
    assert summary == {"host": "web-1", "ecosystem": "Oracle Linux 8", "packages": 13, "with_advisories": 10,
                       "to_update": 10, "no_fix": 0, "not_examined": 0, "advisories_until": summary["advisories_until"]}
    assert summary["advisories_until"].startswith("2026-") and repos.errors == []
    assert session.asked == [OL.format("8", "baseos/latest") + "repodata/repomd.xml",
                             OL.format("8", "baseos/latest") + "repodata/ol8-baseos-updateinfo.xml.gz",
                             OL.format("8", "appstream") + "repodata/repomd.xml",
                             OL.format("8", "appstream") + "repodata/ol8-appstream-updateinfo.xml.gz"]
    proposed = _proposed(found)
    assert proposed == {"acl": "2.4.0-1.el8_10", "bind": "32:9.11.36-18.el8_10", "brotli": "1.0.6-5.el8_10",
                        "ca-certificates": "2026.2.92_v9.0.319-81.3.el8_10", "curl": "7.61.1-34.el8_10.21",
                        "glibc": "2.28-251.0.5.el8_10.55.1", "libxml2": "2.9.7-21.el8_10.11",
                        "openssl": "1:1.1.1k-19.el8_10", "sqlite": "3.26.0-28.el8_10", "zlib": "1.2.11-19.el8_6"}
    by_package = {f.raw["package"]: f for f in found if f.rule_id == "host-package-vulnerable"}
    # Oracle's own rating: Critical, Important, Moderate, Low
    assert by_package["ca-certificates"].severity == Severity.CRITICAL and by_package["bind"].severity == Severity.HIGH
    assert by_package["bind"].title == "bind 32:9.11.36-3.el8: 16 known vulnerabilities (13 high, 3 medium)"
    assert "ELSA-" in by_package["bind"].description and by_package["bind"].tags == ["host-package", "Oracle Linux 8"]
    # only bind-export-libs is installed: the binary is compared with the binaries an advisory ships
    assert _host({"id": "ol", "version": "8.6"}, "ol-8.6")["packages"]["binaries"]["bind"] == [["bind-export-libs", "32:9.11.36-3.el8"]]

    # the image of release 8.10: nothing to install, and at or above every version proposed to 8.6
    current = _host({"id": "ol", "version": "8.10"}, "ol-8.10")
    now, summary = packages.host_findings(current, None, repos=Repositories(session=Published()))
    assert now == [] and summary["with_advisories"] == 0 and summary["ecosystem"] == "Oracle Linux 8"
    installed = dict(map(tuple, current["packages"]["sources"]))
    for name, fix in proposed.items():
        assert package_versions.rpm_compare(installed[name], fix) >= 0, (name, installed[name], fix)

    # releases 9 and 10: the images as published, a few days behind their repository
    found, summary, session, _ = _look({"id": "ol", "version": "9.9"}, "ol-9.9")
    assert summary["ecosystem"] == "Oracle Linux 9" and summary["packages"] == 6 and summary["to_update"] == 2
    assert _proposed(found) == {"sqlite": "3.34.1-13.el9_9", "gnutls": "3.8.10-10.el9_9"}
    assert session.asked[0] == OL.format("9", "baseos/latest") + "repodata/repomd.xml" and len(session.asked) == 4
    found, summary, _, _ = _look({"id": "ol", "version": "10.3"}, "ol-10.3")
    assert summary["ecosystem"] == "Oracle Linux 10" and _proposed(found) == {"sqlite": "3.46.1-8.el10_3"}


def test_packages_of_a_module_stream_are_not_compared_when_the_host_does_not_say_its_stream(monkeypatch):
    # Oracle's appstream advisories ship python-six 1.12.0-9.module+el8.3.0+... for a module stream. The host has the
    # package of the distribution itself (1.11.0-8.el8), which no advisory replaces: DNF, "Packages from inactive
    # streams are filtered out."
    assert updateinfo.modular("9.module+el8.3.0+7824+e0098946") and not updateinfo.modular("8.el8")
    shipped = gzip.decompress((FIX / "updateinfo" / "ol8-appstream-updateinfo.xml.gz").read_bytes()).decode()
    assert '<package name="python-six" version="1.12.0" release="9.module+el8.3.0+7824+e0098946" epoch="0" arch="src" />' in shipped
    assert ["python-six", "1.11.0-8.el8"] in _host({"id": "ol", "version": "8.10"}, "ol-8.10")["packages"]["sources"]
    found, summary, _, _ = _look({"id": "ol", "version": "8.10"}, "ol-8.10")
    assert found == [] and "module_streams_not_compared" not in summary
    # without the rule, that advisory would be proposed to a host it does not apply to
    monkeypatch.setattr(updateinfo, "modular", lambda release: False)
    wrong, _, _, _ = _look({"id": "ol", "version": "8.10"}, "ol-8.10")
    assert _proposed(wrong) == {"python-six": "1.12.0-9.module+el8.3.0+7824+e0098946"}
    monkeypatch.undo()

    # an installed package that was built for a module stream (a line written for this test, in the shape rpm gives),
    # on a host that does not say for which stream: it is counted and not compared
    line = "nodejs\t1:10.24.0-1.module+el8.3.0+9671+154373c8\tnodejs-10.24.0-1.module+el8.3.0+9671+154373c8.src.rpm\n"
    found, summary, _, _ = _look({"id": "ol", "version": "8.10"}, "ol-8.10", extra=line)
    assert found == [] and summary["packages"] == 14 and summary["module_streams_not_compared"] == 1

    # a collection that names its module is left out as a whole when its stream was not asked for, whatever the
    # release of its packages says
    advisories = b"""<updates><update type="security"><id>ELSA-0000-0001</id><title>nodejs:20 security update</title>
<severity>Important</severity><references><reference id="CVE-2099-0001" type="cve"/></references><pkglist>
<collection short="a"><module name="nodejs" stream="20" version="1" context="x" arch="x86_64"/>
<package name="zlib" version="9.9" release="1.el8" epoch="0" arch="x86_64"/></collection>
<collection short="b"><package name="zlib" version="1.2.11" release="26.el8" epoch="0" arch="x86_64"/></collection>
</pkglist></update>
<update type="bugfix"><id>ELBA-0000-0002</id><title>zlib bug fix update</title><pkglist><collection short="b">
<package name="zlib" version="1.2.12" release="1.el8" epoch="0" arch="x86_64"/></collection></pkglist></update></updates>"""
    session = Published()
    base = OL.format("8", "baseos/latest")
    session.files[base + "repodata/ol8-baseos-updateinfo.xml.gz"] = gzip.compress(advisories, mtime=0)
    session.files[base + "repodata/repomd.xml"] = (
        '<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="updateinfo"><checksum type="sha256">'
        + hashlib.sha256(session.files[base + "repodata/ol8-baseos-updateinfo.xml.gz"]).hexdigest()
        + '</checksum><location href="repodata/ol8-baseos-updateinfo.xml.gz"/></data></repomd>').encode()
    listed = Repositories(session=session).advisories({"id": "ol", "version": "8.10"}, {"zlib"})
    # the module's 9.9 and the bug fix update are not there: the security update of the plain collection is
    assert [(e["id"], e["evr"], e["severity"], e["cves"]) for e in listed[("zlib", False)]] == [
        ("ELSA-0000-0001", (0, "1.2.11", "26.el8"), Severity.HIGH, ["CVE-2099-0001"])]
    # asked for that stream, the collection is read, and what it ships is marked with the stream
    asked = Repositories(session=session).advisories({"id": "ol", "version": "8.10"}, {"zlib"}, streams=frozenset({"nodejs:20"}))
    assert sorted((e["evr"], e["module"]) for e in asked[("zlib", False)]) == [
        ((0, "1.2.11", "26.el8"), None), ((0, "9.9", "1.el8"), "nodejs:20")]


NODE_OLD = "1:20.16.0-1.module+el8.10.0+90391+162fb07b"          # Oracle's Node.js 20 image of 2024-09-26
NODE_NOW = "1:20.20.2-1.module+el8.10.0+90878+0d41f8c0"          # the same image, read on 2026-12-22


def test_a_package_of_a_module_stream_gets_the_fixes_of_its_stream_and_of_no_other():
    """Two builds of Oracle's own Node.js 20 image for Oracle Linux 8 (ghcr.io/oracle/oraclelinux8-nodejs), their
    package database read with rpm itself: the packages, and the module stream rpm records for each."""
    ol8 = {"id": "ol", "version": "8.10"}
    old = _host(ol8, "ol-8.10-nodejs20")
    assert ["nodejs", NODE_OLD] in old["packages"]["sources"]
    assert old["packages"]["modules"] == {"nodejs": "nodejs:20", "nodejs-docs": "nodejs:20",
                                          "nodejs-full-i18n": "nodejs:20", "npm": "nodejs:20"}
    found, summary = packages.host_findings(old, None, repos=Repositories(session=Published()))
    (finding,) = found
    assert finding.rule_id == "host-package-vulnerable" and finding.severity == Severity.HIGH
    assert finding.title == f"nodejs {NODE_OLD}: 5 known vulnerabilities (4 high, 1 medium)"
    # the fix proposed is the build the image has today, and every advisory is one of the stream 20
    assert finding.remediation.startswith(f"Update nodejs to {NODE_NOW} or later.")
    assert sorted(a["id"] for a in finding.raw["advisories"]) == [
        "ELSA-2025-1351", "ELSA-2025-4461", "ELSA-2025-8514", "ELSA-2026-2422", "ELSA-2026-8339"]
    assert summary["packages"] == 3 and summary["to_update"] == 1 and summary["module_streams_compared"] == 1
    assert "module_streams_not_compared" not in summary

    # the same repository ships newer builds of nodejs for other streams: none of them is proposed
    every = frozenset(f"nodejs:{stream}" for stream in (10, 12, 14, 16, 18, 20, 22, 24, 26))
    listed = Repositories(session=Published()).advisories(ol8, {"nodejs"}, streams=every)[("nodejs", False)]
    newer = {e["module"] for e in listed if package_versions.rpm_newer(e["evr"], package_versions.evr(NODE_OLD))}
    assert newer == {"nodejs:20", "nodejs:22", "nodejs:24", "nodejs:26"}
    assert max((e["evr"] for e in listed if e["module"] == "nodejs:26"), key=lambda evr: evr[1].split(".")[0])[1].startswith("26.")

    # today's image has that build: nothing to install, and its packages were compared
    now = _host(ol8, "ol-8.10-nodejs20-current")
    assert ["nodejs", NODE_NOW] in now["packages"]["sources"] and now["packages"]["modules"]["npm"] == "nodejs:20"
    found, summary = packages.host_findings(now, None, repos=Repositories(session=Published()))
    assert found == [] and summary["module_streams_compared"] == 1 and summary["to_update"] == 0

    # a host that does not say the stream of its packages (an rpm that does not know the tag): counted, not compared
    silent = _host(ol8, "ol-8.10-nodejs20", labels=False)
    assert "modules" not in silent["packages"]
    found, summary = packages.host_findings(silent, None, repos=Repositories(session=Published()))
    assert found == [] and summary["module_streams_not_compared"] == 1 and "module_streams_compared" not in summary


def test_advisories_that_do_not_have_their_checksum_are_refused():
    session = Published()
    genuine = session.files[AL_BASE + "repodata/al2023-core-updateinfo.xml.gz"]
    session.files[AL_BASE + "repodata/al2023-core-updateinfo.xml.gz"] = gzip.compress(
        gzip.decompress(genuine).replace(b"3.5.8", b"9.9.9"), mtime=0)
    found, summary, _, repos = _look(AMAZON, "amzn-2023", session=session)
    assert found == [] and summary == {
        "host": "web-1", "ecosystem": None, "packages": 14,
        "reason": "the advisories of Amazon Linux 2023 could not be read from its repository (cdn.amazonlinux.com: the "
                  "updateinfo does not have the checksum its repository gives for it: not read)"}
    # an index that gives no SHA-256, a repository that does not answer: said, nothing is guessed
    session = Published()
    session.files[AL_BASE + "repodata/repomd.xml"] = b'<repomd xmlns="http://linux.duke.edu/metadata/repo"></repomd>'
    assert "names no updateinfo with a checksum that can be checked" in _look(AMAZON, "amzn-2023", session=session)[1]["reason"]
    session = Published()
    del session.files[AL_BASE + "repodata/repomd.xml"]
    found, summary, _, _ = _look(AMAZON, "amzn-2023", session=session)
    assert found == [] and summary["reason"].endswith("(cdn.amazonlinux.com answered 404)")


def test_a_mirror_list_is_only_followed_on_the_host_it_came_from():
    for elsewhere in ("https://mirror.example.com/al2023/x86_64/", "http://cdn.amazonlinux.com/al2023/x86_64/"):
        session = Published()
        session.files[AMAZON_2023] = elsewhere.encode()
        found, summary, _, repos = _look(AMAZON, "amzn-2023", session=session)
        assert session.asked == [AMAZON_2023], elsewhere                    # nothing is asked anywhere else
        assert found == [] and summary["ecosystem"] is None
        assert summary["reason"].endswith("(the mirror list of Amazon Linux 2023 points to another host: not followed)")


def test_one_repository_of_two_that_cannot_be_read_is_said():
    session = Published()
    del session.files[OL.format("8", "appstream") + "repodata/repomd.xml"]
    found, summary, _, _ = _look({"id": "ol", "version": "8.6"}, "ol-8.6", session=session)
    assert summary["to_update"] == 10 and summary["repositories_not_read"] == ["yum.oracle.com answered 404"]
    found, summary, _, _ = _look({"id": "ol", "version": "8.6"}, "ol-8.6")
    assert "repositories_not_read" not in summary


def test_the_advisories_are_kept_and_read_once(tmp_path):
    first, summary, session, repos = _look(AMAZON, "amzn-2023", cache_dir=tmp_path)
    kept = list(tmp_path.iterdir())
    assert len(kept) == 1 and kept[0].name == hashlib.sha256(kept[0].read_bytes()).hexdigest() + ".gz"
    # a second host of the same release: nothing more is asked
    again, _ = packages.host_findings(_host(AMAZON, "amzn-2023-current"), None, repos=repos)
    assert again == [] and len(session.asked) == 3
    # another run: the index says which file is current, and the copy that has that checksum is used
    second, _, session, _ = _look(AMAZON, "amzn-2023", cache_dir=tmp_path)
    assert session.asked == [AMAZON_2023, AL_BASE + "repodata/repomd.xml"]
    assert [f.title for f in second] == [f.title for f in first]
    # a damaged copy is not trusted: the file is downloaded again
    kept[0].write_bytes(b"damaged")
    third, _, session, repos = _look(AMAZON, "amzn-2023", cache_dir=tmp_path)
    assert len(session.asked) == 3 and repos.errors == [] and [f.title for f in third] == [f.title for f in first]
    assert kept[0].name == hashlib.sha256(kept[0].read_bytes()).hexdigest() + ".gz"


def test_releases_whose_repositories_are_not_read_say_so():
    assert updateinfo.label(AMAZON) == "Amazon Linux 2023" and updateinfo.label({"id": "ol", "version": "9.9"}) == "Oracle Linux 9"
    for os_ in ({"id": "amzn", "version": "2018.03"}, {"id": "ol", "version": "6.10"}, {"id": "centos", "version": "9"},
                {"id": "fedora", "version": "rawhide"}, {"id": "rhel", "version": "9.4"}, None):
        assert updateinfo.label(os_) is None, os_
    session = Published()
    found, summary = packages.host_findings(_host({"id": "amzn", "version": "2018.03"}, "amzn-2023"), None,
                                            repos=Repositories(session=session))
    assert found == [] and session.asked == [] and summary["ecosystem"] is None
    assert summary["reason"].startswith("OSV has no advisories for this distribution; the advisories of its own "
                                        "repository are read for Amazon Linux 2 and 2023, Oracle Linux 7 to 10 and Fedora")
    # CentOS Stream: the index of its repositories names no advisories at all, so there is nothing to read
    found, summary = packages.host_findings(_host({"id": "centos", "version": "9"}, "amzn-2023"), None,
                                            repos=Repositories(session=session))
    assert found == [] and session.asked == [] and summary["reason"] == (
        "OSV has no advisories for this distribution, and the repositories of CentOS Stream publish none (their "
        "index names no updateinfo)")
    # without the repositories (a caller that only has OSV): not looked up, and the reason says where it is
    found, summary = packages.host_findings(_host(AMAZON, "amzn-2023"), None)
    assert found == [] and summary["ecosystem"] is None and "aisec research versions" in summary["reason"]


def test_research_versions_reads_the_repositories_for_such_hosts():
    report = versions.correlate([_host(AMAZON, "amzn-2023"), _host({"id": "ol", "version": "8.10"}, "ol-8.10")],
                                None, repos=Repositories(session=Published()))
    assert [(h["ecosystem"], h["to_update"]) for h in report["hosts"]] == [("Amazon Linux 2023", 10), ("Oracle Linux 8", 0)]
    rules = [f["rule_id"] for f in report["findings"]]
    assert rules.count("host-package-vulnerable") == 9 and rules.count("host-packages-updates") == 1
    assert all(f["source"] == "updateinfo" for f in report["findings"])


# ---------------------------------------------------------------- Amazon Linux 2, Oracle Linux 7, Fedora (#285)
def test_amazon_linux_2_is_read_from_its_own_mirror_list():
    found, summary, session, repos = _look({"id": "amzn", "version": "2"}, "amzn-2")           # the image of December 2020
    assert summary["ecosystem"] == "Amazon Linux 2" and summary["packages"] == 12 and repos.errors == []
    assert summary["to_update"] == summary["with_advisories"] > 5 and summary["advisories_until"].startswith("2026-")
    assert session.asked == [AMAZON_2, AL2_BASE + "repodata/repomd.xml", AL2_BASE + "repodata/al2-core-updateinfo.xml.gz"]
    assert all(f.tags[:2] == ["host-package", "Amazon Linux 2"] for f in found)
    current = _host({"id": "amzn", "version": "2"}, "amzn-2-current")
    now, summary = packages.host_findings(current, None, repos=Repositories(session=Published()))
    assert now == [] and summary["to_update"] == 0
    installed = dict(map(tuple, current["packages"]["sources"]))
    for name, fix in _proposed(found).items():
        assert package_versions.rpm_compare(installed[name], fix) >= 0, (name, installed[name], fix)
    # the two releases have their own list: one does not answer for the other
    assert Repositories(session=Published()).bases({"id": "amzn", "version": "2023"}) == [AL_BASE]


def test_oracle_linux_7_and_a_repository_that_is_no_longer_fed():
    found, summary, session, repos = _look({"id": "ol", "version": "7.6"}, "ol-7.6")
    assert summary["ecosystem"] == "Oracle Linux 7" and summary["packages"] == 11 and summary["to_update"] > 5
    assert session.asked == [ORACLE_7[0] + "repodata/repomd.xml", ORACLE_7[0] + "repodata/ol7-latest-updateinfo.xml.gz"]
    # the index of release 7 only gives a SHA-1 for the file: that is what is checked, and it is said
    assert b'<checksum type="sha1">' in session.files[ORACLE_7[0] + "repodata/repomd.xml"] and summary["checksum"] == "sha1"
    assert "checksum" not in _look(AMAZON, "amzn-2023")[1]
    tampered = Published()
    tampered.files[ORACLE_7[0] + "repodata/ol7-latest-updateinfo.xml.gz"] += b" "
    assert "does not have the checksum its repository gives for it" in _look({"id": "ol", "version": "7.6"}, "ol-7.6", session=tampered)[1]["reason"]
    # its latest security advisory is two years old: said in the summary, and as a finding of its own (the whole
    # repository stops on 2024-12-23; the part of it kept here, on 2024-10-14)
    assert summary["advisories_until"] == "2024-10-14"
    stopped = [f for f in found if f.rule_id == "host-advisories-stopped"]
    assert len(stopped) == 1 and stopped[0].severity == Severity.MEDIUM and not stopped[0].fix_available
    assert stopped[0].title == "Host web-1: the repository of Oracle Linux 7 has had no security advisory since 2024-10-14"
    assert "nothing was published, not one without a known vulnerability" in stopped[0].description
    # the image of 7.9: nothing to install, and that finding is all there is. It is the one that matters there
    now, summary = packages.host_findings(_host({"id": "ol", "version": "7.9"}, "ol-7.9"), None, repos=Repositories(session=Published()))
    assert [f.rule_id for f in now] == ["host-advisories-stopped"] and summary["to_update"] == 0
    # a repository that is fed gets no such finding, and the threshold is counted from when the host was read
    assert not [f for f in _look(AMAZON, "amzn-2023")[0] if f.rule_id == "host-advisories-stopped"]
    inv = {**_host({"id": "ol", "version": "7.9"}, "ol-7.9"), "collected_at": 1728864000 + 180 * DAY}   # 2024-10-14 + 180 days
    assert packages.host_findings(inv, None, repos=Repositories(session=Published()))[0] == []
    inv["collected_at"] += DAY
    assert [f.rule_id for f in packages.host_findings(inv, None, repos=Repositories(session=Published()))[0]] == ["host-advisories-stopped"]


def test_fedora_is_read_from_its_updates_repository():
    found, summary, session, repos = _look({"id": "fedora", "version": "43"}, "fedora-43")     # a compose of July 2025
    base = FEDORA.format(major="43")
    assert summary["ecosystem"] == "Fedora 43" and summary["advisories_until"].startswith("2026-")
    assert session.asked == [base + "repodata/repomd.xml", base + "repodata/fedora43-updates-updateinfo.xml.gz"]
    proposed = _proposed(found)
    assert proposed["acl"] == "2.4.0-1.fc43" and proposed["brotli"] == "1.2.1-1.fc43"
    # Fedora names the CVE in the title of a bug report, not in a reference of its own
    by_package = {f.raw["package"]: f for f in found if f.rule_id == "host-package-vulnerable"}
    assert by_package["acl"].cves == ["CVE-2026-54369", "CVE-2026-54370"] and "FEDORA-2026-" in by_package["acl"].description
    current = _host({"id": "fedora", "version": "43"}, "fedora-43-current")
    now, summary = packages.host_findings(current, None, repos=Repositories(session=Published()))
    assert now == [] and summary["to_update"] == 0
    installed = dict(map(tuple, current["packages"]["sources"]))
    for name, fix in proposed.items():
        assert package_versions.rpm_compare(installed[name], fix) >= 0, (name, installed[name], fix)
    # a release that is not on the download server any more (archived): said, nothing is read elsewhere
    found, summary, session, _ = _look({"id": "fedora", "version": "40"}, "fedora-43")
    assert found == [] and summary["ecosystem"] is None and len(session.asked) == 1
    assert summary["reason"] == ("the advisories of Fedora 40 could not be read from its repository "
                                 "(dl.fedoraproject.org answered 404)")


def test_fedora_metadata_compressed_with_zstd_is_read():
    # the real file is .xml.zst: the same advisories, compressed that way, with the index that names them
    try:
        from compression import zstd
        pack = zstd.compress
    except ImportError:
        import zstandard
        pack = zstandard.ZstdCompressor().compress
    session = Published()
    base = FEDORA.format(major="43")
    packed = pack(gzip.decompress(session.files[base + "repodata/fedora43-updates-updateinfo.xml.gz"]))
    del session.files[base + "repodata/fedora43-updates-updateinfo.xml.gz"]
    session.files[base + "repodata/aa-updateinfo.xml.zst"] = packed
    session.files[base + "repodata/repomd.xml"] = (
        '<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="updateinfo"><checksum type="sha256">'
        + hashlib.sha256(packed).hexdigest() + '</checksum><location href="repodata/aa-updateinfo.xml.zst"/></data>'
        '<data type="updateinfo_zck"><checksum type="sha256">00</checksum><location href="repodata/aa.xml.zck"/></data>'
        "</repomd>").encode()
    found, summary, _, repos = _look({"id": "fedora", "version": "43"}, "fedora-43", session=session)
    assert repos.errors == [] and summary["ecosystem"] == "Fedora 43" and _proposed(found)["acl"] == "2.4.0-1.fc43"
    # a file that is not what its name says is not read
    session.files[base + "repodata/aa-updateinfo.xml.zst"] = b"not zstd"
    session.files[base + "repodata/repomd.xml"] = session.files[base + "repodata/repomd.xml"].replace(
        hashlib.sha256(packed).hexdigest().encode(), hashlib.sha256(b"not zstd").hexdigest().encode())
    assert _look({"id": "fedora", "version": "43"}, "fedora-43", session=session)[1]["reason"].endswith(
        "(dl.fedoraproject.org: the updateinfo could not be decompressed)")



def test_module_streams_on_two_more_real_images_a_stream_that_is_not_a_number_and_release_9():
    """#351. Two more of Oracle's own images, read as for #284 (their package database, with rpm itself, no
    container run): ghcr.io/oracle/oraclelinux8-golang ``ol8-20240118`` (Oracle Linux 8.9, the go-toolset module,
    whose stream is "ol8") and ghcr.io/oracle/oraclelinux9-nodejs ``18-20240125`` (Oracle Linux 9.3, nodejs:18).
    With Oracle's advisories of 2026-12-22 for those packages."""
    def look(os_, name, appstream):
        session = Published()
        session.add(OL.format(os_["version"].split(".")[0], "appstream"), appstream)
        host = _host(os_, name)
        found, summary = packages.host_findings(host, None, repos=Repositories(session=session))
        return host, {f.raw["package"]: f for f in found}, summary, session

    def newest(entries):
        """module stream -> the highest version of the package an advisory ships for it."""
        top: dict = {}
        for e in entries:
            if e["module"] not in top or package_versions.rpm_newer(e["evr"], top[e["module"]]):
                top[e["module"]] = e["evr"]
        return {module: evr[1] for module, evr in top.items()}

    # a stream that is not a number: go-toolset:ol8
    ol8 = {"id": "ol", "version": "8.9"}
    host, found, summary, session = look(ol8, "ol-8.9-golang", "ol8-appstream-golang")
    assert host["packages"]["modules"] == {name: "go-toolset:ol8" for name in ("delve", "go-toolset", "golang", "golang-bin", "golang-src")}
    assert summary["module_streams_compared"] == 3 and "module_streams_not_compared" not in summary
    assert found["golang"].title == "golang 1.20.10-1.module+el8.9.0+90068+08775a1f: 24 known vulnerabilities (15 high, 9 medium)"
    assert found["golang"].remediation.startswith("Update golang to 1.27.5-1.0.1.module+el8.10.0+91188+523a51ad or later.")
    assert found["delve"].remediation.startswith("Update delve to 1.27.2-1.0.1.module+el8.10.0+91188+523a51ad or later.")
    # every advisory that ships golang names that stream: the module has no other, and the fix is its newest build
    listed = Repositories(session=session).advisories(ol8, {"golang"}, streams=frozenset({"go-toolset:ol8"}))[("golang", False)]
    assert len(listed) == 42 and newest(listed) == {"go-toolset:ol8": "1.27.5"}
    # a host that does not say the stream: counted, not compared
    quiet = _host(ol8, "ol-8.9-golang", labels=False)
    found, summary = packages.host_findings(quiet, None, repos=Repositories(session=session))
    assert found == [] and summary["module_streams_not_compared"] == 3

    # release 9: nodejs:18
    ol9 = {"id": "ol", "version": "9.3"}
    host, found, summary, session = look(ol9, "ol-9.3-nodejs18", "ol9-appstream-nodejs18")
    assert set(host["packages"]["modules"].values()) == {"nodejs:18"} and summary["module_streams_compared"] == 2
    assert found["nodejs"].title == "nodejs 1:18.18.2-2.module+el9.2.0+21194+c0bbf6cf: 4 known vulnerabilities (2 high, 2 medium)"
    assert found["nodejs"].remediation.startswith("Update nodejs to 1:18.20.6-1.module+el9.5.0+90514+74072e0a or later.")
    assert sorted(a["id"] for a in found["nodejs"].raw["advisories"]) == [
        "ELSA-2024-1503", "ELSA-2024-2779", "ELSA-2024-6147", "ELSA-2025-1446"]
    # the same repository ships nodejs for four newer streams and, outside any module, the nodejs of the release:
    # the fix proposed is the newest build of the stream 18, and none of the others
    every = frozenset(f"nodejs:{stream}" for stream in (18, 20, 22, 24, 26))
    listed = Repositories(session=session).advisories(ol9, {"nodejs"}, streams=every)[("nodejs", False)]
    assert newest(listed) == {None: "16.20.2", "nodejs:18": "18.20.6", "nodejs:20": "20.20.2", "nodejs:22": "22.23.5",
                              "nodejs:24": "24.22.3", "nodejs:26": "26.15.0"}
