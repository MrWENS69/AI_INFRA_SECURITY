"""Server software without an OSV package, looked up in the NVD by CPE name (recorded answers)."""
import json
from pathlib import Path

from test_research_versions import Recorded as RecordedOsv

from aisec.collectors.intel import cpe, versions
from aisec.core import nvd
from aisec.core.models import Severity
from aisec.core.osv import OsvClient

FIX = Path(__file__).resolve().parent / "fixtures" / "correlate"
RECORDED = json.loads((FIX / "nvd-recorded.json").read_text())["cpe"]


class _Resp:
    def __init__(self, data):
        self.data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self.data


class RecordedNvd:
    """The NVD API as recorded: keeps every request (what is sent, and how often)."""

    def __init__(self):
        self.requests = []

    def get(self, url, params=None, headers=None, timeout=None):
        self.requests.append({"url": url, "params": dict(params or {}), "headers": dict(headers or {})})
        cves = RECORDED.get(params["cpeName"], [])
        return _Resp({"totalResults": len(cves), "vulnerabilities": [{"cve": c} for c in cves]})


def _client(session, tmp_path=None, **kw):
    clock = {"t": 1_000_000.0}
    slept = []

    def sleep(seconds):
        slept.append(seconds)
        clock["t"] += seconds

    client = nvd.NvdClient(session=session, cache_dir=tmp_path, api_key=kw.pop("api_key", ""), sleep=sleep,
                           now=lambda: clock["t"], **kw)
    return client, slept, clock


def _inventory():
    return {"format": "aisec-inventory", "cloud": "kubernetes", "cluster": "lab:6443", "pods": [
        {"namespace": "web", "name": "front-1", "images": ["nginx:1.18.0"]},
        {"namespace": "web", "name": "front-2", "images": ["docker.io/library/nginx:1.18.0-alpine"]},
        {"namespace": "web", "name": "legacy", "images": ["httpd:2.4.49"]},
        {"namespace": "cache", "name": "mc", "images": ["memcached:1.6.9"]},
        {"namespace": "db", "name": "pg", "images": ["postgres:16"]},                 # a major alone: not a version
        {"namespace": "edge", "name": "lb", "images": ["haproxy:2.8"]},               # floating: the latest 2.8.x
        {"namespace": "db", "name": "kv", "images": ["redis:7.2.4"]},                 # exact, nothing recorded for it
        {"namespace": "apps", "name": "tool", "images": ["registry.example.com/team/tool:1.2.3"]}]}


def test_cves_of_a_version_with_the_fix_and_without_the_unbounded_ones():
    cves = RECORDED["cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"]
    found, unbounded = nvd.advisories(cves, "f5", "nginx", "1.18.0")
    assert unbounded == 0 and [a["id"] for a in found] == [c["id"] for c in cves] and len(found) == 6
    resolver = next(a for a in found if a["id"] == "CVE-2021-23017")
    assert resolver["fixed"] == "1.20.1" and resolver["severity"] == Severity.HIGH and resolver["score"] == 7.7
    assert resolver["links"] == ["https://nvd.nist.gov/vuln/detail/CVE-2021-23017"]
    # Apache 2.4.49: the two path traversals are kept; two CVEs filed against every version, without a bound, are not
    apache = RECORDED["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"]
    found, unbounded = nvd.advisories(apache, "apache", "http_server", "2.4.49")
    assert [a["id"] for a in found] == ["CVE-2021-41773", "CVE-2021-42013"] and unbounded == 2
    assert all(a["severity"] == Severity.CRITICAL for a in found)
    assert nvd.advisories(apache, "f5", "nginx", "1.18.0") == ([], 4)   # another product's CPE names nothing here


def test_requests_are_spaced_cached_and_carry_nothing_else(tmp_path):
    session = RecordedNvd()
    client, slept, clock = _client(session, tmp_path)
    assert len(client.cves("f5", "nginx", "1.18.0")) == 6 and len(client.cves("memcached", "memcached", "1.6.9")) == 5
    assert slept and 6 <= slept[0] <= 6.5                         # 5 requests per 30 seconds without a key
    assert [r["params"]["cpeName"] for r in session.requests] == [
        "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*", "cpe:2.3:a:memcached:memcached:1.6.9:*:*:*:*:*:*:*"]
    assert all(r["headers"] == {} and set(r["params"]) == {"cpeName", "resultsPerPage", "startIndex"} for r in session.requests)
    client.cves("f5", "nginx", "1.18.0")
    assert len(session.requests) == 2                              # answered from the cache
    clock["t"] += 25 * 3600
    client.cves("f5", "nginx", "1.18.0")
    assert len(session.requests) == 3                              # a day later: asked again
    keyed, slept, _ = _client(RecordedNvd(), api_key="k" * 8)
    keyed.cves("f5", "nginx", "1.18.0"), keyed.cves("memcached", "memcached", "1.6.9")
    assert slept and slept[0] < 1 and keyed.session.requests[0]["headers"] == {"apiKey": "k" * 8}


def test_exact_versions_only():
    assert cpe.exact("nginx", "1.18.0") and not cpe.exact("nginx", "1.27") and not cpe.exact("nginx", "1")
    assert cpe.exact("postgres", "13.2") and not cpe.exact("postgres", "16")   # two parts are exact since PostgreSQL 10
    assert not cpe.exact("some-app", "1.2.3")
    assert all(len(spec) == 4 and spec[3] in (2, 3) for spec in cpe.PRODUCTS.values())
    assert not set(cpe.PRODUCTS) & set(versions.IMAGES)   # a product is looked up in one place, not two
    assert cpe.exact("openssh", "9.6p1") and cpe.exact("openssh", "8.7") and not cpe.exact("openssh", "9")


def test_research_versions_with_the_nvd(tmp_path):
    session = RecordedNvd()
    client, _, _ = _client(session, tmp_path)
    doc = versions.correlate([_inventory()], OsvClient(session=RecordedOsv()), kev={"CVE-2021-41773"}, nvd=client)
    found = {f["resource"]: f for f in doc["findings"]}
    assert set(found) == {"nginx@1.18.0", "httpd@2.4.49", "memcached@1.6.9"}   # Redis 7.2.4: asked, nothing recorded
    nginx = found["nginx@1.18.0"]
    assert nginx["source"] == "nvd" and nginx["rule_id"] == "component-vulnerable-version" and "nvd" in nginx["tags"]
    assert nginx["title"].startswith("nginx 1.18.0: 6 known vulnerabilities (5 high, 1 medium)")
    assert nginx["raw"]["where"] == ["lab:6443: pod web/front-1", "lab:6443: pod web/front-2"]   # one finding, both pods
    assert nginx["location"] == "lab:6443: pod web/front-1 (+1 more)" and "CVSS base scores" in nginx["description"]
    assert nginx["remediation"].startswith("Update nginx to 1.26.3 or later")
    apache = found["httpd@2.4.49"]
    assert Severity.parse(apache["severity"]) == Severity.CRITICAL and "kev" in apache["tags"]
    assert "1 exploited in the wild (CISA KEV)" in apache["title"] and "2 more CVEs are filed against every version" in apache["description"]
    # what was looked up, and what was not, with the reason
    assert {c["product"]: c.get("cpe") for c in doc["looked_up"]} == {
        "nginx": "f5:nginx", "httpd": "apache:http_server", "memcached": "memcached:memcached", "redis": "redis:redis"}
    assert {u["name"]: u["reason"] for u in doc["not_looked_up"]} == {
        "haproxy": versions.FLOATING, "team/tool": versions.NO_PACKAGE}
    # only a vendor, a product and a version were sent
    sent = json.dumps(session.requests)
    assert "lab:6443" not in sent and "front-1" not in sent and "registry.example.com" not in sent


def test_without_the_flag_the_nvd_is_not_asked(tmp_path, capsys, monkeypatch):
    from aisec.cli import main

    inv = tmp_path / "k8s.json"
    inv.write_text(json.dumps(_inventory()))
    monkeypatch.setattr(versions, "OsvClient", lambda cache_dir=None: OsvClient(session=RecordedOsv()))
    doc = versions.correlate([_inventory()], OsvClient(session=RecordedOsv()))
    assert doc["findings"] == [] and {u["name"]: u["reason"] for u in doc["not_looked_up"]}["nginx"].startswith("in the NVD only")
    assert main(["research", "versions", str(inv), "--intel", str(tmp_path / "none"), "--cache", str(tmp_path)]) == 0
    printed = capsys.readouterr().out
    assert "4 known to the NVD only (add --nvd), not looked up: httpd 2.4.49, memcached 1.6.9, nginx 1.18.0, redis 7.2.4" in printed
    session = RecordedNvd()
    monkeypatch.setattr(versions, "NvdClient", lambda cache_dir=None: _client(session, tmp_path)[0])
    assert main(["research", "versions", str(inv), "--intel", str(tmp_path / "none"), "--cache", str(tmp_path), "--nvd",
                 "--fail-on", "critical"]) == 1
    printed = capsys.readouterr().out
    assert "[CRITICAL] Apache HTTP Server 2.4.49: 2 known vulnerabilities (2 critical)" in printed and len(session.requests) == 4
    assert "4 product version(s) looked up in OSV (0) and the NVD (4): 3 with known vulnerabilities" in printed


# ---------------------------------------------------------------- versions a service states itself (#230)
def test_what_a_banner_says_and_who_built_it():
    assert cpe.from_banner("SSH-2.0-OpenSSH_9.6p1") == ("openssh", "9.6p1", "")
    assert cpe.from_banner("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5") == ("openssh", "9.6p1", "Ubuntu-3ubuntu13.5")
    assert cpe.from_banner("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3") == ("openssh", "9.2p1", "Debian-2+deb12u3")
    assert cpe.from_banner("SSH-2.0-OpenSSH_8.7") == ("openssh", "8.7", "")           # what a Red Hat family host shows too
    assert cpe.from_banner("nginx/1.18.0") == ("nginx", "1.18.0", "") and cpe.from_banner("nginx/1.18.0 (Ubuntu)")[2] == "Ubuntu"
    assert cpe.from_banner("Apache/2.4.49 (Unix)") == ("httpd", "2.4.49", "")         # built from the sources
    assert cpe.from_banner("Apache/2.4.62 (Rocky Linux)") == ("httpd", "2.4.62", "Rocky Linux")
    assert cpe.from_banner("Apache/2.4.58 (Win64) OpenSSL/3.1.3 PHP/8.2.12") == ("httpd", "2.4.58", "")
    assert cpe.from_banner("PHP/8.0.1") == ("php", "8.0.1", "") and cpe.from_banner("PHP/8.1.2-1ubuntu2.14") == ("php", "8.1.2", "1ubuntu2.14")
    for other in ("SSH-2.0-dropbear_2022.83", "SSH-2.0-OpenSSH_for_Windows_9.5", "nginx", "Apache", "cloudflare",
                  "220 mail.example.com ESMTP Postfix", "", None):
        assert cpe.from_banner(other) is None, other


def _banners():
    network = {"format": "aisec-network-inventory", "hosts": [
        {"ip": "192.0.2.10", "public": True, "ports": [{"port": 22, "service": "ssh", "banner": "SSH-2.0-OpenSSH_9.6p1"}]},
        {"ip": "192.0.2.11", "public": False, "ports": [
            {"port": 22, "service": "ssh", "banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"},
            {"port": 2222, "service": "unknown", "banner": "SSH-2.0-OpenSSH_9.6p1"},
            {"port": 25, "service": "smtp", "banner": "220 mail.example.com ESMTP Postfix"}]}]}
    upstream = {"format": "aisec-web-inventory", "url": "https://shop.example.com/",
                "home": {"status": 200, "headers": {"server": "nginx/1.18.0", "x-powered-by": "PHP/8"}}}
    packaged = {"format": "aisec-web-inventory", "url": "https://blog.example.com/",
                "home": {"status": 200, "headers": {"server": "Apache/2.4.52 (Ubuntu)"}}}
    return [network, upstream, packaged]


def test_an_upstream_banner_is_looked_up_and_a_distribution_build_is_not(tmp_path):
    session = RecordedNvd()
    client, _, _ = _client(session, tmp_path)
    doc = versions.correlate(_banners(), OsvClient(session=RecordedOsv()), nvd=client)
    found = {f["resource"]: f for f in doc["findings"]}
    assert set(found) == {"openssh@9.6p1", "nginx@1.18.0"}
    ssh = found["openssh@9.6p1"]
    assert ssh["title"].startswith("OpenSSH 9.6p1: 4 known vulnerabilities (1 critical, 2 high, 1 medium)")
    assert ssh["raw"]["where"] == ["192.0.2.10:22", "192.0.2.11:2222"] and "banner" in ssh["tags"]   # both, one finding
    assert "states in its banner" in ssh["description"] and "aisec recon host" in ssh["description"]
    assert "2 more CVEs are filed against every version" in ssh["description"] and "CVE-2024-6387" in ssh["cves"]
    assert ssh["remediation"].startswith("Update OpenSSH to 10.4 or later")
    assert "banner" in found["nginx@1.18.0"]["tags"] and found["nginx@1.18.0"]["raw"]["where"] == ["https://shop.example.com/"]
    # the NVD's dictionary form: version 9.6, update p1
    assert [r["params"]["cpeName"] for r in session.requests] == [
        "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*", "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*"]
    # what a distribution built is not asked, and the reason says where to look
    left = {(u["name"], u["version"]): u["reason"] for u in doc["not_looked_up"]}
    assert left == {
        ("openssh", "9.6p1"): "distribution build (Ubuntu-3ubuntu13.5): its fixes are backported, use the host package lookup",
        ("httpd", "2.4.52"): "distribution build (Ubuntu): its fixes are backported, use the host package lookup"}
    # "PHP/8" and the mail server's greeting state no version that can be looked up: they are not read
    sent = json.dumps(session.requests)
    assert "192.0.2" not in sent and "example.com" not in sent
    # without --nvd nothing is asked and the banners are listed as known to the NVD only
    quiet = versions.correlate(_banners(), OsvClient(session=RecordedOsv()))
    assert quiet["findings"] == [] and {u["reason"] for u in quiet["not_looked_up"] if u["name"] in ("nginx",)} == {
        "in the NVD only: run with --nvd"}


def test_cli_says_where_to_look_for_a_distribution_build(tmp_path, capsys, monkeypatch):
    from aisec.cli import main

    files = []
    for n, inv in enumerate(_banners()):
        files.append(tmp_path / f"inv{n}.json")
        files[-1].write_text(json.dumps(inv))
    session = RecordedNvd()
    monkeypatch.setattr(versions, "OsvClient", lambda cache_dir=None: OsvClient(session=RecordedOsv()))
    monkeypatch.setattr(versions, "NvdClient", lambda cache_dir=None: _client(session, tmp_path)[0])
    assert main(["research", "versions", *map(str, files), "--intel", str(tmp_path / "none"), "--cache", str(tmp_path), "--nvd"]) == 0
    printed = capsys.readouterr().out
    assert "[CRITICAL] OpenSSH 9.6p1: 4 known vulnerabilities" in printed
    assert "2 built by a distribution, which backports fixes (look the host's packages up instead: aisec recon host), " \
           "not looked up: httpd 2.4.52, openssh 9.6p1" in printed


def test_a_gitlab_server_is_looked_up_for_its_own_edition(tmp_path):
    """64 of the 351 CVEs of GitLab 17.0.0 are filed against the Enterprise Edition only: a Community server has none of
    them. Two real records, one of each kind."""
    def cves(*inventories):
        client, _, _ = _client(RecordedNvd(), tmp_path)
        doc = versions.correlate(list(inventories), OsvClient(session=RecordedOsv()), nvd=client)
        return {f["title"].split(" is ")[0].split(" has ")[0]: sorted(f["cves"]) for f in doc["findings"]}, doc

    def server(version, enterprise, name="gitlab.example.com"):
        return {"format": "aisec-gitlab-posture", "server": name, "instance": {"version": version, "enterprise": enterprise}}

    both, paid = "CVE-2024-4835", "CVE-2024-6323"
    for inventory, expected in ((server("17.0.0", False), [both]), (server("17.0.0-ee", True), [both, paid])):
        found, doc = cves(inventory)
        assert list(found.values()) == [expected], found
        assert doc["looked_up"][0]["where"] == ["gitlab.example.com"]
    images = {"format": "aisec-inventory", "pods": [{"namespace": "ci", "name": "gl", "images": ["gitlab/gitlab-ce:17.0.0-ce.0"]}]}
    found, doc = cves(images)
    assert list(found.values()) == [[both]] and "Community Edition" in doc["findings"][0]["title"]
    # the same version in both editions: two findings; gitlab.com is not the reader's to update
    assert len(cves(server("17.0.0", False), server("17.0.0-ee", True, "gl2.example.com"))[1]["findings"]) == 2
    assert cves(server("17.0.0-pre", True, "gitlab.com"))[1]["findings"] == []
