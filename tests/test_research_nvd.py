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
