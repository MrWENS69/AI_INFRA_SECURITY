"""Vulnerability feeds: public exploits, NVD records, GitHub advisories, and what triage makes of them (no network)."""
import json

import pytest
import requests
from conftest import FIXTURES

from aisec.collectors.base import check
from aisec.collectors.images import research
from aisec.core import feeds
from aisec.core.intel import EPSS_URL, KEV_URL, ThreatIntel
from aisec.core.kb import KnowledgeBase
from aisec.core.models import Finding, Severity
from aisec.core.triage import TriageAgent

INTEL = FIXTURES / "intel"


class FakeResponse:
    def __init__(self, text="", status=200, links=None, headers=None):
        self.text, self.status_code, self.links = text, status, links or {}
        self.headers = headers or {}           # a real response always has them

    def json(self):
        return json.loads(self.text)

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code}")


def fake_get(routes, calls=None):
    def get(url, timeout=None, params=None, headers=None):
        if calls is not None:
            calls.append({"url": url, "params": params, "headers": headers or {}})
        route = routes[url]
        return route(params) if callable(route) else route
    return get


def exploit_routes():
    return {feeds.METASPLOIT_URL: FakeResponse((INTEL / "metasploit_modules.json").read_text()),
            feeds.EXPLOITDB_URL: FakeResponse((INTEL / "files_exploits.csv").read_text()),
            feeds.NUCLEI_CVES_URL: FakeResponse((INTEL / "nuclei_cves.json").read_text())}


def test_parsers():
    msf = feeds.parse_metasploit(json.loads((INTEL / "metasploit_modules.json").read_text()))
    assert msf["CVE-2021-44228"] == ["exploit/multi/http/log4shell_header_injection"]
    assert msf["CVE-2014-0160"] == ["auxiliary/scanner/ssl/openssl_heartbleed"]
    assert "CVE-2099-0001" not in msf                     # post modules are not exploits
    edb = feeds.parse_exploitdb((INTEL / "files_exploits.csv").read_text())
    assert edb == {"CVE-2021-44228": ["EDB-50592"], "CVE-2023-1111": ["EDB-51193"]}
    nuclei = feeds.parse_nuclei_cves((INTEL / "nuclei_cves.json").read_text())
    assert nuclei["CVE-2024-2222"] == ["http/cves/2024/CVE-2024-2222.yaml"] and len(nuclei) == 2


def test_update_exploits_keeps_a_failing_source(tmp_path, monkeypatch):
    monkeypatch.setattr(feeds.requests, "get", fake_get(exploit_routes()))
    assert feeds.update_exploits(tmp_path) == {"metasploit": 3, "exploitdb": 2, "nuclei": 2}
    routes = exploit_routes()
    routes[feeds.METASPLOIT_URL] = FakeResponse("", status=503)
    monkeypatch.setattr(feeds.requests, "get", fake_get(routes))
    assert feeds.update_exploits(tmp_path)["metasploit"] == -1
    index = json.loads((tmp_path / "exploits.json").read_text())
    assert index["CVE-2021-44228"]["metasploit"] == ["exploit/multi/http/log4shell_header_injection"]  # kept
    assert index["CVE-2021-44228"]["exploitdb"] == ["EDB-50592"]


def test_exploit_maturity_and_ransomware(tmp_path, monkeypatch):
    monkeypatch.setattr(feeds.requests, "get", fake_get(exploit_routes()))
    feeds.update_exploits(tmp_path)
    (tmp_path / "kev.json").write_text(json.dumps({"vulnerabilities": [
        {"cveID": "CVE-2021-44228", "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2014-0160", "knownRansomwareCampaignUse": "Unknown"}]}))
    intel = ThreatIntel.load(tmp_path)
    assert intel.exploit(["CVE-2021-44228"])[0] == "mature"
    assert intel.exploit(["CVE-2014-0160"]) == ("poc", "Metasploit auxiliary/scanner/ssl/openssl_heartbleed (CVE-2014-0160)")
    assert intel.exploit(["CVE-2023-1111"]) == ("poc", "Exploit-DB EDB-51193 (CVE-2023-1111)")
    assert intel.exploit(["CVE-2024-2222"])[1].startswith("nuclei template")
    assert intel.exploit(["CVE-2000-0001"]) == ("", "")
    assert intel.is_ransomware(["CVE-2021-44228"]) and not intel.is_ransomware(["CVE-2014-0160"])


def test_triage_ranks_a_weaponized_exploit_higher(tmp_path, monkeypatch):
    monkeypatch.setattr(feeds.requests, "get", fake_get(exploit_routes()))
    feeds.update_exploits(tmp_path)
    triage = TriageAgent(ThreatIntel.load(tmp_path))

    def finding(cve):
        return Finding(source="trivy", rule_id=cve, title=f"{cve} in a library", severity=Severity.HIGH,
                       resource="app:lib", cves=[cve])

    weaponized, unknown = triage.assess(finding("CVE-2021-44228")), triage.assess(finding("CVE-2000-0001"))
    assert weaponized.score == unknown.score + 20
    assert any("Metasploit module exploit/multi/http/log4shell_header_injection" in r for r in weaponized.reasons)
    poc = triage.assess(finding("CVE-2023-1111"))
    assert poc.score == unknown.score + 10 and any("Exploit-DB EDB-51193" in r for r in poc.reasons)
    # what the scanner says wins when it says more (nuclei reports "mature" for KEV templates)
    told = finding("CVE-2023-1111")
    told.exploit_maturity = "mature"
    assert triage.assess(told).score == unknown.score + 20


def test_nvd_records_are_fetched_once_with_the_rate_limit(tmp_path, monkeypatch):
    calls, sleeps = [], []
    page = FakeResponse((INTEL / "nvd_cve.json").read_text())
    monkeypatch.setattr(feeds.requests, "get", fake_get({feeds.NVD_URL: lambda params: page}, calls))
    assert feeds.update_nvd(tmp_path, ["CVE-2024-2222", "CVE-2024-9999", "not-a-cve"], api_key="",
                            sleep=sleeps.append) == 1          # the second CVE is not in the response
    assert [c["params"] for c in calls] == [{"cveId": "CVE-2024-2222"}, {"cveId": "CVE-2024-9999"}]
    assert sleeps == [6.5] and "apiKey" not in calls[0]["headers"]
    record = json.loads((tmp_path / "nvd.json").read_text())["CVE-2024-2222"]
    assert record == {"cvss": 9.8, "cvss_version": "3.1", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                      "cwes": ["CWE-78"], "published": "2024-03-01", "status": "Analyzed"}
    calls.clear()
    feeds.update_nvd(tmp_path, ["CVE-2024-2222"], api_key="key", sleep=sleeps.append)
    assert calls == []                                          # cached: never fetched twice
    feeds.update_nvd(tmp_path, ["CVE-2024-9999"], api_key="key", sleep=sleeps.append)
    assert calls[0]["headers"] == {"apiKey": "key"}
    assert ThreatIntel.load(tmp_path).record(["CVE-2024-2222"])["cvss"] == 9.8


def test_github_advisories_incremental(tmp_path, monkeypatch):
    calls = []
    p1 = FakeResponse((INTEL / "ghsa_page1.json").read_text(), links={"next": {"url": "https://api.github.com/advisories?page=2"}})
    p2 = FakeResponse((INTEL / "ghsa_page2.json").read_text())
    monkeypatch.setattr(feeds.requests, "get", fake_get({feeds.GHSA_URL: p1, "https://api.github.com/advisories?page=2": p2}, calls))
    assert feeds.update_ghsa(tmp_path, token="t") == 2
    assert calls[0]["params"]["type"] == "reviewed" and "updated" not in calls[0]["params"]
    assert calls[0]["headers"]["Authorization"] == "Bearer t" and calls[1]["params"] is None
    state = json.loads((tmp_path / "ghsa.json").read_text())
    assert state["since"] == "2026-12-20"
    assert state["cves"]["CVE-2025-3333"]["cvss"] == 9.1 and state["cves"]["CVE-2025-3333"]["ecosystems"] == ["npm"]
    assert state["cves"]["CVE-2025-4444"]["cvss"] == 8.7       # CVSS v4 preferred, CVE from the identifiers
    calls.clear()
    monkeypatch.setattr(feeds.requests, "get", fake_get({feeds.GHSA_URL: FakeResponse("[]")}, calls))
    feeds.update_ghsa(tmp_path, token="")
    assert calls[0]["params"]["updated"] == ">=2026-12-20" and "Authorization" not in calls[0]["headers"]
    intel = ThreatIntel.load(tmp_path)
    assert intel.records["CVE-2025-3333"]["source"] == "ghsa"


def test_a_new_weaponized_exploit_is_an_event(tmp_path, monkeypatch):
    kb = KnowledgeBase(tmp_path / "kb.db")
    f = Finding(source="osv", rule_id="CVE-2023-1111", title="SQL injection in example-cms", severity=Severity.HIGH,
                resource="example-cms@1.0", cves=["CVE-2023-1111"])
    run = kb.start_run(["test"])
    kb.record_findings(run, [f])
    old = ThreatIntel(exploits={"CVE-2023-1111": {"exploitdb": ["EDB-51193"]}})
    new = ThreatIntel(exploits={"CVE-2023-1111": {"exploitdb": ["EDB-51193"], "metasploit": ["exploit/unix/webapp/example_sqli"]}})
    events = research.intel_changes(old, new, kb.open_findings())
    assert events == [{"cve": "CVE-2023-1111", "change": "exploit", "before": "poc",
                       "after": "Metasploit module exploit/unix/webapp/example_sqli (CVE-2023-1111)",
                       "findings": [f.fingerprint]}]
    assert research.intel_changes(ThreatIntel(), new, kb.open_findings()) == []   # first download: no news


def test_intel_collector_and_command_options():
    check({"kind": "intel", "exploits": False, "nvd": True, "ghsa": True})
    with pytest.raises(ValueError):
        check({"kind": "intel", "nvdd": True})
    from aisec.cli import build_parser
    args = build_parser().parse_args(["intel", "update", "--nvd", "--ghsa", "--no-exploits"])
    assert args.nvd and args.ghsa and args.no_exploits


def test_intel_summary_and_json(tmp_path, monkeypatch, capsys):
    from aisec.cli import main

    kb = KnowledgeBase(tmp_path / "kb.db")
    f = Finding(source="osv", rule_id="CVE-2023-1111", title="SQL injection in example-cms | <b>x</b>",
                severity=Severity.HIGH, resource="example-cms@1.0", cves=["CVE-2023-1111"])
    kb.record_findings(kb.start_run(["test"]), [f])
    event = {"cve": "CVE-2023-1111", "change": "exploit", "before": "poc",
             "after": "Metasploit module exploit/unix/webapp/example_sqli (CVE-2023-1111)", "findings": [f.fingerprint]}
    fake = {"kev": 1200, "epss": 1, "exploits": {"metasploit": 3, "exploitdb": -1}, "nvd": 0, "ghsa": 0,
            "first_time": False, "events": [event], "slack": []}
    monkeypatch.setattr(research, "update_intel", lambda *a, **kw: fake)
    summary, out = tmp_path / "intel.md", tmp_path / "intel.json"
    # Exploit-DB was not updated: everything else is done and written, and the command exits 2 (#382)
    assert main(["intel", "update", "--dir", str(tmp_path / "intel"), "--kb", str(tmp_path / "kb.db"),
                 "--summary", str(summary), "--json-out", str(out)]) == 2
    printed = capsys.readouterr()
    assert "not updated: public exploits from exploitdb: what they hold was not compared" in printed.err
    text = summary.read_text()
    assert "**Not updated: public exploits from exploitdb.**" in text
    assert "1 change(s) on open findings" in text and "weaponized public exploit" in text
    assert "exploitdb: not updated" in text and "<b>" not in text        # scanner text is neutralized
    assert json.loads(out.read_text())["events"] == [event] and "slack" not in json.loads(out.read_text())
    assert "No change for open findings" in research.intel_summary({**fake, "events": []}, {})


def test_a_new_kev_entry_on_a_dependency_is_reported_the_same_day(tmp_path):
    """What the daily run posts: a CVE of an open finding (here a dependency advisory) that enters KEV today."""
    kb = KnowledgeBase(tmp_path / "kb.db")
    dep = Finding(source="osv", rule_id="GHSA-aaaa-bbbb-cccc", title="example-lib 1.0: prototype pollution",
                  severity=Severity.MEDIUM, resource="pkg:npm/example-lib@1.0", cves=["CVE-2025-3333"])
    kb.record_findings(kb.start_run(["osv"]), [dep])
    yesterday, today = ThreatIntel(kev={"CVE-2020-0001"}), ThreatIntel(kev={"CVE-2020-0001", "CVE-2025-3333"})
    events = research.intel_changes(yesterday, today, kb.open_findings())
    assert [e["change"] for e in events] == ["kev"] and events[0]["findings"] == [dep.fingerprint]
    summary = research.intel_summary({"kev": 2, "epss": 0, "events": events}, {dep.fingerprint: dep.title})
    assert "now exploited in the wild" in summary and "CISA KEV" in summary and "example-lib 1.0" in summary
    assert TriageAgent(today).assess(dep).score > TriageAgent(yesterday).assess(dep).score


def test_an_update_names_the_sources_it_could_not_download(tmp_path, monkeypatch, capsys):
    """#382. Measured with the three exploit sources and the GitHub advisories pointed at a closed port: the command
    exited 0, printed "GitHub advisories: 0 read", and its summary had no line for the advisories."""
    from aisec.cli import main

    base = {"kev": 1200, "epss": 0, "exploits": {"metasploit": 3, "exploitdb": 2, "nuclei": 2}, "nvd": 0, "ghsa": 40,
            "first_time": False, "events": [], "slack": []}
    assert research.not_updated(base) == [] and research.not_updated({"kev": 1, "events": []}) == []
    failed = {**base, "exploits": {"metasploit": -1, "exploitdb": 2, "nuclei": -1}, "ghsa": -1, "nvd_failed": 3,
              "atlas": {"techniques": -1}}
    assert research.not_updated(failed) == ["public exploits from metasploit", "public exploits from nuclei",
                                            "NVD (3 CVE record(s) not fetched)", "GitHub advisories", "MITRE ATLAS"]
    text = research.intel_summary(failed, {})
    assert "- GitHub advisories: not updated (previous kept)" in text and "- GitHub advisories: -1" not in text
    assert "**Not updated: public exploits from metasploit, public exploits from nuclei, NVD" in text
    assert "threshold in what could be updated." in text
    clean = research.intel_summary(base, {})
    assert "- GitHub advisories: 40 read" in clean and "Not updated" not in clean and "EPSS threshold." in clean

    # the command: every source answered -> 0 and the same lines as before; one that did not -> 2, the rest done
    args = ["intel", "update", "--dir", str(tmp_path / "intel"), "--kb", str(tmp_path / "kb.db"), "--ghsa",
            "--summary", str(tmp_path / "intel.md")]
    monkeypatch.setattr(research, "update_intel", lambda *a, **kw: dict(base))
    assert main(args) == 0
    printed = capsys.readouterr()
    assert "GitHub advisories: 40 read" in printed.out and printed.err == ""
    assert "no change in KEV / EPSS / exploits for open findings\n" in printed.out
    monkeypatch.setattr(research, "update_intel", lambda *a, **kw: dict(failed))
    assert main(args) == 2
    printed = capsys.readouterr()
    assert "GitHub advisories: not updated (previous kept)" in printed.out and "0 read" not in printed.out
    assert "no change in KEV / EPSS / exploits for open findings in what could be updated" in printed.out
    assert printed.err.startswith("not updated: public exploits from metasploit")
    assert "**Not updated:" in (tmp_path / "intel.md").read_text()      # the summary was still written


def test_update_intel_marks_the_advisories_and_the_cve_records_it_could_not_fetch(tmp_path, monkeypatch):
    routes = exploit_routes()
    routes[KEV_URL] = FakeResponse(json.dumps({"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}))
    routes[EPSS_URL] = lambda params: FakeResponse(json.dumps({"data": []}))
    routes[feeds.NVD_URL] = lambda params: FakeResponse("", status=503)
    routes[feeds.GHSA_URL] = FakeResponse("", status=503)
    monkeypatch.setattr(feeds.requests, "get", fake_get(routes))      # KEV and EPSS go through the same function
    monkeypatch.setattr(feeds.time, "sleep", lambda s: None)
    kb = KnowledgeBase(tmp_path / "kb.db")
    kb.record_findings(kb.start_run(["test"]), [Finding(source="osv", rule_id="CVE-2023-1111", title="x",
                                                        severity=Severity.HIGH, resource="lib@1.0",
                                                        cves=["CVE-2023-1111"])])
    result = research.update_intel(tmp_path / "intel", kb, nvd=True, ghsa=True)
    assert result["ghsa"] == -1 and result["nvd_failed"] == 1 and result["nvd"] == 0
    assert research.not_updated(result) == ["NVD (1 CVE record(s) not fetched)", "GitHub advisories"]
    missed: list = []
    assert feeds.update_nvd(tmp_path / "intel", ["CVE-2024-9999"], api_key="", sleep=lambda s: None, failed=missed) == 0
    assert missed == ["CVE-2024-9999"]


def test_a_download_is_tried_once_more_before_a_source_is_given_up(tmp_path, monkeypatch):
    """#384. Measured with a local server whose first answer to each source is a 503: the three exploit sources
    were "not updated", and since #382 that fails the update."""
    calls: list = []
    answers = {"flaky": [FakeResponse("", status=503), FakeResponse("ok")],
               "down": [FakeResponse("", status=503), FakeResponse("", status=502)],
               "gone": [FakeResponse("", status=404)],
               "reset": [requests.ConnectionError("reset by peer"), FakeResponse("ok")],
               "slow": [requests.Timeout("timed out"), requests.Timeout("timed out")]}

    def get(url, timeout=None, **kw):
        calls.append(url)
        answer = answers[url].pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(feeds.requests, "get", get)
    pauses: list = []
    monkeypatch.setattr(feeds.time, "sleep", pauses.append)
    monkeypatch.setattr(feeds, "RETRY_PAUSE", 3.0)
    assert feeds.fetch("flaky", 5).text == "ok" and calls == ["flaky", "flaky"] and pauses == [3.0]
    with pytest.raises(requests.HTTPError, match="502"):
        feeds.fetch("down", 5)                             # failed twice: given up, as before
    assert calls.count("down") == 2
    with pytest.raises(requests.HTTPError, match="404"):
        feeds.fetch("gone", 5)                             # an answer: not tried again
    assert calls.count("gone") == 1
    assert feeds.fetch("reset", 5).text == "ok" and calls.count("reset") == 2
    with pytest.raises(requests.Timeout):
        feeds.fetch("slow", 5)
    assert calls.count("slow") == 2 and pauses == [3.0] * 4

    # a server that says when to come back is listened to, within a limit (#402)
    del pauses[:]
    for name, asked in (("asked-7", "7"), ("asked-600", "600"), ("asked-a-date", "Wed, 23 Dec 2026 07:28:00 GMT")):
        answers[name] = [FakeResponse("", status=429, headers={"Retry-After": asked}), FakeResponse("ok")]
        assert feeds.fetch(name, 5).text == "ok"
    assert pauses == [7.0, feeds.RETRY_AFTER_MAX, 3.0]     # seconds as asked, capped; a date: the usual pause

    # CISA KEV goes through it: one failed request no longer stops the whole update
    from aisec.core.intel import update_kev

    answers[KEV_URL] = [FakeResponse("", status=503),
                        FakeResponse(json.dumps({"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}))]
    assert update_kev(tmp_path) == 1 and calls.count(KEV_URL) == 2
    # an exploit source that answers at the second request is updated; one that fails twice is still reported
    monkeypatch.setattr(feeds.requests, "get", fake_get(exploit_routes()))
    assert feeds.update_exploits(tmp_path) == {"metasploit": 3, "exploitdb": 2, "nuclei": 2}
    flaky = {url: [FakeResponse("", status=503), page] for url, page in exploit_routes().items()}
    flaky[feeds.NUCLEI_CVES_URL] = [FakeResponse("", status=503), FakeResponse("", status=503)]
    monkeypatch.setattr(feeds.requests, "get", lambda url, timeout=None, **kw: flaky[url].pop(0))
    assert feeds.update_exploits(tmp_path) == {"metasploit": 3, "exploitdb": 2, "nuclei": -1}
