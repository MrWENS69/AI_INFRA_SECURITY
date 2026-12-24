"""Research Agent: SBOM -> OSV advisories, CVSS, alias merging, KEV/EPSS changes. Fixture: real OSV.dev answers."""
import json
from pathlib import Path

import pytest

from aisec import ingest
from aisec.cli import main
from aisec.collectors.images.research import (
    OsvClient,
    cvss3_score,
    intel_changes,
    osv_findings,
    osv_severity,
    parse_purl,
    sbom_purls,
    upgrade_plan,
)
from aisec.core.intel import ThreatIntel
from aisec.core.models import Finding, Severity
from aisec.core.notify import NotifyAgent

FIX = Path(__file__).resolve().parent / "fixtures/osv"
OSV = json.loads((FIX / "osv-responses.json").read_text())


class _Resp:
    def __init__(self, data):
        self.data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self.data


class FakeOsv:
    """Serves the recorded OSV.dev answers; records what would have left the machine."""

    def __init__(self):
        self.sent = []

    def post(self, url, json=None, timeout=None):
        self.sent.append(json)
        by_purl = {q["package"]["purl"]: r for q, r in zip(
            [{"package": {"purl": p}} for p in ("pkg:pypi/jinja2@2.10", "pkg:npm/lodash@4.17.15",
                                                 "pkg:pypi/pyyaml@6.0.3")], OSV["querybatch"]["results"])}
        return _Resp({"results": [by_purl.get(q["package"]["purl"], {}) for q in json["queries"]]})

    def get(self, url, timeout=None):
        return _Resp(OSV["vulns"][url.rsplit("/", 1)[1]])


def test_sbom_and_purl_parsing():
    assert sbom_purls(json.loads((FIX / "sbom.cdx.json").read_text())) == [
        "pkg:npm/lodash@4.17.15", "pkg:pypi/jinja2@2.10", "pkg:pypi/pyyaml@6.0.3"]
    spdx = {"spdxVersion": "SPDX-2.3", "packages": [{"externalRefs": [
        {"referenceType": "purl", "referenceLocator": "pkg:golang/github.com/x/y@v1.2.3"}]}]}
    assert sbom_purls(spdx) == ["pkg:golang/github.com/x/y@v1.2.3"]
    assert parse_purl("pkg:npm/%40babel/core@7.0.0?arch=x#sub") == ("npm", "@babel/core", "7.0.0")
    with pytest.raises(ValueError):
        sbom_purls({"something": "else"})


@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", 5.3),   # lodash ReDoS (GHSA-29mw-wpgm-hmr9)
    ("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_cvss3_reference_scores(vector, score):
    assert cvss3_score(vector) == score


def test_cvss_v4_and_garbage_are_not_scored():
    assert cvss3_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") is None
    assert cvss3_score("CVSS:3.1/AV:X") is None
    assert osv_severity([{"severity": [{"score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}])[0] == Severity.CRITICAL
    assert osv_severity([{}])[0] == Severity.MEDIUM


def test_osv_findings_merge_aliases_and_plan(tmp_path):
    fake = FakeOsv()
    findings = osv_findings(sbom_purls(json.loads((FIX / "sbom.cdx.json").read_text())),
                            OsvClient(session=fake, cache_dir=tmp_path), location="sbom.cdx.json")
    # 12 jinja2 ids (GHSA + PYSEC twins) -> 6 issues, 5 lodash -> 5; pyyaml 6.0.3 is clean
    assert len(findings) == 11
    assert all(f.rule_id.startswith("GHSA-") for f in findings)
    sandbox = next(f for f in findings if f.rule_id == "GHSA-462w-v97r-4m45")
    assert sandbox.severity == Severity.HIGH and sandbox.cves == ["CVE-2019-10906"]
    assert "PYSEC-2019-217" in sandbox.raw["ids"] and sandbox.remediation == "Upgrade jinja2 to 2.10.1"
    assert {f.resource for f in findings} == {"jinja2@2.10", "lodash@4.17.15"}
    plan = upgrade_plan(findings)
    assert plan["lodash@4.17.15"]["target"] == "4.18.0" and plan["jinja2@2.10"]["target"] == "3.1.6"
    # only package coordinates left the machine
    assert fake.sent == [{"queries": [{"package": {"purl": p}} for p in
                                      ("pkg:npm/lodash@4.17.15", "pkg:pypi/jinja2@2.10", "pkg:pypi/pyyaml@6.0.3")]}]
    assert len(list(tmp_path.glob("*.json"))) == 17  # every advisory cached once
    # round trip through the aisec findings format
    doc = {"format": "aisec-findings", "findings": [f.to_dict() for f in findings]}
    assert [f.fingerprint for f in ingest.parse(doc)] == [f.fingerprint for f in findings]


def _f(cve):
    return Finding("trivy", cve, f"vuln {cve}", Severity.HIGH, "pkg@1", cves=[cve])


def test_intel_changes_and_slack_messages():
    old = ThreatIntel(kev={"CVE-1"}, epss={"CVE-2": 0.05, "CVE-3": 0.3, "CVE-4": 0.6})
    new = ThreatIntel(kev={"CVE-1", "CVE-2"}, epss={"CVE-2": 0.07, "CVE-3": 0.55, "CVE-4": 0.9})
    findings = [_f("CVE-1"), _f("CVE-2"), _f("CVE-3"), _f("CVE-4")]
    events = intel_changes(old, new, findings)
    assert [(e["cve"], e["change"]) for e in events] == [("CVE-2", "kev"), ("CVE-3", "epss")]
    assert events[1]["threshold"] == 0.5 and events[1]["findings"] == [findings[2].fingerprint]
    msgs = NotifyAgent(env={}).intel_messages(events, {f.fingerprint: f.title for f in findings})
    assert [c for c, _ in msgs] == ["critical", "high"]
    assert "CVE-2" in msgs[0][1] and "EPSS 0.3 -> 0.55" in msgs[1][1]
    assert all(not r["sent"] for r in NotifyAgent(env={}).send(msgs))  # no webhook: dry run


def test_cli_research_offline(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("aisec.collectors.images.research.requests.Session", FakeOsv)
    out = tmp_path / "osv.json"
    assert main(["research", "sbom", str(FIX / "sbom.cdx.json"), "--cache", str(tmp_path / "c"),
                 "--out", str(out), "--fail-on", "high"]) == 1
    text = capsys.readouterr().out
    assert "11 advisories" in text and "plan: lodash@4.17.15: upgrade to >= 4.18.0 (5 advisories)" in text
    assert len(ingest.load_file(out)) == 11

MALICIOUS = json.loads((FIX / "malicious-releases.json").read_text())


class FakeOsvMalicious:
    """Serves the recorded answers for releases known as malicious (tests/fixtures/osv/malicious-releases.json)."""

    def post(self, url, json=None, timeout=None):
        return _Resp({"results": [MALICIOUS["querybatch"].get(q["package"]["purl"], {}) for q in json["queries"]]})

    def get(self, url, timeout=None):
        return _Resp(MALICIOUS["vulns"][url.rsplit("/", 1)[1]])


def test_a_release_known_as_malicious_is_a_finding_of_its_own_and_an_ordinary_flaw_is_not():
    """#577. Recorded real answers: ultralytics 8.3.41 (a miner in a hijacked release), ctx 0.2.2 (a project taken
    over), event-stream 3.3.6 (CWE-506), fabrice and flatmap-stream (the malicious packages database). keras 2.12.0
    has an ordinary flaw whose advisory says "malicious code": that is no such release."""
    from aisec.core.osv import malicious_release

    found = osv_findings(list(MALICIOUS["querybatch"]), OsvClient(session=FakeOsvMalicious()), location="sbom.json")
    special = {f.resource: f for f in found if "malicious-release" in f.rule_id}
    assert set(special) == {"ultralytics@8.3.41", "ctx@0.2.2", "event-stream@3.3.6", "fabrice@0.1.0",
                            "flatmap-stream@0.1.1"}
    assert all(f.severity.label == "critical" for f in special.values())
    ai = special["ultralytics@8.3.41"]
    assert ai.rule_id == "ai-malicious-release" and {"ai", "supply-chain", "malicious-release"} <= set(ai.tags)
    assert "contained malicious" in ai.raw["sign"] and "ml-framework" in ai.description
    assert "not a flaw to patch" in ai.description and "rotate the credentials" in ai.remediation
    assert {f.rule_id for r, f in special.items() if r != "ultralytics@8.3.41"} == {"malicious-release"}
    assert "malicious packages database" in special["fabrice@0.1.0"].raw["sign"]
    assert "CWE-506" in special["event-stream@3.3.6"].raw["sign"]
    assert special["ctx@0.2.2"].raw["ids"] == ["GHSA-67r3-h899-9w95", "PYSEC-2022-199"]     # one finding for both
    # the advisories themselves are still reported, each under its own id
    assert {"PYSEC-2024-154", "GHSA-mh6f-8j2x-4483", "MAL-2024-10573"} <= {f.rule_id for f in found}
    keras = [f for f in found if f.resource == "keras@2.12.0"]
    assert [f.rule_id for f in keras] == ["GHSA-hqp4-2352-xf5r"] and "malicious-release" not in keras[0].tags
    # words that ordinary advisories say too are not a sign
    for text in ("allows an attacker to run malicious code", "could be used to deliver malware",
                 "enables a supply chain attack through a crafted model file"):
        assert malicious_release([{"id": "GHSA-x", "summary": text, "details": text}]) == ""
    assert malicious_release([{"id": "PYSEC-1", "details": "The project was taken over and replaced."}])


def test_the_table_of_ai_packages_is_in_the_core_and_knows_ultralytics():
    """#577. The advisories lookup is in the core layer and asks whether a package is AI software."""
    from aisec.core import ai_packages
    from aisec.exports import aibom

    assert ai_packages.ai_category("pypi", "ultralytics") == "ml-framework"
    assert aibom.ai_category is ai_packages.ai_category and aibom.PYPI_AI is ai_packages.PYPI_AI
    assert ai_packages.ai_category("pypi", "LangChain_Community") == "agent-framework"
    assert ai_packages.ai_category("npm", "left-pad") is None
