"""OpenVEX statements (fixtures written with vexctl 0.4.1) applied to Trivy results."""
import json

import pytest
from conftest import FIXTURES

from aisec import ingest
from aisec.core import vex
from aisec.core.kb import KnowledgeBase
from aisec.core.models import Finding, Severity
from aisec.orchestrator import Config, Orchestrator

VEX = FIXTURES / "vex"


def _findings():
    return ingest.load_file(FIXTURES / "trivy.json") + ingest.load_file(FIXTURES / "sbom" / "alpine-image.trivy.json")


def test_statements_applied_to_trivy_results():
    result = vex.apply(_findings(), vex.load_documents([VEX]), lambda cves: "CVE-2021-44228" in cves)
    assert sorted((f.rule_id, f.resource) for f in result.suppressed) == [
        ("CVE-2023-32681", "requests@2.25.0"), ("CVE-2026-107891", "musl@1.2.5-r3")]
    assert [(f.rule_id, f.resource) for f in result.kev_override] == [("CVE-2021-44228", "log4j-core@2.14.1")]
    assert [(f.resource, f.raw["vex"]["status"]) for f in result.annotated] == [("musl-utils@1.2.5-r3",
                                                                                 "under_investigation")]
    requests = next(f for f in result.suppressed if f.rule_id == "CVE-2023-32681")
    assert requests.raw["vex"]["justification"] == "vulnerable_code_not_in_execute_path"
    assert requests.raw["vex"]["document"].endswith("app.openvex.json")


def _finding(resource, location="requirements.txt", purl=None, cve="CVE-2026-0001"):
    raw = {"PkgIdentifier": {"PURL": purl}} if purl else {}
    return Finding(source="trivy", rule_id=cve, title=cve, severity=Severity.HIGH, resource=resource, location=location,
                   cves=[cve], raw=raw)


def test_product_matching():
    m = vex.product_matches
    assert m({"id": "pkg:pypi/requests"}, _finding("requests@2.25.0"))                  # no version: every version
    assert not m({"id": "pkg:pypi/requests@2.31.0"}, _finding("requests@2.25.0"))
    assert m({"id": "pkg:npm/%40scope/lib@1.0.0?foo=bar"}, _finding("@scope/lib@1.0.0"))  # qualifiers ignored
    assert not m({"id": "pkg:npm/requests@2.25.0"},
                 _finding("requests@2.25.0", purl="pkg:pypi/requests@2.25.0"))         # another ecosystem
    assert m({"id": "pkg:deb/debian/openssl@3.0.15-1"}, _finding("openssl@3.0.15-1", "nginx:1.27 (debian 12.8)"))
    image = _finding("openssl@3.0.15-1", "registry.example.com/shop/web:1.4 (debian 12.8)")
    assert m({"id": "pkg:oci/web?repository_url=registry.example.com%2Fshop%2Fweb&tag=1.4"}, image)
    assert m({"id": "registry.example.com/shop/web"}, image)                             # any tag
    assert not m({"id": "registry.example.com/shop/web:1.5"}, image)
    assert m({"id": "registry.example.com/shop/web:1.4", "subcomponents": ["pkg:deb/debian/openssl"]}, image)
    assert not m({"id": "registry.example.com/shop/web:1.4", "subcomponents": ["pkg:deb/debian/curl"]}, image)


def _doc(tmp_path, name, statements, timestamp="2026-12-01T00:00:00Z"):
    path = tmp_path / name
    path.write_text(json.dumps({"@context": "https://openvex.dev/ns/v0.2.0", "@id": f"https://example.com/{name}",
                                "author": "wens", "timestamp": timestamp, "statements": statements}))
    return path


def test_most_recent_statement_wins(tmp_path):
    product = [{"@id": "pkg:pypi/requests"}]
    _doc(tmp_path, "a.json", [{"vulnerability": {"name": "CVE-2026-0001"}, "products": product, "status": "not_affected",
                               "justification": "component_not_present", "timestamp": "2026-12-01T00:00:00Z"}])
    _doc(tmp_path, "b.json", [{"vulnerability": "CVE-2026-0001", "products": product, "status": "affected",
                               "timestamp": "2026-12-10T00:00:00Z"}])
    result = vex.apply([_finding("requests@2.25.0")], vex.load_documents([tmp_path]))
    assert not result.suppressed and result.annotated[0].raw["vex"]["status"] == "affected"


def test_invalid_documents_are_refused(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"@context": "https://cyclonedx.org/", "statements": []}))
    with pytest.raises(ValueError, match="not an OpenVEX document"):
        vex.load_documents([bad])
    with pytest.raises(ValueError, match="unknown VEX status"):
        vex.load_documents([_doc(tmp_path, "s.json", [{"vulnerability": "CVE-1", "products": [], "status": "ok"}])])


def test_cycle_sets_not_affected_aside_but_never_kev(tmp_path):
    intel = tmp_path / "intel"
    intel.mkdir()
    (intel / "kev.json").write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}))
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), intel_dir=str(intel), vex=[str(VEX)])
    kb = KnowledgeBase(cfg.kb_path)
    result = Orchestrator(cfg, kb=kb).run_cycle([FIXTURES / "trivy.json", FIXTURES / "sbom" / "alpine-image.trivy.json"])
    assert result.summary["vex"] == {"not_affected": 2, "kev_override": 1, "other_statements": 1}
    ranked = json.loads(next((tmp_path / "out").glob("findings-run*.json")).read_text())["findings"]
    ids = {(f["rule_id"], f["resource"]) for f in ranked}
    assert ("CVE-2023-32681", "requests@2.25.0") not in ids and ("CVE-2026-107891", "musl@1.2.5-r3") not in ids
    log4j = next(f for f in ranked if f["rule_id"] == "CVE-2021-44228")
    assert any("exploited in the wild: check the statement" in r for r in log4j["reasons"])
    statuses = dict(kb.db.execute("SELECT resource, status FROM findings WHERE rule_id = 'CVE-2023-32681'").fetchall())
    assert statuses == {"requests@2.25.0": "vex-not-affected"}
    event = next(e for e in kb.events() if e["agent"] == "vex")
    assert "vulnerable_code_not_in_execute_path" in event["detail"]
    # the KEV watcher still sees them, and a cycle without the statement reopens them (not "new", not "resolved")
    assert "CVE-2023-32681" in {c for f in kb.open_findings(statuses=("open", "vex-not-affected")) for c in f.cves}
    cfg.vex = []
    again = Orchestrator(cfg, kb=kb).run_cycle([FIXTURES / "trivy.json", FIXTURES / "sbom" / "alpine-image.trivy.json"])
    assert again.summary["drift"]["new"] == 0 and again.summary["drift"]["resolved"] == 0
    assert kb.db.execute("SELECT status FROM findings WHERE rule_id = 'CVE-2023-32681'").fetchone()[0] == "open"
