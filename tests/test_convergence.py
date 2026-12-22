"""Where the risks meet: vulnerable versions with what the rest of a run says about the same place."""
import json
from pathlib import Path

from test_research_versions import Recorded

from aisec import ingest
from aisec.collectors.intel import versions
from aisec.core.drift import DriftReport
from aisec.core.models import Finding, Severity
from aisec.core.osv import OsvClient
from aisec.core.triage import TriageAgent
from aisec.exports import convergence
from aisec.exports.report import ReportingAgent
from aisec.paths import annotate, inventory_findings
from aisec.remediations.proposals import RemediationAgent

FIX = Path(__file__).resolve().parent / "fixtures"
WEAVIATE_KEV = "GHSA-7v39-2hx7-7c43"   # the advisory whose CVE is put in the test's KEV catalog


def _run(tmp_path, kev=("CVE-2025-67818",)):
    """A cluster, a host and a site that all run the same Weaviate; the cluster's pod is behind a LoadBalancer."""
    k8s = json.loads((FIX / "k8s-inventory.json").read_text())
    for pod in k8s["pods"]:
        if (pod["namespace"], pod["name"]) == ("shop", "storefront"):
            pod["images"] = ["semitechnologies/weaviate:1.24.0"]
        if (pod["namespace"], pod["name"]) == ("shop", "reports"):
            pod["images"] = ["quay.io/prometheus/prometheus:v2.40.0"]
    host = {"format": "aisec-host-inventory", "host": "gpu-1",
            "docker": {"containers": [{"name": "vectors", "image": "semitechnologies/weaviate:1.24.0"}]}}
    web = {"format": "aisec-web-inventory", "url": "https://rag.example.com/",
           "ai_endpoints": [{"kind": "ai-service", "service": "weaviate", "version": "1.24.0"}]}
    doc = versions.correlate([k8s, host, web], OsvClient(session=Recorded()), kev=set(kev))
    out = tmp_path / "versions.json"
    out.write_text(json.dumps(doc, default=str))   # as `aisec research versions --out` writes it
    findings = inventory_findings(k8s) + ingest.load_file(out)
    annotate(findings)
    return findings


def test_signals_per_place(tmp_path):
    rows = convergence.converge(_run(tmp_path))
    by_place = {r["place"]: r for r in rows}
    pod = by_place["lab-apiserver:16443: pod shop/storefront"]
    assert pod["signals"] == ["vulnerable", "exploited", "exposed", "on_path"] and rows[0] is pod   # everything meets here
    assert pod["component"] == "weaviate@1.24.0" and pod["exploited"] == [WEAVIATE_KEV] and pod["advisories"] == 2
    assert pod["exposed_why"] == "first workload behind an internet-facing endpoint"
    assert pod["paths"] == ["cluster node (container escape)", "secret shop/payment-api-key"]
    assert pod["fix"].startswith("Update Weaviate to") and pod["severity"] == "critical"
    site = by_place["https://rag.example.com/"]
    assert site["signals"] == ["vulnerable", "exploited", "exposed"] and site["exposed_why"] == "seen from outside"
    # the same product on a host: vulnerable and exploited; nothing in this run says it is exposed or on a path
    host = by_place["host gpu-1: docker vectors"]
    assert host["signals"] == ["vulnerable", "exploited"] and not host["exposed"] and host["paths"] == []
    # a pod that is on no path and not exposed: one signal, kept out of the report section
    prom = by_place["lab-apiserver:16443: pod shop/reports"]
    assert prom["signals"] == ["vulnerable"] and prom["component"] == "prometheus@2.40.0"
    assert [len(r["signals"]) for r in rows] == sorted((len(r["signals"]) for r in rows), reverse=True)
    # without a KEV catalog the same places lose that signal, and only that one
    quiet = {r["place"]: r for r in convergence.converge(_run(tmp_path, kev=()))}
    assert quiet["lab-apiserver:16443: pod shop/storefront"]["signals"] == ["vulnerable", "exposed", "on_path"]
    assert quiet["host gpu-1: docker vectors"]["signals"] == ["vulnerable"]


def test_version_findings_are_tagged_on_every_place_they_list(tmp_path):
    weaviate = next(f for f in _run(tmp_path) if f.resource == "weaviate@1.24.0")
    # the finding's location only shows the first place; the pod on the path is matched through its list of places
    assert "attack-path" in weaviate.tags and weaviate.raw["attack_path_critical"]
    assert len(weaviate.raw["where"]) == 3 and weaviate.raw["advisories"][0]["kev"]


def test_other_public_findings_and_plain_sca_findings():
    exposed = Finding(source="scan-network", rule_id="net-open-redis", title="redis answers on 203.0.113.7:6379",
                      severity=Severity.CRITICAL, resource="host cache-1", location="cache-1", public=True)
    package = Finding(source="osv", rule_id="host-package-vulnerable", title="redis 7.0.15: 9 known vulnerabilities",
                      severity=Severity.HIGH, resource="host cache-1 redis@7.0.15", location="host cache-1",
                      category="sca", cves=["CVE-2025-21605"], raw={"advisories": [{"id": "UBUNTU-CVE-2025-21605", "kev": False}]})
    trivy = Finding(source="trivy", rule_id="CVE-2021-44228", title="log4j", severity=Severity.CRITICAL,
                    resource="log4j-core@2.14.1", location="registry.example.com/shop/api:1.4", category="sca",
                    cves=["CVE-2021-44228"])
    rows = {r["component"]: r for r in convergence.converge([exposed, package, trivy], kev={"CVE-2021-44228"})}
    assert rows["redis@7.0.15"]["signals"] == ["vulnerable", "exposed"]
    assert rows["redis@7.0.15"]["exposed_why"] == "public: redis answers on 203.0.113.7:6379"
    assert rows["log4j-core@2.14.1"]["signals"] == ["vulnerable", "exploited"]       # from the KEV catalog passed in
    assert rows["log4j-core@2.14.1"]["exploited"] == ["CVE-2021-44228"]
    assert convergence.converge([exposed]) == [] and convergence.markdown([]) == []


def test_the_report_shows_where_they_meet(tmp_path):
    findings = _run(tmp_path)
    ranked = TriageAgent().run(findings)
    proposals = RemediationAgent().run(ranked)
    drift = DriftReport(previous_run=1, new={f.fingerprint for f in findings})
    agent = ReportingAgent()
    summary = agent.summary(ranked, drift, proposals)
    assert [r["place"] for r in summary["convergence"]] == [
        "lab-apiserver:16443: pod shop/storefront", "https://rag.example.com/", "host gpu-1: docker vectors"]
    json.dumps(summary)   # the summary stays plain JSON
    md = agent.markdown(ranked, drift, proposals, 3)
    assert "## Where the risks meet" in md and md.index("## Attack paths") < md.index("## Where the risks meet")
    assert ("| lab-apiserver:16443: pod shop/storefront | weaviate@1.24.0 | 2 (critical) | GHSA-7v39-2hx7-7c43 | first "
            "workload behind an internet-facing endpoint | cluster node (container escape); secret "
            "shop/payment-api-key |") in md
    assert "Start with **weaviate@1.24.0** at lab-apiserver:16443: pod shop/storefront: Update Weaviate to" in md
    assert "prometheus@2.40.0 |" not in md.split("## Where the risks meet")[1].split("\n## ")[0]   # one signal: not listed
    html = agent.html(ranked, drift, proposals, 3)
    assert "<h2>Where the risks meet</h2>" in html and "first workload behind an internet-facing endpoint" in html
    # a run with nothing to cross has no such section
    plain = [Finding(source="semgrep", rule_id="x", title="t", severity=Severity.LOW, resource="a.py", category="sast")]
    ranked = TriageAgent().run(plain)
    assert "Where the risks meet" not in agent.markdown(ranked, DriftReport(previous_run=1), RemediationAgent().run(ranked))
