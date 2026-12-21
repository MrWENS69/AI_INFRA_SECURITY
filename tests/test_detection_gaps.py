"""Detection gaps: new KEV entries against the inventories, and what aisec can detect (fixtures, no network)."""
import json
from datetime import date

from conftest import FIXTURES

from aisec import collect
from aisec.cli import main
from aisec.collectors.base import check
from aisec.collectors.intel import gaps
from aisec.core.kb import KnowledgeBase
from aisec.orchestrator import Config

TODAY = date(2026, 12, 21)
KEV = {"vulnerabilities": [
    {"cveID": "CVE-2026-1001", "vendorProject": "Anyscale", "product": "Ray", "dateAdded": "2026-12-19",
     "dueDate": "2027-01-09", "vulnerabilityName": "Anyscale Ray Missing Authentication",
     "shortDescription": "Ray's job API runs code without authentication.", "requiredAction": "Apply mitigations.",
     "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2026-1002", "vendorProject": "Jenkins", "product": "Jenkins", "dateAdded": "2026-12-10",
     "dueDate": "2026-12-31", "shortDescription": "Arbitrary file read in the CLI.",
     "requiredAction": "Update Jenkins.", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2026-1003", "vendorProject": "F5", "product": "NGINX Plus", "dateAdded": "2026-12-01",
     "dueDate": "2026-12-22", "shortDescription": "Worker crash.", "requiredAction": "Update.",
     "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2026-1004", "vendorProject": "Example", "product": "Edge Gateway Server", "dateAdded": "2026-12-20",
     "dueDate": "2027-01-10", "shortDescription": "Authentication bypass.", "requiredAction": "Update.",
     "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2019-0001", "vendorProject": "Jenkins", "product": "Jenkins", "dateAdded": "2022-03-25",
     "shortDescription": "old", "requiredAction": "Update.", "knownRansomwareCampaignUse": "Unknown"},
]}
EXPLOITS = {"CVE-2026-1001": {"nuclei": ["http/cves/2026/CVE-2026-1001.yaml"], "metasploit": ["exploit/linux/http/ray_jobs"]}}
GHSA = {"since": "2026-12-20", "cves": {"CVE-2026-1002": {"ghsa": "GHSA-xxxx-yyyy-zzzz", "ecosystems": ["maven"]}}}


def intel(tmp_path):
    d = tmp_path / "intel"
    d.mkdir()
    (d / "kev.json").write_text(json.dumps(KEV))
    (d / "exploits.json").write_text(json.dumps(EXPLOITS))
    (d / "ghsa.json").write_text(json.dumps(GHSA))
    return d


def k8s_inventory():
    inv = json.loads((FIXTURES / "k8s-inventory.json").read_text())   # has a jenkins/jenkins:2.479 pod
    inv["pods"].append({"namespace": "ml", "name": "ray-head", "labels": {}, "service_account": "default",
                        "images": ["rayproject/ray:2.9.0"], "node": "n1"})
    return inv


def host_inventory():
    return {"format": "aisec-host-inventory", "host": "web-1", "os": {"id": "ubuntu", "version": "24.04", "name": "Ubuntu"},
            "nginx": {"version": "1.24.0", "servers": []}}


def test_kev_keys_skip_generic_words():
    assert gaps.kev_keys({"product": "NGINX Plus"}) >= {"nginx"}
    assert "server" not in gaps.kev_keys({"product": "Edge Gateway Server"})
    assert gaps.kev_keys({"product": "JupyterLab"}) == {"jupyter"}


def test_recent_kev_matches_and_coverage(tmp_path):
    result = gaps.analyze(intel(tmp_path), [k8s_inventory(), host_inventory()], days=30, today=TODAY)
    by_cve = {e["cve"]: e for e in result["entries"]}
    assert set(by_cve) == {"CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003", "CVE-2026-1004"}  # 2019 entry too old
    assert by_cve["CVE-2026-1001"]["coverage"] == ["nuclei"] and by_cve["CVE-2026-1002"]["coverage"] == ["packages"]
    assert [g["cve"] for g in result["gaps"]] == ["CVE-2026-1003"]       # nginx runs here (in scope)
    assert result["out_of_scope_gaps"] == 1                              # "Edge Gateway Server" is outside aisec
    runs = {e["cve"]: [r["product"] + " " + r["version"] for r in e["runs_here"]] for e in result["entries"]}
    assert "rayproject/ray 2.9.0" in runs["CVE-2026-1001"] and "Ray " in runs["CVE-2026-1001"]   # image and AI workload
    assert runs["CVE-2026-1002"] == ["jenkins/jenkins 2.479"]
    assert "nginx 1.24.0" in runs["CVE-2026-1003"] and "nginx 1.27" in runs["CVE-2026-1003"]   # host and pods
    assert runs["CVE-2026-1004"] == []                                                       # no false match on "server"
    findings = {f["rule_id"]: f for f in result["findings"]}
    jenkins = findings["kev-product-runs-here:CVE-2026-1002"]
    assert jenkins["severity"] == "critical" and "ransomware" in jenkins["tags"]             # KEV ransomware use
    assert "2.479" in jenkins["title"] and "check whether" in jenkins["description"]


def test_summary_and_gap_issue(tmp_path):
    result = gaps.analyze(intel(tmp_path), [host_inventory()], days=30, today=TODAY)
    text = gaps.summary(result)
    assert "1 relevant gap(s) aisec cannot detect yet" in text and "| CVE-2026-1003 |" in text.replace("\\-", "-")
    assert "1 outside aisec's scope" in text
    title, body = gaps.gap_issue(result["gaps"][0])
    assert title == "Detection gap: CVE-2026-1003 (F5 NGINX Plus)"
    assert "closes by itself" in body and "Required action" in body


def test_cli_writes_issues_and_findings(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(gaps, "date", type("D", (date,), {"today": staticmethod(lambda: TODAY)}))
    inv = tmp_path / "k8s.json"
    inv.write_text(json.dumps(k8s_inventory()))
    out, issues = tmp_path / "gaps.json", tmp_path / "issues"
    assert main(["research", "gaps", "--intel", str(intel(tmp_path)), "--inventory", str(inv), "--out", str(out),
                 "--issues", str(issues), "--summary", str(tmp_path / "gaps.md")]) == 0
    assert sorted(p.name for p in issues.iterdir()) == ["CVE-2026-1003.md"]   # Edge Gateway Server is out of scope
    assert (issues / "CVE-2026-1003.md").read_text().startswith("Detection gap: CVE-2026-1003")
    assert any(f["rule_id"] == "kev-product-runs-here:CVE-2026-1001" for f in json.loads(out.read_text())["findings"])


def test_kev_match_collector(tmp_path, monkeypatch):
    monkeypatch.setattr(gaps, "date", type("D", (date,), {"today": staticmethod(lambda: TODAY)}))
    check({"kind": "kev-match", "inventories_from": ["k8s"], "days": 14})
    inv = tmp_path / "host.json"
    inv.write_text(json.dumps(host_inventory()))
    cfg = Config(out_dir=str(tmp_path / "out"), kb_path=str(tmp_path / "kb.db"), intel_dir=str(intel(tmp_path)),
                 collect=[{"kind": "kev-match", "inventories": [str(inv)], "days": 30}])
    produced = collect.run_collectors(cfg, KnowledgeBase(cfg.kb_path))
    doc = json.loads(produced[0].read_text())
    assert doc["format"] == "aisec-findings" and doc["gaps"] == 1
    assert [f["rule_id"] for f in doc["findings"]] == ["kev-product-runs-here:CVE-2026-1003"]


SCOPE_KEV = {"vulnerabilities": [
    {"cveID": "CVE-2026-2001", "vendorProject": "SAP", "product": "NetWeaver AS ABAP", "dateAdded": "2026-12-20",
     "shortDescription": "foreign", "requiredAction": "Patch.", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2026-2002", "vendorProject": "Apple", "product": "Multiple Products", "dateAdded": "2026-12-20",
     "shortDescription": "foreign", "requiredAction": "Patch.", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2026-2003", "vendorProject": "LangflowAI", "product": "Langflow", "dateAdded": "2026-12-20",
     "shortDescription": "in domain", "requiredAction": "Update.", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2026-2004", "vendorProject": "Google", "product": "Chromium", "dateAdded": "2026-12-20",
     "shortDescription": "foreign", "requiredAction": "Update.", "knownRansomwareCampaignUse": "Unknown"},
]}


def test_only_in_domain_or_running_gaps_open_issues(tmp_path):
    d = tmp_path / "intel"
    d.mkdir()
    (d / "kev.json").write_text(json.dumps(SCOPE_KEV))
    result = gaps.analyze(d, [], days=30, today=TODAY)              # no inventory: scope is DOMAIN only
    assert [g["cve"] for g in result["gaps"]] == ["CVE-2026-2003"]  # Langflow is in aisec's domain
    assert result["out_of_scope_gaps"] == 3                         # SAP, Apple, Chromium are not
    by = {e["cve"]: e["in_scope"] for e in result["entries"]}
    assert by["CVE-2026-2003"] and not by["CVE-2026-2001"] and not by["CVE-2026-2004"]
