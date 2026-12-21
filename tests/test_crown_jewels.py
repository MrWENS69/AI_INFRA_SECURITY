"""Crown jewels: the assets that matter most rank first, with the fixes that protect them."""
import copy
import json
from pathlib import Path

import pytest
import yaml

from aisec import ingest
from aisec import paths as attack_path
from aisec.cli import main
from aisec.core.drift import DriftReport
from aisec.core.models import Finding, Severity
from aisec.core.triage import TriageAgent
from aisec.exports import bloodhound
from aisec.exports.report import ReportingAgent
from aisec.orchestrator import Config
from aisec.paths import build_graph, inventory_findings

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/aws-inventory.json"
K8S = ROOT / "tests/fixtures/k8s-inventory.json"


@pytest.fixture()
def inv():
    return json.loads(FIXTURE.read_text())


def test_globs_match_names_arns_and_labels(inv):
    g = build_graph(inv)
    assert g.mark_crown_jewels(["internal-*"]) == {"bucket:internal-logs"}
    g = build_graph(inv)
    assert g.mark_crown_jewels(["arn:aws:s3:::customer-*", "database orders-db"]) == {
        "bucket:customer-exports", "database:orders-db"}
    assert build_graph(inv).mark_crown_jewels(["nothing-matches"]) == set()
    assert build_graph(inv).mark_crown_jewels(["*"]) & {"internet", attack_path.ADMIN} == set()


def test_paths_to_a_crown_jewel_rank_first(inv):
    g = build_graph(inv, ["internal-logs"])
    ordered = [p.target for p in g.paths()]
    assert ordered[0] == "bucket:internal-logs" and ordered[1] == attack_path.ADMIN

    findings = inventory_findings(inv, ["internal-logs"])
    logs = next(f for f in findings if f.resource == "bucket internal-logs")
    assert findings[0] is logs and logs.severity is Severity.CRITICAL and "crown-jewel" in logs.tags
    assert logs.title.startswith("Attack path from the internet to crown jewel bucket internal-logs")
    assert logs.fingerprint == next(f for f in inventory_findings(inv) if f.resource == "bucket internal-logs").fingerprint
    # the choke points of the crown jewels only consider the paths to them
    fixes = [c["fix"] for c in logs.raw["crown_choke_points"]]
    assert fixes and all(c["cut"] == ["bucket internal-logs"] for c in logs.raw["crown_choke_points"])
    assert "Enforce MFA for wens (or remove the console password)" in fixes
    assert "Require IMDSv2 on i-7ffbb39f038fa004a (HttpTokens=required)" not in fixes


def test_a_crown_jewel_one_step_away_is_reported(inv):
    rules = [(f.resource, f.severity) for f in inventory_findings(inv, ["customer-exports"])]
    assert ("bucket customer-exports", Severity.CRITICAL) in rules
    assert "bucket customer-exports" not in [f.resource for f in inventory_findings(inv)]  # scanners report it


def test_any_node_can_be_a_crown_jewel(inv):
    g = build_graph(inv, ["ci-deployer"])
    assert g.paths()[0].target == "role:ci-deployer"


def test_kubernetes_namespaces(tmp_path):
    k8s = json.loads(K8S.read_text())
    g = build_graph(k8s)
    namespaces = {k[4:].split("/")[0] for d in g.nodes.values() for k in d["keys"] if k.startswith("k8s:")}
    ns = sorted(namespaces)[0]
    marked = build_graph(k8s).mark_crown_jewels([f"namespace:{ns}"])
    assert marked and all(any(k.startswith(f"k8s:{ns}/") for k in g.nodes[n]["keys"]) for n in marked)


def test_triage_bonus_for_paths_and_findings_on_them(inv):
    findings = inventory_findings(inv, ["internal-logs"])
    logs = next(f for f in findings if f.resource == "bucket internal-logs")
    plain = next(f for f in inventory_findings(inv) if f.resource == "bucket internal-logs")
    triage = TriageAgent()
    assert triage.assess(logs).score > triage.assess(plain).score
    assert any("crown jewel" in r for r in triage.assess(logs).reasons)

    user = Finding("custodian", "iam-user-no-mfa", "no MFA", Severity.MEDIUM, "arn:aws:iam::123456789012:user/wens")
    before = triage.assess(copy.deepcopy(user)).score
    attack_path.annotate(findings + [user])
    assert "crown-jewel" in user.tags and user.raw["attack_path_crown"]
    assert any("path to a crown jewel" in r for r in triage.assess(user).reasons)
    assert triage.assess(user).score >= before + 15


def test_configuration_reaches_the_inventory(inv, tmp_path):
    cfg = tmp_path / "aisec.yml"
    cfg.write_text(yaml.safe_dump({"crown_jewels": ["internal-logs"]}))
    assert Config.load(cfg).crown_jewels == ["internal-logs"]
    cfg.write_text(yaml.safe_dump({"crown_jewels": "internal-logs"}))
    with pytest.raises(ValueError, match="crown_jewels"):
        Config.load(cfg)
    found = ingest.load_file(FIXTURE, crown_jewels=["internal-logs"])
    assert found[0].resource == "bucket internal-logs" and "crown-jewel" in found[0].tags
    assert "crown-jewel" not in ingest.load_file(FIXTURE)[0].tags


def test_report_lists_the_fixes_that_protect_them(inv):
    findings = inventory_findings(inv, ["internal-logs"])
    ranked = TriageAgent().run(findings)
    md = ReportingAgent().markdown(ranked, DriftReport(previous_run=None), [])
    assert "**Fixes that protect the crown jewels**" in md and "Enforce MFA for wens" in md


def test_cli_and_bloodhound(inv, capsys, tmp_path):
    assert main(["paths", str(FIXTURE), "--crown-jewel", "internal-logs"]) == 0
    out = capsys.readouterr().out
    assert "1 crown jewel(s)" in out
    assert out.index("crown jewel bucket internal-logs") < out.index("account admin")
    assert main(["paths", str(FIXTURE), "--crown-jewel", "internal-logs", "--fixes"]) == 0
    assert "that protect the crown jewels" in capsys.readouterr().out
    assert main(["paths", str(FIXTURE), "--crown-jewel", "nope"]) == 0
    assert "no node matches" in capsys.readouterr().out
    payload = bloodhound.export([inv], ["internal-logs"])
    jewels = [n["properties"]["name"] for n in payload["graph"]["nodes"] if n["properties"]["crown_jewel"]]
    assert jewels == ["bucket internal-logs"]
