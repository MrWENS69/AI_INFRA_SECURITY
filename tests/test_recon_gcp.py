"""aisec recon gcp: the collector against the lab API server, on Google's published REST contract."""
import copy
import json
import re
import runpy
import threading
from datetime import datetime, timezone
from pathlib import Path

import pytest
import requests

from aisec import ingest
from aisec.collectors.cloud.gcp import CALLS, GcpRecon
from aisec.core.models import Severity
from aisec.ingest import gcp as gcp_findings
from aisec.paths import ADMIN, INTERNET, K8S_ADMIN, build_graph, combine, inventory_findings
from aisec.paths.gcp import KNOWN_ROLES, WATCHED, Project, open_ports

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures"
CONTRACT = json.loads((FIX / "gcp" / "discovery-extract.json").read_text())
LAB = runpy.run_path(str(ROOT / "lab" / "gcp" / "api_lab.py"))
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
P = "example-project"
DEFAULT_SA = "123456789012-compute@developer.gserviceaccount.com"


def sa(name: str) -> str:
    return f"{name}@{P}.iam.gserviceaccount.com"


class Recorder(requests.Session):
    """Keeps every answer, to check the lab's shapes."""

    def __init__(self):
        super().__init__()
        self.answers = []

    def request(self, method, url, **kw):
        r = super().request(method, url, **kw)
        self.answers.append(r.json())
        return r


@pytest.fixture(scope="module")
def lab():
    server = LAB["serve"](0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()


@pytest.fixture(scope="module")
def run(lab):
    session = Recorder()
    recon = GcpRecon(P, endpoint=f"http://127.0.0.1:{lab.server_address[1]}", session=session, now=NOW)
    return recon, recon.collect(), session


@pytest.fixture()
def inv(run):
    return copy.deepcopy(run[1])


def _edges(g):
    return {(e.src, e.dst): e for e in g.edges}


def test_the_calls_are_the_ones_google_publishes():
    published = {name: (m["http"], m["path"]) for name, m in CONTRACT["methods"].items()}
    assert CALLS == published
    # reads only: list, get, getIamPolicy (two of those are POST in the Discovery documents)
    assert all(name.rsplit(".", 1)[1] in ("list", "get", "getIamPolicy", "aggregatedList") for name in CALLS)
    assert {n for n, (verb, _) in CALLS.items() if verb == "POST"} == {"crm.projects.getIamPolicy",
                                                                     "iam.projects.serviceAccounts.getIamPolicy"}


def _check(value, kind, where):
    """A lab answer may only use fields of the published schema, with the published JSON type."""
    schemas = CONTRACT["schemas"]
    if isinstance(kind, dict) and "$ref" in kind:
        kind = schemas[kind["$ref"]]
    if isinstance(kind, list):
        assert isinstance(value, list), where
        for i, item in enumerate(value):
            _check(item, kind[0], f"{where}[{i}]")
    elif isinstance(kind, dict) and set(kind) == {"*"}:
        assert isinstance(value, dict), where
        for key, item in value.items():
            _check(item, kind["*"], f"{where}.{key}")
    elif isinstance(kind, dict):
        assert isinstance(value, dict), where
        assert set(value) <= set(kind), f"{where}: not in Google's schema: {sorted(set(value) - set(kind))}"
        for key, item in value.items():
            _check(item, kind[key], f"{where}.{key}")
    else:
        expected = {"string": str, "boolean": bool, "integer": int, "number": (int, float), "object": dict}.get(kind)
        assert expected is None or (isinstance(value, expected) and not (kind == "integer" and isinstance(value, bool))), \
            f"{where}: {value!r} is not a {kind}"


def test_the_lab_answers_in_googles_shapes(run):
    recon, _, session = run
    assert len(recon.requests) == len(session.answers) > 25
    seen = set()
    for (method, path), answer in zip(recon.requests, session.answers):
        _check(answer, {"$ref": CONTRACT["methods"][method]["response"]}, f"{method} {path}")
        seen.add(method)
    assert seen == set(CALLS)   # every published method the collector knows was exercised


def test_only_reads_reach_the_api(lab, run):
    for verb, path in lab.seen:
        assert verb == "GET" or (verb == "POST" and path.endswith(":getIamPolicy")), (verb, path)
    templates = [re.compile("/" + re.sub(r"\{[^}]+\}", "[^/]+", re.escape(path).replace(r"\{", "{").replace(r"\}", "}")) + "$")
                 for _, path in CALLS.values()]
    assert all(any(t.match(path) for t in templates) for _, path in lab.seen)
    port = lab.server_address[1]
    for verb in ("PUT", "PATCH", "DELETE", "POST"):   # the lab itself changes nothing
        r = requests.request(verb, f"http://127.0.0.1:{port}/compute/v1/projects/{P}/global/firewalls", timeout=5)
        assert r.status_code == 405 and r.json()["error"]["status"] == "METHOD_NOT_ALLOWED"


def test_inventory_keeps_names_and_flags_never_values(run):
    recon, inv, _ = run
    assert inv["errors"] == [] and inv["project_number"] == "123456789012" and inv["cloud"] == "gcp"
    accounts = {s["email"]: s for s in inv["service_accounts"]}
    assert len(accounts) == 7   # three pages of the lab
    assert accounts[sa("deployer")]["keys"] == [{"age_days": 684, "expired": False, "disabled": False}]
    assert accounts[DEFAULT_SA]["default"] and accounts[sa("retired")]["disabled"]
    batch = next(i for i in inv["instances"] if i["name"] == "batch-1")
    assert batch["metadata_secrets"] == ["password-assignment"] and batch["public_ips"] == ["203.0.113.22"]
    text = json.dumps(inv)
    assert "changeme-lab-only" not in text and "startup-script" not in text   # the kind, never the value
    assert "0f1e2d3c4b5a" not in text   # no key id either
    # role definitions: only the permissions the graph reads
    assert inv["roles"]["roles/editor"] == ["compute.instances.create", "iam.serviceAccountKeys.create"]
    assert inv["roles"]["roles/viewer"] == [] and all(set(perms) <= WATCHED for perms in inv["roles"].values())
    assert [b for b in inv["bindings"] if b["conditional"]] == [
        {"role": "roles/owner", "members": ["user:contractor@example.com"], "conditional": True}]
    cluster = inv["gke_clusters"][0]
    assert cluster["public"] and cluster["authorized_networks"] == {"enabled": False, "cidrs": []}
    assert [(p["name"], p["service_account"], p["metadata_mode"]) for p in cluster["node_pools"]] == [
        ("default-pool", "default", "GCE_METADATA"), ("wi-pool", sa("gke-nodes"), "GKE_METADATA")]
    assert {s["name"] for s in inv["secrets"]} == {"db-password", "billing-api-key"}


def test_attack_paths_of_the_lab_project(inv):
    g = build_graph(inv)
    paths = {p.target: p for p in g.paths()}
    owner = paths[ADMIN]
    assert owner.nodes == [INTERNET, f"gsa:{sa('deployer')}", ADMIN] and "684 days old" in owner.edges[0].technique
    data = paths[f"bucket:{P}-data"]   # an access scope narrower than cloud-platform: Cloud Storage only
    assert data.nodes == [INTERNET, "instance:europe-west1-b/batch-1", f"bucket:{P}-data"]
    assert "port 9000" in data.edges[0].technique and "access scopes limit the token" in data.edges[1].technique
    secret = paths["secret:db-password"]
    assert secret.nodes == [INTERNET, "instance:europe-west1-b/web-1", f"gsa:{DEFAULT_SA}", f"gsa:{sa('app')}",
                            "secret:db-password"]
    assert "port 22, 8080" in secret.edges[0].technique            # 3389 is denied by a rule with a higher priority
    assert "Metadata-Flavor" in secret.edges[1].technique
    assert "iam.serviceAccountKeys.create from roles/editor on the project" in secret.edges[2].technique
    assert paths[f"bucket:{P}-public-assets"].nodes == [INTERNET, f"bucket:{P}-public-assets"]
    assert "secret:metadata/europe-west1-b/batch-1" in paths
    edges = _edges(g)
    assert "impersonate" in edges[(f"gsa:{sa('ci')}", f"gsa:{sa('deployer')}")].technique
    act_as = edges[(f"gsa:{sa('ci')}", f"gsa:{sa('app')}")]   # actAs alone is not enough: with a launch permission
    assert act_as.cost == 2 and "iam.serviceAccounts.actAs" in act_as.technique and "compute.instances.create" in act_as.technique
    assert (INTERNET, "instance:europe-west1-b/internal-db") not in edges   # no external address
    assert not any(dst == f"gsa:{sa('retired')}" for _, dst in edges)        # a disabled account cannot be used

    found = {f.resource: f for f in inventory_findings(inv)}
    assert found[f"project owner ({P})"].severity == Severity.CRITICAL and found[f"project owner ({P})"].cloud == "gcp"
    assert found["secret db-password"].rule_id == "path-to-secret" and "4 steps" in found["secret db-password"].title


def test_what_is_left_out_is_left_out(inv):
    p = Project(inv)
    assert p.conditional == 1 and "user:contractor@example.com" not in p.nodes   # IAM conditions are not evaluated
    assert not any("cloudservices" in node for node in p.grants)                # Google-managed service agent
    agent = "service-123456789012@" + "compute-system.iam.gserviceaccount.com"   # a Google-managed service agent
    assert p.principal(f"serviceAccount:{agent}") is None
    assert p.principal("deleted:serviceAccount:old@example-project.iam.gserviceaccount.com?uid=1") is None
    assert p.principal("principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/x/*") is None
    direct = "principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/" \
             f"{P}.svc.id.goog/subject/ns/shop/sa/reports"
    assert p.principal(direct) == "sa:shop/reports" == p.principal(f"serviceAccount:{P}.svc.id.goog[shop/reports]")

    other = "build@" + "other-project.iam.gserviceaccount.com"   # a service account of another project
    inv["bindings"].append({"role": "roles/owner", "conditional": False, "members": [f"serviceAccount:{other}"]})
    g = build_graph(inv)
    assert _edges(g)[(INTERNET, f"gsa:{other}")].cost == 3 and g.nodes[f"gsa:{other}"]["kind"] == "external"


def test_known_roles_when_the_definitions_cannot_be_read(inv):
    inv["roles"] = {}   # iam.roles.get refused
    assert all(perms <= WATCHED for perms in KNOWN_ROLES.values())
    g = build_graph(inv)
    edges = _edges(g)
    assert (f"gsa:{sa('deployer')}", ADMIN) in edges
    assert "roles/editor" in edges[(f"gsa:{DEFAULT_SA}", f"gsa:{sa('app')}")].technique
    assert (f"gsa:{sa('ci')}", f"gsa:{sa('app')}") not in edges   # the custom role is unknown: no guess


def _rule(**kw):
    return {"name": "r", "network": "default", "direction": "INGRESS", "disabled": False, "priority": 1000,
            "source_ranges": ["0.0.0.0/0"], "target_tags": [], "target_service_accounts": [],
            "allowed": [{"protocol": "tcp", "ports": ["22"]}], "denied": [], **kw}


def test_firewall_rules():
    inst = {"networks": ["default"], "tags": ["web"], "service_account": "a@example-project.iam.gserviceaccount.com"}

    def ports(*rules):
        return [port for port, _ in open_ports({"firewalls": list(rules)}, inst)]

    assert ports(_rule()) == ["22"]
    assert ports(_rule(disabled=True)) == [] and ports(_rule(direction="EGRESS")) == []
    assert ports(_rule(network="other")) == [] and ports(_rule(source_ranges=["198.51.100.0/24"])) == []
    assert ports(_rule(target_tags=["db"])) == [] and ports(_rule(target_tags=["web", "db"])) == ["22"]
    assert ports(_rule(target_service_accounts=["b@example-project.iam.gserviceaccount.com"])) == []
    assert ports(_rule(target_service_accounts=[inst["service_account"]])) == ["22"]
    assert ports(_rule(allowed=[{"protocol": "all", "ports": []}])) == ["all"]
    assert ports(_rule(allowed=[{"protocol": "icmp", "ports": []}])) == []
    deny = _rule(name="d", allowed=[], denied=[{"protocol": "tcp", "ports": ["22"]}])
    assert ports(_rule(), {**deny, "priority": 900}) == [] and ports(_rule(), deny) == []   # equal priority: deny wins
    assert ports(_rule(), {**deny, "priority": 2000}) == ["22"]
    assert ports(_rule(), {**deny, "priority": 1, "denied": [{"protocol": "all", "ports": []}]}) == []


def _gke(run):
    """The Kubernetes lab inventory as the workloads of the lab's GKE cluster: its node is the default-pool VM."""
    k8s = json.loads((FIX / "k8s-inventory.json").read_text())
    k8s["nodes"][0].update(addresses=["10.132.0.10"], provider_id="", pool="default-pool")
    return copy.deepcopy(run[1]), k8s


def test_gke_pods_reach_the_node_service_account_and_workload_identity(run):
    gcp, k8s = _gke(run)
    g = build_graph(combine([gcp, k8s]))
    edges = _edges(g)
    assert {ADMIN, K8S_ADMIN} <= g.admins()
    wi = edges[("sa:shop/reports", f"gsa:{sa('reports')}")]
    assert wi.cost == 0 and "Workload Identity" in wi.technique and g.nodes["sa:shop/reports"]["kind"] == "service-account"
    assert "root on node" in edges[("node:cluster", f"gsa:{DEFAULT_SA}")].technique
    pod = edges[("pod:shop/reports", f"gsa:{DEFAULT_SA}")]
    assert "no GKE metadata server" in pod.technique and "GKE_METADATA on node pool default-pool" in pod.fix
    paths = {p.target: p for p in g.paths()}
    secret = paths["secret:billing-api-key"]   # from a Kubernetes service to a cloud secret, through the node's account
    assert secret.nodes[1].startswith("k8s-svc:") and f"gsa:{DEFAULT_SA}" in secret.nodes
    assert any(f.cloud == "combined" and f.rule_id == "path-to-admin" for f in inventory_findings(combine([gcp, k8s])))

    # the pool runs the GKE metadata server: pods no longer get the node's token, root on the node still does
    gcp["gke_clusters"][0]["node_pools"][0]["metadata_mode"] = "GKE_METADATA"
    safe = _edges(build_graph(combine([gcp, k8s])))
    assert ("pod:shop/reports", f"gsa:{DEFAULT_SA}") not in safe and ("node:cluster", f"gsa:{DEFAULT_SA}") in safe
    # a host-network pod is sent to the Compute Engine metadata server whatever the pool's mode
    next(p for p in k8s["pods"] if p["name"] == "debug")["host_network"] = True
    host = _edges(build_graph(combine([gcp, k8s])))
    assert "host network" in host[("pod:shop/debug", f"gsa:{DEFAULT_SA}")].technique
    with pytest.raises(ValueError, match="at most one AWS, GCP or Azure inventory"):
        combine([gcp, gcp])


def test_single_step_findings(inv):
    found = {}
    for f in gcp_findings.parse(inv):
        found.setdefault(f.rule_id, []).append(f)
    assert set(found) == {"gcp-firewall-open-to-internet", "gcp-sa-user-managed-key", "gcp-sa-basic-role",
                          "gcp-bucket-public", "gcp-instance-default-sa-full-scope", "gcp-instance-metadata-secrets",
                          "gcp-gke-control-plane-open", "gcp-gke-node-metadata-exposed", "gcp-gke-default-node-sa"}
    assert all(f.source == "recon-gcp" and f.cloud == "gcp" and f.location == P and f.remediation for fs in found.values() for f in fs)
    assert [f.resource for f in found["gcp-firewall-open-to-internet"]] == ["firewall allow-web-admin"]   # not 9000, not the disabled rule
    assert "22 (SSH), 3389 (RDP)" in found["gcp-firewall-open-to-internet"][0].title
    keys = {f.resource: f.severity for f in found["gcp-sa-user-managed-key"]}
    assert keys == {f"service account {sa('deployer')}": Severity.MEDIUM, f"service account {sa('ci')}": Severity.LOW}
    assert {f.resource for f in found["gcp-sa-basic-role"]} == {f"service account {DEFAULT_SA}",
                                                               f"service account {sa('deployer')}"}   # not the disabled one
    assert found["gcp-bucket-public"][0].severity == Severity.HIGH and found["gcp-bucket-public"][0].public
    assert [f.resource for f in found["gcp-gke-node-metadata-exposed"]] == ["node pool prod/default-pool"]
    assert gcp_findings.parse({"format": "aisec-inventory", "cloud": "aws"}) == []

    inv["service_accounts"][2]["bindings"].append({"role": "roles/iam.serviceAccountTokenCreator",
                                                   "members": ["allAuthenticatedUsers"], "conditional": False})
    inv["gke_clusters"][0]["legacy_abac"] = True
    more = {f.rule_id: f for f in gcp_findings.parse(inv)}
    assert more["gcp-sa-public-binding"].severity == Severity.CRITICAL and "gcp-gke-legacy-abac" in more
    public = _edges(build_graph(inv))[(INTERNET, f"gsa:{inv['service_accounts'][2]['email']}")]
    assert public.technique.startswith("public binding") and public.cost == 1


def test_cli_writes_the_inventory_and_ingest_reads_it(lab, tmp_path, capsys):
    from aisec.cli import main

    out = tmp_path / "gcp.json"
    code = main(["recon", "gcp", "--project", P, "--endpoint", f"http://127.0.0.1:{lab.server_address[1]}",
                 "--out", str(out), "--paths"])
    printed = capsys.readouterr().out
    assert code == 0 and "7 service accounts" in printed and "1 binding(s) with an IAM condition" in printed
    assert "project owner (example-project)" in printed
    findings = ingest.load_file(out)
    assert {f.source for f in findings} == {"attack-path", "recon-gcp"}


def test_a_refused_api_is_reported_not_fatal(tmp_path, capsys):
    from aisec.cli import main

    scenario = json.loads((ROOT / "lab" / "gcp" / "scenario.json").read_text())
    del scenario["roles"]["roles/editor"]   # iam.roles.get answers 404 for it
    scenario["secrets"] = None               # Secret Manager not enabled
    server = LAB["serve"](0, scenario=scenario)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        inv = GcpRecon(P, endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW).collect()
    finally:
        server.shutdown()
    assert {(e["call"], e["status"], e["reason"]) for e in inv["errors"]} == {
        ("iam.roles.get", 404, "NOT_FOUND"), ("secretmanager.projects.secrets.list", 404, "NOT_FOUND")}
    assert inv["secrets"] == [] and "roles/editor" not in inv["roles"]
    # the role that could not be read falls back on what Google's reference states for it
    assert (f"gsa:{DEFAULT_SA}", f"gsa:{sa('deployer')}") in _edges(build_graph(inv))
    # no token and no lab: the command says what is missing instead of calling Google
    import aisec.collectors.cloud.gcp as module
    old, module.access_token = module.access_token, lambda: ""
    try:
        assert main(["recon", "gcp", "--project", P, "--out", str(tmp_path / "x.json")]) == 2
    finally:
        module.access_token = old
    assert "AISEC_GCP_TOKEN" in capsys.readouterr().err and not (tmp_path / "x.json").exists()


def test_the_token_is_sent_as_a_bearer_and_never_stored(lab, monkeypatch):
    sent = {}

    class Spy(requests.Session):
        def request(self, method, url, **kw):
            sent.update(kw.get("headers") or {})
            return super().request(method, url, **kw)

    fake = "ya29." + "lab" * 5   # built at runtime: not a credential
    monkeypatch.setenv("AISEC_GCP_TOKEN", fake)
    from aisec.collectors.cloud.gcp import access_token

    assert access_token() == fake
    inv = GcpRecon(P, endpoint=f"http://127.0.0.1:{lab.server_address[1]}", token=fake, session=Spy(), now=NOW).collect()
    assert sent == {"Authorization": f"Bearer {fake}"} and fake not in json.dumps(inv)
