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
from aisec.paths.gcp import (
    ACTIVE,
    CREATE_KEY,
    EXPIRED,
    KNOWN_ROLES,
    NOT_EVALUATED,
    NOT_STARTED,
    WATCHED,
    Project,
    condition_state,
    deny_form,
    open_ports,
)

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
    # reads only: list, get, getIamPolicy, getAncestry (some of those are POST in the Discovery documents)
    assert all(name.rsplit(".", 1)[1] in ("list", "get", "getIamPolicy", "aggregatedList", "getAncestry", "listPolicies",
                                          "getEffectiveFirewalls", "lookup", "listAssociations") for name in CALLS)
    assert CALLS["cloudidentity.groups.lookup"][0] == CALLS["cloudidentity.groups.memberships.list"][0] == "GET"
    assert CALLS["compute.networks.getEffectiveFirewalls"][0] == "GET"
    assert {n for n, (verb, _) in CALLS.items() if verb == "POST"} == {
        "crm.projects.getIamPolicy", "iam.projects.serviceAccounts.getIamPolicy", "crm.projects.getAncestry",
        "crm3.folders.getIamPolicy", "crm3.organizations.getIamPolicy"}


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
    refused = []
    for (method, path), answer in zip(recon.requests, session.answers):
        seen.add(method)
        if set(answer) == {"error"}:      # Google's error shape: the groups the lab's caller cannot see
            refused.append((method, answer["error"]["status"]))
            continue
        _check(answer, {"$ref": CONTRACT["methods"][method]["response"]}, f"{method} {path}")
    assert refused and set(refused) == {("cloudidentity.groups.lookup", "NOT_FOUND")}
    assert seen == set(CALLS)   # every published method the collector knows was exercised


def test_only_reads_reach_the_api(lab, run):
    for verb, path in lab.seen:
        assert verb == "GET" or (verb == "POST" and path.endswith((":getIamPolicy", ":getAncestry"))), (verb, path)
    templates = [re.compile("/" + re.sub(r"\{[^}]+\}", "[^/]+", re.escape(path).replace(r"\{", "{").replace(r"\}", "}")) + "$")
                 for _, path in CALLS.values()]
    assert all(any(t.match(path) for t in templates) for _, path in lab.raw)
    # a deny policy's attachment point is one path segment: its slashes are sent as %2F, as Google asks
    assert ("GET", "/v2/policies/cloudresourcemanager.googleapis.com%2Fprojects%2Fexample-project/denypolicies") in lab.raw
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
    conditional = [b for b in inv["bindings"] if b["conditional"]]
    assert conditional[0] == {
        "role": "roles/owner", "members": ["user:contractor@example.com"], "conditional": True,
        "condition": {"title": "until-2027", "expression": 'request.time < timestamp("2027-01-01T00:00:00Z")',
                      "state": "active"}}
    # a condition on the resource is kept as written: the graph decides it per bucket and per secret
    assert [(b["role"], b["condition"]["title"], b["condition"]["state"]) for b in conditional[1:]] == [
        ("roles/storage.objectViewer", "assets-only", "not-evaluated"),
        ("roles/secretmanager.secretAccessor", "billing-secrets", "not-evaluated")]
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
    # a time bound that still holds is a grant; the office-hours condition of the organization is not evaluated
    assert p.conditional == 1 and [u["title"] for u in p.unevaluated] == ["office-hours"]
    assert "user:contractor@example.com" in p.nodes and "group:oncall@example.com" not in p.nodes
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
    # a deny rule that covers part of a range splits it; one that comes after (a higher number) changes nothing
    wide = _rule(allowed=[{"protocol": "tcp", "ports": ["8000-8100", "22"]}])
    metrics = _rule(name="d", allowed=[], denied=[{"protocol": "tcp", "ports": ["8090"]}])
    assert ports(wide, {**metrics, "priority": 900}) == ["8000-8089", "8091-8100", "22"]
    assert ports(wide, {**metrics, "priority": 2000}) == ["8000-8100", "22"]
    assert ports(_rule(allowed=[{"protocol": "tcp", "ports": []}]), {**metrics, "priority": 900}) == ["0-8089", "8091-65535"]
    # every protocol allowed: a deny of one protocol leaves the port open to the others
    assert ports(_rule(allowed=[{"protocol": "all", "ports": []}]), {**metrics, "priority": 900}) == ["all"]
    assert ports(wide, {**metrics, "priority": 900, "denied": [{"protocol": "tcp", "ports": ["8050-9000", "20-25"]}]}) == ["8000-8049"]
    assert ports(wide, {**metrics, "priority": 900, "denied": [{"protocol": "udp", "ports": ["8090"]}]}) == ["8000-8100", "22"]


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
                          "gcp-gke-control-plane-open", "gcp-gke-node-metadata-exposed", "gcp-gke-default-node-sa",
                          "gcp-condition-not-evaluated", "gcp-deny-rule-not-applied", "gcp-group-members-not-read",
                          "gcp-vertex-data-access-log-off"}   # Vertex AI is on in the lab, its Data Access logs are not
    assert "roles/editor on organization 500000000001: office-hours" in found["gcp-condition-not-evaluated"][0].description
    assert "no-service-account-keys (organization 500000000001)" in found["gcp-deny-rule-not-applied"][0].description
    assert "gcp-policy-not-read" not in found   # every level was read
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


def test_cli_writes_the_inventory_and_ingest_reads_it(lab, tmp_path, capsys, monkeypatch):
    from aisec.cli import main

    class Clock(datetime):
        """The command reads the clock of the machine, and a grant of the lab ends on 1 January 2027."""
        @classmethod
        def now(cls, tz=None):
            return NOW

    monkeypatch.setattr("aisec.collectors.cloud.gcp.datetime", Clock)
    out = tmp_path / "gcp.json"
    code = main(["recon", "gcp", "--project", P, "--endpoint", f"http://127.0.0.1:{lab.server_address[1]}",
                 "--out", str(out), "--paths"])
    printed = capsys.readouterr().out
    assert code == 0 and "7 service accounts" in printed
    assert "1 binding(s) with an IAM condition are not evaluated (left out of the graph): office-hours" in printed
    assert "hierarchy: folder 400000000001, organization 500000000001; 2 of 2 inherited allow policies read, " \
           "2 deny policy(ies)" in printed
    assert "1 binding(s) with a time bound that has passed" in printed
    assert f"deny policy reports-no-keys takes iam.serviceAccountKeys.create from {sa('reports')}" in printed
    assert "deny rule not applied (the paths are shown as if it did not exist): no-service-account-keys " \
           "(organization 500000000001): its exceptions name a group or a pool" in printed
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


# ---------------------------------------------------------------- what applies from above (#218)
FOLDER, ORG = "folder 400000000001", "organization 500000000001"


def test_roles_set_on_the_folder_and_the_organization_are_the_projects_too(inv):
    assert [(a["type"], a["id"], len(a["bindings"])) for a in inv["ancestors"]] == [
        ("folder", "400000000001", 2), ("organization", "500000000001", 3)] and inv["not_read"] == []
    assert inv["roles"]["organizations/500000000001/roles/keyRotator"] == [CREATE_KEY]   # a custom role of the organization
    edges = _edges(build_graph(inv))
    owner = edges[("group:platform-admins@example.com", ADMIN)]
    assert owner.technique == "project owner (roles/owner, inherited from folder 400000000001)" and owner.cost == 0
    assert owner.fix.endswith("on folder 400000000001")
    security = edges[("group:security@example.com", ADMIN)]
    assert "from roles/iam.securityAdmin, inherited from organization 500000000001" in security.technique
    assert security.fix == "Remove roles/iam.securityAdmin of group security@example.com on organization 500000000001"

    # the same Owner binding, on the project or on the folder: the same path to project owner
    on_project = build_graph(inv).shortest(ADMIN)
    moved = copy.deepcopy(inv)
    binding = next(b for b in moved["bindings"] if b["role"] == "roles/owner" and not b["conditional"])
    moved["bindings"].remove(binding)
    assert build_graph(moved).shortest(ADMIN) is None   # without the binding nobody reachable owns the project
    moved["ancestors"][0]["bindings"].append(binding)
    on_folder = build_graph(moved).shortest(ADMIN)
    assert on_folder.nodes == on_project.nodes == [INTERNET, f"gsa:{sa('deployer')}", ADMIN]
    assert on_folder.cost == on_project.cost and "inherited from folder 400000000001" in on_folder.edges[-1].technique
    basic = {f.resource: f.title for f in gcp_findings.parse(moved) if f.rule_id == "gcp-sa-basic-role"}
    assert basic[f"service account {sa('deployer')}"].endswith("holds roles/owner on the project (inherited from folder 400000000001)")
    # the resource's own binding is named first, then the project's, then the nearest level above
    p = Project(inv)
    assert p.why(f"gsa:{DEFAULT_SA}", CREATE_KEY)[1:] == (True, "the project")
    assert p.why("group:security@example.com", CREATE_KEY) == (
        "organizations/500000000001/roles/keyRotator", True, ORG)


def test_a_deny_policy_takes_the_permission_whatever_grants_it(inv):
    assert [(d["name"], d["attached_to"], len(d["rules"])) for d in inv["deny_policies"]] == [
        ("reports-no-keys", "project", 1), ("no-service-account-keys", ORG, 2)]
    assert deny_form(CREATE_KEY) == "iam.googleapis.com/serviceAccountKeys.create"
    assert deny_form("resourcemanager.projects.setIamPolicy") == "cloudresourcemanager.googleapis.com/projects.setIamPolicy"
    reports, app = f"gsa:{sa('reports')}", f"gsa:{sa('app')}"
    p = Project(inv)
    # reports holds Service Account Key Admin on the project: the deny policy removes the key-creation move
    assert "roles/iam.serviceAccountKeyAdmin" in {role for _, role, _ in p.grants[reports]}
    assert p.why(reports, CREATE_KEY) is None and p.denies(reports, CREATE_KEY) == "reports-no-keys"
    assert (reports, CREATE_KEY, "reports-no-keys") in p.denied
    assert Project(inv).blocked() == [(reports, CREATE_KEY, "reports-no-keys")]
    assert (reports, app) not in _edges(build_graph(inv))
    without = copy.deepcopy(inv)
    without["deny_policies"] = []
    key = _edges(build_graph(without))[(reports, app)]
    assert "create a key" in key.technique and "roles/iam.serviceAccountKeyAdmin on the project" in key.technique
    # another principal with the same permission is not denied by that rule
    assert p.why(f"gsa:{DEFAULT_SA}", CREATE_KEY) and "create a key" in _edges(build_graph(inv))[(f"gsa:{DEFAULT_SA}", app)].technique

    # rules that cannot be decided from the inventory are not applied, and said so
    assert p.deny_unevaluated == [
        f"no-service-account-keys ({ORG}): its exceptions name a group or a pool, whose members are not known",
        f"no-service-account-keys ({ORG}): it has a condition on resource tags"]

    def deny(principals, permissions, exceptions=(), exception_permissions=()):
        other = copy.deepcopy(inv)
        other["deny_policies"] = [{"name": "t", "attached_to": "project", "rules": [{
            "denied_principals": list(principals), "exception_principals": list(exceptions),
            "denied_permissions": list(permissions), "exception_permissions": list(exception_permissions),
            "condition": ""}]}]
        return Project(other)

    everyone, default = "principalSet://goog/public:all", f"gsa:{DEFAULT_SA}"
    one = "principal://iam.googleapis.com/projects/-/serviceAccounts/" + DEFAULT_SA
    # the three permission groups Google documents, and nothing looser
    for group in ("iam.googleapis.com/serviceAccountKeys.*", "iam.googleapis.com/*.create", "iam.googleapis.com/*.*"):
        assert deny([everyone], [group]).why(default, CREATE_KEY) is None, group
    for other in ("iam.googleapis.com/serviceAccounts.*", "iam.googleapis.com/*.delete", "storage.googleapis.com/*.*",
                  "iam.googleapis.com/serviceAccountKeys.creat*", "*"):
        assert deny([everyone], [other]).why(default, CREATE_KEY), other
    # principals: one service account, every service account of the project or of a level above it, a user
    assert deny([one], ["iam.googleapis.com/*.*"]).why(default, CREATE_KEY) is None
    sas = "principalSet://cloudresourcemanager.googleapis.com/{}/type/ServiceAccount"
    assert deny([sas.format("projects/123456789012")], ["iam.googleapis.com/*.*"]).why(default, CREATE_KEY) is None
    assert deny([sas.format("folders/400000000001")], ["iam.googleapis.com/*.*"]).why(default, CREATE_KEY) is None
    assert deny([sas.format("folders/499999999999")], ["iam.googleapis.com/*.*"]).why(default, CREATE_KEY)
    assert deny(["principal://goog/subject/wens@example.com"], ["cloudresourcemanager.googleapis.com/*.*"]).why(
        "user:wens@example.com", "resourcemanager.projects.setIamPolicy") is None
    # a group is denied as the group a binding names; whether another principal is a member is not known
    group = "principalSet://goog/group/security@example.com"
    assert deny([group], ["iam.googleapis.com/*.*"]).why("group:security@example.com", CREATE_KEY) is None
    assert deny([group], ["iam.googleapis.com/*.*"]).why(default, CREATE_KEY)
    # exceptions: a principal, a permission
    assert deny([everyone], ["iam.googleapis.com/*.*"], exceptions=[one]).why(default, CREATE_KEY)
    assert deny([everyone], ["iam.googleapis.com/*.*"],
                exception_permissions=["iam.googleapis.com/serviceAccountKeys.create"]).why(default, CREATE_KEY)


def test_conditions_that_only_bound_the_time_are_decided():
    def at(expression):
        return condition_state(expression, NOW)

    assert at('request.time < timestamp("2027-01-01T00:00:00Z")') == ACTIVE
    assert at("request.time < timestamp('2025-06-30T00:00:00.000Z')") == EXPIRED     # the form Google's guide shows
    assert at("request.time > timestamp('2027-03-01T00:00:00+01:00')") == NOT_STARTED
    assert at("request.time >= timestamp('2026-12-01T00:00:00Z') && request.time <= timestamp('2026-12-31T00:00:00Z')") == ACTIVE
    assert at("request.time > timestamp('2026-01-01T00:00:00Z') && request.time < timestamp('2026-06-01T00:00:00Z')") == EXPIRED
    for other in ("request.time.getHours('Europe/Paris') >= 9", "resource.name.startsWith('projects/_/buckets/x')",
                  "request.time < timestamp('2027-01-01T00:00:00Z') || true", "request.time < timestamp('tomorrow')",
                  "request.time < timestamp('2027-01-01T00:00:00')", ""):
        assert at(other) == NOT_EVALUATED, other


def test_an_expired_grant_is_not_a_move_and_an_unknown_condition_is_listed(inv):
    p = Project(inv)
    assert p.expired == 1 and "user:former-contractor@example.com" not in p.nodes      # until mid-2025: over
    assert "user:contractor@example.com" in p.grants                                    # until 2027: still a grant
    assert p.unevaluated == [{"role": "roles/editor", "title": "office-hours", "on": ORG,
                              "expression": "request.time.getHours('Europe/Paris') >= 9 && "
                                            "request.time.getHours('Europe/Paris') <= 18"}]
    edges = _edges(build_graph(inv))
    assert ("user:contractor@example.com", ADMIN) in edges and ("user:former-contractor@example.com", ADMIN) not in edges
    # the same inventory read after the bound has passed: decided when it was collected, so collect again
    later = copy.deepcopy(inv)
    next(b for b in later["bindings"] if b["conditional"])["condition"]["state"] = EXPIRED
    assert ("user:contractor@example.com", ADMIN) not in _edges(build_graph(later))
    # an inventory written before conditions were read: left out, as before
    old = copy.deepcopy(inv)
    del next(b for b in old["bindings"] if b["conditional"])["condition"]
    assert "user:contractor@example.com" not in Project(old).grants and Project(old).conditional == 2


def test_levels_that_cannot_be_read_are_said(tmp_path, capsys):
    scenario = json.loads((ROOT / "lab" / "gcp" / "scenario.json").read_text())
    del scenario["ancestorPolicies"]["organizations/500000000001"]     # no access on the organization
    scenario["denyUnreadable"] = ["organizations/500000000001"]
    server = LAB["serve"](0, scenario=scenario)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        recon = GcpRecon(P, endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW)
        got = recon.collect()
    finally:
        server.shutdown()
    assert got["not_read"] == ["allow policy of organization 500000000001", "deny policies of organization 500000000001"]
    assert got["ancestors"][1]["bindings"] is None and len(got["ancestors"][0]["bindings"]) == 2   # the folder was read
    assert [d["name"] for d in got["deny_policies"]] == ["reports-no-keys"]
    assert {(e["call"], e["status"], e["reason"]) for e in got["errors"]} == {
        ("crm3.organizations.getIamPolicy", 403, "PERMISSION_DENIED"), ("iam2.policies.listPolicies", 403, "PERMISSION_DENIED")}
    g = build_graph(got)   # still a graph, without what the organization grants
    assert ("group:security@example.com", ADMIN) not in _edges(g) and ("group:platform-admins@example.com", ADMIN) in _edges(g)
    finding = next(f for f in gcp_findings.parse(got) if f.rule_id == "gcp-policy-not-read")
    assert finding.severity == Severity.LOW and "allow policy of organization 500000000001" in finding.description
    assert "2 IAM policies above project example-project could not be read" == finding.title
    # a project with nothing above it: one call, nothing to report
    flat = json.loads((ROOT / "lab" / "gcp" / "scenario.json").read_text())
    for key in ("ancestry", "ancestorPolicies", "denyPolicies"):
        del flat[key]
    flat["projectPolicy"]["bindings"] = [b for b in flat["projectPolicy"]["bindings"] if "condition" not in b]
    server = LAB["serve"](0, scenario=flat)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        alone = GcpRecon(P, endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW).collect()
    finally:
        server.shutdown()
    assert alone["ancestors"] == [] and alone["deny_policies"] == [] and alone["not_read"] == [] and alone["errors"] == []


# ---------------------------------------------------------------- conditions on the resource (#240)
from aisec.paths import gcp_conditions as cel  # noqa: E402

ENGINEERING = "group:engineering@example.com"
ASSETS, DATA = "bucket:example-project-public-assets", "bucket:example-project-data"
BILLING, DB = "secret:billing-api-key", "secret:db-password"   # the inventory keeps the short name; the number is the project's


def test_a_condition_on_the_resource_is_decided_for_a_family_of_names():
    objects = cel.Family("bucket", "site-assets")
    versions = cel.Family("secret", "projects/123456789012/secrets/billing-api-key")

    def decide(expression, family=objects):
        tree = cel.parse(expression)
        return cel.evaluate(tree, family) if tree else None

    # Google's own example: the objects of one bucket
    google = "resource.type == 'storage.googleapis.com/Object' && resource.name.startsWith('projects/_/buckets/site-assets/')"
    assert decide(google) == cel.ALL and decide(google, cel.Family("bucket", "other")) == cel.NONE
    # a prefix without its final slash also holds for every bucket whose name begins the same way
    loose = "resource.name.startsWith('projects/_/buckets/site-assets')"
    assert decide(loose, cel.Family("bucket", "site-assets-private")) == cel.ALL
    # a longer prefix, or one exact name: a part of the objects
    assert decide("resource.name.startsWith('projects/_/buckets/site-assets/objects/exports/')") == cel.SOME
    assert decide('resource.name == "projects/_/buckets/site-assets/objects/a.csv"') == cel.SOME
    assert decide('resource.name != "projects/_/buckets/secret-bucket-123"') == cel.ALL         # Google's example
    assert decide("resource.name.endsWith('.csv')") == cel.SOME and decide("resource.name.endsWith('.csv')", versions) == cel.UNDECIDED
    # the type and the service of what is read: an object, a secret version
    assert decide('resource.type == "storage.googleapis.com/Bucket"') == cel.NONE
    assert decide("resource.service == 'secretmanager.googleapis.com'", versions) == cel.ALL
    # Google's pattern that leaves every other kind of resource alone
    other_kinds = ("(resource.type != 'storage.googleapis.com/Bucket' && resource.type != 'storage.googleapis.com/Object') "
                   "|| resource.name.startsWith('projects/_/buckets/example-bucket')")
    assert decide(other_kinds) == cel.NONE and decide(other_kinds, versions) == cel.ALL
    assert decide(other_kinds, cel.Family("bucket", "example-bucket")) == cel.ALL
    # a secret is named with the project number: Google, "You can't substitute the project ID for the project number"
    assert decide('resource.name.startsWith("projects/123456789012/secrets/billing-")', versions) == cel.ALL
    assert decide('resource.name.startsWith("projects/example-project/secrets/billing-")', versions) == cel.NONE
    assert decide("resource.name == 'projects/123456789012/secrets/billing-api-key/versions/latest'", versions) == cel.SOME
    # what is not read here is never decided, unless the rest already says no
    hours = "request.time.getHours('Europe/Paris') >= 9"
    assert decide(f"{hours} && resource.type == 'storage.googleapis.com/Object'") == cel.UNDECIDED
    assert decide(f"{hours} && resource.type == 'storage.googleapis.com/Bucket'") == cel.NONE
    assert decide(f"{hours} || resource.type == 'storage.googleapis.com/Object'") == cel.ALL
    assert decide("resource.name.extract('/objects/{name}') == 'a'") == cel.UNDECIDED
    # two partial conditions may not hold together; the rest of a combination is not known
    both = "resource.name.startsWith('projects/_/buckets/site-assets/objects/a/') && resource.name.endsWith('.csv')"
    assert decide(both) == cel.UNDECIDED and decide(f"!({both})") == cel.UNDECIDED
    assert decide("!(resource.name.startsWith('projects/_/buckets/site-assets/objects/tmp/'))") == cel.SOME
    assert decide("!(resource.type == 'storage.googleapis.com/Object')") == cel.NONE
    # not an expression: not parsed at all
    assert cel.parse("resource.type == 'x' &&") is None and cel.parse("") is None and cel.parse("(resource.type == 'x'") is None
    assert cel.Family("secret", "billing-api-key").prefix == "" and decide("resource.type == 'x'", cel.Family("secret", "k")) == cel.UNDECIDED


def test_a_binding_with_a_condition_on_the_resource_is_a_move_for_the_resources_it_names(inv):
    p = Project(inv)
    # both bindings of the engineering group are decided: neither is in the list of what was left out
    assert p.conditional == 1 and [u["title"] for u in p.unevaluated] == ["office-hours"]
    edges = _edges(build_graph(inv))
    assert edges[(ENGINEERING, ASSETS)].technique == \
        'reads the objects (roles/storage.objectViewer with condition "assets-only" on the project)'
    assert (ENGINEERING, DATA) not in edges                      # the condition names the other bucket
    assert edges[(ENGINEERING, BILLING)].technique == \
        'reads the secret (roles/secretmanager.secretAccessor with condition "billing-secrets" on the project)'
    assert (ENGINEERING, DB) not in edges
    # a grant without condition is preferred to say why: the node pool account reads both buckets as before
    nodes = "gsa:" + sa("gke-nodes")
    assert edges[(nodes, DATA)].technique == "reads the objects (roles/storage.objectViewer on the project)"
    # a part of the objects only: the move exists and says so
    part = copy.deepcopy(inv)
    binding = next(b for b in part["bindings"] if b.get("condition", {}).get("title") == "assets-only")
    binding["condition"]["expression"] = "resource.name.startsWith('projects/_/buckets/example-project-data/objects/exports/')"
    partial = _edges(build_graph(part))[(ENGINEERING, DATA)]
    assert partial.technique == ('reads the objects (roles/storage.objectViewer with condition "assets-only", which holds '
                                 "for a part of them only, on the project)")
    assert (ENGINEERING, ASSETS) not in _edges(build_graph(part))
    # the same condition set on the bucket itself
    own = copy.deepcopy(part)
    own["bindings"].remove(next(b for b in own["bindings"] if b.get("condition", {}).get("title") == "assets-only"))
    next(b for b in own["buckets"] if b["name"] == "example-project-data")["bindings"].append(binding)
    assert "on the bucket" in _edges(build_graph(own))[(ENGINEERING, DATA)].technique and Project(own).conditional == 1
    # what is not decided stays out of the graph and in the list, as before
    hours = copy.deepcopy(inv)
    next(b for b in hours["bindings"] if b.get("condition", {}).get("title") == "assets-only")["condition"]["expression"] = \
        "request.time.getHours('Europe/Paris') >= 9 && resource.type == 'storage.googleapis.com/Object'"
    q = Project(hours)
    assert q.conditional == 2 and "assets-only" in [u["title"] for u in q.unevaluated]
    assert (ENGINEERING, ASSETS) not in _edges(build_graph(hours)) and (ENGINEERING, BILLING) in _edges(build_graph(hours))
    # a role that also gives something on other kinds of resources: decided for the buckets, and still listed
    wide = copy.deepcopy(inv)
    wide["roles"]["roles/storage.objectViewer"] = ["storage.objects.get", "iam.serviceAccounts.getAccessToken"]
    w = Project(wide)
    assert "assets-only" in [u["title"] for u in w.unevaluated] and (ENGINEERING, ASSETS) in _edges(build_graph(wide))
    assert not any(src == ENGINEERING and dst.startswith("gsa:") for src, dst in _edges(build_graph(wide)))
    listed = next(f for f in gcp_findings.parse(hours) if f.rule_id == "gcp-condition-not-evaluated")
    assert "assets-only" in listed.description and "a resource's name, type or service" in listed.description


# ---------------------------------------------------------------- hierarchical and network firewall policies (#246)
from aisec.paths.gcp import firewall_policy_notes  # noqa: E402


def _policy_rule(priority, action, ports=None, ranges=("0.0.0.0/0",), protocol="tcp", **more):
    return {"name": "", "priority": priority, "action": action, "direction": "INGRESS", "disabled": False,
            "source_ranges": list(ranges), "source_type": "", "other_sources": [], "destination_ranges": False,
            "layer4": [{"protocol": protocol, "ports": list(ports or [])}], "target_networks": [],
            "target_service_accounts": [], "target_secure_tags": 0, **more}


def _with(inv, *policies, order="AFTER_CLASSIC_FIREWALL"):
    out = copy.deepcopy(inv)
    out["firewall_policies"] = [{"network": "default", "order": order, "policies": [
        {"name": str(n), "short_name": name, "type": kind, "priority": n, "rules": list(rules)}
        for n, (name, kind, rules) in enumerate(policies, 1)]}]
    return out


def test_the_firewall_policies_of_a_network_are_read(lab, run):
    _, inv, _ = run
    setting = inv["firewall_policies"]
    assert [(s["network"], s["order"]) for s in setting] == [("default", "AFTER_CLASSIC_FIREWALL")]
    # two hierarchical policies, in the order the API returned them: the folder's, then the organization's
    assert [(p["short_name"], p["type"]) for p in setting[0]["policies"]] == [("folder-shop", "HIERARCHY"), ("org-baseline", "HIERARCHY")]
    policy = setting[0]["policies"][1]
    assert (policy["short_name"], policy["type"]) == ("org-baseline", "HIERARCHY") and len(policy["rules"]) == 5
    assert policy["rules"][0] == _policy_rule(100, "deny", ["23"], name="no-telnet")
    # the rules the console adds to a policy: other source parameters than address ranges are named, not kept
    assert policy["rules"][2]["other_sources"] == ["srcThreatIntelligences"] and policy["rules"][2]["source_ranges"] == []
    assert "iplist-tor-exit-nodes" not in json.dumps(inv)
    asked = [path for _verb, path in lab.seen if "/global/networks" in path]
    assert "/compute/v1/projects/example-project/global/networks/default/getEffectiveFirewalls" in asked
    # the lab's policy closes a port no rule opens and hands the rest on: what the internet reaches is unchanged
    assert open_ports(inv, _web(inv)) == WEB_PORTS and firewall_policy_notes(inv) == []


WEB_PORTS = [("22", "allow-web-admin"), ("8080", "allow-web-admin")]      # what the VPC rules give web-1 (3389 is denied)


def _web(inv):
    return next(i for i in inv["instances"] if i["name"] == "web-1")


def test_a_hierarchical_policy_decides_before_the_vpc_rules(inv):
    def ports(*policies, **kw):
        changed = _with(inv, *policies, **kw)
        return sorted(open_ports(changed, _web(changed)))

    assert ports(("org", "HIERARCHY", [])) == WEB_PORTS                             # no rule: an implied goto_next
    # a deny from the internet removes what a VPC rule allows
    assert ports(("org", "HIERARCHY", [_policy_rule(100, "deny", ["8080"])])) == WEB_PORTS[:1]
    assert ports(("org", "HIERARCHY", [_policy_rule(100, "deny", ["8000-9999"])])) == WEB_PORTS[:1]
    assert ports(("org", "HIERARCHY", [_policy_rule(100, "deny", protocol="all")])) == []
    assert ports(("org", "HIERARCHY", [_policy_rule(100, "deny", ["8080"], protocol="udp")])) == WEB_PORTS   # another protocol
    # an allow adds a port no VPC rule gives, and the VPC deny below cannot take it back (3389 is denied by deny-rdp)
    opened = ports(("org", "HIERARCHY", [_policy_rule(100, "allow", ["443", "3389"], name="edge")]))
    assert opened == sorted([*WEB_PORTS, ("443", "rule edge of firewall policy org"), ("3389", "rule edge of firewall policy org")])
    # the first rule that matches decides: goto_next hands the port to the VPC rules, past the deny below it
    handed = [_policy_rule(100, "goto_next", ["8080"]), _policy_rule(200, "deny", protocol="all")]
    assert ports(("org", "HIERARCHY", handed)) == WEB_PORTS[1:]
    # a deny from named addresses closes nothing for everyone; a disabled rule, an egress rule, another network
    assert ports(("org", "HIERARCHY", [_policy_rule(100, "deny", ["8080"], ranges=["198.51.100.0/24"])])) == WEB_PORTS
    assert ports(("org", "HIERARCHY", [_policy_rule(100, "deny", ["8080"], disabled=True)])) == WEB_PORTS
    assert ports(("org", "HIERARCHY", [_policy_rule(100, "deny", ["8080"], direction="EGRESS")])) == WEB_PORTS
    assert ports(("org", "HIERARCHY", [_policy_rule(100, "deny", ["8080"], target_networks=["other"])])) == WEB_PORTS
    assert ports(("org", "HIERARCHY", [_policy_rule(100, "deny", ["8080"], target_networks=["default"])])) == WEB_PORTS[:1]
    assert ports(("org", "HIERARCHY", [_policy_rule(100, "deny", ["8080"], target_service_accounts=["x@example.com"])])) == WEB_PORTS
    assert ports(("org", "HIERARCHY", [_policy_rule(100, "deny", ["8080"], ranges=[], source_type="INTERNET")])) == WEB_PORTS[:1]
    # two policies, organization then folder: the first that decides
    assert ports(("org", "HIERARCHY", [_policy_rule(100, "deny", ["8080"])]),
                 ("folder", "HIERARCHY", [_policy_rule(100, "allow", ["8080"])])) == WEB_PORTS[:1]
    # the attack path follows: no way in to the batch instance once its only port is closed above
    closed = _with(inv, ("org", "HIERARCHY", [_policy_rule(100, "deny", ["9000"])]))
    batch = next(i for i in closed["instances"] if i["name"] == "batch-1")
    assert open_ports(inv, batch) == [("9000", "allow-batch")] and open_ports(closed, batch) == []
    node = f"instance:{batch['zone']}/batch-1"
    assert (INTERNET, node) in _edges(build_graph(inv)) and (INTERNET, node) not in _edges(build_graph(closed))


def test_network_policies_come_after_the_vpc_rules_unless_the_network_says_otherwise(inv):
    net = ("vpc-policy", "NETWORK", [_policy_rule(100, "allow", ["8443"], name="api"), _policy_rule(200, "deny", ["8080", "3389"]),
                                     _policy_rule(300, "allow", ["3389"], name="rdp")])
    api = ("8443", "rule api of firewall policy vpc-policy")
    # default order: a port a VPC rule matched (allowed, or denied like 3389) never reaches the network policy
    changed = _with(inv, net)
    assert sorted(open_ports(changed, _web(changed))) == sorted([*WEB_PORTS, api])
    # BEFORE_CLASSIC_FIREWALL: the network policy decides first; 8080 and 3389 are closed before the VPC rules
    changed = _with(inv, net, order="BEFORE_CLASSIC_FIREWALL")
    assert sorted(open_ports(changed, _web(changed))) == sorted([WEB_PORTS[0], api])
    # hierarchical policies always come first, whatever the order
    changed = _with(inv, net, ("org", "HIERARCHY", [_policy_rule(100, "deny", ["8443"])]))
    assert sorted(open_ports(changed, _web(changed))) == WEB_PORTS


def test_what_cannot_be_decided_is_left_aside_and_listed(inv, tmp_path):
    tagged = _with(inv, ("org", "HIERARCHY", [
        _policy_rule(100, "deny", ["8080"], target_secure_tags=1, name="tagged"),
        _policy_rule(200, "deny", ["22"], other_sources=["srcRegionCodes"]),
        _policy_rule(300, "apply_security_profile_group", ["8080"]),
        _policy_rule(400, "deny", ["80"], target_secure_tags=1)]))          # 80: no rule opens it, it still is listed
    del _web(tagged)["tag_rules"]            # as in an inventory where the rules of the instance were not asked for
    # as if these rules did not exist: the ports stay as the VPC rules say
    assert open_ports(tagged, _web(tagged)) == WEB_PORTS
    notes = firewall_policy_notes(tagged)
    assert "rule tagged of firewall policy org was left aside: it targets secure tags, which are not read on the instances" in notes
    assert any("it combines the internet with other source parameters (srcRegionCodes)" in n for n in notes)
    assert any("its action is apply_security_profile_group" in n for n in notes) and len(notes) == 4
    finding = next(f for f in gcp_findings.parse(tagged) if f.rule_id == "gcp-firewall-policy-not-decided")
    assert finding.severity == Severity.LOW and "rule tagged of firewall policy org" in finding.description
    assert "Regional firewall policies are read for the regions where the project has an instance" in finding.description
    assert "gcp-firewall-policy-not-decided" not in {f.rule_id for f in gcp_findings.parse(inv)}
    # two hierarchical policies: their order is the API's, and that is said
    two = _with(inv, ("org", "HIERARCHY", []), ("folder", "HIERARCHY", []))
    assert any("in the order the API returned them" in n for n in firewall_policy_notes(two))
    # a network whose effective firewalls cannot be read: the VPC rules alone, and it is said
    scenario = json.loads((ROOT / "lab" / "gcp" / "scenario.json").read_text())
    scenario["effectiveFirewalls"] = {}
    server = LAB["serve"](0, scenario=scenario)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        got = GcpRecon("example-project", endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW).collect()
    finally:
        server.shutdown()
    # the regional method still answers for the region: its policies (hierarchical ones included) are then applied
    setting = got["firewall_policies"][0]
    assert {k: v for k, v in setting.items() if k != "regional"} == {
        "network": "default", "order": "AFTER_CLASSIC_FIREWALL", "not_read": True, "policies": []}
    assert [pol["type"] for pol in setting["regional"]["europe-west1"]["policies"]] == ["HIERARCHY", "HIERARCHY", "NETWORK_REGIONAL"]
    assert {"call": "compute.networks.getEffectiveFirewalls", "status": 403, "reason": "PERMISSION_DENIED"} in got["errors"]
    assert open_ports(got, _web(got)) == WEB_PORTS
    assert firewall_policy_notes(got) == ["the effective firewalls of network default could not be read: its firewall "
                                          "policies are not applied"]
    # an inventory written before firewall policies were read
    old = copy.deepcopy(inv)
    del old["firewall_policies"]
    assert open_ports(old, _web(old)) == WEB_PORTS


# ---------------------------------------------------------------- who is in a group (#247)
from aisec.paths.gcp import group_notes  # noqa: E402

DEV, LEAD = "user:dev@example.com", "user:lead@example.com"
PLATFORM_GROUP = "platform-team@example.com"


def test_the_members_of_the_groups_the_bindings_name_are_read(lab, run):
    _, inv, _ = run
    # the direct members, as the IAM members they are; the shared drive is left out; four memberships, three per page
    assert inv["groups"]["engineering@example.com"] == {
        "members": ["group:contractors@example.com", "user:dev@example.com", "user:lead@example.com"]}
    # the group a deny policy's exceptions name is not one the lab's caller can see: said, and not an error
    others = {email: g for email, g in inv["groups"].items() if email != "engineering@example.com"}
    assert others and all(g == {"members_not_read": True} for g in others.values()) and inv["errors"] == []
    asked = [(path, raw) for (_v, path), (_v2, raw) in zip(lab.seen, lab.raw) if "/v1/groups" in path]
    assert ("/v1/groups:lookup", "/v1/groups:lookup") in asked
    assert any(path == "/v1/groups/01abcd23efgh456/memberships" for path, _ in asked)
    assert not any("searchTransitiveMemberships" in path for path, _ in asked)       # needs an Enterprise edition
    assert group_notes(inv)[-1] == ("group contractors@example.com is a member of group engineering@example.com: "
                                    "nested groups are not followed")


def test_what_a_group_holds_its_members_hold(inv):
    g = build_graph(inv)
    edges = _edges(g)
    assert g.nodes[DEV]["label"] == "user dev@example.com"
    joins = edges[(DEV, ENGINEERING)]
    assert joins.cost == 0 and joins.technique == "member of group engineering@example.com: what the group holds, each member holds"
    assert (LEAD, ENGINEERING) in edges
    # the group reads one bucket and one secret (its conditional bindings): so do its members, one move further
    assert (ENGINEERING, ASSETS) in edges and (ENGINEERING, BILLING) in edges
    # a nested group is listed, not given the roles of the group it is in
    assert "group:contractors@example.com" not in g.nodes
    # a service account that is a member: whoever gets its token gets what the group holds
    member = copy.deepcopy(inv)
    member["groups"]["engineering@example.com"]["members"].append(f"serviceAccount:{sa('ci')}")
    assert (f"gsa:{sa('ci')}", ENGINEERING) in _edges(build_graph(member))
    # a group whose members were not read: nobody is put in it
    unread = copy.deepcopy(inv)
    unread["groups"]["engineering@example.com"] = {"members_not_read": True}
    assert DEV not in build_graph(unread).nodes
    notes = group_notes(unread)
    assert "the members of group engineering@example.com were not read" in notes
    finding = next(f for f in gcp_findings.parse(unread) if f.rule_id == "gcp-group-members-not-read")
    assert finding.severity == Severity.LOW and "engineering@example.com" in finding.description
    assert "Groups administrator role" in finding.remediation
    # an inventory written before groups were read
    old = copy.deepcopy(inv)
    del old["groups"]
    assert DEV not in build_graph(old).nodes and group_notes(old) == []


def test_a_deny_rule_whose_exception_is_a_group_is_decided_for_the_members_read(inv):
    p = Project(inv)
    # today the exception group cannot be read: the rule is not applied and that is said, as before
    assert any("its exceptions name a group or a pool, whose members are not known" in why for why in p.deny_unevaluated)
    exception = next(e for rule in p.deny_rules for e in rule.get("exception_principals") or []
                     if e.startswith("principalSet://goog/group/"))
    email = exception.rsplit("/", 1)[-1]
    assert p._is(f"gsa:{sa('ci')}", exception) is None
    # its members read in full: the rule is applied, with the members as its exceptions
    read = copy.deepcopy(inv)
    read["groups"][email] = {"members": [f"serviceAccount:{sa('ci')}", "user:dev@example.com"]}
    q = Project(read)
    assert q._is(f"gsa:{sa('ci')}", exception) is True and q._is(f"gsa:{sa('reports')}", exception) is False
    assert not any("whose members are not known" in why and email in json.dumps(read["deny_policies"]) and "exceptions name a group" in why
                   for why in q.deny_unevaluated if "condition" not in why)
    # a nested group among them, or a group read in part: not known again
    for partial in ({"members": ["group:other@example.com"]}, {"members": [], "members_truncated": True}):
        read["groups"][email] = partial
        assert Project(read)._is(f"gsa:{sa('reports')}", exception) is None


def test_groups_that_cannot_be_read_at_all(tmp_path):
    scenario = json.loads((ROOT / "lab" / "gcp" / "scenario.json").read_text())
    scenario["groups"] = None                                   # no Groups administrator role
    server = LAB["serve"](0, scenario=scenario)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        got = GcpRecon("example-project", endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW).collect()
        lookups = [path for _verb, path in server.seen if path == "/v1/groups:lookup"]
    finally:
        server.shutdown()
    assert len(lookups) == 1                                    # refused once: not asked again for every group
    assert len(got["groups"]) >= 2 and all(g == {"members_not_read": True} for g in got["groups"].values())
    assert {"call": "cloudidentity.groups.lookup", "status": 403, "reason": "PERMISSION_DENIED"} in got["errors"]
    assert DEV not in build_graph(got).nodes
    assert "gcp-group-members-not-read" in {f.rule_id for f in gcp_findings.parse(got)}


# ---------------------------------------------------------------- regional firewall policies (#260)
REGION = "europe-west1"


def _regional(inv, *policies, order="AFTER_CLASSIC_FIREWALL"):
    """The inventory with these policies as what the regional method gave for the lab's region."""
    out = copy.deepcopy(inv)
    setting = out["firewall_policies"][0]
    setting["order"] = order
    setting["regional"] = {REGION: {"policies": [
        {"name": str(n), "short_name": name, "type": kind, "priority": n, "rules": list(rules)}
        for n, (name, kind, rules) in enumerate(policies, 1)]}}
    return out


def test_the_regional_policies_are_read_for_the_regions_that_have_instances(lab, run):
    recon, inv, _ = run
    # the region of an instance is the one of its subnetwork, not a guess from the name of its zone
    assert {i["region"] for i in inv["instances"]} == {REGION}
    setting = inv["firewall_policies"][0]
    assert list(setting["regional"]) == [REGION]
    there = setting["regional"][REGION]["policies"]
    # Google: the regional method gives the regional policies, and the global and hierarchical ones again
    assert [(p["short_name"], p["type"]) for p in there] == [
        ("folder-shop", "HIERARCHY"), ("org-baseline", "HIERARCHY"), ("regional-web", "NETWORK_REGIONAL")]
    assert there[2]["rules"] == [_policy_rule(100, "deny", ["8080"], name="deny-alt-http"),
                                 _policy_rule(200, "deny", ["9090"], name="deny-metrics-on-batch", target_secure_tags=1)]
    asked = [(verb, path) for verb, path in lab.seen if "/regions/" in path]
    assert asked and set(asked) == {("GET", f"/compute/v1/projects/example-project/regions/{REGION}/firewallPolicies/getEffectiveFirewalls")}
    assert ("compute.regionNetworkFirewallPolicies.getEffectiveFirewalls",
            f"compute/v1/projects/example-project/regions/{REGION}/firewallPolicies/getEffectiveFirewalls") in recon.requests
    assert CALLS["compute.regionNetworkFirewallPolicies.getEffectiveFirewalls"][0] == "GET"
    # in the default order the VPC rules come before the regional network policies: the VPC rule that allows 8080
    # decides, and the regional deny after it changes nothing
    assert open_ports(inv, _web(inv)) == WEB_PORTS and firewall_policy_notes(inv) == []


def test_a_regional_policy_is_applied_where_google_places_it(inv):
    deny_8080 = ("regional-web", "NETWORK_REGIONAL", [_policy_rule(100, "deny", ["8080"])])
    # the network evaluates its policies before the VPC rules: the regional deny now comes first
    before = _regional(inv, deny_8080, order="BEFORE_CLASSIC_FIREWALL")
    assert open_ports(before, _web(before)) == [("22", "allow-web-admin")]
    # a global network policy is evaluated before a regional one, whatever their priorities
    both = _regional(inv, deny_8080, ("global-allow", "NETWORK", [_policy_rule(100, "allow", ["8080"], name="open-alt")]),
                     order="BEFORE_CLASSIC_FIREWALL")
    assert ("8080", "rule open-alt of firewall policy global-allow") in open_ports(both, _web(both))
    # a regional system policy comes right after the hierarchical ones, before the VPC rules in both orders
    system = ("google-managed", "SYSTEM_REGIONAL", [_policy_rule(100, "deny", ["22"])])
    for order in ("AFTER_CLASSIC_FIREWALL", "BEFORE_CLASSIC_FIREWALL"):
        closed = _regional(inv, system, order=order)
        assert open_ports(closed, _web(closed)) == [("8080", "allow-web-admin")], order
    # ... and after them: a hierarchical allow decides first
    above = _regional(inv, system, ("org", "HIERARCHY", [_policy_rule(100, "allow", ["22"], name="admin")]))
    assert ("22", "rule admin of firewall policy org") in open_ports(above, _web(above))
    # an instance in another region is not concerned by this region's policies
    elsewhere = _regional(inv, system)
    _web(elsewhere)["region"] = "us-central1"
    assert open_ports(elsewhere, _web(elsewhere)) == WEB_PORTS
    assert firewall_policy_notes(elsewhere) == ["the regional firewall policies of network default in region us-central1 "
                                                "could not be read: they are not applied"]
    # a type Google's numbered steps do not place is left aside, and said
    odd = _regional(inv, ("everywhere", "SYSTEM_GLOBAL", [_policy_rule(100, "deny", ["22"])]))
    assert open_ports(odd, _web(odd)) == WEB_PORTS
    assert firewall_policy_notes(odd) == ["firewall policy everywhere of network default has a type Google's order of "
                                          "evaluation does not place (SYSTEM_GLOBAL): left aside"]


def test_regional_policies_that_cannot_be_read_or_a_region_that_is_not_known(inv):
    scenario = json.loads((ROOT / "lab" / "gcp" / "scenario.json").read_text())
    scenario["regionalEffectiveFirewalls"] = {}
    server = LAB["serve"](0, scenario=scenario)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        got = GcpRecon("example-project", endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW).collect()
    finally:
        server.shutdown()
    assert got["firewall_policies"][0]["regional"] == {REGION: {"not_read": True}}
    assert {"call": "compute.regionNetworkFirewallPolicies.getEffectiveFirewalls", "status": 403,
            "reason": "PERMISSION_DENIED"} in got["errors"]
    # the policies read for the network are applied, and the missing ones are said
    assert open_ports(got, _web(got)) == WEB_PORTS
    assert firewall_policy_notes(got) == [f"the regional firewall policies of network default in region {REGION} could "
                                          "not be read: they are not applied"]
    assert "gcp-firewall-policy-not-decided" in {f.rule_id for f in gcp_findings.parse(got)}
    # an instance whose subnetwork is not given: its region is not guessed from its zone
    unknown = copy.deepcopy(inv)
    _web(unknown)["region"] = ""
    assert firewall_policy_notes(unknown) == ["the region of instance web-1 is not known: the regional firewall policies "
                                              "of network default are not applied to it"]
    # an inventory written before the regional policies were read: as before, without a note
    old = copy.deepcopy(inv)
    del old["firewall_policies"][0]["regional"]
    assert open_ports(old, _web(old)) == WEB_PORTS and firewall_policy_notes(old) == []


# ---------------------------------------------------------------- rules with secure tag targets (#268)
def _batch(inv):
    return next(i for i in inv["instances"] if i["name"] == "batch-1")


def test_the_tagged_rules_of_an_exposed_instance_are_asked_to_google(lab, run):
    recon, inv, _ = run
    # the two instances with a public address, on the interface that has it; the others are not asked
    asked = {path for verb, path in lab.seen if path.endswith("/getEffectiveFirewalls") and "/instances/" in path}
    assert asked == {"/compute/v1/projects/example-project/zones/europe-west1-b/instances/batch-1/getEffectiveFirewalls",
                     "/compute/v1/projects/example-project/zones/europe-west1-b/instances/web-1/getEffectiveFirewalls"}
    assert _web(inv)["public_nics"] == ["nic0"] and CALLS["compute.instances.getEffectiveFirewalls"][0] == "GET"
    # Google returns the rules that target the instance: the tagged rule for batch-1, not for web-1
    assert _web(inv)["tag_rules"] == [] and _batch(inv)["tag_rules"] == [["regional-web", 200]]
    assert all("tag_rules" not in i for i in inv["instances"] if not i["public_ips"])
    assert "tagValues/" not in json.dumps(inv)                      # the tags themselves are not kept
    assert firewall_policy_notes(inv) == [] and inv["errors"] == []


def test_a_rule_with_a_secure_tag_target_applies_to_the_instances_it_came_back_for(inv):
    assert open_ports(inv, _batch(inv)) == [("9000", "allow-batch")]      # what the VPC rules give the batch instance
    tagged = _policy_rule(100, "deny", ["9000", "22"], name="closed-on-tagged", target_secure_tags=1)
    with_rule = _regional(inv, ("regional-web", "SYSTEM_REGIONAL", [tagged]))        # evaluated before the VPC rules
    web, batch = _web(with_rule), _batch(with_rule)
    # the rule came back for the batch instance and not for the web one
    batch["tag_rules"], web["tag_rules"] = [["1", 100]], []
    assert open_ports(with_rule, web) == WEB_PORTS                       # not its target: as if the rule were not there
    assert open_ports(with_rule, batch) == []                            # its target: the port is closed
    assert firewall_policy_notes(with_rule) == []                        # decided for both: nothing left aside
    # another policy's rule with the same priority is not this one
    batch["tag_rules"] = [["another-policy", 100]]
    assert open_ports(with_rule, batch) == [("9000", "allow-batch")]
    # an allow rule for tagged instances opens the port for them only
    opening = _regional(inv, ("org", "HIERARCHY", [_policy_rule(100, "allow", ["9100"], name="metrics", target_secure_tags=1)]))
    _batch(opening)["tag_rules"], _web(opening)["tag_rules"] = [["1", 100]], []
    assert ("9100", "rule metrics of firewall policy org") in open_ports(opening, _batch(opening))
    assert "9100" not in {port for port, _ in open_ports(opening, _web(opening))}


def test_tagged_rules_that_could_not_be_read_stay_left_aside():
    scenario = json.loads((ROOT / "lab" / "gcp" / "scenario.json").read_text())
    del scenario["instanceEffectiveFirewalls"]["web-1"]
    # the tagged rule now sits where it would matter: before the VPC rules
    scenario["networks"][0]["networkFirewallPolicyEnforcementOrder"] = "BEFORE_CLASSIC_FIREWALL"
    server = LAB["serve"](0, scenario=scenario)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        got = GcpRecon("example-project", endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW).collect()
    finally:
        server.shutdown()
    web = _web(got)
    assert web["tag_rules_not_read"] is True and "tag_rules" not in web and _batch(got)["tag_rules"] == [["regional-web", 200]]
    assert {"call": "compute.instances.getEffectiveFirewalls", "status": 403, "reason": "PERMISSION_DENIED"} in got["errors"]
    assert firewall_policy_notes(got) == ["rule deny-metrics-on-batch of firewall policy regional-web was left aside: it "
                                          "targets secure tags, and the rules that apply to this instance could not be read"]
    assert "gcp-firewall-policy-not-decided" in {f.rule_id for f in gcp_findings.parse(got)}
    # a network without any rule on secure tags: no instance is asked
    plain = json.loads((ROOT / "lab" / "gcp" / "scenario.json").read_text())
    for pol in plain["regionalEffectiveFirewalls"]["europe-west1"]["default"]["firewallPolicys"]:
        pol["rules"] = [r for r in pol["rules"] if not r.get("targetSecureTags")]
    server = LAB["serve"](0, scenario=plain)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        got = GcpRecon("example-project", endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW).collect()
        asked = [path for _verb, path in server.seen if "/instances/" in path and path.endswith("/getEffectiveFirewalls")]
    finally:
        server.shutdown()
    assert asked == [] and all("tag_rules" not in i for i in got["instances"])



# ---------------------------------------------------------------- several hierarchical policies: the order of their nodes (#277)
def test_several_hierarchical_policies_are_evaluated_organization_first(lab, run, inv):
    recon, _, _ = run
    # asked for each node above the project, written as gcloud writes it; nearest first in the inventory
    assert ("compute.firewallPolicies.listAssociations", "compute/v1/locations/global/firewallPolicies/listAssociations") in recon.requests
    assert [(a["type"], a["firewall_policies"]) for a in inv["ancestors"]] == [("folder", ["folder-shop"]), ("organization", ["org-baseline"])]
    asked = [path for verb, path in lab.seen if path.endswith("/firewallPolicies/listAssociations")]
    assert len(asked) >= 2

    def reached(changed) -> set[str]:
        return {port for port, _ in open_ports(changed, _web(changed))}

    # the API gives the folder's policy first. It allows 8080, the organization's denies it: the organization decides
    allow, deny = [_policy_rule(100, "allow", ["8080"])], [_policy_rule(100, "deny", ["8080"])]
    changed = _with(inv, ("folder-shop", "HIERARCHY", allow), ("org-baseline", "HIERARCHY", deny))
    assert "8080" not in reached(changed) and firewall_policy_notes(changed) == []
    # and the other way round: an organization that allows is not taken back by the folder below it
    changed = _with(inv, ("folder-shop", "HIERARCHY", deny), ("org-baseline", "HIERARCHY", allow))
    assert "8080" in reached(changed) and firewall_policy_notes(changed) == []

    def note(changed) -> str:
        notes = firewall_policy_notes(changed)
        assert len(notes) == 1 and notes[0].startswith(
            "several hierarchical firewall policies apply to network default: they are taken in the order the API returned "
            "them, which Google does not document as the order of evaluation ("), notes
        return notes[0].split("(", 1)[1].rstrip(")")

    # when the nodes cannot be told: the order of the API, and why
    changed = _with(inv, ("folder-shop", "HIERARCHY", allow), ("org-baseline", "HIERARCHY", deny))
    refused = copy.deepcopy(changed)
    refused["ancestors"][1]["firewall_policies"] = None
    assert "8080" in reached(refused) and note(refused) == "the firewall policy associated to organization 500000000001 was not read"
    before = copy.deepcopy(changed)             # an inventory written before the associations were read
    for a in before["ancestors"]:
        del a["firewall_policies"]
    assert "8080" in reached(before) and "was not read" in note(before)
    twice = copy.deepcopy(changed)
    twice["ancestors"][0]["firewall_policies"] = ["folder-shop", "org-baseline"]
    assert note(twice) == "firewall policy org-baseline is associated to several nodes above the project"
    elsewhere = _with(inv, ("another-folder", "HIERARCHY", allow), ("org-baseline", "HIERARCHY", deny))
    assert note(elsewhere) == "firewall policy another-folder is associated to none of the nodes read above the project"
    unnamed = _with(inv, ("", "HIERARCHY", allow), ("org-baseline", "HIERARCHY", deny))
    assert note(unnamed) == "hierarchical firewall policy 1 has no short name"
    # one hierarchical policy: nothing to order, nothing said
    assert firewall_policy_notes(_with(inv, ("org-baseline", "HIERARCHY", deny))) == []


def test_associations_are_asked_only_when_the_order_matters_and_a_refusal_is_said():
    def collect(change):
        scenario = json.loads((ROOT / "lab" / "gcp" / "scenario.json").read_text())
        change(scenario)
        server = LAB["serve"](0, scenario=scenario)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            recon = GcpRecon(P, endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW)
            return recon, recon.collect()
        finally:
            server.shutdown()

    def one_policy(scenario):       # the organization's policy alone, everywhere
        for got in [scenario["effectiveFirewalls"]["default"], *scenario["instanceEffectiveFirewalls"].values(),
                    *(g for nets in scenario["regionalEffectiveFirewalls"].values() for g in nets.values())]:
            got["firewallPolicys"] = [p for p in got["firewallPolicys"] if "folder-shop" not in (p.get("shortName"), p.get("displayName"))]

    recon, got = collect(one_policy)
    assert not any(method == "compute.firewallPolicies.listAssociations" for method, _ in recon.requests)
    assert all("firewall_policies" not in a for a in got["ancestors"]) and firewall_policy_notes(got) == []

    def no_access_on_the_organization(scenario):
        del scenario["firewallPolicyAssociations"]["organizations/500000000001"]

    recon, got = collect(no_access_on_the_organization)
    assert [a["firewall_policies"] for a in got["ancestors"]] == [["folder-shop"], None]
    assert {"call": "compute.firewallPolicies.listAssociations", "status": 403, "reason": "PERMISSION_DENIED"} in got["errors"]
    assert any("the firewall policy associated to organization 500000000001 was not read" in n for n in firewall_policy_notes(got))
