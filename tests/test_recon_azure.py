"""aisec recon azure: the collector against the lab API server, on Microsoft's published ARM contract."""
import copy
import json
import runpy
import threading
from pathlib import Path

import pytest
import requests

from aisec import ingest
from aisec.collectors.cloud.azure import CALLS, AzureRecon
from aisec.core.models import Severity
from aisec.ingest import azure as azure_findings
from aisec.paths import ADMIN, INTERNET, K8S_ADMIN, build_graph, combine, inventory_findings
from aisec.paths.azure import Subscription, allowed_from_internet, grants, in_scope, open_ports

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures"
CONTRACT = json.loads((FIX / "azure" / "arm-extract.json").read_text())["operations"]
LAB = runpy.run_path(str(ROOT / "lab" / "azure" / "api_lab.py"))
SUB = "00000000-0000-0000-0000-000000000000"
RG = f"/subscriptions/{SUB}/resourceGroups/rg-prod"


class Recorder(requests.Session):
    """Keeps every answer, to check the lab's shapes."""

    def __init__(self):
        super().__init__()
        self.answers = []

    def get(self, url, **kw):
        r = super().get(url, **kw)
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
    recon = AzureRecon(SUB, endpoint=f"http://127.0.0.1:{lab.server_address[1]}", session=session)
    return recon, recon.collect(), session


@pytest.fixture()
def inv(run):
    return copy.deepcopy(run[1])


def _edges(g):
    return {(e.src, e.dst): e for e in g.edges}


def test_the_calls_are_the_ones_microsoft_publishes():
    assert CALLS == {name: (op["path"], op["api_version"]) for name, op in CONTRACT.items()}
    assert all(op["http"] == "GET" and "List" in name for name, op in CONTRACT.items())   # list operations only


def _check(value, kind, where):
    """A lab answer may only use the fields read from the specification, with the published JSON type."""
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
        assert set(value) <= set(kind), f"{where}: not in the specification extract: {sorted(set(value) - set(kind))}"
        for key, item in value.items():
            _check(item, kind[key], f"{where}.{key}")
    else:
        expected = {"string": str, "boolean": bool, "integer": int, "number": (int, float)}[kind]
        assert isinstance(value, expected) and not (kind == "integer" and isinstance(value, bool)), f"{where}: {value!r}"


def test_the_lab_answers_in_microsofts_shapes(run):
    recon, _, session = run
    assert len(recon.requests) == len(session.answers) >= 19
    for (operation, url), answer in zip(recon.requests, session.answers):
        _check(answer, CONTRACT[operation]["response"], f"{operation} {url}")
    assert {operation for operation, _ in recon.requests} == set(CALLS)


def test_only_reads_with_the_published_api_version(lab, run):
    versions = {op["api_version"] for op in CONTRACT.values()}
    assert all(verb == "GET" and version in versions for verb, _, version in lab.seen)
    base = f"http://127.0.0.1:{lab.server_address[1]}/subscriptions/{SUB}/providers/Microsoft.Compute/virtualMachines"
    assert requests.get(base, timeout=5).json()["error"]["code"] == "MissingApiVersionParameter"
    assert requests.get(base, params={"api-version": "2015-01-01"}, timeout=5).json()["error"]["code"] == \
        "InvalidApiVersionParameter"
    for verb in ("PUT", "PATCH", "DELETE", "POST"):   # the lab itself changes nothing
        assert requests.request(verb, base, params={"api-version": "2026-04-01"}, timeout=5).status_code == 405


def test_inventory_keeps_identifiers_and_flags(run):
    recon, inv, _ = run
    assert inv["errors"] == [] and inv["cloud"] == "azure" and inv["subscription"] == SUB
    assert len(inv["role_assignments"]) == 12   # three pages of the lab, through nextLink
    assert sum(a["conditional"] for a in inv["role_assignments"]) == 1
    names = {r["name"] for r in inv["role_definitions"].values()}
    assert "Owner" in names and "Pipeline deployer" in names and len(names) == 12
    contributor = next(r for r in inv["role_definitions"].values() if r["name"] == "Contributor")
    assert contributor["permissions"][0]["actions"] == ["*"] and \
        "Microsoft.Authorization/*/Write" in contributor["permissions"][0]["not_actions"]
    web = next(v for v in inv["vms"] if v["name"] == "vm-web")
    assert web["nics"][0]["public_ip"] == "203.0.113.50" and web["nics"][0]["nsg"].endswith("/nsg-nic-web") \
        and web["nics"][0]["subnet_nsg"].endswith("/nsg-snet-web") and web["user_identities"][0].endswith("/id-web")
    batch = next(v for v in inv["vms"] if v["name"] == "vm-batch")
    assert batch["system_identity"] and not batch["nics"][0]["public_ip"]
    reports = next(i for i in inv["identities"] if i["name"] == "id-reports")
    assert reports["federated"][0]["subject"] == "system:serviceaccount:shop:reports"
    files = next(a for a in inv["storage_accounts"] if a["name"] == "stprodfiles")
    assert files["shared_key"] is True and files["allow_blob_public_access"] is False   # null means Shared Key is on
    assert [(v["name"], v["rbac"]) for v in inv["key_vaults"]] == [("kv-prod", True), ("kv-prod-legacy", False)]
    cluster = inv["aks_clusters"][0]
    assert cluster["kubelet_identity"] and cluster["oidc_issuer"].startswith("https://westeurope.oic.prod-aks.azure.com/")
    assert not cluster["private"] and not cluster["local_accounts_disabled"]
    assert "vault.azure.net" not in json.dumps(inv)   # not even the vault's address: nothing is read from a vault


def test_next_link_on_another_host_is_not_followed():
    class Fake:
        def __init__(self):
            self.urls = []

        def get(self, url, **kw):
            self.urls.append((url, (kw.get("headers") or {}).get("Authorization")))
            page = requests.Response()
            page.status_code = 200
            page._content = json.dumps({"value": [{"id": "x"}], "nextLink": "https://elsewhere.example.com/next"}).encode()
            return page

    session = Fake()
    recon = AzureRecon(SUB, endpoint="http://127.0.0.1:9", token="t" * 12, session=session)
    assert recon._list("VirtualMachines_ListAll") == [{"id": "x"}]
    assert len(session.urls) == 1 and session.urls[0][0].startswith("http://127.0.0.1:9/")   # the token went nowhere else
    assert recon.errors == [{"call": "VirtualMachines_ListAll", "status": 200, "reason": "nextLink on another host: not followed"}]


def test_attack_paths_of_the_lab_subscription(inv):
    g = build_graph(inv)
    paths = {p.target: p for p in g.paths()}
    owner = paths[ADMIN]   # a GitHub Actions pipeline trusted by a federated credential, with a role that assigns roles
    assert owner.nodes[1].startswith("oidc:https://token.actions.githubusercontent.com|repo:example-org/infra")
    assert owner.nodes[2:] == ["mi:rg-prod/id-ci", ADMIN] and "roleAssignments/write from Pipeline deployer" in owner.edges[2].technique
    files = paths["bucket:stprodfiles"]
    assert files.nodes == [INTERNET, "vm:vm-web", "mi:rg-prod/id-web", "bucket:stprodfiles"]
    assert "port 443" in files.edges[0].technique and "allow-https + allow-web" in files.edges[0].technique
    assert "Metadata: true" in files.edges[1].technique and "account keys" in files.edges[2].technique
    legacy = paths["secret:kv/kv-prod-legacy"]
    assert "gives itself an access policy" in legacy.edges[-1].technique
    assert paths["secret:kv/kv-prod"].nodes[-3:] == ["mi:rg-prod/id-web", "mi:rg-prod/id-reports", "secret:kv/kv-prod"]
    assert paths["bucket:stpublicassets"].nodes == [INTERNET, "bucket:stpublicassets"]
    assert paths["aks-admin:prod"].nodes[-2:] == ["mi:rg-prod/id-web", "aks-admin:prod"]
    edges = _edges(g)
    # Contributor is everything but role assignment: Run Command on the batch machine, whose identity assigns roles
    assert "Run Command on vm-batch" in edges[("mi:rg-prod/id-web", "vm:vm-batch")].technique
    assert edges[("mi:vm/vm-batch", ADMIN)].cost == 1 and ("mi:rg-prod/id-web", ADMIN) not in edges
    assert (INTERNET, "vm:vm-legacy") in edges and "no network security group" in edges[(INTERNET, "vm:vm-legacy")].technique
    assert (INTERNET, "vm:vm-batch") not in edges
    deploy = "sp:dddddddd-0000-0000-0000-000000000002"   # identity operator + virtual machine contributor
    assert edges[(deploy, "mi:rg-prod/id-ci")].cost == 2 and "attaches id-ci to virtual machine" in edges[(deploy, "mi:rg-prod/id-ci")].technique
    assert (deploy, "bucket:stpublicassets") not in edges   # it may list the keys, but Shared Key is off there
    ops = "sp:dddddddd-0000-0000-0000-000000000001"
    assert "vault access policy" in edges[(ops, "secret:kv/kv-prod-legacy")].technique
    assert edges[("user:aaaaaaaa-0000-0000-0000-000000000001", ADMIN)].cost == 0   # Owner; a user has no way in here
    assert not any(src == "user:aaaaaaaa-0000-0000-0000-000000000002" for src, _ in edges)   # conditional assignment

    found = {f.resource: f for f in inventory_findings(inv)}
    assert found[f"subscription owner ({SUB})"].severity == Severity.CRITICAL and found[f"subscription owner ({SUB})"].cloud == "azure"
    assert found["cluster admin (AKS prod)"].rule_id == "path-to-admin"


def test_role_definitions_are_evaluated_like_azure_rbac(inv):
    roles = {r["name"]: r for r in inv["role_definitions"].values()}
    write = "Microsoft.Authorization/roleAssignments/write"
    assert grants(roles["Owner"], write) and not grants(roles["Contributor"], write)          # notActions
    assert grants(roles["User Access Administrator"], write) and not grants(roles["Reader"], write)
    assert grants(roles["Contributor"], "microsoft.compute/virtualmachines/runcommand/action")   # case does not matter
    assert grants(roles["Reader"], "Microsoft.Compute/virtualMachines/read")
    secret = "Microsoft.KeyVault/vaults/secrets/getSecret/action"
    assert grants(roles["Key Vault Secrets User"], secret, data=True) and not grants(roles["Key Vault Secrets User"], secret)
    assert not grants(roles["Owner"], secret, data=True)   # `*` covers the control plane, not the data plane
    # Managed Identity Operator lists userAssignedIdentities/*/assign/action for the assign action
    assert grants(roles["Managed Identity Operator"], "Microsoft.ManagedIdentity/userAssignedIdentities/assign/action")
    assert not grants(roles["Managed Identity Operator"], "Microsoft.ManagedIdentity/userAssignedIdentities/write")
    vault = f"{RG}/providers/Microsoft.KeyVault/vaults/kv-prod"
    assert in_scope(f"/subscriptions/{SUB}", vault) and in_scope(RG.lower(), vault) and in_scope(vault, vault)
    assert in_scope("/", vault) and in_scope("/providers/Microsoft.Management/managementGroups/example-mg", vault)
    assert not in_scope(RG + "2", vault) and not in_scope(f"{RG}/providers/Microsoft.KeyVault/vaults/kv", vault)
    s = Subscription(inv)
    assert s.conditional == 1
    assert s.can("bbbbbbbb-0000-0000-0000-000000000003", secret, vault.lower(), data=True) == "Key Vault Secrets User"
    assert s.can("bbbbbbbb-0000-0000-0000-000000000003", secret, vault.lower() + "-legacy", data=True) is None


def _nsg(*rules):
    return {"name": "n", "rules": [{"name": name, "priority": prio, "direction": "Inbound", "access": access, "protocol": "Tcp",
                                    "sources": [source], "destinations": ["*"], "ports": [port], "asg": False, **extra}
                                   for name, prio, access, source, port, *rest in rules for extra in [rest[0] if rest else {}]]}


def test_network_security_group_rules():
    def ports(nsg, address=""):
        return [(lo, hi) for (lo, hi), _ in allowed_from_internet(nsg, address)]

    assert ports(_nsg(("a", 100, "Allow", "Internet", "22"))) == [(22, 22)]
    assert ports(_nsg(("a", 100, "Allow", "*", "8000-8100"))) == [(8000, 8100)]
    assert ports(_nsg(("a", 100, "Allow", "0.0.0.0/0", "*"))) == [(0, 65535)]
    assert ports(_nsg(("a", 100, "Allow", "198.51.100.0/24", "22"))) == []          # a known range is not the internet
    assert ports(_nsg(("a", 100, "Allow", "VirtualNetwork", "*"))) == []
    assert ports(_nsg(("d", 100, "Deny", "*", "22"), ("a", 200, "Allow", "*", "22"))) == []   # first match decides
    assert ports(_nsg(("a", 100, "Allow", "*", "22"), ("d", 200, "Deny", "*", "22"))) == [(22, 22)]
    assert ports(_nsg(("d", 100, "Deny", "*", "20-30"), ("a", 200, "Allow", "*", "22"))) == []
    assert ports(_nsg(("d", 100, "Deny", "198.51.100.0/24", "22"), ("a", 200, "Allow", "*", "22"))) == [(22, 22)]
    assert ports(_nsg(("a", 100, "Allow", "*", "22", {"asg": True}))) == []           # application security groups
    assert ports(_nsg(("a", 100, "Allow", "*", "22", {"direction": "Outbound"}))) == []
    assert ports(_nsg(("a", 100, "Allow", "*", "22", {"protocol": "Icmp"}))) == []
    to_other = _nsg(("a", 100, "Allow", "*", "22", {"destinations": ["10.10.1.9"]}))
    assert ports(to_other, "10.10.1.4") == [] and ports(to_other, "10.10.1.9") == [(22, 22)]

    web, ssh = _nsg(("web", 100, "Allow", "*", "443"), ("ssh", 110, "Allow", "*", "22")), _nsg(("any", 100, "Allow", "*", "0-1023"))
    nic = {"public_ip": "203.0.113.50", "public_ip_sku": "Standard", "private_ip": "10.10.1.4", "nsg": "nic", "subnet_nsg": "subnet"}

    def reach(nsgs, **changes):
        return [port for port, _ in open_ports({"nsgs": nsgs}, {"nics": [{**nic, **changes}]})]

    assert reach({"subnet": web, "nic": ssh}) == ["22", "443"]          # both groups must allow
    assert reach({"subnet": web, "nic": _nsg(("x", 100, "Allow", "*", "8080"))}) == []
    assert reach({"subnet": web}, nsg="") == ["22", "443"] and reach({"nic": ssh}, subnet_nsg="") == ["0-1023"]
    assert reach({}, nsg="", subnet_nsg="") == []                        # a Standard address lets nothing in
    assert reach({}, nsg="", subnet_nsg="", public_ip_sku="Basic") == ["all"]
    assert reach({"subnet": web, "nic": ssh}, public_ip="") == []


def _aks(run):
    """The Kubernetes lab inventory as the workloads of the lab's AKS cluster."""
    k8s = json.loads((FIX / "k8s-inventory.json").read_text())
    k8s["oidc_issuer"] = run[1]["aks_clusters"][0]["oidc_issuer"].rstrip("/")
    return copy.deepcopy(run[1]), k8s


def test_aks_pods_reach_the_kubelet_identity_and_workload_identity(run):
    az, k8s = _aks(run)
    g = build_graph(combine([az, k8s]))
    edges = _edges(g)
    assert {ADMIN, K8S_ADMIN} <= g.admins() and "aks-admin:prod" not in g.nodes   # the cluster's admin is one node
    kubelet = "mi:mc_rg-prod_prod_westeurope/prod-agentpool"
    wi = edges[("sa:shop/reports", "mi:rg-prod/id-reports")]
    assert wi.cost == 0 and "workload identity" in wi.technique and "aks-reports" in wi.technique
    assert "kubelet identity" in edges[("node:cluster", kubelet)].technique
    assert "pods reach by default" in edges[("pod:shop/reports", kubelet)].technique
    assert "reads the blobs" in edges[(kubelet, "bucket:stprodfiles")].technique
    assert "cluster-admin credentials" in edges[("mi:rg-prod/id-web", K8S_ADMIN)].technique
    assert "reads the secrets" in edges[("mi:rg-prod/id-reports", "secret:kv/kv-prod")].technique
    files = {p.target: p for p in g.paths()}["bucket:stprodfiles"]   # from a Kubernetes service to the storage account
    assert files.nodes[1].startswith("k8s-svc:") and files.nodes[-2:] == [kubelet, "bucket:stprodfiles"]
    assert any(f.cloud == "combined" for f in inventory_findings(combine([az, k8s])))

    az["aks_clusters"][0]["local_accounts_disabled"] = True   # no static admin credentials to download any more
    assert ("mi:rg-prod/id-web", K8S_ADMIN) not in _edges(build_graph(combine([az, k8s])))
    k8s["oidc_issuer"] = "https://oidc.example.com/another-cluster"   # one cluster in the subscription: still this one
    assert ("node:cluster", kubelet) in _edges(build_graph(combine([az, k8s])))
    with pytest.raises(ValueError, match="at most one AWS, GCP or Azure inventory"):
        combine([az, az])


def test_single_step_findings(inv):
    found = {}
    for f in azure_findings.parse(inv):
        found.setdefault(f.rule_id, []).append(f)
    assert set(found) == {"azure-nsg-open-to-internet", "azure-public-ip-without-nsg", "azure-identity-can-assign-roles",
                          "azure-storage-public-container", "azure-storage-shared-key", "azure-keyvault-access-policies",
                          "azure-aks-api-open", "azure-aks-local-accounts"}
    assert all(f.source == "recon-azure" and f.cloud == "azure" and f.location == SUB and f.remediation
               for fs in found.values() for f in fs)
    # 22 is open; 3389 is not (a deny rule comes first), 443 and 8080 are not administration ports
    assert [f.title for f in found["azure-nsg-open-to-internet"]] == [
        "Security rule nsg-snet-web/allow-ssh opens 22 (SSH) to the internet"]
    assert found["azure-public-ip-without-nsg"][0].severity == Severity.HIGH   # a Basic address
    assert {f.resource for f in found["azure-identity-can-assign-roles"]} == {
        "managed identity id-ci", "system-assigned identity of vm-batch"}      # not the user who is Owner
    assert [f.resource for f in found["azure-storage-shared-key"]] == ["storage account stprodfiles"]
    assert [f.resource for f in found["azure-keyvault-access-policies"]] == ["key vault kv-prod-legacy"]
    assert found["azure-keyvault-access-policies"][0].category == "iam"   # nothing leaked: no "rotate the secret" fix
    assert azure_findings.parse({"format": "aisec-inventory", "cloud": "gcp"}) == []


def test_cli_writes_the_inventory_and_ingest_reads_it(lab, tmp_path, capsys):
    from aisec.cli import main

    out = tmp_path / "azure.json"
    code = main(["recon", "azure", "--subscription", SUB, "--endpoint", f"http://127.0.0.1:{lab.server_address[1]}",
                 "--out", str(out), "--paths"])
    printed = capsys.readouterr().out
    assert code == 0 and "4 managed identities" in printed and "1 role assignment(s) with a condition" in printed
    assert f"subscription owner ({SUB})" in printed
    assert {f.source for f in ingest.load_file(out)} == {"attack-path", "recon-azure"}


def test_a_refused_operation_is_reported_not_fatal(tmp_path, capsys):
    from aisec.cli import main

    scenario = json.loads((ROOT / "lab" / "azure" / "scenario.json").read_text())
    scenario["Vaults_ListBySubscription"] = None   # 403 AuthorizationFailed
    server = LAB["serve"](0, scenario=scenario)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        inv = AzureRecon(SUB, endpoint=f"http://127.0.0.1:{server.server_address[1]}").collect()
    finally:
        server.shutdown()
    assert inv["errors"] == [{"call": "Vaults_ListBySubscription", "status": 403, "reason": "AuthorizationFailed"}]
    assert inv["key_vaults"] == [] and len(inv["vms"]) == 3
    import aisec.collectors.cloud.azure as module
    old, module.access_token = module.access_token, lambda: ""
    try:
        assert main(["recon", "azure", "--subscription", SUB, "--out", str(tmp_path / "x.json")]) == 2
    finally:
        module.access_token = old
    assert "AISEC_AZURE_TOKEN" in capsys.readouterr().err and not (tmp_path / "x.json").exists()


def test_the_token_is_sent_as_a_bearer_and_never_stored(lab, monkeypatch):
    sent = {}

    class Spy(requests.Session):
        def get(self, url, **kw):
            sent.update(kw.get("headers") or {})
            return super().get(url, **kw)

    fake = "eyJ0eXAi." + "lab" * 5   # built at runtime: not a credential
    monkeypatch.setenv("AISEC_AZURE_TOKEN", fake)
    from aisec.collectors.cloud.azure import access_token

    assert access_token() == fake
    inv = AzureRecon(SUB, endpoint=f"http://127.0.0.1:{lab.server_address[1]}", token=fake, session=Spy()).collect()
    assert sent == {"Authorization": f"Bearer {fake}"} and fake not in json.dumps(inv)
