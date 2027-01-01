"""aisec recon azure: the collector against the lab API server, on Microsoft's published ARM contract."""
import copy
import json
import runpy
import threading
from datetime import datetime, timezone
from pathlib import Path

import pytest
import requests

from aisec import ingest
from aisec.collectors.cloud import entra
from aisec.collectors.cloud.azure import CALLS, AzureRecon
from aisec.core.models import Severity
from aisec.ingest import azure as azure_findings
from aisec.paths import ADMIN, INTERNET, K8S_ADMIN, build_graph, combine, inventory_findings
from aisec.paths.azure import Subscription, allowed_from_internet, closed, grants, in_scope, lets_gateway_in, open_ports
from aisec.paths.graph import subtract as _minus

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures"
CONTRACT = json.loads((FIX / "azure" / "arm-extract.json").read_text())["operations"]
GRAPH = json.loads((FIX / "azure" / "graph-extract.json").read_text())["requests"]   # Microsoft Graph's metadata
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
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
    recon = AzureRecon(SUB, endpoint=f"http://127.0.0.1:{lab.server_address[1]}", session=session, now=NOW)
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


def _nested_check(value, dotted: str, spec: dict, kinds: dict, where: str) -> None:
    """A field that holds objects (one, or a list): the fields read of them, those of the kind each says it is,
    and the same again for what they hold."""
    derived = spec.get("derived") or {}
    for entry in value if isinstance(value, list) else [value]:
        allowed = {**spec["nested"][dotted], **derived.get(entry.get("@odata.type"), {})}
        assert set(entry) - {"@odata.type"} <= set(allowed), f"{where}: {sorted(entry)}"
        for key, inner in entry.items():
            if f"{dotted}.{key}" in spec["nested"]:
                _nested_check(inner, f"{dotted}.{key}", spec, kinds, f"{where}.{key}")
            elif isinstance(inner, dict):       # a complex type one of the kinds holds (the setting of an approval rule)
                assert set(inner) <= set(derived[f"#{'microsoft.' + allowed[key]}"]), f"{where}.{key}: {sorted(inner)}"
            elif key != "@odata.type" and allowed[key] in kinds:
                assert isinstance(inner, kinds[allowed[key]]), f"{where}.{key}: {inner!r}"


def _graph_check(answer: dict, spec: dict, where: str) -> None:
    """A Microsoft Graph answer of the lab only has the fields selected, which are fields of Graph's metadata."""
    kinds = {"Edm.String": (str, type(None)), "Edm.Guid": str, "Edm.DateTimeOffset": str, "Edm.Boolean": bool}
    if not spec["query"]:   # no $select on this request: whole objects, whose every field is one of the type
        for item in answer["value"] if spec["list"] else [answer]:
            fields = set(item) - {"@odata.type"}      # the annotation that says what a directory object is
            derived = spec.get("derived") or {}       # the kinds an item may be, each with the fields read of it
            more = set(derived.get(item.get("@odata.type"), {}))
            assert not derived or item.get("@odata.type") in derived, f"{where}: {item.get('@odata.type')}"
            assert set(spec["select"]) <= fields <= set(spec["properties"]) | more, f"{where}: {sorted(fields - set(spec['properties']) - more)}"
            for inner in [x for f in more for x in (item.get(f) if isinstance(item.get(f), list) else []) if isinstance(x, dict)]:
                assert set(inner) - {"@odata.type"} <= set(derived[inner["@odata.type"]]), f"{where}: {sorted(inner)}"
            # a complex type is an object, an enumeration a string
            assert all(isinstance(item[f], kinds.get(spec["select"][f], (dict, str))) for f in spec["select"]), where
            for dotted, allowed in spec["nested"].items():      # conditions.users of a policy, and so on
                inner = item
                for part in dotted.split("."):
                    inner = (inner or {}).get(part)
                assert inner is None or set(inner) <= set(allowed), f"{where}.{dotted}: {sorted(set(inner) - set(allowed))}"
        return
    for item in answer["value"] if spec["list"] else [answer]:
        assert set(item) <= set(spec["select"]), f"{where}: not in the metadata extract: {sorted(set(item) - set(spec['select']))}"
        for field, value in item.items():
            if field in spec["nested"]:
                _nested_check(value, field, spec, kinds, f"{where}.{field}")
            else:
                assert isinstance(value, kinds[spec["select"][field]]), f"{where}.{field}: {value!r}"


def test_the_lab_answers_in_microsofts_shapes(run):
    recon, _, session = run
    assert len(recon.requests) == len(session.answers) >= 19
    for (operation, url), answer in zip(recon.requests, session.answers):
        if operation in GRAPH:
            _graph_check(answer, GRAPH[operation], f"{operation} {url}")
        else:
            _check(answer, CONTRACT[operation]["response"], f"{operation} {url}")
    assert {operation for operation, _ in recon.requests} == set(CALLS) | set(GRAPH)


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
    assert len(inv["role_assignments"]) == 15   # three pages of the lab, through nextLink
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
    assert [(v["name"], v["rbac"]) for v in inv["key_vaults"]] == [
        ("kv-prod", True), ("kv-prod-legacy", False), ("kv-prod-internal", True), ("kv-pipeline", True)]
    cluster = inv["aks_clusters"][0]
    assert cluster["kubelet_identity"] and cluster["oidc_issuer"].startswith("https://westeurope.oic.prod-aks.azure.com/")
    assert not cluster["private"] and not cluster["local_accounts_disabled"]
    assert [(r["name"], r["admin_user"], r["anonymous_pull"]) for r in inv["registries"]] == [
        ("crshopprod", True, False), ("crshoppublic", False, True), ("crshopinternal", False, True), ("crshopclean", False, False)]
    assert inv["image_scan"] is False      # one plan is free, the other is paid for with its image scan turned off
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
    # its assignment has a condition: no move from it. What it is eligible for is another matter (#258)
    assert {dst for src, dst in edges if src == "user:aaaaaaaa-0000-0000-0000-000000000002"} == {
        "user:aaaaaaaa-0000-0000-0000-000000000002+eligible"}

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
                          "azure-aks-api-open", "azure-aks-local-accounts", "azure-app-client-secret-old",
                          "azure-directory-role-on-application", "azure-user-no-mfa",
                          "azure-conditional-access-not-decided", "azure-graph-permission-escalation",
                          "azure-graph-permission-broad", "azure-eligible-role-self-activated",
                          "azure-eligible-role-not-decided",
                          "azure-graph-delegated-permission-tenant-wide"}
    # a public container behind the account's firewall: anonymous for the networks it allows, not for the internet
    behind = next(f for f in found["azure-storage-public-container"] if f.resource == "storage account stprodinternal")
    assert behind.severity == Severity.MEDIUM and not behind.public and "behind its firewall" in behind.title
    assert next(f for f in found["azure-storage-public-container"] if f.resource == "storage account stpublicassets").public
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
    assert inv["key_vaults"] == [] and len(inv["vms"]) == 5
    import aisec.collectors.cloud.azure as module
    old, module.access_token = module.access_token, lambda resource="": ""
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


# ---------------------------------------------------------------- scale sets, application security groups, firewalls (#220)
VMSS, VMSS_MI = "vmss:vmss-api", "mi:vmss/vmss-api"
ASG = f"/subscriptions/{SUB}/resourcegroups/rg-prod/providers/microsoft.network/applicationsecuritygroups/"


def test_a_scale_set_is_read_through_its_own_operations(lab, run):
    recon, inv, _ = run
    api, jobs = inv["scale_sets"]
    assert (api["name"], api["orchestration"], api["capacity"], bool(api["system_identity"])) == ("vmss-api", "Uniform", 2, True)
    assert [(n["private_ip"], n["public_ip"], n["public_ip_sku"]) for n in api["nics"]] == [
        ("10.10.3.4", "203.0.113.60", "Standard"), ("10.10.3.5", "203.0.113.61", "Standard")]
    assert all(n["asgs"] == [ASG + "asg-api"] and n["subnet_nsg"].endswith("/nsg-snet-api") and not n["nsg"] for n in api["nics"])
    # Flexible orchestration: the instances are ordinary virtual machines, nothing is asked per scale set
    assert (jobs["orchestration"], jobs["nics"]) == ("Flexible", [])
    asked = [url for op, url in recon.requests if "VirtualMachineScaleSet" in op]
    assert len(asked) == 3 and not any("vmss-jobs" in url for url in asked[1:])
    # the two instance operations: their own API version, and the provider in lower case for the interfaces
    seen = {path: version for _, path, version in lab.seen if "virtualMachineScaleSets/vmss-api/" in path}
    assert seen == {
        f"/subscriptions/{SUB}/resourceGroups/rg-prod/providers/microsoft.Compute/virtualMachineScaleSets/vmss-api/networkInterfaces": "2018-10-01",
        f"/subscriptions/{SUB}/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachineScaleSets/vmss-api/publicipaddresses": "2018-10-01"}
    rules = {r["name"]: r for r in next(n for n in inv["nsgs"].values() if n["name"] == "nsg-snet-api")["rules"]}
    assert rules["allow-api"]["destination_asgs"] == [ASG + "asg-api"] and rules["allow-api"]["source_asgs"] == []
    assert rules["allow-db-from-api"]["source_asgs"] == [ASG + "asg-api"] and rules["allow-db-from-api"]["sources"] == []


def test_an_exposed_scale_set_gives_the_same_path_as_a_virtual_machine(inv):
    g = build_graph(inv)
    edges = _edges(g)
    names = ["vmss-api", f"/subscriptions/{SUB}/resourcegroups/rg-prod/providers/microsoft.compute/virtualmachinescalesets/vmss-api"]
    assert g.nodes[VMSS] == {"kind": "instance", "label": "scale set vmss-api (2 instances)", "keys": sorted(names),
                             "names": names, "open_ports": ["8000-8089", "8091-8100"]}      # what a host of it needs (#413)
    way_in = edges[(INTERNET, VMSS)]
    # 8000-8100 to the members of asg-api, minus the port a deny rule with a lower priority number takes out
    assert way_in.technique == "exposed service (port 8000-8089, 8091-8100 open to the internet: allow-api) on at least one instance"
    assert "Metadata: true" in edges[(VMSS, VMSS_MI)].technique
    paths = {p.target: p for p in g.paths()}
    # both resources are closed to public networks, and the scale set is in a network each of them lets in: its
    # token is used where it is taken (the next tests), one move from the scale set
    assert paths["secret:kv/kv-prod-internal"].nodes == [INTERNET, VMSS, "secret:kv/kv-prod-internal"]
    assert paths["bucket:stprodinternal"].nodes == [INTERNET, VMSS, "bucket:stprodinternal"]
    assert "vmss:vmss-jobs" not in g.nodes          # Flexible: its instances would be virtual machines
    # the same cost as the virtual machine path of the lab to an open account: way in, token from the metadata
    # service, the data
    vm = paths["bucket:stprodfiles"]
    assert [e.cost for e in vm.edges] == [1, 2, 1] and [e.cost for e in paths["bucket:stprodinternal"].edges] == [1, 3]
    # no public address on the instances: no way in, the identity moves stay
    quiet = copy.deepcopy(inv)
    for nic in quiet["scale_sets"][0]["nics"]:
        nic["public_ip"] = ""
    assert (INTERNET, VMSS) not in _edges(build_graph(quiet)) and (VMSS, VMSS_MI) in _edges(build_graph(quiet))
    # an inventory written before scale sets were read builds the graph it built
    old = copy.deepcopy(inv)
    del old["scale_sets"]
    assert VMSS not in build_graph(old).nodes and "vm:vm-web" in build_graph(old).nodes


def test_who_can_run_code_on_a_scale_set_or_attach_an_identity_to_it(inv):
    oid, node = "12121212-0000-0000-0000-000000000001", "sp:12121212-0000-0000-0000-000000000001"
    scope = f"/subscriptions/{SUB}/resourceGroups/rg-prod"

    def having(*actions):
        other = copy.deepcopy(inv)
        other["role_definitions"]["r1"] = {"name": "Fleet operator", "custom": True, "permissions": [
            {"actions": list(actions), "not_actions": [], "data_actions": [], "not_data_actions": []}]}
        other["role_assignments"].append({"principal_id": oid, "principal_type": "ServicePrincipal", "role_id": "r1",
                                          "scope": scope, "conditional": False})
        return _edges(build_graph(other))

    run_command = having("Microsoft.Compute/virtualMachineScaleSets/virtualMachines/runCommand/action")
    assert run_command[(node, VMSS)].technique == "Run Command on an instance of vmss-api: a script as root / System (Fleet operator)"
    assert (node, VMSS) in having("Microsoft.Compute/virtualMachineScaleSets/virtualMachines/runCommands/write")
    assert (node, VMSS) not in having("Microsoft.Compute/virtualMachines/runCommand/action")   # the virtual machine action
    attach = having("Microsoft.ManagedIdentity/userAssignedIdentities/assign/action",
                    "Microsoft.Compute/virtualMachineScaleSets/write")
    assert "attaches id-ci to scale set vmss-api it can change" in attach[(node, "mi:rg-prod/id-ci")].technique
    assert (node, "mi:rg-prod/id-ci") not in having("Microsoft.ManagedIdentity/userAssignedIdentities/assign/action")


def test_rules_with_application_security_groups():
    api, admin, db = ASG + "asg-api", ASG + "asg-admin", ASG + "asg-db"

    def ports(nsg, asgs=()):
        return [(lo, hi) for (lo, hi), _ in allowed_from_internet(nsg, "10.10.3.4", frozenset(asgs))]

    to_api = _nsg(("a", 100, "Allow", "Internet", "443", {"destinations": [], "source_asgs": [], "destination_asgs": [api]}))
    assert ports(to_api, [api]) == [(443, 443)]          # the interface is a member of the group the rule names
    assert ports(to_api, [admin]) == [] and ports(to_api) == []
    # a rule whose source is a group is about its members, not the internet
    between = _nsg(("a", 100, "Allow", "", "5432", {"sources": [], "source_asgs": [api], "destination_asgs": [db]}))
    assert ports(between, [db]) == [] and ports(between, [api, db]) == []
    # a deny to a group only takes ports from its members
    deny = _nsg(("d", 100, "Deny", "*", "22", {"destinations": [], "source_asgs": [], "destination_asgs": [admin]}),
                ("a", 200, "Allow", "*", "22"))
    assert ports(deny, [admin]) == [] and ports(deny, [api]) == [(22, 22)]
    # an inventory that only says the rule uses such groups: left out, as before
    assert ports(_nsg(("a", 100, "Allow", "*", "22", {"asg": True})), [api]) == []
    # the finding on the rule counts groups that have a member
    inv = {"format": "aisec-inventory", "cloud": "azure", "subscription": SUB, "nsgs": {"n": _nsg(
        ("ssh-to-admins", 100, "Allow", "Internet", "22", {"destinations": [], "source_asgs": [], "destination_asgs": [admin]}))},
        "vms": [{"name": "jump", "id": "x", "nics": [{"asgs": [admin]}]}]}
    found = [f for f in azure_findings.parse(inv) if f.rule_id == "azure-nsg-open-to-internet"]
    assert len(found) == 1 and "to the members of application security group asg-admin" in found[0].description
    inv["vms"][0]["nics"][0]["asgs"] = []
    assert not [f for f in azure_findings.parse(inv) if f.rule_id == "azure-nsg-open-to-internet"]   # an empty group


def test_a_deny_rule_takes_its_ports_out_of_the_ranges_after_it():
    assert _minus((8000, 8100), [(8090, 8090)]) == [(8000, 8089), (8091, 8100)]
    assert _minus((20, 30), [(0, 22), (28, 40)]) == [(23, 27)] and _minus((20, 30), [(0, 65535)]) == []
    assert _minus((20, 30), [(40, 50)]) == [(20, 30)] and _minus((20, 30), [(20, 20), (30, 30)]) == [(21, 29)]

    def ports(*rules):
        return [(lo, hi) for (lo, hi), _ in allowed_from_internet(_nsg(*rules))]

    assert ports(("d", 100, "Deny", "*", "8090"), ("a", 200, "Allow", "*", "8000-8100")) == [(8000, 8089), (8091, 8100)]
    assert ports(("d", 100, "Deny", "*", "3389"), ("a", 200, "Allow", "*", "*")) == [(0, 3388), (3390, 65535)]
    assert ports(("a", 100, "Allow", "*", "8000-8100"), ("d", 200, "Deny", "*", "8090")) == [(8000, 8100)]   # too late
    assert ports(("d", 100, "Deny", "*", "22", {"protocol": "Udp"}), ("a", 200, "Allow", "*", "20-30")) == [(20, 30)]
    assert ports(("d", 100, "Deny", "198.51.100.0/24", "22"), ("a", 200, "Allow", "*", "20-30")) == [(20, 30)]


def test_a_resource_closed_to_public_networks_costs_more_and_says_so(inv):
    assert closed({"public_network_access": "Disabled"}) == "public network access is disabled: private endpoints only"
    assert closed({"public_network_access": "disabled", "default_action": "Allow"})    # key vaults write it in lower case
    assert closed({"public_network_access": "Enabled", "default_action": "Deny"}) == \
        "its firewall denies by default: the networks it lists only"
    assert closed({"public_network_access": "Enabled", "default_action": "Allow"}) == "" and closed({}) == ""
    edges = _edges(build_graph(inv))
    vault = edges[(VMSS_MI, "secret:kv/kv-prod-internal")]
    assert vault.cost == 3 and vault.technique == (
        "reads the secrets (Key Vault Secrets User); public network access is disabled: private endpoints only, so the "
        "token has to be used from an allowed network (1 private endpoint)")
    account = edges[(VMSS_MI, "bucket:stprodinternal")]
    assert account.cost == 3 and "its firewall denies by default" in account.technique
    assert account.technique.endswith("so the credential has to be used from an allowed network (1 subnet, 1 address range)")
    # the open ones are what they were
    assert edges[("mi:rg-prod/id-reports", "secret:kv/kv-prod")].cost == 1 and "allowed network" not in \
        edges[("mi:rg-prod/id-reports", "secret:kv/kv-prod")].technique
    # a public container behind the firewall is not one step from the internet; the open account still is
    assert (INTERNET, "bucket:stprodinternal") not in edges and (INTERNET, "bucket:stpublicassets") in edges
    opened = copy.deepcopy(inv)
    next(a for a in opened["storage_accounts"] if a["name"] == "stprodinternal")["default_action"] = "Allow"
    assert (INTERNET, "bucket:stprodinternal") in _edges(build_graph(opened))


# ---------------------------------------------------------------- Microsoft Entra ID through Microsoft Graph (#219)
PIPELINE, OPS, DEPLOY = (f"sp:{oid}" for oid in ("cccccccc-0000-0000-0000-000000000002", "dddddddd-0000-0000-0000-000000000001",
                                                  "dddddddd-0000-0000-0000-000000000002"))
BUILD_USER, PLATFORM = "user:aaaaaaaa-0000-0000-0000-000000000004", "group:aaaaaaaa-0000-0000-0000-000000000003"


def test_graph_requests_are_the_ones_of_microsofts_metadata(lab, run):
    assert {name: (spec["path"], tuple(spec["select"])) for name, spec in GRAPH.items()} == \
        {name: (path, tuple(sorted(select))) for name, (path, select) in entra.REQUESTS.items()}
    # a secret's value and its hint are never asked for (Graph does not return the value anyway)
    assert not {"secretText", "hint", "key", "customKeyIdentifier"} & {f for spec in GRAPH.values() for f in
                                                                         [*spec["select"], *(x for n in spec["nested"].values() for x in n)]}
    report = "/v1.0/reports/authenticationMethods/userRegistrationDetails/"
    # the requests sent without any query option: the report, a group's members, the policies, security defaults
    plain = ("/transitiveMembers", "/identity/conditionalAccess/policies", "/policies/identitySecurityDefaultsEnforcementPolicy",
             "/identity/conditionalAccess/namedLocations")
    # the policies of the directory roles are asked exactly as Microsoft's reference shows: its required filter and
    # its nested expansion, without a $select
    documented = "/policies/roleManagementPolicyAssignments"
    assert lab.graph and all(set(query) <= {"$select", "$top", "$filter", "$skiptoken"} and query.get("$select")
                             for path, query in lab.graph
                             if not path.startswith(report) and not path.endswith(plain) and not path.endswith(documented))
    assert {tuple(sorted(query.items())) for path, query in lab.graph if path.endswith(documented)} == {
        (("$expand", "policy($expand=rules)"), ("$filter", "scopeId eq '/' and scopeType eq 'DirectoryRole'"))}
    asked_plainly = [query for path, query in lab.graph if path.endswith(plain[1:])]
    assert asked_plainly and all(set(query) <= {"$skiptoken"} for query in asked_plainly)     # five policies, three per page
    # what is read inside a policy is what the metadata extract lists for it
    assert {k: tuple(sorted(v)) for k, v in GRAPH["conditional_access"]["nested"].items()} == \
        {k: tuple(sorted(v)) for k, v in entra.POLICY_FIELDS.items()}
    members = [(path, query) for path, query in lab.graph if path.endswith("/transitiveMembers")]
    assert members and all(set(query) <= {"$skiptoken"} for _, query in members)
    assert any(query.get("$skiptoken") for _, query in members)        # four members, three per page: the next link
    # the authentication methods report takes no query option: asked plainly, one named user at a time
    asked = [(path, query) for path, query in lab.graph if path.startswith(report)]
    assert asked and all(query == {} for _, query in asked) and not any(path == report.rstrip("/") for path, _ in lab.graph)
    roles = [query["$filter"] for path, query in lab.graph if path.endswith("/roleAssignments")]
    wanted = [f"roleDefinitionId eq '{template}'" for template in entra.DIRECTORY_ROLES]
    # asked per role; then the one role a policy names that the graph had not read (Security Administrator)
    # (the lab server is shared by the tests of this file: the same five requests, once per inventory)
    extra = "roleDefinitionId eq '194ae4cb-b126-40b2-bd5b-6091b380977d'"
    assert roles[:5] == [*wanted, extra] and set(roles) == {*wanted, extra} and len(roles) % 5 == 0
    # a service principal that holds a role is not asked for as a group
    assert not any(path.startswith("/v1.0/groups/dddddddd") for path, _ in lab.graph)
    pages = sum(1 for path, _ in lab.graph if path == "/v1.0/servicePrincipals")
    assert pages >= 4 and pages % 4 == 0                                                           # ten of them, three per page
    assert not any(path in ("/v1.0/users", "/v1.0/groups") for path, _ in lab.graph)                # the directory is not listed
    port = lab.server_address[1]
    refused = requests.get(f"http://127.0.0.1:{port}/v1.0/applications", params={"$select": "id,secretText"}, timeout=5)
    assert refused.status_code == 400 and refused.json()["error"]["code"] == "BadRequest"   # not a field of the extract
    assert requests.post(f"http://127.0.0.1:{port}/v1.0/applications", json={}, timeout=5).status_code == 405


def test_entra_inventory_keeps_dates_and_names_never_values(run):
    _, inv, _ = run
    directory = inv["entra"]
    apps = {a["name"]: a for a in directory["applications"]}
    assert apps["ci-deployer"]["client_keys"] == [{"age_days": 684, "expired": False, "expires_in_days": 45},
                                                  {"age_days": 1370, "expired": True, "expires_in_days": -1005}]
    assert apps["ops-automation"]["client_keys"] == [] and apps["ops-automation"]["certificates"][0]["age_days"] == 183
    assert apps["ci-deployer"]["owners"] == ["aaaaaaaa-0000-0000-0000-000000000004"]
    kept = {sp["name"] for sp in directory["service_principals"]}
    # Microsoft Graph itself is not kept; a tool that is not the tenant's is, for the permission it holds (#257)
    assert directory["service_principals_seen"] == 10 and "Microsoft Graph" not in kept and "old-reporting-tool" in kept
    assert {"ci-deployer", "ops-automation", "identity-deployer", "access-reviews", "id-web"} <= kept
    assert {(r["principal_id"][:8], r["role"], r["scope"]) for r in directory["directory_roles"]} == {
        ("aaaaaaaa", "Global Administrator", "/"), ("dddddddd", "Global Administrator", "/"),
        ("aaaaaaaa", "Application Administrator", "/"),
        ("aaaaaaaa", "Cloud Application Administrator", "/abababab-0000-0000-0000-000000000002")}
    assert directory["users"]["aaaaaaaa-0000-0000-0000-000000000001"] == {
        "name": "Wens", "enabled": True, "mfa_capable": True, "mfa_registered": True}
    assert directory["groups"] == {"aaaaaaaa-0000-0000-0000-000000000003": {"name": "Platform team", "assignable_to_role": True, "members": [
        {"id": "aaaaaaaa-0000-0000-0000-000000000005", "kind": "user"},
        {"id": "aaaaaaaa-0000-0000-0000-000000000006", "kind": "user"},
        {"id": "aaaaaaaa-0000-0000-0000-000000000007", "kind": "group"}]}}       # the device is not a principal
    text = json.dumps(inv)
    # the name a secret was given, its identifier and the application's address are not kept
    assert "rotated in November" not in text and "first secret" not in text and "12340000-" not in text
    assert "entra_not_read" not in inv and inv["errors"] == []


def test_an_application_with_an_old_secret_and_a_role_is_an_attack_path(inv):
    g = build_graph(inv)
    edges, paths = _edges(g), {p.target: p for p in g.paths()}
    assert g.nodes[PIPELINE]["label"] == "application ci-deployer"          # named, not an object id
    assert g.nodes["user:aaaaaaaa-0000-0000-0000-000000000001"]["label"] == "user Wens"
    assert g.nodes[PLATFORM]["label"] == "group Platform team"
    vault = paths["secret:kv/kv-pipeline"]
    assert vault.nodes == [INTERNET, PIPELINE, "secret:kv/kv-pipeline"] and vault.cost == 4
    assert vault.edges[0].technique.startswith("long-lived client secret of application ci-deployer (684 days old)")
    assert "federated credential" in vault.edges[0].fix
    # a recent secret, a certificate, an expired secret: not a way in
    assert (INTERNET, DEPLOY) not in edges and (INTERNET, OPS) not in edges
    # with a role on the subscription itself: the same way in, then the subscription
    wide = copy.deepcopy(inv)
    wide["role_assignments"].append({"principal_id": PIPELINE[3:], "principal_type": "ServicePrincipal", "conditional": False,
                                     "role_id": next(k for k, r in inv["role_definitions"].items() if r["name"] == "Owner"),
                                     "scope": f"/subscriptions/{SUB}"})
    owner = build_graph(wide).shortest(ADMIN)
    assert owner.nodes == [INTERNET, PIPELINE, ADMIN] and owner.cost == 3
    # the secret of a disabled service principal signs nobody in
    off = copy.deepcopy(inv)
    next(sp for sp in off["entra"]["service_principals"] if sp["name"] == "ci-deployer")["enabled"] = False
    assert (INTERNET, PIPELINE) not in _edges(build_graph(off))


def test_owners_and_directory_roles(inv):
    edges = _edges(build_graph(inv))
    assert edges[(BUILD_USER, PIPELINE)].technique == \
        "owner of application ci-deployer: adds a client secret to it and signs in as it"
    assert (DEPLOY, DEPLOY) not in edges                       # an application that owns itself goes nowhere
    # Global Administrator: elevate access reaches every subscription
    assert "elevates access" in edges[(OPS, ADMIN)].technique and edges[(OPS, ADMIN)].cost == 1
    # Application Administrator on the directory: every application of the tenant
    assert {dst for (src, dst) in edges if src == PLATFORM} >= {PIPELINE, OPS, DEPLOY}
    assert edges[(PLATFORM, PIPELINE)].technique == \
        "Application Administrator: adds a credential to application ci-deployer and signs in as it"
    # Cloud Application Administrator scoped to one application: that one only
    scoped = {dst for (src, dst) in edges if src == BUILD_USER and "Cloud Application Administrator" in edges[(src, dst)].technique}
    assert scoped == {OPS}
    # a path that only exists through Microsoft Entra ID: the build operator owns nothing in Azure, but administers
    # the application that is Global Administrator
    assert edges[(BUILD_USER, OPS)].cost == 1 and (OPS, ADMIN) in edges
    other = copy.deepcopy(inv)
    other["entra"]["directory_roles"].append({"principal_id": DEPLOY[3:], "role": "Privileged Role Administrator",
                                              "template_id": "e8611ab8-c189-46e8-94e1-60213ab1f814", "scope": "/"})
    assert "assigns itself Global Administrator" in _edges(build_graph(other))[(DEPLOY, ADMIN)].technique
    found = {f.rule_id: f for f in azure_findings.parse(inv)}
    old = found["azure-app-client-secret-old"]
    assert old.title == "Application ci-deployer signs in with a client secret 684 days old"
    assert old.severity == Severity.HIGH and "Key Vault Secrets User" in old.description     # it holds a role
    assert found["azure-directory-role-on-application"].resource == "application ops-automation"


def test_the_graph_still_works_without_microsoft_graph(lab, tmp_path, capsys):
    base = f"http://127.0.0.1:{lab.server_address[1]}"
    before = len(lab.graph)
    plain = AzureRecon(SUB, endpoint=base, entra=False).collect()
    assert plain["entra"] is None and plain["entra_not_read"] == "not asked for" and len(lab.graph) == before
    g = build_graph(plain)
    assert g.nodes[PIPELINE]["label"] == "service principal cccccccc-0000-0000-0000-000000000002"
    assert (INTERNET, PIPELINE) not in _edges(g) and "secret:kv/kv-pipeline" not in {p.target for p in g.paths()}
    assert {p.target for p in g.paths()} >= {ADMIN, "bucket:stprodfiles"}          # the paths it had are still there
    assert not [f for f in azure_findings.parse(plain) if f.rule_id.startswith(("azure-entra", "azure-app", "azure-directory"))]
    # no token for Microsoft Graph on a real subscription: said, and nothing is sent
    assert AzureRecon(SUB, token="t", graph_token="")._directory([]) == {
        "entra": None, "entra_not_read": "no Microsoft Graph token (AISEC_GRAPH_TOKEN, or the Azure CLI)"}
    # Microsoft Graph refuses (no permission on the directory): the rest of the inventory is there, and it is said
    scenario = json.loads((ROOT / "lab" / "azure" / "scenario.json").read_text())
    scenario["graph"] = None
    server = LAB["serve"](0, scenario=scenario)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        from aisec.cli import main

        out = tmp_path / "az.json"
        code = main(["recon", "azure", "--subscription", SUB, "--endpoint", f"http://127.0.0.1:{server.server_address[1]}",
                     "--out", str(out)])
    finally:
        server.shutdown()
    printed = capsys.readouterr()
    refused = json.loads(out.read_text())
    assert code == 0 and refused["entra"] is None and refused["entra_not_read"] == "Microsoft Graph refused the request"
    assert {"call": "graph.applications", "status": 403, "reason": "Authorization_RequestDenied"} in refused["errors"]
    assert "Microsoft Entra ID was not read (Microsoft Graph refused the request)" in printed.out
    finding = next(f for f in azure_findings.parse(refused) if f.rule_id == "azure-entra-not-read")
    assert finding.severity == Severity.LOW and "Application.Read.All" in finding.remediation


@pytest.fixture
def clock(monkeypatch):
    """The command reads the clock of the machine, and a secret of the lab ends on 15 January 2027."""
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW

    monkeypatch.setattr("aisec.collectors.cloud.entra.datetime", Clock)


def test_cli_names_what_was_read_of_entra(lab, tmp_path, capsys, clock):
    from aisec.cli import main

    out = tmp_path / "az.json"
    assert main(["recon", "azure", "--subscription", SUB, "--endpoint", f"http://127.0.0.1:{lab.server_address[1]}",
                 "--out", str(out), "--paths"]) == 0
    printed = capsys.readouterr().out
    assert "Microsoft Entra ID: 3 applications of the tenant, 9 service principals kept of 10, 4 directory role assignments read" in printed
    assert ("Microsoft Graph: 3 workload(s) hold a high-impact application permission\n"
            "  identity-deployer: Application.ReadWrite.All, GroupMember.ReadWrite.All\n"
            "  old-reporting-tool (disabled): RoleManagement.ReadWrite.Directory\n") in printed
    assert "Conditional Access: 5 policies read (4 enforced), for the named users without a second factor" in printed
    assert ("eligible role assignments: 5 read (2 of directory roles), 2 activated by the user alone (a move), 2 that "
            "need an approval, 1 left aside") in printed
    assert "internet -> application ci-deployer: long-lived client secret of application ci-deployer" in printed
    assert main(["recon", "azure", "--subscription", SUB, "--endpoint", f"http://127.0.0.1:{lab.server_address[1]}",
                 "--out", str(out), "--no-entra"]) == 0
    assert "Microsoft Entra ID was not read (not asked for)" in capsys.readouterr().out


# ---------------------------------------------------------------- users without a second factor (#231)
BUILD_OID, WENS_OID = "aaaaaaaa-0000-0000-0000-000000000004", "aaaaaaaa-0000-0000-0000-000000000001"


def test_a_user_without_a_second_factor_is_a_way_in(inv):
    users = inv["entra"]["users"]
    assert users[BUILD_OID] == {"name": "Build operator", "enabled": True, "mfa_capable": False, "mfa_registered": False}
    assert users[WENS_OID]["mfa_capable"] is True
    text = json.dumps(inv["entra"])
    # two booleans per user: not the address of the account, not the methods it registered
    assert "example.com" not in text and "mobilePhone" not in text and "fido2SecurityKey" not in text
    g = build_graph(inv)
    edges = _edges(g)
    way_in = edges[(INTERNET, BUILD_USER)]
    assert way_in.cost == 2 and way_in.technique.startswith("password only: user Build operator has no multifactor method it may use")
    # without Conditional Access in the inventory (not read), the move says so
    unread = copy.deepcopy(inv)
    del unread["entra"]["conditional_access"]
    assert "Conditional Access policy may still ask for one at sign-in: not read" in \
        _edges(build_graph(unread))[(INTERNET, BUILD_USER)].technique
    assert (INTERNET, f"user:{WENS_OID}") not in edges                     # a second factor: no way in
    # the build operator administers the application that is Global Administrator: a path to the subscription
    assert [edges[pair].cost for pair in ((INTERNET, BUILD_USER), (BUILD_USER, OPS), (OPS, ADMIN))] == [2, 1, 1]
    # a Global Administrator without a second factor: two steps from the internet to every subscription (here
    # without Conditional Access: with the lab's policies, the next tests)
    other = copy.deepcopy(unread)
    other["entra"]["users"][WENS_OID]["mfa_capable"] = False
    owner = build_graph(other).shortest(ADMIN)
    assert owner.nodes == [INTERNET, f"user:{WENS_OID}", ADMIN] and owner.cost == 2    # it is Owner of the subscription too
    other["role_assignments"] = [a for a in other["role_assignments"] if a["principal_id"] != WENS_OID]
    elevated = build_graph(other).shortest(ADMIN)
    assert elevated.nodes == [INTERNET, f"user:{WENS_OID}", ADMIN] and elevated.cost == 3
    assert "Global Administrator: elevates access" in elevated.edges[-1].technique
    # a method that the tenant's policy does not allow is not a second factor; an unknown state is not a way in
    other["entra"]["users"][WENS_OID].update(mfa_capable=False, mfa_registered=True)
    finding = next(f for f in azure_findings.parse(other) if f.rule_id == "azure-user-no-mfa" and "Wens" in f.title)
    assert finding.severity == Severity.HIGH and "one is registered, but the policy does not allow it" in finding.description
    other["entra"]["users"][WENS_OID]["mfa_capable"] = None
    assert (INTERNET, f"user:{WENS_OID}") not in _edges(build_graph(other))
    other["entra"]["users"][WENS_OID].update(mfa_capable=False, enabled=False)
    assert (INTERNET, f"user:{WENS_OID}") not in _edges(build_graph(other))   # a disabled account signs nobody in
    found = {f.resource: f for f in azure_findings.parse(inv) if f.rule_id == "azure-user-no-mfa"}
    assert found["user Build operator"].title == \
        "User Build operator holds Cloud Application Administrator and has no multifactor method it may use"
    assert found["user Build operator"].severity == Severity.HIGH and "Conditional Access" in found["user Build operator"].description


def test_the_report_may_not_be_readable(tmp_path, capsys, clock):
    scenario = json.loads((ROOT / "lab" / "azure" / "scenario.json").read_text())
    scenario["graph"]["registrations"] = None          # no AuditLog.Read.All
    server = LAB["serve"](0, scenario=scenario)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        from aisec.cli import main

        out = tmp_path / "az.json"
        code = main(["recon", "azure", "--subscription", SUB, "--endpoint", f"http://127.0.0.1:{server.server_address[1]}",
                     "--out", str(out)])
        asked = [path for path, _ in server.graph if "/reports/" in path]
        plain = requests.get(f"http://127.0.0.1:{server.server_address[1]}/v1.0/reports/authenticationMethods/"
                             f"userRegistrationDetails/{BUILD_OID}", params={"$select": "id"}, timeout=5)
    finally:
        server.shutdown()
    got = json.loads(out.read_text())
    assert code == 0 and len(asked) == 1                     # refused once: not asked again for every user
    assert plain.status_code == 400                          # the request takes no OData query option
    reason = "Microsoft Graph refused the authentication methods report (AuditLog.Read.All)"
    assert got["entra"]["sign_in_not_read"] == reason and reason in capsys.readouterr().out
    assert all("mfa_capable" not in u for u in got["entra"]["users"].values())
    # no account is known to lack a second factor: Conditional Access is not read at all
    assert "conditional_access" not in got["entra"] and not any("conditionalAccess" in path for path, _ in server.graph)
    assert {"call": "graph.registration", "status": 403, "reason": "Authorization_RequestDenied"} in got["errors"]
    g = build_graph(got)
    assert not any(src == INTERNET and dst.startswith("user:") for src, dst in _edges(g))   # nothing is assumed
    assert (INTERNET, PIPELINE) in _edges(g)                 # the rest of Microsoft Entra ID is there
    rules = {f.rule_id for f in azure_findings.parse(got)}
    assert "azure-sign-in-methods-not-read" in rules and "azure-user-no-mfa" not in rules


# ---------------------------------------------------------------- what a group holds, its members hold (#237)
NIGHT, ENGINEER = "user:aaaaaaaa-0000-0000-0000-000000000006", "user:aaaaaaaa-0000-0000-0000-000000000005"


def test_a_role_given_to_a_group_reaches_its_members(inv):
    g = build_graph(inv)
    edges = _edges(g)
    assert g.nodes[NIGHT]["label"] == "user Night operator"
    joins = edges[(NIGHT, PLATFORM)]
    assert joins.cost == 0 and joins.technique == "member of group Platform team: what the group holds, each member holds"
    assert (ENGINEER, PLATFORM) in edges
    # a nested group is flattened by Microsoft Graph: its members are listed themselves, it is not a member node
    assert not any(src == "group:aaaaaaaa-0000-0000-0000-000000000007" for src, _ in edges)
    # the night operator has no second factor and is in the team that administers every application
    assert edges[(INTERNET, NIGHT)].cost == 2 and (INTERNET, ENGINEER) not in edges
    assert [edges[pair].cost for pair in ((INTERNET, NIGHT), (NIGHT, PLATFORM), (PLATFORM, OPS), (OPS, ADMIN))] == [2, 0, 1, 1]
    found = {f.resource: f for f in azure_findings.parse(inv) if f.rule_id == "azure-user-no-mfa"}
    night = found["user Night operator"]
    assert night.title == ("User Night operator holds Application Administrator, Reader (through group Platform team) "
                           "and has no multifactor method it may use")
    assert night.severity == Severity.HIGH and "user Platform engineer" not in found
    # Owner through a group: the member without a second factor is two steps from the subscription
    other = copy.deepcopy(inv)
    other["role_assignments"].append({"principal_id": PLATFORM[6:], "principal_type": "Group", "conditional": False,
                                      "role_id": next(k for k, r in inv["role_definitions"].items() if r["name"] == "Owner"),
                                      "scope": f"/subscriptions/{SUB}"})
    owner = build_graph(other).shortest(ADMIN)
    assert owner.nodes == [INTERNET, NIGHT, PLATFORM, ADMIN] and owner.cost == 2
    # an inventory written before members were read: the group is where the role stops, as before
    old = copy.deepcopy(inv)
    del old["entra"]["groups"][PLATFORM[6:]]["members"]
    assert (NIGHT, PLATFORM) not in _edges(build_graph(old))


def test_members_that_cannot_be_read_or_only_in_part(tmp_path):
    scenario = json.loads((ROOT / "lab" / "azure" / "scenario.json").read_text())
    scenario["graph"]["group_members"] = None            # no GroupMember.ReadBasic.All
    server = LAB["serve"](0, scenario=scenario)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        got = AzureRecon(SUB, endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW).collect()
        refused = requests.get(f"http://127.0.0.1:{server.server_address[1]}/v1.0/groups/{PLATFORM[6:]}/transitiveMembers",
                               params={"$select": "id"}, timeout=5)
    finally:
        server.shutdown()
    assert refused.status_code == 400                    # the lab answers this request without query options only
    group = got["entra"]["groups"][PLATFORM[6:]]
    assert group == {"name": "Platform team", "assignable_to_role": True, "members_not_read": True}
    assert {"call": "graph.group_members", "status": 403, "reason": "Authorization_RequestDenied"} in got["errors"]
    assert NIGHT not in build_graph(got).nodes           # nobody is put in the group by guesswork
    finding = next(f for f in azure_findings.parse(got) if f.rule_id == "azure-group-members-not-read")
    assert "Platform team" in finding.description and "GroupMember.ReadBasic.All" in finding.remediation
    # a group larger than what is read: its first members, and the inventory says it is partial
    big = json.loads((ROOT / "lab" / "azure" / "scenario.json").read_text())
    big["graph"]["group_members"][PLATFORM[6:]] = [
        {"@odata.type": "#microsoft.graph.servicePrincipal", "id": f"abcd0000-0000-0000-0000-{n:012d}"} for n in range(7)]
    server = LAB["serve"](0, scenario=big)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        recon = entra.EntraRecon(endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW)
        members = recon._get("group_members", limit=4, id=PLATFORM[6:])
    finally:
        server.shutdown()
    assert 4 < len(members) <= 6 and len(recon.requests) == 2      # stopped after the page that passed the limit


# ---------------------------------------------------------------- Conditional Access (#238)
from aisec.paths import conditional_access as ca  # noqa: E402

NIGHT_OID, BREAK_GLASS = NIGHT[5:], "aaaaaaaa-0000-0000-0000-0000000000b9"
# the lab's named locations: address ranges, countries by IP address, a country by GPS, ranges as wide as the internet
OFFICE, COUNTRIES, PHONES, ANYWHERE = (f"11111111-0000-0000-0000-00000000000{n}" for n in "1234")
MFA_ALL, REGISTRATION, LEGACY, DEVICE_ADMINS, RISKY = range(5)       # the lab's five policies, in order


def _policy(inv, index, **changes):
    policy = inv["entra"]["conditional_access"]["policies"][index]
    for key, value in changes.items():
        if isinstance(value, dict) and isinstance(policy.get(key), dict):
            policy[key].update(value)
        else:
            policy[key] = value
    return policy


def test_policies_are_kept_as_what_they_ask_of_whom(inv):
    access = inv["entra"]["conditional_access"]
    assert [p["name"][:5] for p in access["policies"]] == ["CA001", "CA002", "CA003", "CA004", "CA005"]
    assert access["security_defaults"] is False and access["groups"] == {}
    registration = access["policies"][REGISTRATION]
    assert registration == {
        "id": "ca000000-0000-0000-0000-000000000002", "name": "CA002: Securing security info registration",
        "state": "enabledForReportingButNotEnforced",
        # the emergency account the policy leaves out is not one the graph names: its id is not kept
        "users": {"include": ["All"], "exclude": [], "include_groups": [], "exclude_groups": [], "include_roles": [],
                  "exclude_roles": [], "include_guests": False, "exclude_guests": True},
        "applications": {"all": False, "selected": 0, "excluded": 0, "filtered": False,
                         "user_actions": ["urn:user:registersecurityinfo"]},
        # the trusted locations and a named one (the head office) are left out
        "client_apps": ["all"], "locations": {"include": ["All"], "exclude": [OFFICE, "AllTrusted"]}, "platforms": None,
        "other_conditions": [],
        "grant": {"operator": "OR", "controls": [], "strength": {"name": "Multifactor authentication", "satisfies": "mfa"},
                  "terms_of_use": False, "custom": False}}
    assert BREAK_GLASS not in json.dumps(inv["entra"])
    assert access["policies"][RISKY]["other_conditions"] == ["signInRiskLevels"]
    # who holds the roles a policy names: themselves on the whole directory, on one object only, or through a group
    assert access["roles"] == {
        "62e90394-69f5-4237-9190-012177145e10": {"direct": [WENS_OID], "scoped": [], "through_groups": []},
        "158c047a-c907-4556-b7ef-446551a6b5f7": {"direct": [], "scoped": [BUILD_OID], "through_groups": []},
        "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": {"direct": [], "scoped": [], "through_groups": [ENGINEER[5:], NIGHT_OID]},
        "194ae4cb-b126-40b2-bd5b-6091b380977d": {"direct": [], "scoped": [], "through_groups": []}}


def test_multifactor_for_everyone_does_not_stop_an_account_without_a_method(inv):
    """Microsoft: a user who must do multifactor authentication and has none is asked to register one. The lab's
    tenant requires it of everyone, and left the policy that protects the registration in report-only mode."""
    verdict = ca.sign_in(inv["entra"], BUILD_OID)
    assert not verdict.closed and verdict.undecided == []
    assert verdict.why == (
        "Conditional Access asks for multifactor authentication (CA001: Require multifactor authentication for all "
        "users), but the account has no method: whoever signs in with the password is asked to register one, and no "
        "enforced policy protects that registration; in report-only mode, so not enforced: CA002: Securing security "
        "info registration")
    edges = _edges(build_graph(inv))
    assert verdict.why in edges[(INTERNET, BUILD_USER)].technique and edges[(INTERNET, BUILD_USER)].cost == 2
    finding = next(f for f in azure_findings.parse(inv) if f.rule_id == "azure-user-no-mfa" and "Build operator" in f.title)
    assert finding.severity == Severity.HIGH and "is asked to register one" in finding.description
    assert "Register security information" in finding.remediation
    # the policies that do not count here, and why: legacy clients only, a role held on one application only
    # (Conditional Access does not count a role scoped to an object), only when the sign-in is rated risky
    policies = inv["entra"]["conditional_access"]["policies"]
    assert ca.reaches(policies[LEGACY]) == (False, "", False) and ca.reaches(policies[RISKY]) == (False, "", False)
    assert ca.covers(policies[DEVICE_ADMINS], BUILD_OID, inv["entra"]["users"][BUILD_OID],
                     inv["entra"]["conditional_access"]) == (False, "")
    # no policy at all, then security defaults
    bare = copy.deepcopy(inv)
    bare["entra"]["conditional_access"]["policies"] = []
    assert ca.sign_in(bare["entra"], BUILD_OID).why == \
        "no enforced Conditional Access policy asks this account for more than its password"
    bare["entra"]["conditional_access"]["security_defaults"] = True
    assert ca.sign_in(bare["entra"], BUILD_OID).why.startswith("security defaults are on: every user is asked to register")
    assert (INTERNET, BUILD_USER) in _edges(build_graph(bare))


def test_the_registration_policy_enforced_closes_the_way_in(inv):
    _policy(inv, REGISTRATION, state="enabled")
    verdict = ca.sign_in(inv["entra"], BUILD_OID)
    assert verdict.closed and verdict.outside_trusted_only            # the template leaves the trusted locations out
    assert verdict.by == ["CA001: Require multifactor authentication for all users",
                          "CA002: Securing security info registration"]
    g = build_graph(inv)
    assert (INTERNET, BUILD_USER) not in _edges(g) and (BUILD_USER, OPS) in _edges(g)      # what it holds is still there
    finding = next(f for f in azure_findings.parse(inv) if f.rule_id == "azure-user-no-mfa" and "Build operator" in f.title)
    assert finding.severity == Severity.LOW
    assert finding.title.endswith("Conditional Access closes its sign-in from outside the trusted locations")
    assert "From a trusted location, the password is still enough." in finding.description
    # the registration protected, but nothing asks for a second factor at sign-in: the password signs in
    alone = copy.deepcopy(inv)
    _policy(alone, MFA_ALL, state="disabled")
    opened = ca.sign_in(alone["entra"], BUILD_OID)
    assert not opened.closed and opened.why.startswith("registering a method is protected (CA002")
    # an exclusion wins over an inclusion: the account left out of the registration policy is a way in again
    out = copy.deepcopy(inv)
    _policy(out, REGISTRATION, users={"exclude": [BUILD_OID]})
    assert not ca.sign_in(out["entra"], BUILD_OID).closed and ca.sign_in(out["entra"], NIGHT_OID).closed
    # the template leaves guests and external users out: for a guest, it is not known whether that names it
    guest = copy.deepcopy(inv)
    guest["entra"]["users"][BUILD_OID]["guest_or_external"] = True
    undecided = ca.sign_in(guest["entra"], BUILD_OID)
    assert not undecided.closed and undecided.undecided == [(
        "CA002: Securing security info registration",
        "whether the account is one of the guests or external users it names is not known")]
    assert "not decided: CA002" in _edges(build_graph(guest))[(INTERNET, BUILD_USER)].technique


def test_a_policy_that_blocks_or_wants_a_managed_device_closes_by_itself(inv):
    access = inv["entra"]["conditional_access"]
    # the night operator is an Application Administrator through a group: whether a role policy counts that is
    # not said by Microsoft, so the policy is named and closes nothing
    verdict = ca.sign_in(inv["entra"], NIGHT_OID)
    assert not verdict.closed and verdict.undecided == [(
        "CA004: Require a compliant device for administrators",
        "the account holds a directory role it names through a group, and Microsoft does not say whether that counts")]
    listed = next(f for f in azure_findings.parse(inv) if f.rule_id == "azure-conditional-access-not-decided")
    assert listed.severity == Severity.LOW and "CA004" in listed.description and "closes nothing" in listed.description
    # the same role held by the account itself, on the whole directory: a password has no compliant device
    access["roles"]["9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3"] = {"direct": [NIGHT_OID], "scoped": [], "through_groups": []}
    closed = ca.sign_in(inv["entra"], NIGHT_OID)
    assert closed.closed and closed.by == ["CA004: Require a compliant device for administrators"]
    assert not closed.outside_trusted_only and (INTERNET, NIGHT) not in _edges(build_graph(inv))
    assert "azure-conditional-access-not-decided" not in {f.rule_id for f in azure_findings.parse(inv)}
    # a Global Administrator without a second factor: it holds the role itself, the same policy closes its sign-in
    inv["entra"]["users"][WENS_OID]["mfa_capable"] = False
    assert ca.sign_in(inv["entra"], WENS_OID).by == ["CA004: Require a compliant device for administrators"]
    assert (INTERNET, f"user:{WENS_OID}") not in _edges(build_graph(inv))

    # what a grant asks of whoever has only the password
    def asks(*controls, operator="OR", **more):
        return ca.asks({"grant": {"operator": operator, "controls": list(controls), "strength": None,
                                  "terms_of_use": False, "custom": False, **more}})
    assert asks("block") == ca.BLOCK and asks("mfa") == ca.FACTOR and asks("compliantDevice") == ca.DEVICE
    assert asks("mfa", "compliantDevice") == ca.FACTOR                    # one of them: the factor is the easier one
    assert asks("mfa", "compliantDevice", operator="AND") == ca.DEVICE     # both
    assert asks("mfa", terms_of_use=True) == "" and asks("mfa", terms_of_use=True, operator="AND") == ca.FACTOR
    assert asks("approvedApplication") is None and asks("mfa", custom=True) is None
    assert asks(strength={"name": "Custom", "satisfies": "none"}) is None and ca.asks({"grant": None}) == ""


def test_conditions_the_attacker_chooses_and_conditions_that_are_not_read(inv):
    def reach(**conditions):
        return ca.reaches({"client_apps": ["all"], "platforms": None, "locations": None, "other_conditions": [], **conditions})
    assert reach() == (True, "", False)
    assert reach(client_apps=["browser"]) == (False, "", False)                       # a desktop client is not covered
    assert reach(client_apps=["browser", "mobileAppsAndDesktopClients"]) == (None, "it leaves legacy authentication clients out", False)
    # the platform is what the client says it is (Microsoft: "this information isn't verified")
    assert reach(platforms={"include": ["android", "iOS"], "exclude": []}) == (False, "", False)
    assert reach(platforms={"include": ["all"], "exclude": []}) == (True, "", False)
    assert reach(locations={"include": ["All"], "exclude": ["AllTrusted"]}) == (True, "", True)
    assert reach(locations={"include": ["AllTrusted"], "exclude": []}) == (False, "", False)
    assert reach(locations={"include": ["All"], "exclude": ["11111111-0000-0000-0000-000000000001"]})[:2] == \
        (None, "it leaves out named locations, which are not read")
    assert reach(locations={"include": ["11111111-0000-0000-0000-000000000001"], "exclude": []})[0] is None
    assert reach(other_conditions=["devices"])[:2] == (None, "it sets a condition that is not evaluated (devices)")
    assert reach(other_conditions=["userRiskLevels", "devices"]) == (False, "", False)
    # a policy on selected applications is named, not decided
    _policy(inv, MFA_ALL, applications={"all": False, "selected": 1})
    verdict = ca.sign_in(inv["entra"], BUILD_OID)
    assert not verdict.closed and verdict.undecided == [("CA001: Require multifactor authentication for all users",
                                                         "it targets selected applications")]
    assert verdict.why.startswith("no enforced Conditional Access policy asks this account for more than its password")


def test_groups_and_roles_a_policy_names_are_read_for_the_named_users_only(tmp_path):
    scenario = json.loads((ROOT / "lab" / "azure" / "scenario.json").read_text())
    graph = scenario["graph"]
    staff, vendors = "aaaaaaaa-0000-0000-0000-0000000000a1", "aaaaaaaa-0000-0000-0000-0000000000a2"
    graph["group_members"][staff] = [{"@odata.type": "#microsoft.graph.user", "id": BUILD_OID},
                                     {"@odata.type": "#microsoft.graph.user", "id": "aaaaaaaa-0000-0000-0000-0000000000c1"}]
    registration = graph["conditional_access"][REGISTRATION]
    registration["state"] = "enabled"
    registration["conditions"]["users"].update(includeUsers=[], includeGroups=[staff], excludeGroups=[vendors])
    server = LAB["serve"](0, scenario=scenario)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        got = AzureRecon(SUB, endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW).collect()
    finally:
        server.shutdown()
    access = got["entra"]["conditional_access"]
    # of the members, only the users the graph names; a group that does not exist has nobody in it
    assert access["groups"] == {staff: {"members": [BUILD_OID]}, vendors: {"members": []}}
    assert got["errors"] == [] and "aaaaaaaa-0000-0000-0000-0000000000c1" not in json.dumps(got["entra"])
    assert ca.sign_in(got["entra"], BUILD_OID).closed                 # in the group the policy names
    assert not ca.sign_in(got["entra"], NIGHT_OID).closed             # not in it: the registration is not protected
    assert (INTERNET, BUILD_USER) not in _edges(build_graph(got)) and (INTERNET, NIGHT) in _edges(build_graph(got))
    # members that cannot be read: nobody is put in or out of the policy by guesswork
    access["groups"][staff] = {"not_read": True}
    verdict = ca.sign_in(got["entra"], BUILD_OID)
    assert not verdict.closed and verdict.undecided[0][1] == "the members of a group it names were not read"


def test_conditional_access_may_not_be_readable(tmp_path, capsys):
    scenario = json.loads((ROOT / "lab" / "azure" / "scenario.json").read_text())
    scenario["graph"]["conditional_access"] = None            # no Policy.Read.All
    server = LAB["serve"](0, scenario=scenario)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        from aisec.cli import main

        out = tmp_path / "az.json"
        code = main(["recon", "azure", "--subscription", SUB, "--endpoint", f"http://127.0.0.1:{server.server_address[1]}",
                     "--out", str(out)])
        refused = requests.get(f"http://127.0.0.1:{server.server_address[1]}/v1.0/identity/conditionalAccess/policies",
                               params={"$select": "id"}, timeout=5)
    finally:
        server.shutdown()
    got = json.loads(out.read_text())
    reason = "Microsoft Graph did not give the Conditional Access policies (Policy.Read.All)"
    assert code == 0 and refused.status_code == 400           # the lab answers this request without query options only
    assert got["entra"]["conditional_access_not_read"] == reason and "conditional_access" not in got["entra"]
    assert f"note: {reason}: a user without a second factor is shown as a way in" in capsys.readouterr().out
    assert {"call": "graph.conditional_access", "status": 403, "reason": "Authorization_RequestDenied"} in got["errors"]
    assert "not read" in _edges(build_graph(got))[(INTERNET, BUILD_USER)].technique      # still a way in, and it says so
    rules = {f.rule_id: f for f in azure_findings.parse(got)}
    assert rules["azure-conditional-access-not-read"].severity == Severity.LOW and "azure-user-no-mfa" in rules
    assert "Policy.Read.All" in rules["azure-conditional-access-not-read"].remediation


# ---------------------------------------------------------------- which networks a closed resource lets in (#239)
from aisec.paths.azure import inside, lets_in  # noqa: E402

NET = f"/subscriptions/{SUB}/resourcegroups/rg-prod/providers/microsoft.network"
INTERNAL_ACCOUNT, INTERNAL_VAULT = "bucket:stprodinternal", "secret:kv/kv-prod-internal"


def _resource(inv, name):
    return next(r for r in inv["storage_accounts"] + inv["key_vaults"] if r["name"] == name)


def test_the_rules_of_a_resource_firewall_are_read(lab, run):
    _, inv, _ = run
    account, vault = _resource(inv, "stprodinternal"), _resource(inv, "kv-prod-internal")
    # the rule left behind for a subnet that was deleted does not count; the address range is kept as written
    assert account["allowed_subnets"] == [f"{NET}/virtualnetworks/vnet-prod/subnets/snet-api"]
    assert account["allowed_addresses"] == ["198.51.100.0/24"] and account["bypass"] == "AzureServices"
    assert account["private_endpoints"] == [] and account["default_action"] == "Deny"
    # of the vault's two private endpoint connections the approved one counts, with the subnet its endpoint sits in
    assert vault["private_endpoints"] == [{"id": f"{NET}/privateendpoints/pe-kv-internal",
                                           "subnet": f"{NET}/virtualnetworks/vnet-prod/subnets/snet-internal"}]
    assert "pe-kv-partner" not in json.dumps(vault) and "private_endpoints_not_read" not in vault
    assert _resource(inv, "kv-prod")["allowed_subnets"] == [] and next(
        v for v in inv["vms"] if v["name"] == "vm-batch")["nics"][0]["subnet"].endswith("/snet-internal")
    assert ("GET", f"/subscriptions/{SUB}/providers/Microsoft.Network/privateEndpoints", "2025-03-01") in lab.seen
    assert lets_in(account) == "1 subnet, 1 address range" and lets_in(vault) == "1 private endpoint"
    assert lets_in({"public_network_access": "Disabled", "allowed_subnets": ["x"], "allowed_addresses": ["y"],
                    "private_endpoints": []}) == ""           # disabled: the rules of the public endpoint do not apply
    assert lets_in({"default_action": "Deny"}) is None        # an inventory written before the rules were read


def test_a_machine_in_a_network_the_resource_lets_in_uses_the_token_where_it_is(inv):
    api = inv["scale_sets"][0]
    account, vault = _resource(inv, "stprodinternal"), _resource(inv, "kv-prod-internal")
    assert inside(account, api) == "its subnet snet-api is let in by a virtual network rule"
    assert inside(vault, api) == "private endpoint pe-kv-internal is in its virtual network vnet-prod"
    batch = next(v for v in inv["vms"] if v["name"] == "vm-batch")
    assert inside(account, batch) == "" and inside(vault, batch).startswith("private endpoint pe-kv-internal")
    edges = _edges(build_graph(inv))
    direct = edges[(VMSS, INTERNAL_ACCOUNT)]
    assert direct.cost == 3 and direct.technique == (
        "token of system-assigned identity of scale set vmss-api from the instance metadata service, used where it is "
        "taken: its subnet snet-api is let in by a virtual network rule (reads the blobs (Storage Blob Data Reader))")
    assert edges[(VMSS, INTERNAL_VAULT)].cost == 3 and "private endpoint pe-kv-internal" in edges[(VMSS, INTERNAL_VAULT)].technique
    # the token taken elsewhere still has to be brought inside: the identity's own move keeps its higher cost
    assert edges[(VMSS_MI, INTERNAL_ACCOUNT)].cost == 3 and edges[(VMSS, VMSS_MI)].cost == 2
    # a machine inside that carries no identity with access gets no move, and neither does an open resource
    assert ("vm:vm-batch", INTERNAL_VAULT) not in edges and not any(src == VMSS and dst == "bucket:stprodfiles" for src, dst in edges)
    # the endpoint in another virtual network: the scale set is outside again
    moved = copy.deepcopy(inv)
    _resource(moved, "kv-prod-internal")["private_endpoints"][0]["subnet"] = f"{NET}/virtualnetworks/vnet-shared/subnets/snet-endpoints"
    assert (VMSS, INTERNAL_VAULT) not in _edges(build_graph(moved)) and (VMSS_MI, INTERNAL_VAULT) in _edges(build_graph(moved))
    # public network access disabled on the account: its virtual network rule no longer lets the subnet in
    shut = copy.deepcopy(inv)
    _resource(shut, "stprodinternal")["public_network_access"] = "Disabled"
    assert inside(_resource(shut, "stprodinternal"), api) == "" and (VMSS, INTERNAL_ACCOUNT) not in _edges(build_graph(shut))


def test_a_resource_that_lets_no_network_in_is_not_a_target(inv):
    vault = _resource(inv, "kv-prod-internal")
    vault["private_endpoints"] = []
    assert lets_in(vault) == ""
    g = build_graph(inv)
    assert not any(dst == INTERNAL_VAULT for _, dst in _edges(g))        # whatever the roles say
    assert INTERNAL_VAULT in g.nodes and INTERNAL_VAULT not in {p.target for p in g.paths()}
    # an inventory written before the rules were read: the move it had, at the cost it had
    old = copy.deepcopy(inv)
    for resource in old["storage_accounts"] + old["key_vaults"]:
        for key in ("allowed_subnets", "allowed_addresses", "private_endpoints", "bypass"):
            resource.pop(key, None)
    for machine in old["vms"] + old["scale_sets"]:
        for nic in machine["nics"]:
            nic.pop("subnet", None)
    edges = _edges(build_graph(old))
    assert edges[(VMSS_MI, INTERNAL_VAULT)].cost == 3 and edges[(VMSS_MI, INTERNAL_VAULT)].technique.endswith(
        "so the token has to be used from an allowed network")
    assert (VMSS, INTERNAL_VAULT) not in edges and (VMSS, INTERNAL_ACCOUNT) not in edges


def test_private_endpoints_that_cannot_be_listed(tmp_path):
    scenario = json.loads((ROOT / "lab" / "azure" / "scenario.json").read_text())
    scenario["PrivateEndpoints_ListBySubscription"] = None          # the caller may not list them
    server = LAB["serve"](0, scenario=scenario)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        got = AzureRecon(SUB, endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW).collect()
    finally:
        server.shutdown()
    assert {"call": "PrivateEndpoints_ListBySubscription", "status": 403, "reason": "AuthorizationFailed"} in got["errors"]
    vault = _resource(got, "kv-prod-internal")
    # the vault itself says it has an approved endpoint; where that endpoint sits is not known
    assert vault["private_endpoints"] == [{"id": f"{NET}/privateendpoints/pe-kv-internal", "subnet": ""}]
    assert vault["private_endpoints_not_read"] is True and lets_in(vault) == "1 private endpoint"
    edges = _edges(build_graph(got))
    assert (VMSS, INTERNAL_VAULT) not in edges and edges[(VMSS_MI, INTERNAL_VAULT)].cost == 3      # nobody is put inside by guesswork
    assert (VMSS, INTERNAL_ACCOUNT) in edges                         # the account's rule names the subnet itself


# ---------------------------------------------------------------- public load balancers (#245)
QUEUE = "vm:vm-queue"
LB = f"{NET}/loadbalancers/lb-jobs"


def _queue(inv):
    return next(v for v in inv["vms"] if v["name"] == "vm-queue")


def test_public_load_balancers_are_read_with_where_their_rules_send_traffic(lab, run):
    _, inv, _ = run
    # the internal load balancer (a private frontend only) takes nothing from the internet: it is not kept
    assert [b["name"] for b in inv["load_balancers"]] == ["lb-jobs"] and inv["load_balancers"][0]["sku"] == "Standard"
    assert inv["load_balancers"][0]["rules"] == [
        {"kind": "rule", "id": f"{LB}/loadbalancingrules/https", "name": "https", "frontend": "203.0.113.70",
         "protocol": "Tcp", "frontend_ports": [443, 443], "backend_port": 8443, "pool": f"{LB}/backendaddresspools/pool-jobs",
         "floating": False},
        {"kind": "nat", "id": f"{LB}/inboundnatrules/ssh-queue", "name": "ssh-queue", "frontend": "203.0.113.70",
         "protocol": "Tcp", "frontend_ports": [50022, 50022], "backend_port": 22, "pool": "", "floating": False}]
    nic = _queue(inv)["nics"][0]
    assert nic["public_ip"] == "" and nic["lb_pools"] == [f"{LB}/backendaddresspools/pool-jobs"]
    assert nic["lb_nat_rules"] == [f"{LB}/inboundnatrules/ssh-queue"]
    assert ("GET", f"/subscriptions/{SUB}/providers/Microsoft.Network/loadBalancers", "2025-03-01") in lab.seen


def test_a_machine_behind_a_public_load_balancer_is_exposed_on_the_backend_port(inv):
    queue = _queue(inv)
    # the rule maps 443 to 8443, and the interface's security group lets the internet reach 8443: exposed on 8443.
    # The inbound NAT rule maps 50022 to 22, which no security group lets in: a Standard load balancer is closed
    # unless a security group allows the traffic
    assert open_ports(inv, queue) == [("8443", "allow-lb-https behind load balancer lb-jobs (203.0.113.70:443)")]
    way_in = _edges(build_graph(inv))[(INTERNET, QUEUE)]
    assert way_in.cost == 1 and way_in.technique == ("exposed service (port 8443 open to the internet: allow-lb-https "
                                                     "behind load balancer lb-jobs (203.0.113.70:443))")
    # the security group sees the machine as the destination, not the frontend: a rule for 443 exposes nothing
    front = copy.deepcopy(inv)
    front["nsgs"][f"{NET}/networksecuritygroups/nsg-nic-queue"]["rules"][0]["ports"] = ["443"]
    assert open_ports(front, _queue(front)) == []
    # with the SSH port let in, the inbound NAT rule exposes it too
    ssh = copy.deepcopy(inv)
    ssh["nsgs"][f"{NET}/networksecuritygroups/nsg-nic-queue"]["rules"][0]["ports"] = ["22", "8443"]
    assert open_ports(ssh, _queue(ssh)) == [
        ("22", "allow-lb-https behind load balancer lb-jobs (203.0.113.70:50022)"),
        ("8443", "allow-lb-https behind load balancer lb-jobs (203.0.113.70:443)")]
    # no security group at all: Standard lets nothing in, Basic (retired in 2025) lets everything in
    bare = copy.deepcopy(inv)
    _queue(bare)["nics"][0].update(nsg="", subnet_nsg="")
    assert open_ports(bare, _queue(bare)) == [] and (INTERNET, QUEUE) not in _edges(build_graph(bare))
    bare["load_balancers"][0]["sku"] = "Basic"
    assert [port for port, _ in open_ports(bare, _queue(bare))] == ["22", "8443"]
    # out of the backend pool and of the NAT rule: the load balancer sends it nothing
    out = copy.deepcopy(inv)
    _queue(out)["nics"][0].update(lb_pools=[], lb_nat_rules=[])
    assert open_ports(out, _queue(out)) == []
    # an inventory written before load balancers were read builds the graph it built
    old = copy.deepcopy(inv)
    del old["load_balancers"]
    assert (INTERNET, QUEUE) not in _edges(build_graph(old)) and (INTERNET, "vm:vm-web") in _edges(build_graph(old))


def test_floating_ip_any_port_and_the_pools_of_a_scale_set(inv):
    nsg = f"{NET}/networksecuritygroups/nsg-nic-queue"
    # floating IP: the machine answers on the frontend's address and port, and that is what the groups see
    floating = copy.deepcopy(inv)
    floating["load_balancers"][0]["rules"][0]["floating"] = True
    assert open_ports(floating, _queue(floating)) == []                      # the group lets 8443 in, the flow is 443
    floating["nsgs"][nsg]["rules"][0].update(ports=["443"], destinations=["203.0.113.70"])
    assert open_ports(floating, _queue(floating)) == [("443", "allow-lb-https behind load balancer lb-jobs (203.0.113.70:443)")]
    # a rule on every port (Microsoft: 0 "enables Any Port") exposes what the security group lets in
    every = copy.deepcopy(inv)
    every["load_balancers"][0]["rules"][0].update(frontend_ports=[0, 0], backend_port=0)
    assert open_ports(every, _queue(every)) == [("8443", "allow-lb-https behind load balancer lb-jobs (203.0.113.70:any port)")]
    # an inbound NAT rule for a whole backend pool, with a range of frontend ports
    pooled = copy.deepcopy(inv)
    pooled["load_balancers"][0]["rules"] = [{"kind": "nat", "id": f"{LB}/inboundnatrules/admin", "name": "admin",
                                             "frontend": "203.0.113.70", "protocol": "Tcp", "frontend_ports": [50000, 50099],
                                             "backend_port": 8443, "pool": f"{LB}/backendaddresspools/pool-jobs", "floating": False}]
    pooled_nic = _queue(pooled)["nics"][0]
    pooled_nic["lb_nat_rules"] = []
    assert open_ports(pooled, _queue(pooled)) == [("8443", "allow-lb-https behind load balancer lb-jobs (203.0.113.70:50000-50099)")]
    # a scale set: its model names the inbound NAT pool its instances are in
    scaled = copy.deepcopy(inv)
    api = scaled["scale_sets"][0]
    for nic in api["nics"]:
        nic["public_ip"] = ""                                               # no public address on the instances
    assert (INTERNET, VMSS) not in _edges(build_graph(scaled))
    scaled["load_balancers"][0]["rules"] = [{"kind": "nat-pool", "id": f"{LB}/inboundnatpools/admin", "name": "admin",
                                             "frontend": "203.0.113.70", "protocol": "Tcp", "frontend_ports": [50000, 50119],
                                             "backend_port": 8080, "pool": "", "floating": False}]
    api["lb_nat_pools"] = [f"{LB}/inboundnatpools/admin"]
    way_in = _edges(build_graph(scaled))[(INTERNET, VMSS)]
    # 8080 is in the range the subnet's security group lets in to the members of asg-api
    assert way_in.technique == ("exposed service (port 8080 open to the internet: allow-api behind load balancer lb-jobs "
                                "(203.0.113.70:50000-50119)) on at least one instance")
    assert api["lb_pools"] == [] and inv["scale_sets"][0]["lb_nat_pools"] == []       # read from the model of the scale set


# ---------------------------------------------------------------- application gateways (#249)
from aisec.paths.azure import published  # noqa: E402

SHOP = "vm:vm-shop"
AGW = f"{NET}/applicationgateways/agw-shop"


def _vm(inv, name):
    return next(v for v in inv["vms"] if v["name"] == name)


def test_application_gateways_are_read_with_what_their_public_listeners_publish(lab, run):
    _, inv, _ = run
    # only the routes of a listener on a public frontend are kept: the private listener leads nowhere from outside
    assert inv["application_gateways"] == [{
        "id": AGW, "name": "agw-shop", "subnet": f"{NET}/virtualnetworks/vnet-prod/subnets/snet-agw",
        "subnet_prefix": "10.10.9.0/24", "subnet_nsg": f"{NET}/networksecuritygroups/nsg-snet-agw", "waf": False,
        "routes": [{"listener": "shop-https", "frontend": "203.0.113.80", "port": 443, "protocol": "Https",
                    "pool": f"{AGW}/backendaddresspools/pool-shop", "addresses": ["10.10.2.12"], "backend_port": 8080}]}]
    assert "shop.example.com" not in json.dumps(inv)                       # the host name of a listener is not kept
    assert ("GET", f"/subscriptions/{SUB}/providers/Microsoft.Network/applicationGateways", "2025-03-01") in lab.seen
    assert _vm(inv, "vm-shop")["nics"][0]["agw_pools"] == [] and inv["scale_sets"][0]["agw_pools"] == []


def test_a_machine_behind_a_public_listener_is_a_way_in_to_its_web_application(inv):
    shop = _vm(inv, "vm-shop")
    assert open_ports(inv, shop) == []                                      # no public address, no load balancer
    assert published(inv, shop) == [{"gateway": "agw-shop", "frontend": "203.0.113.80", "port": 443,
                                     "rule": "allow-clients-https", "backend_port": 8080, "waf": False,
                                     "backend_checked": True}]
    way_in = _edges(build_graph(inv))[(INTERNET, SHOP)]
    assert way_in.cost == 1 and way_in.technique == (
        "web application published by application gateway agw-shop (203.0.113.80:443 to port 8080 "
        "(allow-clients-https)): the gateway opens its own connection to the machine, so this application is what is "
        "reached, not its other ports; the machine's security groups let the gateway's subnet in")
    assert way_in.fix == ("Restrict the clients of agw-shop with the security group of its subnet, and put a web "
                          "application firewall policy on it")
    # the batch machine is in the pool of the private listener only: nothing from the internet
    assert published(inv, _vm(inv, "vm-batch")) == [] and (INTERNET, "vm:vm-batch") not in _edges(build_graph(inv))
    # what filters the clients is the security group of the gateway's subnet, on the listener port
    closed_ = copy.deepcopy(inv)
    closed_["nsgs"][f"{NET}/networksecuritygroups/nsg-snet-agw"]["rules"][0]["sources"] = ["198.51.100.0/24"]
    assert published(closed_, _vm(closed_, "vm-shop")) == [] and (INTERNET, SHOP) not in _edges(build_graph(closed_))
    other_port = copy.deepcopy(inv)
    other_port["nsgs"][f"{NET}/networksecuritygroups/nsg-snet-agw"]["rules"][0]["ports"] = ["8080"]   # the backend port
    assert published(other_port, _vm(other_port, "vm-shop")) == []
    # no security group on the gateway's subnet: Microsoft presents it as optional, the listener answers
    bare = copy.deepcopy(inv)
    bare["application_gateways"][0]["subnet_nsg"] = ""
    assert published(bare, _vm(bare, "vm-shop"))[0]["rule"] == "no security group on the gateway's subnet"
    # the machine's own security groups do not decide: one that lets nothing in from the internet changes nothing
    own = copy.deepcopy(inv)
    _vm(own, "vm-shop")["nics"][0]["nsg"] = f"{NET}/networksecuritygroups/nsg-nic-queue"
    assert published(own, _vm(own, "vm-shop")) and (INTERNET, SHOP) in _edges(build_graph(own))
    # a web application firewall on the gateway is said
    waf = copy.deepcopy(inv)
    waf["application_gateways"][0]["waf"] = True
    assert ", behind its web application firewall" in _edges(build_graph(waf))[(INTERNET, SHOP)].technique
    # an inventory written before application gateways were read
    old = copy.deepcopy(inv)
    del old["application_gateways"]
    assert (INTERNET, SHOP) not in _edges(build_graph(old))


def test_pool_membership_by_interface_by_scale_set_model_and_path_based_rules(inv):
    pool = f"{AGW}/backendaddresspools/pool-shop"
    # a pool that names the interface instead of its address
    by_nic = copy.deepcopy(inv)
    by_nic["application_gateways"][0]["routes"][0]["addresses"] = []
    assert published(by_nic, _vm(by_nic, "vm-shop")) == []
    _vm(by_nic, "vm-shop")["nics"][0]["agw_pools"] = [pool]
    assert published(by_nic, _vm(by_nic, "vm-shop"))[0]["backend_port"] == 8080
    # a scale set whose model names the pool: one way in, when the instances have no public address of their own
    scaled = copy.deepcopy(inv)
    api = scaled["scale_sets"][0]
    api["agw_pools"] = [pool]
    assert published(scaled, api)[0]["gateway"] == "agw-shop"
    assert _edges(build_graph(scaled))[(INTERNET, VMSS)].technique.startswith("exposed service")      # it is exposed itself
    for nic in api["nics"]:
        nic["public_ip"] = ""
    assert _edges(build_graph(scaled))[(INTERNET, VMSS)].technique.startswith("web application published by application gateway agw-shop")
    # a path-based rule: the default pool of its map and the pool of each path rule
    scenario = json.loads((ROOT / "lab" / "azure" / "scenario.json").read_text())
    gw = scenario["ApplicationGateways_ListAll"][0]
    gid = gw["id"]
    gw["properties"]["backendAddressPools"].append({"id": f"{gid}/backendAddressPools/pool-api", "name": "pool-api",
                                                    "properties": {"backendAddresses": [{"ipAddress": "10.10.2.9"}]}})
    gw["properties"]["urlPathMaps"] = [{"id": f"{gid}/urlPathMaps/shop-paths", "properties": {
        "defaultBackendAddressPool": {"id": f"{gid}/backendAddressPools/pool-shop"},
        "defaultBackendHttpSettings": {"id": f"{gid}/backendHttpSettingsCollection/http-8080"},
        "pathRules": [{"properties": {"backendAddressPool": {"id": f"{gid}/backendAddressPools/pool-api"},
                                      "backendHttpSettings": {"id": f"{gid}/backendHttpSettingsCollection/http-8080"}}}]}}]
    rule = gw["properties"]["requestRoutingRules"][0]["properties"]
    rule.update(ruleType="PathBasedRouting", urlPathMap={"id": f"{gid}/urlPathMaps/shop-paths"})
    del rule["backendAddressPool"], rule["backendHttpSettings"]
    server = LAB["serve"](0, scenario=scenario)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        got = AzureRecon(SUB, endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW).collect()
    finally:
        server.shutdown()
    assert got["errors"] == []
    assert [(r["pool"].rsplit("/", 1)[1], r["addresses"]) for r in got["application_gateways"][0]["routes"]] == [
        ("pool-shop", ["10.10.2.12"]), ("pool-api", ["10.10.2.9"])]
    assert published(got, _vm(got, "vm-queue"))[0]["backend_port"] == 8080


# ---------------------------------------------------------------- application permissions on Microsoft Graph (#257)
GRAPH_SP, OLD_TOOL = "eeeeeeee-0000-0000-0000-000000000009", "sp:eeeeeeee-0000-0000-0000-00000000000a"
ROLES_PERMISSION, GRANTS_PERMISSION, APPS_PERMISSION = ("RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All",
                                                        "Application.ReadWrite.All")


def _holding(inv, name, *permissions, enabled=True):
    """A copy of the inventory where one service principal holds these permissions on Microsoft Graph."""
    out = copy.deepcopy(inv)
    sp = next(sp for sp in out["entra"]["service_principals"] if sp["name"] == name)
    sp["enabled"] = enabled
    sp.pop("graph_permissions", None)
    if permissions:
        sp["graph_permissions"] = sorted(permissions)
    return out


def _through(g, *nodes):
    """The cheapest path to the subscription that only goes through these nodes (the lab has cheaper ones)."""
    return g.shortest(ADMIN, avoid=set(g.nodes) - {INTERNET, ADMIN, *nodes})


def test_who_holds_a_graph_permission_is_read_in_one_request(lab, run):
    _, inv, _ = run
    granted = [(path, query) for path, query in lab.graph if path.endswith("/appRoleAssignedTo")]
    # asked on the Microsoft Graph service principal of the tenant only, found by its appId in the list already read
    assert entra.GRAPH_APP_ID == "00000003-0000-0000-c000-000000000000"
    assert granted and {path for path, _ in granted} == {f"/v1.0/servicePrincipals/{GRAPH_SP}/appRoleAssignedTo"}
    assert all(query["$select"] == "id,appRoleId,principalId,principalType,resourceId" for _, query in granted)
    assert any(query.get("$skiptoken") for _, query in granted)                 # five grants, three per page
    assert not any(path.endswith("/appRoleAssignments") for path, _ in lab.graph)   # not one request per principal
    held = {sp["name"]: sp["graph_permissions"] for sp in inv["entra"]["service_principals"] if sp.get("graph_permissions")}
    assert held == {"identity-deployer": [APPS_PERMISSION, "GroupMember.ReadWrite.All"],
                    "old-reporting-tool": [ROLES_PERMISSION], "id-reports": ["Directory.ReadWrite.All"]}
    # a permission that is not one of the high-impact ones is not kept, whatever its identifier
    assert "graph_permissions" not in next(sp for sp in inv["entra"]["service_principals"] if sp["name"] == "access-reviews")
    assert "0a0a0a0a" not in json.dumps(inv) and "graph_permissions_not_read" not in inv["entra"]
    # the identifiers are the ones of Microsoft's permissions reference: the three it puts a caution on are there
    assert {ROLES_PERMISSION, GRANTS_PERMISSION, APPS_PERMISSION} <= set(entra.GRAPH_PERMISSIONS.values())
    assert entra.GRAPH_PERMISSIONS["9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8"] == ROLES_PERMISSION
    assert len(entra.GRAPH_PERMISSIONS) == 7 and all(len(k) == 36 for k in entra.GRAPH_PERMISSIONS)


def test_a_graph_permission_that_grants_privileges_is_a_path_to_the_directory(inv):
    # the application whose old client secret is a way in, with the permission that adds members to directory roles
    assert _through(build_graph(inv), PIPELINE) is None                       # without it: a vault, not the directory
    path = _through(build_graph(_holding(inv, "ci-deployer", ROLES_PERMISSION)), PIPELINE)
    assert path.nodes == [INTERNET, PIPELINE, ADMIN] and path.cost == 5
    assert path.edges[1].technique == ("RoleManagement.ReadWrite.Directory on Microsoft Graph: adds members to Microsoft "
                                       "Entra roles, so it makes itself Global Administrator, then elevates access")
    assert path.edges[1].fix == "Remove the application permission RoleManagement.ReadWrite.Directory from application ci-deployer"
    # the permission that grants application permissions: one more step, so one more of cost
    grants_ = _edges(build_graph(_holding(inv, "ci-deployer", GRANTS_PERMISSION)))[(PIPELINE, ADMIN)]
    assert grants_.cost == 3 and "grants itself RoleManagement.ReadWrite.Directory" in grants_.technique
    both = _edges(build_graph(_holding(inv, "ci-deployer", GRANTS_PERMISSION, ROLES_PERMISSION)))[(PIPELINE, ADMIN)]
    assert both.cost == 2 and both.technique.startswith(ROLES_PERMISSION)
    # a read permission, or a broad one Microsoft puts no caution on: no move
    for permissions in ((), ("Directory.ReadWrite.All", "User.ReadWrite.All", "Group.ReadWrite.All")):
        assert (PIPELINE, ADMIN) not in _edges(build_graph(_holding(inv, "ci-deployer", *permissions)))
    # the lab: the permission is on a service principal that is disabled, which signs nobody in
    edges = _edges(build_graph(inv))
    assert not any(src == OLD_TOOL for src, _ in edges)
    woken = build_graph(_holding(inv, "old-reporting-tool", ROLES_PERMISSION))
    assert (OLD_TOOL, ADMIN) in _edges(woken) and woken.nodes[OLD_TOOL]["label"] == "application old-reporting-tool"
    # a managed identity holds it like an application does
    identity = _edges(build_graph(_holding(inv, "id-web", ROLES_PERMISSION)))
    assert identity[("mi:rg-prod/id-web", ADMIN)].cost == 2
    # an inventory written before these permissions were read
    old = copy.deepcopy(inv)
    for sp in old["entra"]["service_principals"]:
        sp.pop("graph_permissions", None)
    assert not any("on Microsoft Graph" in e.technique for e in build_graph(old).edges)


def test_managing_credentials_reaches_the_other_applications_not_graph(inv):
    edges = _edges(build_graph(inv))
    # the lab: identity-deployer holds Application.ReadWrite.All
    assert edges[(DEPLOY, OPS)].technique == ("Application.ReadWrite.All on Microsoft Graph: adds a credential to "
                                              "application ops-automation and signs in as it")
    assert edges[(DEPLOY, OPS)].cost == 1 and (DEPLOY, PIPELINE) in edges and (DEPLOY, DEPLOY) not in edges
    assert "Application.ReadWrite.OwnedBy" in edges[(DEPLOY, OPS)].fix
    # it does not grant itself permissions on Microsoft Graph (its description leaves them out): no move of its own
    assert (DEPLOY, ADMIN) not in edges
    # ... but ops-automation is Global Administrator: the path goes through it
    wide = _through(build_graph(_holding(inv, "ci-deployer", APPS_PERMISSION)), PIPELINE, OPS)
    assert wide.nodes == [INTERNET, PIPELINE, OPS, ADMIN] and wide.cost == 5


def test_a_group_permission_reaches_a_group_that_is_not_role_assignable(inv):
    owners = "aaaaaaaa-0000-0000-0000-0000000000c1"
    def with_group(**group):
        out = copy.deepcopy(inv)
        out["entra"]["groups"][owners] = {"name": "Subscription owners", "members": [], **group}
        out["role_assignments"].append({
            "principal_id": owners, "principal_type": "Group", "conditional": False, "scope": f"/subscriptions/{SUB}",
            "role_id": next(k for k, r in inv["role_definitions"].items() if r["name"] == "Owner")})
        return out

    # the lab's application holds GroupMember.ReadWrite.All and Application.ReadWrite.All: it adds itself
    edges = _edges(build_graph(with_group(assignable_to_role=False)))
    move = edges[(DEPLOY, f"group:{owners}")]
    assert move.cost == 1 and move.technique == (
        "GroupMember.ReadWrite.All with Application.ReadWrite.All on Microsoft Graph: adds itself to group "
        "Subscription owners, and holds what the group holds")
    assert edges[(f"group:{owners}", ADMIN)].cost == 0
    # a role-assignable group takes RoleManagement.ReadWrite.Directory: the lab's Platform team is one
    assert (DEPLOY, f"group:{owners}") not in _edges(build_graph(with_group(assignable_to_role=True)))
    assert (DEPLOY, PLATFORM) not in edges
    # a group whose flag was not read is left out, not assumed
    assert (DEPLOY, f"group:{owners}") not in _edges(build_graph(with_group()))
    # adding a service principal takes both permissions: the group permission alone is not a move
    alone = with_group(assignable_to_role=False)
    next(sp for sp in alone["entra"]["service_principals"] if sp["name"] == "identity-deployer")["graph_permissions"] = [
        "Group.ReadWrite.All"]
    assert (DEPLOY, f"group:{owners}") not in _edges(build_graph(alone))


def test_findings_on_graph_permissions(inv):
    found = [f for f in azure_findings.parse(inv) if f.rule_id.startswith("azure-graph-permission")]
    assert {(f.rule_id, f.resource) for f in found} == {
        ("azure-graph-permission-escalation", "application identity-deployer"),
        ("azure-graph-permission-broad", "application identity-deployer"),
        ("azure-graph-permission-broad", "managed identity id-reports")}      # the disabled one: nothing
    escalation = next(f for f in found if f.rule_id == "azure-graph-permission-escalation")
    assert escalation.severity == Severity.HIGH and escalation.title == \
        "Application identity-deployer holds Application.ReadWrite.All on Microsoft Graph"
    assert "act as other entities" in escalation.description and "needs no directory role" in escalation.description
    assert "not one of the applications registered" not in escalation.description      # it is the tenant's
    broad = next(f for f in found if f.resource == "managed identity id-reports")
    assert broad.severity == Severity.MEDIUM and broad.title == "Managed identity id-reports holds Directory.ReadWrite.All on Microsoft Graph"
    assert "not one of the applications registered" not in broad.description           # a managed identity
    # a tool that is not registered in the tenant: its credentials are managed elsewhere, and that is said
    woken = [f for f in azure_findings.parse(_holding(inv, "old-reporting-tool", ROLES_PERMISSION, GRANTS_PERMISSION))
             if f.resource == "application old-reporting-tool"]
    assert [f.rule_id for f in woken] == ["azure-graph-permission-escalation"]
    assert woken[0].title == ("Application old-reporting-tool holds AppRoleAssignment.ReadWrite.All, "
                              "RoleManagement.ReadWrite.Directory on Microsoft Graph")
    assert "It is not one of the applications registered in this tenant" in woken[0].description
    assert "grant additional privileges to itself" in woken[0].description


def test_graph_permissions_that_cannot_be_read(tmp_path, capsys, monkeypatch):
    from aisec.cli import main

    def collect(change):
        scenario = json.loads((ROOT / "lab" / "azure" / "scenario.json").read_text())
        change(scenario["graph"])
        server = LAB["serve"](0, scenario=scenario)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            out = tmp_path / "az.json"
            assert main(["recon", "azure", "--subscription", SUB, "--endpoint",
                         f"http://127.0.0.1:{server.server_address[1]}", "--out", str(out)]) == 0
            return json.loads(out.read_text()), capsys.readouterr().out, list(server.graph)
        finally:
            server.shutdown()

    # refused
    got, printed, _ = collect(lambda graph: graph.update(graph_app_roles_granted=None))
    assert got["entra"]["graph_permissions_not_read"] is True
    assert {"call": "graph.graph_app_roles_granted", "status": 403, "reason": "Authorization_RequestDenied"} in got["errors"]
    assert not any(sp.get("graph_permissions") for sp in got["entra"]["service_principals"])
    assert "old-reporting-tool" not in {sp["name"] for sp in got["entra"]["service_principals"]}   # nothing says to keep it
    assert "note: the application permissions on Microsoft Graph were not read" in printed
    finding = next(f for f in azure_findings.parse(got) if f.rule_id == "azure-graph-permissions-not-read")
    assert finding.severity == Severity.LOW and "Application.Read.All" in finding.remediation
    assert not any("on Microsoft Graph" in e.technique for e in build_graph(got).edges)
    # the Microsoft Graph service principal is not in the list: nothing is asked, and it is said
    def without_graph(graph):
        graph["service_principals"] = [sp for sp in graph["service_principals"] if sp["displayName"] != "Microsoft Graph"]
    got, _, asked = collect(without_graph)
    assert got["entra"]["graph_permissions_not_read"] is True and got["errors"] == []
    assert not any(path.endswith("/appRoleAssignedTo") for path, _ in asked)
    # more grants than what is read: the first ones, and the inventory says it is partial
    monkeypatch.setattr(entra, "MAX_GRANTS", 2)
    got, printed, _ = collect(lambda graph: None)
    assert got["entra"]["graph_permissions_truncated"] is True and "(read in part)" in printed
    assert "only in part" in next(f for f in azure_findings.parse(got) if f.rule_id == "azure-graph-permissions-not-read").title


# ---------------------------------------------------------------- named locations (#259)
def test_named_locations_are_read_as_what_they_are_not_their_addresses(lab, run):
    _, inv, _ = run
    access = inv["entra"]["conditional_access"]
    # the two a policy names, of the four the tenant has: how many ranges or countries, never which
    assert access["locations"] == {
        OFFICE: {"kind": "ip", "trusted": False, "ranges": 2, "everything": False},
        COUNTRIES: {"kind": "country", "lookup": "clientIpAddress", "countries": 2, "unknown": False}}
    text = json.dumps(inv)
    assert "203.0.113.0/24" not in text and "2001:db8:10" not in text and "Head office" not in text and '"FR"' not in text
    asked = [query for path, query in lab.graph if path.endswith("/identity/conditionalAccess/namedLocations")]
    assert asked and all(set(query) <= {"$skiptoken"} for query in asked) and any(q.get("$skiptoken") for q in asked)
    assert GRAPH["named_locations"]["derived"]["#microsoft.graph.ipNamedLocation"] == {
        "ipRanges": "Collection(graph.ipRange)", "isTrusted": "Edm.Boolean"}


KNOWN = {OFFICE: {"kind": "ip", "trusted": False, "ranges": 2, "everything": False},
         COUNTRIES: {"kind": "country", "lookup": "clientIpAddress", "countries": 2, "unknown": False},
         PHONES: {"kind": "country", "lookup": "authenticatorAppGps", "countries": 1, "unknown": False},
         ANYWHERE: {"kind": "ip", "trusted": False, "ranges": 2, "everything": True}}


def test_address_ranges_keep_the_attacker_out_and_a_country_does_not():
    def reach(include, exclude, known=KNOWN):
        return ca.reaches({"client_apps": ["all"], "platforms": None, "other_conditions": [],
                           "locations": {"include": include, "exclude": exclude}}, known)
    # left out of a policy that applies everywhere else
    assert reach(["All"], [OFFICE]) == reach(["All"], ["AllTrusted", OFFICE]) == (True, "", True)   # they are outside it
    assert reach(["All"], [COUNTRIES]) == (False, "", False)             # they sign in from one of those countries
    assert reach(["All"], [OFFICE, COUNTRIES]) == reach(["All"], [PHONES, COUNTRIES]) == (False, "", False)
    assert reach(["All"], [PHONES]) == (None, "it leaves out a country decided by GPS, which is not evaluated", False)
    assert reach(["All"], [ANYWHERE]) == (None, "it leaves out address ranges as wide as the internet", False)
    assert reach(["All"], ["11111111-0000-0000-0000-0000000000ff"])[:2] == (None, "it leaves out named locations, which are not read")
    # a policy that applies in some places only
    assert reach([OFFICE], []) == reach(["AllTrusted", OFFICE], []) == (False, "", False)    # they are elsewhere
    assert reach([COUNTRIES], []) == reach([OFFICE, COUNTRIES], []) == (False, "", False)    # they pick another country
    assert reach([PHONES], [])[:2] == (None, "it applies to a country decided by GPS, which is not evaluated")
    assert reach([ANYWHERE], [])[:2] == (None, "it applies to address ranges as wide as the internet")
    # an inventory written before the locations were read, or a kind that is neither
    assert reach(["All"], [OFFICE], None)[:2] == (None, "it leaves out named locations, which are not read")
    assert reach([OFFICE], [], {})[:2] == (None, "it applies to named locations, which are not read")
    assert ca.place({"kind": "other"}) == ca.place({"kind": "country", "lookup": "unknownFutureValue"}) == ca.UNREAD


def test_a_sign_in_decided_with_named_locations(inv):
    _policy(inv, REGISTRATION, state="enabled")       # in the lab it leaves the trusted locations and the head office out
    closed = ca.sign_in(inv["entra"], BUILD_OID)
    assert closed.closed and closed.outside_trusted_only and closed.undecided == []
    assert (INTERNET, BUILD_USER) not in _edges(build_graph(inv))
    # multifactor authentication for everyone, except from the countries the organization works from: a proxy
    # in one of them is enough, so the policy does not ask the attacker for anything
    abroad = copy.deepcopy(inv)
    _policy(abroad, MFA_ALL, locations={"include": ["All"], "exclude": [COUNTRIES]})
    opened = ca.sign_in(abroad["entra"], BUILD_OID)
    assert not opened.closed and opened.why.startswith("registering a method is protected (CA002") and opened.undecided == []
    assert (INTERNET, BUILD_USER) in _edges(build_graph(abroad))
    # a country decided by GPS: named, not decided, and it closes nothing
    gps = copy.deepcopy(inv)
    gps["entra"]["conditional_access"]["locations"][PHONES] = KNOWN[PHONES]
    _policy(gps, MFA_ALL, locations={"include": ["All"], "exclude": [PHONES]})
    verdict = ca.sign_in(gps["entra"], BUILD_OID)
    assert not verdict.closed and verdict.undecided == [
        ("CA001: Require multifactor authentication for all users", "it leaves out a country decided by GPS, which is not evaluated")]
    assert "azure-conditional-access-not-decided" in {f.rule_id for f in azure_findings.parse(gps)}


def test_named_locations_that_cannot_be_read(tmp_path):
    scenario = json.loads((ROOT / "lab" / "azure" / "scenario.json").read_text())
    scenario["graph"]["named_locations"] = None
    next(p for p in scenario["graph"]["conditional_access"] if p["displayName"].startswith("CA002"))["state"] = "enabled"
    server = LAB["serve"](0, scenario=scenario)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        got = AzureRecon(SUB, endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW).collect()
    finally:
        server.shutdown()
    access = got["entra"]["conditional_access"]
    assert access["locations_not_read"] is True and "locations" not in access
    assert {"call": "graph.named_locations", "status": 403, "reason": "Authorization_RequestDenied"} in got["errors"]
    # the policy that names a location is then not decided: it closes nothing, and the way in stays
    verdict = ca.sign_in(got["entra"], BUILD_OID)
    assert not verdict.closed and ("CA002: Securing security info registration",
                                   "it leaves out named locations, which are not read") in verdict.undecided
    assert (INTERNET, BUILD_USER) in _edges(build_graph(got))


# ---------------------------------------------------------------- eligible role assignments (#258)
REVIEWER = "user:aaaaaaaa-0000-0000-0000-000000000002"
ACTIVATED = REVIEWER + "+eligible"


def _eligibility(inv, role):
    return next(e for e in inv["eligible_assignments"] if inv["role_definitions"][e["role_id"]]["name"] == role)


def test_eligible_assignments_and_what_activation_asks_are_read(lab, run):
    _, inv, _ = run
    listed = {(e["principal_id"][-2:], e["principal_type"], inv["role_definitions"][e["role_id"]]["name"]): e
              for e in inv["eligible_assignments"]}
    assert set(listed) == {("02", "User", "Owner"), ("05", "User", "Contributor"), ("03", "Group", "User Access Administrator")}
    owner, contributor = listed[("02", "User", "Owner")], listed[("05", "User", "Contributor")]
    assert owner == {"principal_id": REVIEWER[5:], "principal_type": "User", "role_id": owner["role_id"],
                     "scope": f"/subscriptions/{SUB}", "conditional": False, "member_type": "Direct", "status": "Provisioned",
                     # the rules of the end user's activation; the administrator's own rules are not read
                     "activation": {"approval": False, "asks": ["Justification"], "context": False}}
    assert contributor["scope"] == RG and contributor["activation"] == {
        "approval": True, "asks": ["MultiFactorAuthentication"], "context": False}
    # the eligibilities of the subscription, then the policies in effect at each scope one of them names
    base = "/providers/Microsoft.Authorization/"
    asked = {(path, version) for _verb, path, version in lab.seen if "roleEligibility" in path or "roleManagementPolic" in path}
    assert asked == {(f"/subscriptions/{SUB}{base}roleEligibilityScheduleInstances", "2020-10-01"),
                     (f"/subscriptions/{SUB}{base}roleManagementPolicyAssignments", "2020-10-01"),
                     (f"{RG}{base}roleManagementPolicyAssignments", "2020-10-01")}
    assert CALLS["RoleEligibilityScheduleInstances_ListForScope"][1] == "2020-10-01" and "eligible_not_read" not in inv
    # a user who is only eligible is named like the others
    assert inv["entra"]["users"][REVIEWER[5:]]["name"] == "Access reviewer"


def test_a_user_who_activates_alone_is_one_step_from_the_role(inv):
    g = build_graph(inv)
    edges = _edges(g)
    assert g.nodes[ACTIVATED]["label"] == "user Access reviewer with its eligible roles activated"
    move = edges[(REVIEWER, ACTIVATED)]
    assert move.cost == 1 and move.technique == (
        "activates its eligible role assignment: Owner on the subscription (activation asks for a justification)")
    assert move.fix == "Require an approval to activate Owner, or remove the eligibility of user Access reviewer"
    assert edges[(ACTIVATED, ADMIN)].cost == 0                                # Owner, once active
    # an approval puts another person in the way: the engineer's Contributor is not among what it activates, and the
    # build operator, whose only eligibility needs one, has no such node
    s = Subscription(inv)
    assert [i["role"] for i in s.activations[ENGINEER[5:]]] == ["Global Administrator"]
    assert BUILD_USER + "+eligible" not in g.nodes and PLATFORM + "+eligible" not in g.nodes
    assert s.eligible_approval == 2 and s.eligible_aside == [
        "User Access Administrator on the subscription is an eligible assignment of a group: how it is activated is not read"]
    # the account has a password only: the internet is three moves from the subscription
    weak = copy.deepcopy(inv)
    weak["entra"]["users"][REVIEWER[5:]].update(mfa_capable=False, mfa_registered=False)
    path = _through(build_graph(weak), REVIEWER, ACTIVATED)
    assert path.nodes == [INTERNET, REVIEWER, ACTIVATED, ADMIN] and path.cost == 3
    # what activation asks for is said, whatever it is
    asks = copy.deepcopy(inv)
    _eligibility(asks, "Owner")["activation"] = {"approval": False, "asks": ["MultiFactorAuthentication", "Ticketing"], "context": True}
    assert _edges(build_graph(asks))[(REVIEWER, ACTIVATED)].technique.endswith(
        "(activation asks for multifactor authentication, a ticket number, an authentication context, which is not evaluated)")
    _eligibility(asks, "Owner")["activation"] = {"approval": False, "asks": [], "context": False}
    assert _edges(build_graph(asks))[(REVIEWER, ACTIVATED)].technique.endswith("(activation asks for nothing)")
    del _eligibility(asks, "Owner")["activation"]
    assert _edges(build_graph(asks))[(REVIEWER, ACTIVATED)].technique.endswith("(what activation asks for was not read)")


def test_eligibilities_that_are_not_moves(inv):
    # an approval is required
    approved = copy.deepcopy(inv)
    _eligibility(approved, "Owner")["activation"]["approval"] = True
    assert ACTIVATED not in build_graph(approved).nodes and Subscription(approved).eligible_approval == 3
    # a condition on the eligibility: left aside and listed
    conditional = copy.deepcopy(inv)
    _eligibility(conditional, "Owner")["conditional"] = True
    assert ACTIVATED not in build_graph(conditional).nodes
    assert "the eligible assignment of Owner on the subscription has a condition" in Subscription(conditional).eligible_aside
    # a role that gives no move of the graph: no node for it
    reader = copy.deepcopy(inv)
    _eligibility(reader, "Owner")["role_id"] = next(k for k, r in inv["role_definitions"].items() if r["name"] == "Reader")
    assert ACTIVATED not in build_graph(reader).nodes
    # the user already holds the role: activating adds nothing, and nothing is shown twice
    both = copy.deepcopy(inv)
    both["role_assignments"].append({"principal_id": REVIEWER[5:], "principal_type": "User", "conditional": False,
                                     "role_id": _eligibility(inv, "Owner")["role_id"], "scope": f"/subscriptions/{SUB}"})
    g = build_graph(both)
    assert (REVIEWER, ADMIN) in _edges(g) and ACTIVATED not in g.nodes
    # an inventory written before eligibilities were read
    old = copy.deepcopy(inv)
    del old["eligible_assignments"], old["entra"]["eligible_directory_roles"]
    assert ACTIVATED not in build_graph(old).nodes and Subscription(old).eligible_aside == []
    assert not [f for f in azure_findings.parse(old) if f.rule_id.startswith("azure-eligible")]


def test_findings_on_eligible_roles(inv):
    listed = [f for f in azure_findings.parse(inv) if f.rule_id.startswith("azure-eligible")]
    found = {f.rule_id: f for f in listed if f.resource != "user Platform engineer"}       # that one: directory roles
    assert set(found) == {"azure-eligible-role-self-activated", "azure-eligible-role-not-decided"}
    alone = found["azure-eligible-role-self-activated"]
    assert alone.severity == Severity.MEDIUM and alone.title == "User Access reviewer activates Owner without an approval"
    assert alone.description.startswith("Owner on the subscription: activation asks for a justification.")
    assert "does not ask for multifactor authentication" in alone.description and alone.category == "iam"
    assert "eligible assignment of a group" in found["azure-eligible-role-not-decided"].description
    assert found["azure-eligible-role-not-decided"].severity == Severity.LOW
    # multifactor authentication on activation: still one step away, a lower finding
    mfa = copy.deepcopy(inv)
    _eligibility(mfa, "Owner")["activation"]["asks"] = ["Justification", "MultiFactorAuthentication"]
    low = next(f for f in azure_findings.parse(mfa) if f.rule_id == "azure-eligible-role-self-activated"
               and f.resource == "user Access reviewer")
    assert low.severity == Severity.LOW and "does not ask for" not in low.description
    # a role that does not assign roles is a move of the graph, not a finding of its own
    other = copy.deepcopy(inv)
    _eligibility(other, "Owner")["role_id"] = _eligibility(inv, "Contributor")["role_id"]
    assert "user Access reviewer" not in {f.resource for f in azure_findings.parse(other)
                                          if f.rule_id == "azure-eligible-role-self-activated"}


def test_eligible_assignments_that_cannot_be_read():
    def collect(operation):
        scenario = json.loads((ROOT / "lab" / "azure" / "scenario.json").read_text())
        scenario[operation] = None
        server = LAB["serve"](0, scenario=scenario)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            return AzureRecon(SUB, endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW).collect(), list(server.seen)
        finally:
            server.shutdown()

    got, seen = collect("RoleEligibilityScheduleInstances_ListForScope")
    assert got["eligible_not_read"] is True and got["eligible_assignments"] == []
    assert {"call": "RoleEligibilityScheduleInstances_ListForScope", "status": 403, "reason": "AuthorizationFailed"} in got["errors"]
    assert not any("roleManagementPolicyAssignments" in path for _verb, path, _version in seen)    # nothing to ask them for
    assert ACTIVATED not in build_graph(got).nodes
    finding = next(f for f in azure_findings.parse(got) if f.rule_id == "azure-eligible-roles-not-read")
    assert finding.severity == Severity.LOW and "Privileged Identity Management" in finding.description
    # the eligibilities are read but not what activation asks for: the move stays, and says so
    got, _ = collect("RoleManagementPolicyAssignments_ListForScope")
    assert all("activation" not in e for e in got["eligible_assignments"]) and "eligible_not_read" not in got
    g = build_graph(got)
    assert _edges(g)[(REVIEWER, ACTIVATED)].technique.endswith("Owner on the subscription (what activation asks for was not read)")
    # ... and without the policy, the approval of the other eligibility is not known either: it is a move too
    assert ENGINEER + "+eligible" in g.nodes


# ---------------------------------------------------------------- eligible directory roles (#269)
ENGINEER_ACTIVATED = ENGINEER + "+eligible"
PRA = "e8611ab8-c189-46e8-94e1-60213ab1f814"            # Privileged Role Administrator


def _directory_eligibility(inv, role):
    return next(e for e in inv["entra"]["eligible_directory_roles"] if e["role"] == role)


def test_eligible_directory_roles_and_their_activation_rules_are_read(lab, run):
    _, inv, _ = run
    listed = inv["entra"]["eligible_directory_roles"]
    # the roles the graph reads; the third eligibility of the lab is for another role and is not kept
    assert listed == [
        {"principal_id": ENGINEER[5:], "role": "Global Administrator", "template_id": entra.GLOBAL_ADMIN, "scope": "/",
         "member_type": "Direct",
         "activation": {"approval": False, "asks": ["Justification", "MultiFactorAuthentication"], "context": False}},
        {"principal_id": BUILD_OID, "role": "Privileged Role Administrator", "template_id": PRA, "scope": "/",
         "member_type": "Direct", "activation": {"approval": True, "asks": ["MultiFactorAuthentication"], "context": False}}]
    assert "0a0a0a0a-0000-0000-0000-0000000000d1" not in json.dumps(inv) and "eligible_directory_roles_not_read" not in inv["entra"]
    asked = [query for path, query in lab.graph if path.endswith("/roleManagement/directory/roleEligibilityScheduleInstances")]
    assert asked and all(query == {"$select": "id,principalId,roleDefinitionId,directoryScopeId,memberType"} for query in asked)
    # the kinds of rule read, and the one field read of each, are in the metadata extract
    assert set(GRAPH["role_policies"]["derived"]) == {
        "#microsoft.graph.unifiedRoleManagementPolicyEnablementRule", "#microsoft.graph.unifiedRoleManagementPolicyApprovalRule",
        "#microsoft.graph.unifiedRoleManagementPolicyAuthenticationContextRule", "#microsoft.graph.approvalSettings"}
    # the lab refuses the request without the filter Graph requires, and gives the policy with the expansion only
    base = f"http://127.0.0.1:{lab.server_address[1]}/v1.0/policies/roleManagementPolicyAssignments"
    assert requests.get(base, timeout=5).status_code == 400
    bare = requests.get(base, params={"$filter": entra.ROLE_POLICIES["$filter"]}, timeout=5).json()["value"]
    assert bare and all("policy" not in item for item in bare)


def test_a_user_eligible_for_global_administrator_is_one_step_from_it(inv):
    g = build_graph(inv)
    edges = _edges(g)
    assert g.nodes[ENGINEER_ACTIVATED]["label"] == "user Platform engineer with its eligible roles activated"
    move = edges[(ENGINEER, ENGINEER_ACTIVATED)]
    assert move.cost == 1 and move.technique == (
        "activates its eligible role assignment: Global Administrator on the directory (activation asks for a "
        "justification, multifactor authentication)")
    # once active, the role gives what it gives anyone who holds it
    assert "elevates access" in edges[(ENGINEER_ACTIVATED, ADMIN)].technique and edges[(ENGINEER_ACTIVATED, ADMIN)].cost == 1
    assert edges[(ENGINEER_ACTIVATED, ADMIN)].fix.endswith("remove it from user Platform engineer")
    assert (ENGINEER, ADMIN) not in edges                                 # not without activating
    # the build operator's Privileged Role Administrator needs an approval: no move
    assert BUILD_USER + "+eligible" not in g.nodes
    # ... without the approval it is one: the build operator has a password only, so the internet is four moves away
    alone = copy.deepcopy(inv)
    _directory_eligibility(alone, "Privileged Role Administrator")["activation"]["approval"] = False
    path = _through(build_graph(alone), BUILD_USER, BUILD_USER + "+eligible")
    assert path.nodes == [INTERNET, BUILD_USER, BUILD_USER + "+eligible", ADMIN] and path.cost == 5
    assert "assigns itself Global Administrator" in path.edges[2].technique
    # an application administrator role, once active, reaches the applications
    apps = copy.deepcopy(inv)
    _directory_eligibility(apps, "Global Administrator").update(role="Application Administrator",
                                                                template_id="9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3")
    assert (ENGINEER_ACTIVATED, OPS) in _edges(build_graph(apps))
    # a user who is eligible for an Azure role and a directory role: one node, one move that names both
    both = copy.deepcopy(inv)
    _directory_eligibility(both, "Global Administrator")["principal_id"] = REVIEWER[5:]
    technique = _edges(build_graph(both))[(REVIEWER, ACTIVATED)].technique
    assert "Global Administrator on the directory" in technique and "Owner on the subscription" in technique


def test_eligible_directory_roles_that_are_not_moves(inv):
    # held by a group, or by something that is not a user: listed, not followed
    group = copy.deepcopy(inv)
    _directory_eligibility(group, "Global Administrator")["principal_id"] = PLATFORM[6:]
    s = Subscription(group)
    assert "Global Administrator on the directory is an eligible assignment of a group: how it is activated is not read" in s.eligible_aside
    assert ENGINEER_ACTIVATED not in build_graph(group).nodes
    workload = copy.deepcopy(inv)
    _directory_eligibility(workload, "Global Administrator")["principal_id"] = OPS[3:]
    assert any("a principal that is not a user" in note for note in Subscription(workload).eligible_aside)
    # at a narrower scope: the policy of the whole directory is not the one read for it, and the move says so
    scoped = copy.deepcopy(inv)
    item = _directory_eligibility(scoped, "Global Administrator")
    item.update(role="Cloud Application Administrator", template_id="158c047a-c907-4556-b7ef-446551a6b5f7",
                scope="/abababab-0000-0000-0000-000000000002")
    del item["activation"]
    move = _edges(build_graph(scoped))[(ENGINEER, ENGINEER_ACTIVATED)]
    assert move.technique.endswith("directory object abababab-0000-0000-0000-000000000002 (what activation asks for was not read)")
    # the finding: a role that leads to the whole directory, activated without an approval
    finding = next(f for f in azure_findings.parse(inv) if f.rule_id == "azure-eligible-role-self-activated"
                   and f.resource == "user Platform engineer")
    assert finding.title == "User Platform engineer activates Global Administrator without an approval"
    assert finding.severity == Severity.LOW                          # activation asks for multifactor authentication
    assert not [f for f in azure_findings.parse(scoped) if f.resource == "user Platform engineer"
                and f.rule_id == "azure-eligible-role-self-activated"]      # an application administrator role: a move only


def test_eligible_directory_roles_that_cannot_be_read():
    def collect(key):
        scenario = json.loads((ROOT / "lab" / "azure" / "scenario.json").read_text())
        scenario["graph"][key] = None
        server = LAB["serve"](0, scenario=scenario)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            return AzureRecon(SUB, endpoint=f"http://127.0.0.1:{server.server_address[1]}", now=NOW).collect(), list(server.graph)
        finally:
            server.shutdown()

    got, asked = collect("eligible_roles")
    assert got["entra"]["eligible_directory_roles"] == [] and got["entra"]["eligible_directory_roles_not_read"] is True
    assert {"call": "graph.eligible_roles", "status": 403, "reason": "Authorization_RequestDenied"} in got["errors"]
    assert not any(path.endswith("/roleManagementPolicyAssignments") for path, _ in asked)
    assert ENGINEER_ACTIVATED not in build_graph(got).nodes
    finding = next(f for f in azure_findings.parse(got) if f.rule_id == "azure-eligible-directory-roles-not-read")
    assert finding.severity == Severity.LOW and "RoleEligibilitySchedule.Read.Directory" in finding.remediation
    # the eligibilities without their policies: both are moves, and each says what was not read
    got, _ = collect("role_policies")
    assert all("activation" not in e for e in got["entra"]["eligible_directory_roles"])
    edges = _edges(build_graph(got))
    assert edges[(ENGINEER, ENGINEER_ACTIVATED)].technique.endswith("(what activation asks for was not read)")
    assert (BUILD_USER, BUILD_USER + "+eligible") in edges


# ---------------------------------------------------------------- peered networks, and a gateway's backend (#263)
VNETS = f"{NET}/virtualnetworks"


def test_peerings_are_read_as_each_network_sees_them(run):
    _, inv, _ = run
    assert inv["peerings"] == [
        {"network": f"{VNETS}/vnet-prod", "name": "prod-to-tools", "remote": f"{VNETS}/vnet-tools", "state": "Connected", "access": True},
        {"network": f"{VNETS}/vnet-tools", "name": "tools-to-prod", "remote": f"{VNETS}/vnet-prod", "state": "Connected", "access": True},
        {"network": f"{VNETS}/vnet-tools", "name": "tools-to-lab", "remote": f"{VNETS}/vnet-lab", "state": "Initiated", "access": True}]
    assert CONTRACT["VirtualNetworks_ListAll"]["response"]["value"][0]["properties"]["virtualNetworkPeerings"] == [
        {"name": "string", "properties": {"allowVirtualNetworkAccess": "boolean", "peeringState": "string",
                                          "remoteVirtualNetwork": {"id": "string"}}}]


def test_a_private_endpoint_is_reached_from_a_peered_network_one_hop_only(inv):
    vault = _resource(inv, "kv-prod-internal")               # closed to public networks, one private endpoint in vnet-prod
    def machine(network, subnet):
        return {"name": "vm-x", "nics": [{"subnet": f"{VNETS}/{network}/subnets/{subnet}"}]}
    peerings = inv["peerings"]
    # the tools network is peered with the production one, connected on both sides
    assert inside(vault, machine("vnet-tools", "snet-tools"), peerings) == (
        "private endpoint pe-kv-internal is in virtual network vnet-prod, peered with its own (vnet-tools, peering tools-to-prod)")
    assert inside(vault, machine("vnet-tools", "snet-tools")) == ""             # an inventory without the peerings
    # the lab network is peered with the tools network only: a peering is not transitive
    assert inside(vault, machine("vnet-lab", "snet-lab"), peerings) == ""
    # a peering that is not connected, or that does not allow access to the peered network, is not a way
    for change in ({"state": "Initiated"}, {"state": "Disconnected"}, {"access": False}):
        other = [{**p, **change} if p["name"] == "tools-to-prod" else p for p in peerings]
        assert inside(vault, machine("vnet-tools", "snet-tools"), other) == "", change
    # the same network still comes first, and says so
    assert inside(vault, machine("vnet-prod", "snet-web"), peerings) == "private endpoint pe-kv-internal is in its virtual network vnet-prod"
    # in the graph: a machine of the peered network with an identity that reads the vault uses the token where it is
    moved = copy.deepcopy(inv)
    batch = _vm(moved, "vm-batch")
    held = _edges(build_graph(moved))
    for nic in batch["nics"]:
        nic["subnet"] = f"{VNETS}/vnet-tools/subnets/snet-tools"
    after = _edges(build_graph(moved))
    reached = {dst for (src, dst) in after if src == "vm:vm-batch" and "peered with its own" in after[(src, dst)].technique}
    assert reached == {dst for (src, dst) in held if src == "vm:vm-batch" and "private endpoint" in held[(src, dst)].technique}
    cut = copy.deepcopy(moved)
    cut["peerings"] = []
    assert not any(src == "vm:vm-batch" and "private endpoint" in e.technique for (src, _), e in _edges(build_graph(cut)).items())


def _rule(name, priority, access, sources, ports=("8080",), **more):
    return {"name": name, "priority": priority, "direction": "Inbound", "access": access, "protocol": "Tcp",
            "sources": list(sources), "destinations": ["*"], "ports": list(ports), **more}


def test_the_security_groups_of_a_backend_are_read_for_the_gateways_subnet(inv):
    shop = _vm(inv, "vm-shop")
    # the lab's machine has no security group of its own: nothing stands between the gateway and it
    assert not shop["nics"][0]["nsg"] and lets_gateway_in(inv, shop, "10.10.9.0/24", 8080) == ""
    group = inv["nsgs"]["nsg-shop"] = {"name": "nsg-shop", "rules": []}
    shop["nics"][0]["nsg"] = "nsg-shop"
    def verdict(*rules, prefix="10.10.9.0/24", port=8080):
        group["rules"] = list(rules)
        return lets_gateway_in(inv, shop, prefix, port)

    # no rule about it: the default rule lets the virtual network in
    assert verdict() == ""
    # the first rule that matches the gateway's subnet decides
    assert verdict(_rule("deny-agw", 100, "Deny", ["10.10.9.0/24"])) == "deny-agw"
    assert verdict(_rule("deny-all-vnet", 200, "Deny", ["VirtualNetwork"]), _rule("allow-agw", 100, "Allow", ["10.10.0.0/16"])) == ""
    assert verdict(_rule("deny-all-vnet", 100, "Deny", ["VirtualNetwork"]), _rule("allow-agw", 200, "Allow", ["10.10.9.0/24"])) == "deny-all-vnet"
    # a rule about something else is passed over: another port, the internet, another range, another protocol
    assert verdict(_rule("deny-ssh", 100, "Deny", ["*"], ports=["22"])) == ""
    assert verdict(_rule("deny-internet", 100, "Deny", ["Internet"])) == ""
    assert verdict(_rule("deny-elsewhere", 100, "Deny", ["192.0.2.0/24"])) == ""
    assert verdict({**_rule("deny-udp", 100, "Deny", ["*"]), "protocol": "Udp"}) == ""
    # a rule about a part of the subnet only: the gateway's own addresses are not known, so it is not decided
    assert verdict(_rule("deny-one", 100, "Deny", ["10.10.9.4/32"])) is None
    # without the subnet's address prefix or a backend port: not decided
    assert verdict(prefix="") is None and verdict(port=None) is None
    # published or not, and said in the move
    group["rules"] = [_rule("deny-agw", 100, "Deny", ["10.10.9.0/24"])]
    assert published(inv, shop) == [] and (INTERNET, SHOP) not in _edges(build_graph(inv))
    group["rules"] = [_rule("deny-one", 100, "Deny", ["10.10.9.4/32"])]
    assert [a["backend_checked"] for a in published(inv, shop)] == [False]
    assert _edges(build_graph(inv))[(INTERNET, SHOP)].technique.endswith(
        "whether the machine's security groups let the gateway's subnet in is not checked")
    # an inventory written before the prefix was kept: published as before, and not said to be checked
    old = copy.deepcopy(inv)
    del old["application_gateways"][0]["subnet_prefix"]
    assert [a["backend_checked"] for a in published(old, _vm(old, "vm-shop"))] == [False]


# ---------------------------------------------------------------- delegated permissions on Microsoft Graph (#281)
def test_delegated_permissions_granted_for_every_user_are_reported_and_are_not_a_move(inv):
    by_name = {sp["name"]: sp for sp in inv["entra"]["service_principals"]}
    # an administrator consented for the whole tenant (AllPrincipals): the high-impact permissions are kept, by name
    assert by_name["ops-automation"]["graph_delegated"] == ["RoleManagement.ReadWrite.Directory"]
    assert by_name["ci-deployer"]["graph_delegated"] == ["Directory.ReadWrite.All", "Group.ReadWrite.All"]
    # read permissions for every user: nothing is kept. Two users also consented for themselves to a write permission:
    # counted, the users are not kept
    assert "graph_delegated" not in by_name["identity-deployer"] and by_name["identity-deployer"]["graph_delegated_users"] == 2
    assert "aaaaaaaa-0000-0000-0000-000000000002" not in json.dumps(by_name["identity-deployer"])
    # the same name on another API than Microsoft Graph is not a Graph permission
    assert not any("graph_delegated" in sp for sp in inv["entra"]["service_principals"] if sp["name"] == "old-reporting-tool")
    assert "graph_delegated_not_read" not in inv["entra"] and "graph_delegated_truncated" not in inv["entra"]

    found = {f.resource: f for f in azure_findings.parse(inv) if f.rule_id == "azure-graph-delegated-permission-tenant-wide"}
    assert len(found) == 2
    roles = next(f for f in found.values() if "ops-automation" in f.title)
    assert roles.severity == Severity.MEDIUM            # one of the permissions Microsoft puts a caution on
    assert roles.title.endswith("may use RoleManagement.ReadWrite.Directory on Microsoft Graph on behalf of any user")
    assert '"authorization to impersonate all users"' in roles.description
    assert "\"the application can't access anything the signed-in user couldn't access\"" in roles.description
    assert "No move is drawn from it: who signs in to the application is not read." in roles.description
    broad = next(f for f in found.values() if "ci-deployer" in f.title)
    assert broad.severity == Severity.LOW and "Directory.ReadWrite.All, Group.ReadWrite.All" in broad.title
    # it is a finding, not a step of a path: the graph is the same with and without the grants
    without = json.loads(json.dumps(inv))
    for sp in without["entra"]["service_principals"]:
        sp.pop("graph_delegated", None)
        sp.pop("graph_delegated_users", None)
    edges = {(e.src, e.dst, e.technique) for e in build_graph(inv).edges}
    assert edges == {(e.src, e.dst, e.technique) for e in build_graph(without).edges}
    assert not any("delegated" in e.technique for e in build_graph(inv).edges)
    # a disabled application signs nobody in: not reported
    off = json.loads(json.dumps(inv))
    next(sp for sp in off["entra"]["service_principals"] if sp["name"] == "ops-automation")["enabled"] = False
    assert len([f for f in azure_findings.parse(off) if f.rule_id == "azure-graph-delegated-permission-tenant-wide"]) == 1


def test_delegated_grants_are_asked_once_with_the_filter_graph_supports(tmp_path, capsys):
    from aisec.cli import main

    def collect(change):
        scenario = json.loads((ROOT / "lab" / "azure" / "scenario.json").read_text())
        change(scenario["graph"])
        server = LAB["serve"](0, scenario=scenario)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            out = tmp_path / "az.json"
            assert main(["recon", "azure", "--subscription", SUB, "--endpoint",
                         f"http://127.0.0.1:{server.server_address[1]}", "--out", str(out)]) == 0
            return json.loads(out.read_text()), capsys.readouterr().out, list(server.graph)
        finally:
            server.shutdown()

    got, printed, asked = collect(lambda graph: None)
    grants = [query for path, query in asked if path.endswith("/oauth2PermissionGrants")]
    # one list, in two pages here, each with the filter on the Microsoft Graph service principal
    assert len(grants) == 2 and all(q["$filter"] == "resourceId eq 'eeeeeeee-0000-0000-0000-000000000009'" for q in grants)
    assert grants[0]["$select"] == "id,clientId,consentType,principalId,resourceId,scope" and "$skiptoken" in grants[1]
    assert ("Microsoft Graph: 2 application(s) with a high-impact delegated permission granted for every user, 1 with "
            "one granted for some users only") in printed
    assert "  ops-automation: RoleManagement.ReadWrite.Directory" in printed
    # refused: said, and reported as not read
    got, printed, _ = collect(lambda graph: graph.update(graph_delegated_grants=None))
    assert got["entra"]["graph_delegated_not_read"] is True
    assert {"call": "graph.graph_delegated_grants", "status": 403, "reason": "Authorization_RequestDenied"} in got["errors"]
    assert not any("graph_delegated" in sp for sp in got["entra"]["service_principals"])
    assert "note: the delegated permissions on Microsoft Graph were not read" in printed
    finding = next(f for f in azure_findings.parse(got) if f.rule_id == "azure-graph-delegated-permissions-not-read")
    assert finding.severity == Severity.LOW and "Directory.Read.All" in finding.remediation
    assert got["entra"].get("graph_permissions_not_read") is None          # the application permissions were read

    # the Microsoft Graph service principal is not in the list: nothing is asked, and it is said
    def without_graph(graph):
        graph["service_principals"] = [sp for sp in graph["service_principals"] if sp["displayName"] != "Microsoft Graph"]
    got, _, asked = collect(without_graph)
    assert got["entra"]["graph_delegated_not_read"] is True
    assert not any(path.endswith("/oauth2PermissionGrants") for path, _ in asked)



# ---------------------------------------------------------------- a policy on Azure management alone, per audience (#264)
ALONE = BUILD_USER + "+password"          # Build operator signed in with its password, without Azure Resource Manager
SECURITY_ADMIN, POLICY_ROLE_ADMIN = "194ae4cb-b126-40b2-bd5b-6091b380977d", "e8611ab8-c189-46e8-94e1-60213ab1f814"


def _role(inv, name):
    return next(rid for rid, role in inv["role_definitions"].items() if role.get("name") == name)


def _management_only(inv):
    """The lab's two templates as a tenant often has them: multifactor authentication asked on Azure management
    alone, and the registration of security information protected."""
    _policy(inv, MFA_ALL, applications={"all": False, "selected": 1, "azure_management": True})
    _policy(inv, REGISTRATION, state="enabled")
    return inv


def test_a_policy_on_azure_management_alone_is_kept_as_such():
    from aisec.collectors.cloud.entra import AZURE_MANAGEMENT, EntraRecon

    raw = copy.deepcopy(json.loads(LAB["SCENARIO"].read_text())["graph"]["conditional_access"][MFA_ALL])
    assert raw["conditions"]["applications"]["includeApplications"] == ["All"]
    assert "azure_management" not in EntraRecon._policy(raw, {})["applications"]
    raw["conditions"]["applications"]["includeApplications"] = [AZURE_MANAGEMENT]
    kept = EntraRecon._policy(raw, {})["applications"]
    assert kept == {"all": False, "selected": 1, "excluded": 0, "filtered": False, "user_actions": [], "azure_management": True}
    assert AZURE_MANAGEMENT not in json.dumps(kept)          # a flag: no application id is kept
    # with another application, an exclusion or a filter, it is a selection like any other: not decided
    for change in ({"includeApplications": [AZURE_MANAGEMENT, "abababab-0000-0000-0000-000000000002"]},
                   {"excludeApplications": ["abababab-0000-0000-0000-000000000002"]},
                   {"applicationFilter": {"mode": "exclude", "rule": "CustomSecurityAttribute.x -eq \"y\""}}):
        other = copy.deepcopy(raw)
        other["conditions"]["applications"].update(change)
        assert "azure_management" not in EntraRecon._policy(other, {})["applications"], change


def test_a_sign_in_is_decided_for_azure_resource_manager_and_for_microsoft_graph(inv):
    entra = _management_only(inv)["entra"]
    arm, graph = ca.sign_in(entra, BUILD_OID, ca.ARM), ca.sign_in(entra, BUILD_OID, ca.GRAPH)
    assert arm.closed and arm.by == ["CA001: Require multifactor authentication for all users",
                                     "CA002: Securing security info registration"]
    # Microsoft Graph: that policy does not apply, and the registration alone asks nothing at sign-in
    assert not graph.closed and graph.undecided == [] and graph.why.startswith("registering a method is protected (CA002")
    # asked without an audience, it stays a policy on selected applications: not decided, as before
    plain = ca.sign_in(entra, BUILD_OID)
    assert not plain.closed and plain.undecided == [("CA001: Require multifactor authentication for all users",
                                                     "it targets selected applications")]
    # a selection that is not Azure management alone is not decided for any audience
    other = copy.deepcopy(inv)
    del other["entra"]["conditional_access"]["policies"][MFA_ALL]["applications"]["azure_management"]
    for audience in (ca.ARM, ca.GRAPH):
        verdict = ca.sign_in(other["entra"], BUILD_OID, audience)
        assert not verdict.closed and verdict.undecided[0][1] == "it targets selected applications"
    # a policy on all resources closes both, as it did
    everything = copy.deepcopy(inv)
    _policy(everything, MFA_ALL, applications={"all": True, "selected": 0, "azure_management": False})
    assert ca.sign_in(everything["entra"], BUILD_OID, ca.ARM).closed and ca.sign_in(everything["entra"], BUILD_OID, ca.GRAPH).closed


def test_an_account_stopped_on_azure_management_keeps_its_moves_through_microsoft_graph(inv):
    sub = f"/subscriptions/{SUB}"
    files = next(a for a in inv["storage_accounts"] if a["name"] == "stprodfiles")
    internal = next(a for a in inv["storage_accounts"] if a["name"] == "stprodinternal")
    legacy = next(kv for kv in inv["key_vaults"] if kv["name"] == "kv-prod-legacy")
    # what the lab's Build operator holds, plus: Contributor of a storage account whose keys can be listed, a data
    # role on another one, and a line in a vault's access policy
    for role, scope in (("Contributor", files["id"]), ("Storage Blob Data Reader", internal["id"])):
        inv["role_assignments"].append({"principal_id": BUILD_OID, "principal_type": "User", "conditional": False,
                                        "role_id": _role(inv, role), "scope": scope})
    legacy["access_policies"].append({"object_id": BUILD_OID, "secrets": ["get"]})
    before = _edges(build_graph(inv))
    assert not any(node.endswith("+password") for pair in before for node in pair)      # all resources: one node
    assert (INTERNET, BUILD_USER) in before

    g = build_graph(_management_only(inv))
    edges = _edges(g)
    assert (INTERNET, BUILD_USER) not in edges and (INTERNET, ALONE) in edges
    way_in = edges[(INTERNET, ALONE)]
    assert way_in.cost == 2 and "Conditional Access asks for more on Azure management only (CA001" in way_in.technique
    assert "it does to Microsoft Graph, which that policy does not apply to" in way_in.technique
    assert "for all resources with Conditional Access, not for Azure management alone" in way_in.fix
    assert g.nodes[ALONE]["label"] == ("user Build operator, signed in with its password alone (Azure Resource Manager "
                                       "asks it for more)")
    mine = {dst: e.technique for (src, dst), e in edges.items() if src == ALONE}
    # nothing through Azure Resource Manager: not the account keys its Contributor role lists
    assert "bucket:stprodfiles" not in mine
    assert before[(BUILD_USER, "bucket:stprodfiles")].technique.startswith("lists the account keys")
    # through Microsoft Graph: the application it owns and the one its directory role manages, as before
    assert mine[PIPELINE] == before[(BUILD_USER, PIPELINE)].technique and mine[OPS] == before[(BUILD_USER, OPS)].technique
    # the data of resources, with a token for them: a data role, and a vault's access policy
    assert mine["bucket:stprodinternal"].startswith("reads the blobs (Storage Blob Data Reader)")
    assert mine["secret:kv/kv-prod-legacy"].startswith("reads the secrets (vault access policy)")
    assert set(mine) == {PIPELINE, OPS, "bucket:stprodinternal", "secret:kv/kv-prod-legacy"}
    # so the subscription is still reached, through the application and not through the account's own roles
    assert [edges[pair].cost for pair in ((INTERNET, ALONE), (ALONE, OPS), (OPS, ADMIN))] == [2, 1, 1]
    # the full session of the account is still in the graph, with no way to it from the internet
    assert (BUILD_USER, "bucket:stprodfiles") in edges and not any(dst == BUILD_USER for (_src, dst) in edges)
    # Owner of the subscription: a role assignment is written through Azure Resource Manager, so not by that session
    owner = copy.deepcopy(inv)
    owner["role_assignments"].append({"principal_id": BUILD_OID, "principal_type": "User", "conditional": False,
                                      "role_id": _role(owner, "Owner"), "scope": sub})
    owned = _edges(build_graph(owner))
    assert owned[(BUILD_USER, ADMIN)].technique == "Owner of the subscription" and (ALONE, ADMIN) not in owned
    assert not any(dst == BUILD_USER for (_src, dst) in owned)

    finding = next(f for f in azure_findings.parse(inv) if f.rule_id == "azure-user-no-mfa" and "Build operator" in f.title)
    assert finding.severity == Severity.HIGH          # it holds a directory role, which is used through Microsoft Graph
    assert finding.title.endswith("Conditional Access closes its sign-in to Azure Resource Manager only")
    assert "does not sign in to Azure Resource Manager" in finding.description and "Microsoft Graph" in finding.description


def test_a_role_that_manages_conditional_access_lifts_the_policy_through_microsoft_graph(inv):
    _management_only(inv)
    assert not any(dst == BUILD_USER for (_src, dst) in _edges(build_graph(inv)))
    for template, name, cost, words in (
            (SECURITY_ADMIN, "Security Administrator", 1, "Security Administrator: changes, through Microsoft Graph, the Conditional Access policy"),
            ("b1be1c3e-b65d-4f19-8427-f6fa0d97feb9", "Conditional Access Administrator", 1, "Conditional Access Administrator: changes"),
            ("62e90394-69f5-4237-9190-012177145e10", "Global Administrator", 1, "Global Administrator: changes"),
            (POLICY_ROLE_ADMIN, "Privileged Role Administrator", 2, "Privileged Role Administrator: assigns itself a role that manages Conditional")):
        held = copy.deepcopy(inv)
        held["entra"]["directory_roles"].append({"principal_id": BUILD_OID, "role": name, "template_id": template, "scope": "/"})
        edges = _edges(build_graph(held))
        lift = edges[(ALONE, BUILD_USER)]
        assert lift.cost == cost and lift.technique.startswith(words), name
        # elevating access is a request to Azure Resource Manager: only the full session has it
        assert (ALONE, ADMIN) not in edges and ((BUILD_USER, ADMIN) in edges) == (template != SECURITY_ADMIN and "Conditional" not in name)
    # scoped to an object of the directory, the role does not manage the tenant's policies
    scoped = copy.deepcopy(inv)
    scoped["entra"]["directory_roles"].append({"principal_id": BUILD_OID, "role": "Security Administrator",
                                               "template_id": SECURITY_ADMIN, "scope": "/abababab-0000-0000-0000-000000000002"})
    assert (ALONE, BUILD_USER) not in _edges(build_graph(scoped))


def test_the_groups_of_such_an_account_give_it_what_does_not_go_through_azure_resource_manager(inv):
    # the lab's Night operator has no second factor and is a member of Platform team, which is Application
    # Administrator; here the group is Owner of the subscription too
    _management_only(inv)
    inv["role_assignments"].append({"principal_id": PLATFORM[6:], "principal_type": "Group", "conditional": False,
                                    "role_id": _role(inv, "Owner"), "scope": f"/subscriptions/{SUB}"})
    g = build_graph(inv)
    edges = _edges(g)
    night, both = NIGHT + "+password", PLATFORM + "+password"
    assert (INTERNET, NIGHT) not in edges and edges[(INTERNET, night)].cost == 2
    assert edges[(night, both)].cost == 0 and "without what goes through Azure Resource Manager" in edges[(night, both)].technique
    assert g.nodes[both]["label"] == "group Platform team, for a member signed in with its password alone"
    # the group is Owner of the subscription and Application Administrator: the first is not for this session
    assert (PLATFORM, ADMIN) in edges and (both, ADMIN) not in edges
    managed = {dst for (src, dst) in edges if src == both}
    assert managed and managed == {dst for (src, dst), e in edges.items() if src == PLATFORM and "Application Administrator" in e.technique}
    # the two accounts without a second factor and the group one of them is in: no other node of the kind (the
    # engineer of the same group has a second factor)
    assert {node for node in g.nodes if node.endswith("+password")} == {ALONE, night, both}
    assert (ENGINEER, PLATFORM) in edges and ENGINEER + "+password" not in g.nodes


# ---------------------------------------------------------------- eligible directory roles from a password-only session (#349)
ALONE_ACTIVATED = BUILD_USER + "+eligible+password"
APP_ADMIN = "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3"          # Application Administrator


def _eligible_for(inv, role, template, asks=(), **activation):
    """The lab's Build operator, eligible for a directory role whose activation asks for what is given."""
    item = next(e for e in inv["entra"]["eligible_directory_roles"] if e["principal_id"] == BUILD_OID)
    item.update(role=role, template_id=template,
                activation={"approval": False, "asks": list(asks), "context": False, **activation})
    return inv


def test_a_password_only_session_activates_an_eligible_directory_role_that_asks_for_no_second_factor(inv):
    """Activating a directory role is a request to Microsoft Graph, which a policy on Azure management alone does not
    close (#264 left it out)."""
    g = build_graph(_eligible_for(_management_only(inv), "Application Administrator", APP_ADMIN))
    edges = _edges(g)
    assert g.nodes[ALONE_ACTIVATED]["label"] == (
        "user Build operator, signed in with its password alone, with its eligible directory roles activated")
    move = edges[(ALONE, ALONE_ACTIVATED)]
    assert move.cost == 1 and move.technique == (
        "activates its eligible directory role with a request to Microsoft Graph, which its password signs in to: "
        "Application Administrator on the directory (activation asks for nothing)")
    assert move.fix.startswith("Require multifactor authentication or an approval to activate Application Administrator")
    reached = edges[(ALONE_ACTIVATED, OPS)]
    assert reached.technique.startswith("Application Administrator: adds a credential to application ")
    assert (INTERNET, ALONE) in edges                                    # the way in is the guessed password
    s = Subscription(inv)
    assert s.real(BUILD_OID + "+eligible+password") == BUILD_OID and BUILD_OID + "+eligible+password" in s.no_arm
    # a justification is typed by whoever holds the password: still a move, and the move says what was asked
    typed = build_graph(_eligible_for(inv, "Application Administrator", APP_ADMIN, asks=["Justification"]))
    assert _edges(typed)[(ALONE, ALONE_ACTIVATED)].technique.endswith("(activation asks for a justification)")
    # the finding of the account says it, and is high like the one of an account that holds a directory role
    finding = next(f for f in azure_findings.parse(inv) if f.rule_id == "azure-user-no-mfa" and f.resource == "user Build operator")
    assert "is eligible for Application Administrator" in finding.title and finding.severity == Severity.HIGH
    assert "Activating Application Administrator, which the account is eligible for, is a request to Microsoft Graph too" in finding.description


def test_what_a_password_only_session_does_not_activate(inv):
    plain = copy.deepcopy(inv)
    base = _management_only(inv)
    # multifactor authentication asked at activation: the account has no second factor
    asked = build_graph(_eligible_for(copy.deepcopy(base), "Application Administrator", APP_ADMIN,
                                      asks=["Justification", "MultiFactorAuthentication"]))
    assert ALONE in asked.nodes and ALONE_ACTIVATED not in asked.nodes
    # an authentication context, or rules that were not read: not followed, and listed
    context = _eligible_for(copy.deepcopy(base), "Application Administrator", APP_ADMIN, context=True)
    assert ALONE_ACTIVATED not in build_graph(context).nodes
    assert any("activation asks for an authentication context, which is not evaluated" in note and "password-only session of user Build operator" in note
               for note in Subscription(context).eligible_aside)
    unread = _eligible_for(copy.deepcopy(base), "Application Administrator", APP_ADMIN)
    del _directory_eligibility(unread, "Application Administrator")["activation"]
    assert ALONE_ACTIVATED not in build_graph(unread).nodes
    assert any("what activation asks for was not read" in note and "password-only session" in note
               for note in Subscription(unread).eligible_aside)
    # an approval: another person is in the way, as for any session (the lab's own eligibility)
    assert ALONE_ACTIVATED not in build_graph(copy.deepcopy(base)).nodes
    # an eligible Azure role is activated through Azure Resource Manager, which that session does not reach
    azure_role = _eligible_for(copy.deepcopy(base), "Application Administrator", APP_ADMIN,
                               asks=["MultiFactorAuthentication"])
    azure_role["eligible_assignments"].append({
        "principal_id": BUILD_OID, "principal_type": "User", "conditional": False, "role_id": _role(azure_role, "Owner"),
        "scope": f"/subscriptions/{SUB}", "activation": {"approval": False, "asks": [], "context": False}})
    g = build_graph(azure_role)
    assert (BUILD_USER, BUILD_USER + "+eligible") in _edges(g)            # the account itself activates it
    assert ALONE_ACTIVATED not in g.nodes
    assert not any(e.src == ALONE and "eligible" in e.technique for e in g.edges)
    # without the policy on Azure management alone there is no password-only session, so no such node
    assert not any(node.endswith("+password") for node in build_graph(_eligible_for(plain, "Application Administrator", APP_ADMIN)).nodes)


def test_a_role_that_manages_conditional_access_activated_from_a_password_only_session(inv):
    """A Global Administrator elevates access with a request to Azure Resource Manager, which that session does not
    reach: activated from it, the role first changes the policy that stops the password there."""
    base = _management_only(inv)
    g = build_graph(_eligible_for(copy.deepcopy(base), "Global Administrator", entra.GLOBAL_ADMIN))
    edges = _edges(g)
    assert (ALONE, ALONE_ACTIVATED) in edges and (ALONE_ACTIVATED, ADMIN) not in edges
    back = edges[(ALONE_ACTIVATED, BUILD_USER)]
    assert back.cost == 1 and back.technique.startswith("Global Administrator: changes, through Microsoft Graph, the Conditional Access policy")
    # Privileged Role Administrator: one more step, as for an account that holds it
    pra = build_graph(_eligible_for(copy.deepcopy(base), "Privileged Role Administrator", PRA))
    assert _edges(pra)[(ALONE_ACTIVATED, BUILD_USER)].cost == 2
    # a role that gives that session no move of the graph is not a node: an application administrator in a tenant
    # with no application
    quiet = _eligible_for(copy.deepcopy(base), "Application Administrator", APP_ADMIN)
    quiet["entra"]["service_principals"] = []
    assert ALONE in build_graph(quiet).nodes and ALONE_ACTIVATED not in build_graph(quiet).nodes


# ---------------------------------------------------------------- the Azure clouds (#361)
def test_the_addresses_of_each_azure_cloud_are_the_ones_microsoft_publishes():
    """Read in the cloud definitions of Microsoft's own command line (Azure/azure-cli, cloud.py: resource_manager
    and microsoft_graph_resource_id) and in Microsoft Graph's page on national cloud deployments."""
    from aisec.collectors.cloud import azure_clouds

    assert azure_clouds.CLOUDS == {
        "public": {"name": "Azure", "arm": "https://management.azure.com", "graph": "https://graph.microsoft.com"},
        "usgov": {"name": "Azure Government", "arm": "https://management.usgovcloudapi.net",
                  "graph": "https://graph.microsoft.us"},
        "usgov-dod": {"name": "Azure Government (DoD)", "arm": "https://management.usgovcloudapi.net",
                      "graph": "https://dod-graph.microsoft.us"},
        "china": {"name": "Azure operated by 21Vianet", "arm": "https://management.chinacloudapi.cn",
                  "graph": "https://microsoftgraph.chinacloudapi.cn"}}
    assert azure_clouds.cloud(None) is azure_clouds.cloud("Public") is azure_clouds.CLOUDS["public"]
    with pytest.raises(ValueError, match="unknown Azure cloud 'germany' .known: public, usgov, usgov-dod, china."):
        azure_clouds.cloud("germany")


class _Recorded:
    """A session that answers every request with an empty list and keeps the URL and the token sent."""

    def __init__(self):
        self.asked = []

    def get(self, url, **kw):
        self.asked.append((url, (kw.get("headers") or {}).get("Authorization", "")))
        return type("Answer", (), {"status_code": 200, "json": lambda self: {"value": []}, "text": "{}",
                                   "headers": {}})()

    post = get


@pytest.mark.parametrize("cloud, arm, graph", [
    ("usgov", "https://management.usgovcloudapi.net/", "https://graph.microsoft.us/"),
    ("usgov-dod", "https://management.usgovcloudapi.net/", "https://dod-graph.microsoft.us/"),
    ("china", "https://management.chinacloudapi.cn/", "https://microsoftgraph.chinacloudapi.cn/"),
    (None, "https://management.azure.com/", "https://graph.microsoft.com/")])
def test_a_subscription_of_a_national_cloud_is_asked_where_that_cloud_is_served(cloud, arm, graph):
    from aisec.collectors.cloud.azure import AzureRecon

    session = _Recorded()
    recon = AzureRecon(SUB, token="arm-token", graph_token="graph-token", session=session, cloud=cloud)
    inv = recon.collect()
    hosts = {url.split("/", 3)[2] for url, _ in session.asked}
    assert hosts == {arm.split("/")[2], graph.split("/")[2]}                # nothing is asked anywhere else
    assert all(token == ("Bearer arm-token" if url.startswith(arm) else "Bearer graph-token") for url, token in session.asked)
    assert inv.get("azure_cloud") == cloud                                    # the public cloud is not named
    assert inv["subscription"] == SUB and inv["cloud"] == "azure"


def test_the_token_is_asked_for_the_address_of_the_cloud(monkeypatch):
    from aisec.collectors.cloud import azure as module
    from aisec.collectors.cloud import entra as graph_module

    asked = []

    def fake_run(cmd, **kw):
        asked.append(cmd[cmd.index("--resource") + 1])
        return type("Done", (), {"returncode": 0, "stdout": "a-token\n"})()

    for name in ("AISEC_AZURE_TOKEN", "AISEC_GRAPH_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(module.shutil, "which", lambda name: "/usr/bin/az")
    monkeypatch.setattr(module.subprocess, "run", fake_run)
    monkeypatch.setattr(graph_module.subprocess, "run", fake_run)
    recon = module.AzureRecon(SUB, cloud="usgov", session=_Recorded())
    assert recon.token == "a-token" and recon.entra.token == "a-token"
    assert asked == ["https://management.usgovcloudapi.net/", "https://graph.microsoft.us/"]
    asked.clear()
    module.AzureRecon(SUB, session=_Recorded())
    assert asked == ["https://management.azure.com/", "https://graph.microsoft.com/"]
    # the lab server stands for both, whatever the cloud, and no token is asked for it
    asked.clear()
    lab = module.AzureRecon(SUB, endpoint="http://127.0.0.1:18471", cloud="china", session=_Recorded())
    assert asked == [] and lab.base == "http://127.0.0.1:18471" and lab.entra.base == "http://127.0.0.1:18471"


def test_the_command_and_the_collector_take_the_cloud(tmp_path, capsys, monkeypatch):
    from aisec.cli import main
    from aisec.collectors.base import REGISTRY

    assert main(["recon", "azure", "--subscription", SUB, "--cloud", "germany", "--out", str(tmp_path / "x.json")]) == 2
    assert "unknown Azure cloud 'germany'" in capsys.readouterr().err
    assert "cloud" in REGISTRY["recon-azure"].keys
