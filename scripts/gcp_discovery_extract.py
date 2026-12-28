"""Rebuild tests/fixtures/gcp/discovery-extract.json from Google's public API Discovery documents.

``aisec recon gcp`` is written against the REST contract Google publishes for each API (method, path, response
schema). This script keeps the part of that contract the collector uses: the methods it calls and, for the
schemas it reads, the field names and JSON types (no descriptions). Tests then check two things against it: the
collector only calls methods of the extract, and the lab API server (lab/gcp/api_lab.py) only answers with fields
that exist in the schemas, with the right type.

    uv run python scripts/gcp_discovery_extract.py            # rewrite the fixture
    uv run python scripts/gcp_discovery_extract.py --check    # exit 1 when Google changed a method or a field
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import requests

OUT = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "gcp" / "discovery-extract.json"
APIS = {
    "iam": "https://iam.googleapis.com/$discovery/rest?version=v1",
    "crm": "https://cloudresourcemanager.googleapis.com/$discovery/rest?version=v1",
    "compute": "https://compute.googleapis.com/$discovery/rest?version=v1",
    "container": "https://container.googleapis.com/$discovery/rest?version=v1",
    "storage": "https://storage.googleapis.com/$discovery/rest?version=v1",
    "secretmanager": "https://secretmanager.googleapis.com/$discovery/rest?version=v1",
    "artifactregistry": "https://artifactregistry.googleapis.com/$discovery/rest?version=v1",
    "crm3": "https://cloudresourcemanager.googleapis.com/$discovery/rest?version=v3",   # folders, organizations
    "iam2": "https://iam.googleapis.com/$discovery/rest?version=v2",                    # deny policies
    "cloudidentity": "https://cloudidentity.googleapis.com/$discovery/rest?version=v1",   # who is in a group
    "serviceusage": "https://serviceusage.googleapis.com/$discovery/rest?version=v1",     # is a service turned on
}
# every call the collector makes: list / get, and getIamPolicy (a read, although two of them are POST)
METHODS = {
    "iam": ["projects.serviceAccounts.list", "projects.serviceAccounts.keys.list",
            "projects.serviceAccounts.getIamPolicy", "roles.get", "projects.roles.get", "organizations.roles.get"],
    "crm": ["projects.get", "projects.getIamPolicy", "projects.getAncestry"],
    "crm3": ["folders.getIamPolicy", "organizations.getIamPolicy"],
    "iam2": ["policies.listPolicies", "policies.get"],
    # networks.getEffectiveFirewalls: the hierarchical and the global network firewall policies of a network
    "compute": ["firewalls.list", "instances.aggregatedList", "networks.list", "networks.getEffectiveFirewalls",
                "regionNetworkFirewallPolicies.getEffectiveFirewalls", "instances.getEffectiveFirewalls",
                # the firewall policy associated to an organization or a folder: where a hierarchical policy sits
                "firewallPolicies.listAssociations"],
    "container": ["projects.locations.clusters.list"],
    "storage": ["buckets.list", "buckets.getIamPolicy"],
    "secretmanager": ["projects.secrets.list", "projects.secrets.getIamPolicy"],
    "artifactregistry": ["projects.locations.list", "projects.locations.repositories.list",
                         "projects.locations.repositories.getIamPolicy"],
    # the direct members of the groups the bindings name (the transitive search needs an Enterprise edition)
    "cloudidentity": ["groups.lookup", "groups.memberships.list"],
    "serviceusage": ["services.get"],
}
# schemas whose fields are kept, with the fields the collector reads (everything else is dropped from the extract)
SCHEMAS = {
    "iam": {"ListServiceAccountsResponse": None, "ServiceAccount": None, "ListServiceAccountKeysResponse": None,
            "ServiceAccountKey": None, "Policy": None, "Binding": None, "Expr": None, "Role": None},
    "crm": {"Project": ["projectId", "projectNumber", "name", "lifecycleState"], "Policy": None, "Binding": None,
            "AuditConfig": None, "AuditLogConfig": None,
            "Expr": None, "GetAncestryResponse": None, "Ancestor": None, "ResourceId": None},
    "crm3": {"Policy": None, "Binding": None, "Expr": None, "AuditConfig": None, "AuditLogConfig": None},
    "serviceusage": {"GoogleApiServiceusageV1Service": ["name", "parent", "state"]},
    "iam2": {"GoogleIamV2ListPoliciesResponse": None, "GoogleIamV2Policy": None, "GoogleIamV2PolicyRule": None,
             "GoogleIamV2DenyRule": None, "GoogleTypeExpr": None},
    "compute": {"FirewallList": ["items", "nextPageToken", "id", "kind"],
                "Firewall": ["name", "network", "direction", "disabled", "priority", "sourceRanges", "sourceTags",
                             "sourceServiceAccounts", "targetTags", "targetServiceAccounts", "allowed", "denied",
                             "description", "id", "selfLink", "kind"],
                "NetworkList": ["items", "nextPageToken", "id", "kind"],
                "Network": ["name", "selfLink", "networkFirewallPolicyEnforcementOrder", "id", "kind"],
                "NetworksGetEffectiveFirewallsResponse": ["firewallPolicys"],
                "NetworksGetEffectiveFirewallsResponseEffectiveFirewallPolicy": ["name", "shortName", "type",
                                                                                 "priority", "rules"],
                "InstancesGetEffectiveFirewallsResponse": ["firewallPolicys"],
                "InstancesGetEffectiveFirewallsResponseEffectiveFirewallPolicy": ["name", "shortName", "type",
                                                                                  "priority", "rules"],
                "RegionNetworkFirewallPoliciesGetEffectiveFirewallsResponse": ["firewallPolicys"],
                "RegionNetworkFirewallPoliciesGetEffectiveFirewallsResponseEffectiveFirewallPolicy": [
                    "name", "displayName", "type", "priority", "rules"],
                "FirewallPolicyRule": ["ruleName", "priority", "action", "direction", "disabled", "match",
                                       "targetResources", "targetServiceAccounts", "targetSecureTags", "kind"],
                "FirewallPolicyRuleMatcher": ["srcIpRanges", "srcNetworkType", "srcNetworkContext", "srcAddressGroups",
                                              "srcFqdns", "srcRegionCodes", "srcThreatIntelligences",
                                              "srcSecureTags", "srcNetworks", "destIpRanges", "layer4Configs"],
                "FirewallPolicyRuleMatcherLayer4Config": None, "FirewallPolicyRuleSecureTag": None,
                "FirewallPoliciesListAssociationsResponse": ["associations", "kind"],
                "FirewallPolicyAssociation": ["name", "shortName", "displayName", "attachmentTarget", "firewallPolicyId"],
                "InstanceAggregatedList": ["items", "nextPageToken", "id", "kind"],
                "InstancesScopedList": ["instances"],
                "Instance": ["name", "id", "zone", "status", "tags", "networkInterfaces", "serviceAccounts",
                             "metadata", "selfLink", "labels", "kind"],
                "Tags": None, "Metadata": None,
                "NetworkInterface": ["name", "network", "subnetwork", "networkIP", "accessConfigs",
                                     "ipv6AccessConfigs"],
                "AccessConfig": ["name", "type", "natIP", "kind"], "ServiceAccount": None},
    "container": {"ListClustersResponse": None,
                  "Cluster": ["name", "location", "endpoint", "currentMasterVersion", "privateClusterConfig",
                              "masterAuthorizedNetworksConfig", "controlPlaneEndpointsConfig",
                              "workloadIdentityConfig", "nodePools", "legacyAbac", "autopilot", "status"],
                  "PrivateClusterConfig": ["enablePrivateEndpoint", "enablePrivateNodes", "publicEndpoint",
                                           "privateEndpoint"],
                  "MasterAuthorizedNetworksConfig": None, "CidrBlock": None, "WorkloadIdentityConfig": None,
                  "ControlPlaneEndpointsConfig": None,
                  "IPEndpointsConfig": ["enabled", "enablePublicEndpoint", "publicEndpoint", "privateEndpoint",
                                        "authorizedNetworksConfig"],
                  "DNSEndpointConfig": None, "LegacyAbac": None, "Autopilot": ["enabled"],
                  "NodePool": ["name", "config", "status"],
                  "NodeConfig": ["serviceAccount", "oauthScopes", "workloadMetadataConfig", "machineType"],
                  "WorkloadMetadataConfig": None},
    "storage": {"Buckets": None, "Bucket": ["name", "id", "location", "iamConfiguration", "kind"], "Policy": None},
    "secretmanager": {"ListSecretsResponse": None, "Secret": ["name", "createTime", "labels"], "Policy": None,
                      "Binding": None, "Expr": None},
    "artifactregistry": {"ListLocationsResponse": None, "Location": ["name", "locationId", "displayName"],
                         "ListRepositoriesResponse": None,
                         "Repository": ["name", "format", "mode", "dockerConfig", "vulnerabilityScanningConfig", "registryUri"],
                         "DockerRepositoryConfig": None, "VulnerabilityScanningConfig": None, "Policy": None,
                         "Binding": None, "Expr": None},
    "cloudidentity": {"LookupGroupNameResponse": None, "ListMembershipsResponse": None,
                      "Membership": ["name", "preferredMemberKey", "roles", "type"], "EntityKey": None,
                      "MembershipRole": ["name"]},
}


def _type(api: str, spec: dict, kept: dict) -> object:
    """A field's JSON type: "string" / "boolean" / "integer" / "number", ["<item>"] for an array, {"$ref": "api.X"}
    for a kept schema ("object" for one that is not kept), {"*": <type>} for a map, {field: type} for an inline
    object."""
    if "$ref" in spec:
        return {"$ref": f"{api}.{spec['$ref']}"} if spec["$ref"] in kept else "object"
    kind = spec.get("type")
    if kind == "array":
        return [_type(api, spec.get("items") or {}, kept)]
    if kind == "object":
        if "properties" in spec:
            return {name: _type(api, sub, kept) for name, sub in sorted(spec["properties"].items())}
        if "additionalProperties" in spec:
            return {"*": _type(api, spec["additionalProperties"], kept)}
        return "object"
    return kind or "any"


def _method(doc: dict, dotted: str) -> dict:
    node = doc
    *resources, name = dotted.split(".")
    for part in resources:
        node = node["resources"][part]
    return node["methods"][name]


def extract(docs: dict[str, dict]) -> dict:
    out: dict = {"source": "Google API Discovery documents, https://<api>.googleapis.com/$discovery/rest?version=<v> "
                           "(v1, and v3 of Resource Manager as crm3, v2 of IAM as iam2)",
                 "revisions": {api: doc.get("revision", "") for api, doc in sorted(docs.items())},
                 "methods": {}, "schemas": {}}
    for api, names in METHODS.items():
        doc = docs[api]
        for dotted in names:
            m = _method(doc, dotted)
            out["methods"][f"{api}.{dotted}"] = {
                "http": m["httpMethod"], "path": doc.get("servicePath", "") + (m.get("flatPath") or m["path"]),
                "query": sorted(k for k, v in (m.get("parameters") or {}).items() if v.get("location") == "query"),
                "response": f"{api}.{m['response']['$ref']}"}
    for api, schemas in SCHEMAS.items():
        for name, fields in schemas.items():
            props = docs[api]["schemas"][name].get("properties") or {}
            missing = [f for f in fields or [] if f not in props]
            if missing:
                raise SystemExit(f"{api}.{name}: field(s) no longer in the Discovery document: {', '.join(missing)}")
            out["schemas"][f"{api}.{name}"] = {f: _type(api, spec, schemas) for f, spec in sorted(props.items())
                                               if fields is None or f in fields}
    return out


def fetch(url: str) -> dict:
    r = requests.get(url, timeout=60)
    r.raise_for_status()
    return r.json()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="compare with the fixture instead of rewriting it")
    ap.add_argument("--from-dir", help="read <api>.json Discovery documents from this folder instead of the network")
    args = ap.parse_args()
    docs = {api: json.loads((Path(args.from_dir) / f"{api}.json").read_text(encoding="utf-8")) if args.from_dir else fetch(url)
            for api, url in APIS.items()}
    new = extract(docs)
    if args.check:
        old = json.loads(OUT.read_text(encoding="utf-8"))
        same = {k: old[k] for k in ("methods", "schemas")} == {k: new[k] for k in ("methods", "schemas")}
        print("contract unchanged" if same else "the Discovery documents changed: rerun without --check and review the diff")
        return 0 if same else 1
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(new, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{len(new['methods'])} methods, {len(new['schemas'])} schemas -> {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
