"""Rebuild tests/fixtures/azure/arm-extract.json from Microsoft's Azure REST API specifications.

``aisec recon azure`` is written against the contract Microsoft publishes in github.com/Azure/azure-rest-api-specs
(OpenAPI documents, one folder per API version). This script keeps the part the collector uses: for each list
operation, its path and API version, and for the fields the collector reads, their JSON type (resolved through
``$ref`` and ``allOf``). Tests then check that the collector calls exactly these operations and that the lab API
server (lab/azure/api_lab.py) only answers with these fields, with the right type.

A stable API version does not change, so there is nothing to recheck every week: the extract is rebuilt when the
collector moves to a newer version or reads a new field.

    git clone --depth 1 --filter=blob:none --sparse https://github.com/Azure/azure-rest-api-specs <dir>
    uv run python scripts/azure_spec_extract.py --specs <dir>      # checks out the files it needs, rewrites the fixture
"""
from __future__ import annotations

import argparse
import functools
import json
import os
import subprocess
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "azure" / "arm-extract.json"
ROOT = "specification/"
NETWORK = ROOT + "network/resource-manager/Microsoft.Network/Network/stable/2025-03-01/"
AUTH = ROOT + "authorization/resource-manager/Microsoft.Authorization/Authorization/stable/2022-04-01/"
# what a sparse checkout needs: the documents below and what they reference
# Privileged Identity Management for Azure roles: eligible assignments, and what activating one asks for
PIM = ROOT + "authorization/resource-manager/Microsoft.Authorization/Authorization/stable/2020-10-01/"
REGISTRY = ROOT + "containerregistry/resource-manager/Microsoft.ContainerRegistry/Registry/stable/2026-11-01/"
DEFENDER = ROOT + "security/resource-manager/Microsoft.Security/Security/stable/2024-01-01/"
CHECKOUT = [AUTH, PIM, REGISTRY, DEFENDER, ROOT + "msi/resource-manager/Microsoft.ManagedIdentity/ManagedIdentity/stable/2024-11-30/",
            ROOT + "compute/resource-manager/Microsoft.Compute/Compute/stable/2026-04-01/ComputeRP.json",
            ROOT + "compute/resource-manager/Microsoft.Compute/Compute/common-types/",
            ROOT + "compute/resource-manager/Microsoft.Compute/common-types/", NETWORK + "*.json",
            ROOT + "containerservice/resource-manager/Microsoft.ContainerService/aks/stable/2026-10-01/managedClusters.json",
            ROOT + "storage/resource-manager/Microsoft.Storage/Storage/stable/2026-09-01/openapi.json",
            ROOT + "keyvault/resource-manager/Microsoft.KeyVault/KeyVault/stable/2026-05-15/openapi.json",
            ROOT + "common-types/resource-management/"]

RULE = {"name": 1, "properties": {
    "priority": 1, "direction": 1, "access": 1, "protocol": 1, "sourceAddressPrefix": 1, "sourceAddressPrefixes": [1],
    "destinationAddressPrefix": 1, "destinationAddressPrefixes": [1], "destinationPortRange": 1,
    "destinationPortRanges": [1], "sourceApplicationSecurityGroups": [{"id": 1}],
    "destinationApplicationSecurityGroups": [{"id": 1}]}}
IDENTITY = {"type": 1, "principalId": 1, "tenantId": 1, "userAssignedIdentities": {"*": {"principalId": 1, "clientId": 1}}}
INTERFACE = {"id": 1, "name": 1, "properties": {
    "networkSecurityGroup": {"id": 1}, "virtualMachine": {"id": 1},
    "ipConfigurations": [{"name": 1, "properties": {"privateIPAddress": 1, "publicIPAddress": {"id": 1},
                                                    "subnet": {"id": 1}, "applicationSecurityGroups": [{"id": 1}],
                                                    # what a load balancer sends to this interface
                                                    "loadBalancerBackendAddressPools": [{"id": 1}],
                                                    "loadBalancerInboundNatRules": [{"id": 1}],
                                                    # the application gateway backend pools it is in
                                                    "applicationGatewayBackendAddressPools": [{"id": 1}]}}]}}
ADDRESS = {"id": 1, "name": 1, "sku": {"name": 1}, "properties": {"ipAddress": 1, "publicIPAllocationMethod": 1}}
COMPUTE = ROOT + "compute/resource-manager/Microsoft.Compute/Compute/stable/2026-04-01/ComputeRP.json"
# the firewall of a storage account: who is let in when its default action is Deny
FIREWALL = {"defaultAction": 1, "bypass": 1, "ipRules": [{"value": 1, "action": 1}],
            "virtualNetworkRules": [{"id": 1, "action": 1, "state": 1}]}
# the private endpoint connections a storage account or a key vault lists, wherever the endpoint is
CONNECTIONS = [{"id": 1, "properties": {"privateEndpoint": {"id": 1}, "privateLinkServiceConnectionState": {"status": 1}}}]
# a private endpoint: the subnet it sits in and the resource it leads to
LINK = [{"name": 1, "properties": {"privateLinkServiceId": 1, "groupIds": [1],
                                   "privateLinkServiceConnectionState": {"status": 1}}}]
# operation id -> (document, the fields the collector reads: 1 = a value, [x] = a list, {"*": x} = a map)
OPERATIONS: dict[str, tuple[str, dict]] = {
    "RoleAssignments_ListForSubscription": (AUTH + "authorization-RoleAssignmentsCalls.json", {
        "id": 1, "name": 1, "properties": {"roleDefinitionId": 1, "principalId": 1, "principalType": 1, "scope": 1,
                                           "condition": 1}}),
    # who is eligible for a role (not yet active), at the scope asked
    "RoleEligibilityScheduleInstances_ListForScope": (PIM + "RoleEligibilityScheduleInstance.json", {
        "id": 1, "name": 1, "properties": {"scope": 1, "roleDefinitionId": 1, "principalId": 1, "principalType": 1,
                                           "status": 1, "memberType": 1, "condition": 1, "startDateTime": 1,
                                           "endDateTime": 1}}),
    # what activating a role at that scope asks of the end user: the rules in effect, each of its own kind
    "RoleManagementPolicyAssignments_ListForScope": (PIM + "RoleManagementPolicyAssignment.json", {
        "id": 1, "name": 1, "properties": {"scope": 1, "roleDefinitionId": 1, "policyId": 1, "effectiveRules": [{
            "id": 1, "ruleType": 1, "enabledRules": [1], "setting": {"isApprovalRequired": 1}, "isEnabled": 1,
            "claimValue": 1}]}}),
    "RoleDefinitions_List": (AUTH + "authorization-RoleDefinitionsCalls.json", {
        "id": 1, "name": 1, "properties": {"roleName": 1, "type": 1, "assignableScopes": [1], "permissions": [{
            "actions": [1], "notActions": [1], "dataActions": [1], "notDataActions": [1]}]}}),
    "UserAssignedIdentities_ListBySubscription": (
        ROOT + "msi/resource-manager/Microsoft.ManagedIdentity/ManagedIdentity/stable/2024-11-30/ManagedIdentity.json",
        {"id": 1, "name": 1, "location": 1, "properties": {"principalId": 1, "clientId": 1, "tenantId": 1}}),
    "FederatedIdentityCredentials_List": (
        ROOT + "msi/resource-manager/Microsoft.ManagedIdentity/ManagedIdentity/stable/2024-11-30/ManagedIdentity.json",
        {"id": 1, "name": 1, "properties": {"issuer": 1, "subject": 1, "audiences": [1]}}),
    "VirtualMachines_ListAll": (COMPUTE, {
        "id": 1, "name": 1, "location": 1, "identity": IDENTITY,
        "properties": {"provisioningState": 1, "vmId": 1, "networkProfile": {"networkInterfaces": [{"id": 1}]},
                       "osProfile": {"computerName": 1}}}),
    "VirtualMachineScaleSets_ListAll": (COMPUTE, {
        "id": 1, "name": 1, "location": 1, "sku": {"name": 1, "capacity": 1}, "identity": IDENTITY,
        "properties": {"provisioningState": 1, "orchestrationMode": 1, "virtualMachineProfile": {"networkProfile": {
            # the backend pools and the inbound NAT pools the instances of the scale set are in
            "networkInterfaceConfigurations": [{"name": 1, "properties": {"ipConfigurations": [{"name": 1, "properties": {
                "loadBalancerBackendAddressPools": [{"id": 1}], "loadBalancerInboundNatPools": [{"id": 1}],
                "applicationGatewayBackendAddressPools": [{"id": 1}]}}]}}]}}}}),
    "NetworkInterfaces_ListAll": (NETWORK + "networkInterface.json", INTERFACE),
    "PublicIPAddresses_ListAll": (NETWORK + "publicIpAddress.json", ADDRESS),
    # the interfaces and addresses of the instances of a scale set: their own documents, on API version 2018-10-01
    "NetworkInterfaces_ListVirtualMachineScaleSetNetworkInterfaces": (NETWORK + "vmssNetworkInterface.json", INTERFACE),
    "PublicIPAddresses_ListVirtualMachineScaleSetPublicIPAddresses": (NETWORK + "vmssPublicIpAddress.json", ADDRESS),
    "NetworkSecurityGroups_ListAll": (NETWORK + "networkSecurityGroup.json", {
        "id": 1, "name": 1, "properties": {"securityRules": [RULE], "defaultSecurityRules": [RULE]}}),
    "VirtualNetworks_ListAll": (NETWORK + "virtualNetwork.json", {
        "id": 1, "name": 1, "properties": {
            "subnets": [{"id": 1, "name": 1, "properties": {"addressPrefix": 1, "networkSecurityGroup": {"id": 1}}}],
            # the peerings of the network: with which one, in what state, and whether access is allowed
            "virtualNetworkPeerings": [{"name": 1, "properties": {
                "remoteVirtualNetwork": {"id": 1}, "peeringState": 1, "allowVirtualNetworkAccess": 1}}]}}),
    # public load balancers: what their rules send to which backend pool or interface, on which port
    "LoadBalancers_ListAll": (NETWORK + "loadBalancer.json", {
        "id": 1, "name": 1, "sku": {"name": 1}, "properties": {
            "frontendIPConfigurations": [{"id": 1, "name": 1, "properties": {"publicIPAddress": {"id": 1}}}],
            "loadBalancingRules": [{"id": 1, "name": 1, "properties": {
                "frontendIPConfiguration": {"id": 1}, "backendAddressPool": {"id": 1}, "protocol": 1,
                "frontendPort": 1, "backendPort": 1, "enableFloatingIP": 1}}],
            "inboundNatRules": [{"id": 1, "name": 1, "properties": {
                "frontendIPConfiguration": {"id": 1}, "backendAddressPool": {"id": 1}, "protocol": 1, "frontendPort": 1,
                "frontendPortRangeStart": 1, "frontendPortRangeEnd": 1, "backendPort": 1, "enableFloatingIP": 1}}],
            "inboundNatPools": [{"id": 1, "name": 1, "properties": {
                "frontendIPConfiguration": {"id": 1}, "protocol": 1, "frontendPortRangeStart": 1,
                "frontendPortRangeEnd": 1, "backendPort": 1, "enableFloatingIP": 1}}]}}),
    # application gateways: which listener of a public frontend leads to which backend pool, on which port
    "ApplicationGateways_ListAll": (NETWORK + "applicationGateway.json", {
        "id": 1, "name": 1, "properties": {
            "gatewayIPConfigurations": [{"properties": {"subnet": {"id": 1}}}],
            "frontendIPConfigurations": [{"id": 1, "name": 1, "properties": {"publicIPAddress": {"id": 1}}}],
            "frontendPorts": [{"id": 1, "properties": {"port": 1}}],
            "httpListeners": [{"id": 1, "name": 1, "properties": {
                "frontendIPConfiguration": {"id": 1}, "frontendPort": {"id": 1}, "protocol": 1, "hostName": 1}}],
            "requestRoutingRules": [{"id": 1, "name": 1, "properties": {
                "ruleType": 1, "httpListener": {"id": 1}, "backendAddressPool": {"id": 1},
                "backendHttpSettings": {"id": 1}, "urlPathMap": {"id": 1}}}],
            "urlPathMaps": [{"id": 1, "properties": {
                "defaultBackendAddressPool": {"id": 1}, "defaultBackendHttpSettings": {"id": 1},
                "pathRules": [{"properties": {"backendAddressPool": {"id": 1}, "backendHttpSettings": {"id": 1}}}]}}],
            "backendAddressPools": [{"id": 1, "name": 1, "properties": {"backendAddresses": [{"ipAddress": 1, "fqdn": 1}]}}],
            "backendHttpSettingsCollection": [{"id": 1, "properties": {"port": 1, "protocol": 1}}],
            "webApplicationFirewallConfiguration": {"enabled": 1}, "firewallPolicy": {"id": 1}}}),
    "PrivateEndpoints_ListBySubscription": (NETWORK + "privateEndpoint.json", {
        "id": 1, "name": 1, "properties": {"subnet": {"id": 1}, "privateLinkServiceConnections": LINK,
                                           "manualPrivateLinkServiceConnections": LINK}}),
    "ManagedClusters_List": (
        ROOT + "containerservice/resource-manager/Microsoft.ContainerService/aks/stable/2026-10-01/managedClusters.json",
        {"id": 1, "name": 1, "location": 1, "identity": {"type": 1, "principalId": 1},
         "properties": {"fqdn": 1, "privateFQDN": 1, "kubernetesVersion": 1, "nodeResourceGroup": 1, "enableRBAC": 1,
                        "disableLocalAccounts": 1, "publicNetworkAccess": 1,
                        "apiServerAccessProfile": {"enablePrivateCluster": 1, "authorizedIPRanges": [1]},
                        "oidcIssuerProfile": {"enabled": 1, "issuerURL": 1},
                        "securityProfile": {"workloadIdentity": {"enabled": 1}},
                        "identityProfile": {"*": {"resourceId": 1, "clientId": 1, "objectId": 1}},
                        "aadProfile": {"managed": 1, "enableAzureRBAC": 1, "adminGroupObjectIDs": [1]}}}),
    "StorageAccounts_List": (
        ROOT + "storage/resource-manager/Microsoft.Storage/Storage/stable/2026-09-01/openapi.json",
        {"id": 1, "name": 1, "location": 1, "kind": 1,
         "properties": {"allowBlobPublicAccess": 1, "allowSharedKeyAccess": 1, "publicNetworkAccess": 1,
                        "supportsHttpsTrafficOnly": 1, "minimumTlsVersion": 1, "networkAcls": FIREWALL,
                        "privateEndpointConnections": CONNECTIONS}}),
    "BlobContainers_List": (
        ROOT + "storage/resource-manager/Microsoft.Storage/Storage/stable/2026-09-01/openapi.json",
        {"id": 1, "name": 1, "properties": {"publicAccess": 1}}),
    "Vaults_ListBySubscription": (
        ROOT + "keyvault/resource-manager/Microsoft.KeyVault/KeyVault/stable/2026-05-15/openapi.json",
        {"id": 1, "name": 1, "location": 1,
         "properties": {"tenantId": 1, "vaultUri": 1, "enableRbacAuthorization": 1, "publicNetworkAccess": 1,
                        "networkAcls": {"defaultAction": 1, "bypass": 1, "ipRules": [{"value": 1}],
                                        "virtualNetworkRules": [{"id": 1}]},
                        "privateEndpointConnections": CONNECTIONS,
                        "accessPolicies": [{"tenantId": 1, "objectId": 1, "permissions": {
                            "secrets": [1], "keys": [1], "certificates": [1]}}]}}),
    "Registries_List": (REGISTRY + "containerregistry.json", {"id": 1, "name": 1, "properties": {
        "loginServer": 1, "adminUserEnabled": 1, "anonymousPullEnabled": 1, "publicNetworkAccess": 1,
        "networkRuleSet": {"defaultAction": 1}}}),
    "Pricings_List": (DEFENDER + "pricings.json", {"name": 1, "properties": {
        "pricingTier": 1, "extensions": [{"name": 1, "isEnabled": 1}]}}),
}


class Specs:
    def __init__(self, root: Path):
        self.root = root

    @functools.lru_cache(maxsize=None)  # noqa: B019 - one short-lived instance
    def load(self, rel: str) -> dict:
        return json.loads((self.root / rel).read_text(encoding="utf-8"))

    def deref(self, base: str, ref: str) -> tuple[str, dict]:
        file, _, fragment = ref.partition("#")
        rel = os.path.normpath(os.path.join(os.path.dirname(base), file)) if file else base
        node = self.load(rel)
        for part in fragment.strip("/").split("/"):
            node = node[part]
        return rel, node

    def resolve(self, base: str, schema: dict) -> tuple[str, dict]:
        while "$ref" in schema:
            base, schema = self.deref(base, schema["$ref"])
        return base, schema

    def properties(self, base: str, schema: dict) -> dict[str, tuple[str, dict]]:
        base, schema = self.resolve(base, schema)
        out: dict[str, tuple[str, dict]] = {}
        for part in schema.get("allOf", []):
            out.update(self.properties(base, part))
        out.update({name: (base, sub) for name, sub in (schema.get("properties") or {}).items()})
        if schema.get("discriminator"):     # a type with kinds: an item may carry the fields of any of them
            for other in (self.load(base).get("definitions") or {}).values():
                if any(self.resolve(base, part)[1] is schema for part in other.get("allOf", [])):
                    out.update({name: (base, sub) for name, sub in (other.get("properties") or {}).items()})
        return out

    def typed(self, base: str, schema: dict, reads, where: str):
        """The JSON types of the fields in ``reads``, read from the schema; a field the schema lacks is an error."""
        base, schema = self.resolve(base, schema)
        if reads == 1:
            kind = schema.get("type")
            if kind in (None, "object", "array"):
                raise SystemExit(f"{where}: expected a value, the specification says {kind or 'an object'}")
            return kind
        if isinstance(reads, list):
            if schema.get("type") != "array":
                raise SystemExit(f"{where}: not an array in the specification")
            return [self.typed(base, schema.get("items") or {}, reads[0], where + "[]")]
        if set(reads) == {"*"}:
            if "additionalProperties" not in schema:
                raise SystemExit(f"{where}: not a map in the specification")
            return {"*": self.typed(base, schema["additionalProperties"], reads["*"], where + ".*")}
        props = self.properties(base, schema)
        out = {}
        for name, sub in sorted(reads.items()):
            if name not in props:
                raise SystemExit(f"{where}.{name}: not in the specification")
            out[name] = self.typed(props[name][0], props[name][1], sub, f"{where}.{name}")
        return out

    def operation(self, name: str, document: str, reads: dict) -> dict:
        doc = self.load(document)
        for path, verbs in doc["paths"].items():
            op = verbs.get("get") or {}
            if op.get("operationId") != name:
                continue
            base, page = self.resolve(document, op["responses"]["200"]["schema"])
            items = self.properties(base, page)["value"]
            link = (op.get("x-ms-pageable") or {}).get("nextLinkName") or ""
            return {"http": "GET", "path": path, "api_version": doc["info"]["version"], "next_link": link,
                    "response": {"value": self.typed(items[0], items[1], [reads], name + ".value"),
                                 **({link: "string"} if link else {})}}
        raise SystemExit(f"{name}: no such GET operation in {document}")


def extract(root: Path) -> dict:
    specs = Specs(root)
    commit = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, encoding="utf-8", check=False)
    return {"source": "https://github.com/Azure/azure-rest-api-specs", "commit": commit.stdout.strip(),
            "operations": {name: specs.operation(name, document, reads)
                           for name, (document, reads) in sorted(OPERATIONS.items())}}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--specs", required=True, help="a checkout of github.com/Azure/azure-rest-api-specs")
    ap.add_argument("--no-checkout", action="store_true", help="the files are already there (not a sparse clone)")
    args = ap.parse_args()
    root = Path(args.specs)
    if not args.no_checkout:
        subprocess.run(["git", "-C", str(root), "sparse-checkout", "set", "--no-cone", *("/" + p for p in CHECKOUT)],
                       check=True)
    new = extract(root)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(new, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{len(new['operations'])} operations at {new['commit'][:12]} -> {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
