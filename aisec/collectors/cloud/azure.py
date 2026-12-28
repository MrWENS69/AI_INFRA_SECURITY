"""Read-only inventory of an Azure subscription for the attack graph (``aisec recon azure``).

Plain REST calls on Azure Resource Manager, on the contract Microsoft publishes in azure-rest-api-specs: ``CALLS``
lists the operations with their API version, and tests/fixtures/azure/arm-extract.json
(scripts/azure_spec_extract.py) holds their paths and the fields read. Every call is a GET on a list operation:
the Reader role is enough, and nothing is written.

The inventory keeps identifiers, names and flags: no storage key, no secret, no key vault content is ever asked
for (a key vault is its name, its permission model and who its access policies name).

The access token comes from ``AISEC_AZURE_TOKEN`` or from ``az account get-access-token``.

Microsoft Entra ID (applications and their credentials as dates, owners, a few directory roles, display names) is
read through Microsoft Graph when a token for it is there (``entra.py``); the inventory says so when it is not.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

import requests

from aisec.collectors.base import Context, register
from aisec.collectors.cloud import azure_clouds
from aisec.collectors.cloud.entra import EntraRecon
from aisec.core import net
from aisec.core.inventory import write_inventory
from aisec.core.targets import program
from aisec.paths import FORMAT

log = logging.getLogger(__name__)

ARM = "https://management.azure.com"
# operation id -> (path, api-version): the same as Microsoft's specifications (a test compares them)
SUB = "/subscriptions/{subscriptionId}/providers/"
GROUP = "/subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/"
CALLS = {
    "RoleAssignments_ListForSubscription": (SUB + "Microsoft.Authorization/roleAssignments", "2022-04-01"),
    "RoleDefinitions_List": ("/{scope}/providers/Microsoft.Authorization/roleDefinitions", "2022-04-01"),
    # Privileged Identity Management: who is eligible for a role, and what activating it asks for
    "RoleEligibilityScheduleInstances_ListForScope": (
        "/{scope}/providers/Microsoft.Authorization/roleEligibilityScheduleInstances", "2020-10-01"),
    "RoleManagementPolicyAssignments_ListForScope": (
        "/{scope}/providers/Microsoft.Authorization/roleManagementPolicyAssignments", "2020-10-01"),
    "UserAssignedIdentities_ListBySubscription": (SUB + "Microsoft.ManagedIdentity/userAssignedIdentities", "2024-11-30"),
    "FederatedIdentityCredentials_List": (
        GROUP + "Microsoft.ManagedIdentity/userAssignedIdentities/{resourceName}/federatedIdentityCredentials", "2024-11-30"),
    "VirtualMachines_ListAll": (SUB + "Microsoft.Compute/virtualMachines", "2026-04-01"),
    "VirtualMachineScaleSets_ListAll": (SUB + "Microsoft.Compute/virtualMachineScaleSets", "2026-04-01"),
    # the interfaces and public addresses of scale set instances are not in the subscription-wide lists: these two
    # operations give them, on their own API version (and, for the first, with the provider written in lower case)
    "NetworkInterfaces_ListVirtualMachineScaleSetNetworkInterfaces": (
        "/subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/microsoft.Compute/"
        "virtualMachineScaleSets/{virtualMachineScaleSetName}/networkInterfaces", "2018-10-01"),
    "PublicIPAddresses_ListVirtualMachineScaleSetPublicIPAddresses": (
        GROUP + "Microsoft.Compute/virtualMachineScaleSets/{virtualMachineScaleSetName}/publicipaddresses", "2018-10-01"),
    "NetworkInterfaces_ListAll": (SUB + "Microsoft.Network/networkInterfaces", "2025-03-01"),
    "PublicIPAddresses_ListAll": (SUB + "Microsoft.Network/publicIPAddresses", "2025-03-01"),
    "NetworkSecurityGroups_ListAll": (SUB + "Microsoft.Network/networkSecurityGroups", "2025-03-01"),
    "VirtualNetworks_ListAll": (SUB + "Microsoft.Network/virtualNetworks", "2025-03-01"),
    # where the private endpoints of this subscription sit: a storage account or a key vault closed to public
    # networks still answers the virtual network one of its private endpoints is in
    "PrivateEndpoints_ListBySubscription": (SUB + "Microsoft.Network/privateEndpoints", "2025-03-01"),
    # public load balancers: a machine without a public address of its own is reached through their rules
    "LoadBalancers_ListAll": (SUB + "Microsoft.Network/loadBalancers", "2025-03-01"),
    # application gateways: the web applications their public listeners publish
    "ApplicationGateways_ListAll": (SUB + "Microsoft.Network/applicationGateways", "2025-03-01"),
    "ManagedClusters_List": (SUB + "Microsoft.ContainerService/managedClusters", "2026-10-01"),
    "StorageAccounts_List": (SUB + "Microsoft.Storage/storageAccounts", "2026-09-01"),
    "BlobContainers_List": (
        GROUP + "Microsoft.Storage/storageAccounts/{accountName}/blobServices/default/containers", "2026-09-01"),
    "Vaults_ListBySubscription": (SUB + "Microsoft.KeyVault/vaults", "2026-05-15"),
    # the image registries, and the Defender for Cloud plans: whether the images are scanned is a plan of the
    # subscription, not a setting of the registry
    "Registries_List": (SUB + "Microsoft.ContainerRegistry/registries", "2026-11-01"),
    "Pricings_List": ("/{scopeId}/providers/Microsoft.Security/pricings", "2024-01-01"),
}
MAX_PAGES = 200
MAX_ELIGIBLE_SCOPES = 20   # scopes whose role management policies are read: the ones an eligibility names


def access_token(resource: str = ARM) -> str:
    """AISEC_AZURE_TOKEN, else the Azure CLI's token for Resource Manager (``resource``: its address in the cloud
    that is read). Empty when neither is there."""
    token = os.getenv("AISEC_AZURE_TOKEN", "").strip()
    if token or not shutil.which("az"):
        return token
    try:
        done = subprocess.run([program("az"), "account", "get-access-token", "--resource", resource + "/", "--query", "accessToken",
                               "--output", "tsv"], capture_output=True,
                               encoding="utf-8", errors="replace", timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def _group(resource_id: str) -> str:
    m = re.search(r"/resourcegroups/([^/]+)", resource_id, re.IGNORECASE)
    return m.group(1) if m else ""


def _key(resource_id: str) -> str:
    return (resource_id or "").rstrip("/").lower()


def scans_images(plan: dict) -> bool:
    """A Defender for Cloud plan that looks for flaws in registry images: the plan is paid for, and the extension that
    does it is on (Microsoft writes "True" or "False", as text)."""
    p = plan.get("properties") or {}
    return p.get("pricingTier") == "Standard" and any(
        e.get("name") == "ContainerRegistriesVulnerabilityAssessments" and str(e.get("isEnabled")).lower() == "true"
        for e in p.get("extensions") or [])


def _role_id(definition_id: str) -> str:
    """The GUID of a role definition: assignments name it with or without the subscription prefix."""
    return _key(definition_id).rsplit("/", 1)[-1]


class AzureRecon:
    """``endpoint`` replaces https://management.azure.com (the lab server); no token is sent then unless given.
    ``cloud``: the Azure cloud the subscription is in (``azure_clouds.CLOUDS``: public, usgov, usgov-dod, china),
    which says where Azure Resource Manager and Microsoft Graph are served."""

    def __init__(self, subscription: str, endpoint: str | None = None, token: str | None = None,
                 session: requests.Session | None = None, timeout: int = 30, entra: bool = True,
                 graph_token: str | None = None, now: datetime | None = None, cloud: str | None = None):
        self.subscription = subscription
        self.cloud = (cloud or azure_clouds.PUBLIC).strip().lower()
        arm = azure_clouds.cloud(self.cloud)["arm"]
        self.base = (endpoint or arm).rstrip("/")
        self.endpoint = endpoint
        self.token = token if token is not None else ("" if endpoint else access_token(arm))
        self.session = session or net.Session()
        self.timeout = timeout
        # Microsoft Entra ID through Microsoft Graph: its own token (another audience); the lab serves both APIs
        self.entra = EntraRecon(endpoint=endpoint, token=graph_token, session=self.session, timeout=timeout,
                                now=now, cloud=self.cloud) if entra else None
        self.errors: list[dict] = []
        self.requests: list[tuple[str, str]] = []   # (operation id, URL) of every call made

    def _list(self, operation: str, **params: str) -> list[dict]:
        """Every item of a list operation, following nextLink (only on the same host: the token goes nowhere else)."""
        path, version = CALLS[operation]
        url = self.base + path.format(subscriptionId=self.subscription, **params)
        query: dict | None = {"api-version": version}
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        items: list[dict] = []
        for _ in range(MAX_PAGES):
            self.requests.append((operation, url))
            try:
                r = self.session.get(url, params=query, headers=headers, timeout=self.timeout)
            except requests.RequestException as e:
                self.errors.append({"call": operation, "status": 0, "reason": type(e).__name__})
                break
            if r.status_code != 200:
                code = ""
                try:
                    code = str(((r.json() or {}).get("error") or {}).get("code") or "")
                except ValueError:
                    pass
                self.errors.append({"call": operation, "status": r.status_code, "reason": code})
                break
            try:
                page = r.json()
            except ValueError:
                self.errors.append({"call": operation, "status": 200, "reason": "not JSON"})
                break
            items.extend(page.get("value") or [])
            url, query = page.get("nextLink") or "", None
            if not url:
                break
            if not url.startswith(self.base + "/"):
                self.errors.append({"call": operation, "status": 200, "reason": "nextLink on another host: not followed"})
                break
        return items

    def _eligible(self) -> dict:
        """Who is eligible for a role without holding it (Privileged Identity Management), and what activating it
        asks of them, from the rules in effect of the role management policy of that role at that scope: an
        approval, multifactor authentication, a justification, a ticket, an authentication context. The status
        of an eligibility is kept as given, not interpreted."""
        before = len(self.errors)
        listed = self._list("RoleEligibilityScheduleInstances_ListForScope", scope=f"subscriptions/{self.subscription}")
        if self.errors[before:]:
            return {"eligible_assignments": [], "eligible_not_read": True}
        out = []
        for e in listed:
            p = e.get("properties") or {}
            out.append({"principal_id": p.get("principalId", ""), "principal_type": p.get("principalType", ""),
                        "role_id": _role_id(p.get("roleDefinitionId", "")), "scope": p.get("scope", ""),
                        "conditional": bool(p.get("condition")), "member_type": p.get("memberType", ""),
                        "status": p.get("status", "")})
        asked: dict[tuple[str, str], dict] = {}
        for scope in sorted({e["scope"] for e in out if e["scope"]})[:MAX_ELIGIBLE_SCOPES]:
            for a in self._list("RoleManagementPolicyAssignments_ListForScope", scope=scope.strip("/")):
                p = a.get("properties") or {}
                rules = {r.get("id"): r for r in p.get("effectiveRules") or []}
                asked[(str(p.get("scope", "")).lower(), _role_id(p.get("roleDefinitionId", "")))] = {
                    "approval": bool(((rules.get("Approval_EndUser_Assignment") or {}).get("setting") or {})
                                     .get("isApprovalRequired")),
                    "asks": sorted(str(x) for x in (rules.get("Enablement_EndUser_Assignment") or {}).get("enabledRules") or []),
                    "context": bool((rules.get("AuthenticationContext_EndUser_Assignment") or {}).get("isEnabled"))}
        for e in out:
            if (e["scope"].lower(), e["role_id"]) in asked:
                e["activation"] = asked[(e["scope"].lower(), e["role_id"])]
        return {"eligible_assignments": out}

    def _roles(self, assignments: list[dict]) -> dict:
        used = {a["role_id"] for a in assignments}
        out = {}
        for d in self._list("RoleDefinitions_List", scope=f"subscriptions/{self.subscription}"):
            rid = _role_id(d.get("id", ""))
            if rid not in used:
                continue
            p = d.get("properties") or {}
            out[rid] = {"name": p.get("roleName", ""), "custom": p.get("type") == "CustomRole",
                        "permissions": [{"actions": list(b.get("actions") or []),
                                         "not_actions": list(b.get("notActions") or []),
                                         "data_actions": list(b.get("dataActions") or []),
                                         "not_data_actions": list(b.get("notDataActions") or [])}
                                        for b in p.get("permissions") or []]}
        return out

    def _identities(self) -> list[dict]:
        out = []
        for i in self._list("UserAssignedIdentities_ListBySubscription"):
            p = i.get("properties") or {}
            creds = self._list("FederatedIdentityCredentials_List", resourceGroupName=_group(i.get("id", "")),
                               resourceName=i.get("name", ""))
            out.append({"id": _key(i.get("id", "")), "name": i.get("name", ""), "principal_id": p.get("principalId", ""),
                        "client_id": p.get("clientId", ""),
                        "federated": [{"name": c.get("name", ""), "issuer": (c.get("properties") or {}).get("issuer", ""),
                                       "subject": (c.get("properties") or {}).get("subject", ""),
                                       "audiences": list((c.get("properties") or {}).get("audiences") or [])}
                                      for c in creds]})
        return out

    def _network(self) -> tuple[dict, dict, dict, list[dict], list[dict]]:
        """Security groups by id, the security group of each subnet, each network interface, the public load
        balancers and the application gateways with a public frontend."""
        def rule(r: dict) -> dict:
            p = r.get("properties") or {}
            return {"name": r.get("name", ""), "priority": p.get("priority", 65500), "direction": p.get("direction", ""),
                    "access": p.get("access", ""), "protocol": p.get("protocol", "*"),
                    "sources": [x for x in [p.get("sourceAddressPrefix"), *(p.get("sourceAddressPrefixes") or [])] if x],
                    "destinations": [x for x in [p.get("destinationAddressPrefix"),
                                                 *(p.get("destinationAddressPrefixes") or [])] if x],
                    "ports": [x for x in [p.get("destinationPortRange"), *(p.get("destinationPortRanges") or [])] if x],
                    "asg": bool(p.get("sourceApplicationSecurityGroups") or p.get("destinationApplicationSecurityGroups")),
                    # application security groups named as source / destination, instead of address prefixes
                    "source_asgs": sorted(_key(g.get("id", "")) for g in p.get("sourceApplicationSecurityGroups") or []),
                    "destination_asgs": sorted(_key(g.get("id", ""))
                                               for g in p.get("destinationApplicationSecurityGroups") or [])}

        nsgs = {_key(n.get("id", "")): {"name": n.get("name", ""), "rules": [
            rule(r) for r in [*((n.get("properties") or {}).get("securityRules") or []),
                              *((n.get("properties") or {}).get("defaultSecurityRules") or [])]]}
                for n in self._list("NetworkSecurityGroups_ListAll")}
        networks = self._list("VirtualNetworks_ListAll")
        self.prefixes = {_key(sn.get("id", "")): (sn.get("properties") or {}).get("addressPrefix") or ""
                         for vnet in networks for sn in (vnet.get("properties") or {}).get("subnets") or []}
        subnets = {_key(sn.get("id", "")): _key(((sn.get("properties") or {}).get("networkSecurityGroup") or {}).get("id", ""))
                   for vnet in networks
                   for sn in (vnet.get("properties") or {}).get("subnets") or []}
        # the peerings of each virtual network, as that network sees them: a private endpoint is reached from a
        # peered network too
        self.peerings = [{"network": _key(vnet.get("id", "")), "name": peering.get("name", ""),
                          "remote": _key(((peering.get("properties") or {}).get("remoteVirtualNetwork") or {}).get("id", "")),
                          "state": (peering.get("properties") or {}).get("peeringState", ""),
                          "access": (peering.get("properties") or {}).get("allowVirtualNetworkAccess") is not False}
                         for vnet in networks for peering in (vnet.get("properties") or {}).get("virtualNetworkPeerings") or []]
        public = {_key(p.get("id", "")): {"ip": (p.get("properties") or {}).get("ipAddress", ""),
                                          "sku": (p.get("sku") or {}).get("name", "")}
                  for p in self._list("PublicIPAddresses_ListAll")}
        nics = {_key(n.get("id", "")): self._nic(n, public, subnets) for n in self._list("NetworkInterfaces_ListAll")}
        return nsgs, subnets, nics, self._load_balancers(public), self._app_gateways(public, subnets)

    @staticmethod
    def _nic(n: dict, public: dict, subnets: dict) -> dict:
        """A network interface as the graph reads it; ``public``: public addresses by id."""
        p = n.get("properties") or {}
        configs = [c.get("properties") or {} for c in p.get("ipConfigurations") or []]
        address = next((public[_key((c.get("publicIPAddress") or {}).get("id", ""))] for c in configs
                        if _key((c.get("publicIPAddress") or {}).get("id", "")) in public), {})
        subnet = next((_key((c.get("subnet") or {}).get("id", "")) for c in configs if c.get("subnet")), "")
        return {
            "name": n.get("name", ""), "nsg": _key((p.get("networkSecurityGroup") or {}).get("id", "")),
            "subnet": subnet, "subnet_nsg": subnets.get(subnet, ""),
            "private_ip": next((c["privateIPAddress"] for c in configs if c.get("privateIPAddress")), ""),
            # an address that is attached but not allocated yet still counts: it will answer once it is
            "public_ip": address.get("ip") or ("unallocated" if address else ""), "public_ip_sku": address.get("sku", ""),
            # the application security groups its IP configurations are members of
            "asgs": sorted({_key(g.get("id", "")) for c in configs for g in c.get("applicationSecurityGroups") or []}),
            # the load balancer backend pools it is in, and the inbound NAT rules that point at it
            "lb_pools": sorted({_key(x.get("id", "")) for c in configs for x in c.get("loadBalancerBackendAddressPools") or []}),
            "lb_nat_rules": sorted({_key(x.get("id", "")) for c in configs for x in c.get("loadBalancerInboundNatRules") or []}),
            # the application gateway backend pools it is in
            "agw_pools": sorted({_key(x.get("id", "")) for c in configs
                                 for x in c.get("applicationGatewayBackendAddressPools") or []})}

    def _app_gateways(self, public: dict, subnets: dict) -> list[dict]:
        """The application gateways that have a public frontend: for each request routing rule of a listener on
        it, the frontend address and port, the backend pool it leads to (with the addresses the pool lists) and
        the port the gateway uses towards the backend. The subnet of the gateway and its security group, which is
        what filters the clients."""
        out = []
        for gw in self._list("ApplicationGateways_ListAll"):
            p = gw.get("properties") or {}

            def ref(entry: dict, field: str) -> str:
                return _key(((entry.get("properties") or {}).get(field) or {}).get("id", ""))

            fronts = {}
            for f in p.get("frontendIPConfigurations") or []:
                address = ref(f, "publicIPAddress")
                if address:
                    fronts[_key(f.get("id", ""))] = (public.get(address) or {}).get("ip") or "unallocated"
            ports = {_key(x.get("id", "")): (x.get("properties") or {}).get("port") for x in p.get("frontendPorts") or []}
            settings = {_key(x.get("id", "")): x.get("properties") or {} for x in p.get("backendHttpSettingsCollection") or []}
            pools = {_key(x.get("id", "")): sorted(a["ipAddress"] for a in (x.get("properties") or {}).get("backendAddresses") or []
                                                   if a.get("ipAddress")) for x in p.get("backendAddressPools") or []}
            maps = {_key(x.get("id", "")): x.get("properties") or {} for x in p.get("urlPathMaps") or []}
            listeners = {_key(x.get("id", "")): x for x in p.get("httpListeners") or [] if ref(x, "frontendIPConfiguration") in fronts}
            routes = []
            for rule in p.get("requestRoutingRules") or []:
                listener = listeners.get(ref(rule, "httpListener"))
                if not listener:
                    continue
                # a basic rule names its pool; a path-based rule names a map: its default pool and one per path rule
                targets = [(ref(rule, "backendAddressPool"), ref(rule, "backendHttpSettings"))]
                paths = maps.get(ref(rule, "urlPathMap")) or {}
                targets += [(_key((paths.get("defaultBackendAddressPool") or {}).get("id", "")),
                             _key((paths.get("defaultBackendHttpSettings") or {}).get("id", "")))] if paths else []
                targets += [(ref(r, "backendAddressPool"), ref(r, "backendHttpSettings")) for r in paths.get("pathRules") or []]
                for pool, setting in dict.fromkeys(t for t in targets if t[0] in pools):
                    routes.append({"listener": listener.get("name", ""), "frontend": fronts[ref(listener, "frontendIPConfiguration")],
                                   "port": ports.get(ref(listener, "frontendPort")),
                                   "protocol": (listener.get("properties") or {}).get("protocol", ""),
                                   "pool": pool, "addresses": pools[pool],
                                   "backend_port": (settings.get(setting) or {}).get("port")})
            subnet = next((_key((((c.get("properties") or {}).get("subnet")) or {}).get("id", ""))
                           for c in p.get("gatewayIPConfigurations") or []), "")
            if routes:
                out.append({"id": _key(gw.get("id", "")), "name": gw.get("name", ""), "subnet": subnet,
                            # where the gateway's own connections to the backends come from
                            "subnet_prefix": self.prefixes.get(subnet, ""),
                            "subnet_nsg": subnets.get(subnet, ""),
                            "waf": bool((p.get("webApplicationFirewallConfiguration") or {}).get("enabled")
                                        or (p.get("firewallPolicy") or {}).get("id")),
                            "routes": routes})
        return out

    def _load_balancers(self, public: dict) -> list[dict]:
        """The rules of the load balancers that have a public frontend: where each one sends traffic, and on which
        port. A load balancer with private frontends only is internal: it takes nothing from the internet."""
        out = []
        for lb in self._list("LoadBalancers_ListAll"):
            p = lb.get("properties") or {}
            fronts = {}
            for f in p.get("frontendIPConfigurations") or []:
                address = _key(((f.get("properties") or {}).get("publicIPAddress") or {}).get("id", ""))
                if address:
                    fronts[_key(f.get("id", ""))] = (public.get(address) or {}).get("ip") or "unallocated"
            rules = []
            for kind, field in (("rule", "loadBalancingRules"), ("nat", "inboundNatRules"), ("nat-pool", "inboundNatPools")):
                for r in p.get(field) or []:
                    q = r.get("properties") or {}
                    front = _key((q.get("frontendIPConfiguration") or {}).get("id", ""))
                    if front not in fronts:
                        continue
                    first = q.get("frontendPortRangeStart") if q.get("frontendPortRangeStart") is not None else q.get("frontendPort")
                    last = q.get("frontendPortRangeEnd") if q.get("frontendPortRangeEnd") is not None else first
                    rules.append({"kind": kind, "id": _key(r.get("id", "")), "name": r.get("name", ""),
                                  "frontend": fronts[front], "protocol": q.get("protocol", ""),
                                  "frontend_ports": [first, last], "backend_port": q.get("backendPort"),
                                  "pool": _key((q.get("backendAddressPool") or {}).get("id", "")),
                                  "floating": bool(q.get("enableFloatingIP"))})
            if rules:
                out.append({"id": _key(lb.get("id", "")), "name": lb.get("name", ""),
                            "sku": (lb.get("sku") or {}).get("name", ""), "rules": rules})
        return out

    def _scale_sets(self, subnets: dict) -> list[dict]:
        """Virtual machine scale sets. In Uniform orchestration the instances are not virtual machines of their
        own: their interfaces and public addresses are read per scale set. In Flexible orchestration they are
        ordinary virtual machines, already in ``vms``."""
        out = []
        for ss in self._list("VirtualMachineScaleSets_ListAll"):
            identity = ss.get("identity") or {}
            kinds = str(identity.get("type") or "")
            uniform = (ss.get("properties") or {}).get("orchestrationMode") != "Flexible"
            nics: list[dict] = []
            if uniform:
                where = {"resourceGroupName": _group(ss.get("id", "")), "virtualMachineScaleSetName": ss.get("name", "")}
                public = {_key(a.get("id", "")): {"ip": (a.get("properties") or {}).get("ipAddress", ""),
                                                  "sku": (a.get("sku") or {}).get("name", "")}
                          for a in self._list("PublicIPAddresses_ListVirtualMachineScaleSetPublicIPAddresses", **where)}
                nics = [self._nic(n, public, subnets)
                        for n in self._list("NetworkInterfaces_ListVirtualMachineScaleSetNetworkInterfaces", **where)]
            # what the model of the scale set says of its instances: their backend pools and inbound NAT pools
            configs = [c.get("properties") or {} for n in ((((ss.get("properties") or {}).get("virtualMachineProfile") or {})
                                                            .get("networkProfile") or {}).get("networkInterfaceConfigurations") or [])
                       for c in (n.get("properties") or {}).get("ipConfigurations") or []]
            out.append({"id": _key(ss.get("id", "")), "name": ss.get("name", ""),
                        "lb_pools": sorted({_key(x.get("id", "")) for c in configs for x in c.get("loadBalancerBackendAddressPools") or []}),
                        "lb_nat_pools": sorted({_key(x.get("id", "")) for c in configs for x in c.get("loadBalancerInboundNatPools") or []}),
                        "agw_pools": sorted({_key(x.get("id", "")) for c in configs
                                             for x in c.get("applicationGatewayBackendAddressPools") or []}),
                        "orchestration": "Uniform" if uniform else "Flexible",
                        "capacity": (ss.get("sku") or {}).get("capacity", 0),
                        "system_identity": identity.get("principalId", "") if "SystemAssigned" in kinds else "",
                        "user_identities": sorted(_key(i) for i in identity.get("userAssignedIdentities") or {}),
                        "nics": nics})
        return out

    def _vms(self, nics: dict) -> list[dict]:
        out = []
        for vm in self._list("VirtualMachines_ListAll"):
            identity = vm.get("identity") or {}
            kinds = str(identity.get("type") or "")
            attached = [_key(n.get("id", "")) for n in
                        ((vm.get("properties") or {}).get("networkProfile") or {}).get("networkInterfaces") or []]
            out.append({"id": _key(vm.get("id", "")), "name": vm.get("name", ""),
                        "system_identity": identity.get("principalId", "") if "SystemAssigned" in kinds else "",
                        "user_identities": sorted(_key(i) for i in identity.get("userAssignedIdentities") or {}),
                        "nics": [nics[n] for n in attached if n in nics]})
        return out

    def _clusters(self) -> list[dict]:
        out = []
        for c in self._list("ManagedClusters_List"):
            p = c.get("properties") or {}
            api = p.get("apiServerAccessProfile") or {}
            aad = p.get("aadProfile") or {}
            out.append({"id": _key(c.get("id", "")), "name": c.get("name", ""), "fqdn": p.get("fqdn", ""),
                        "private_fqdn": p.get("privateFQDN", ""), "version": p.get("kubernetesVersion", ""),
                        "identity": (c.get("identity") or {}).get("principalId", ""),
                        "private": bool(api.get("enablePrivateCluster")) or p.get("publicNetworkAccess") == "Disabled",
                        "authorized_ip_ranges": list(api.get("authorizedIPRanges") or []),
                        "local_accounts_disabled": bool(p.get("disableLocalAccounts")),
                        "entra": bool(aad.get("managed")), "azure_rbac": bool(aad.get("enableAzureRBAC")),
                        "oidc_issuer": (p.get("oidcIssuerProfile") or {}).get("issuerURL", ""),
                        "workload_identity": bool(((p.get("securityProfile") or {}).get("workloadIdentity") or {})
                                                  .get("enabled")),
                        "kubelet_identity": ((p.get("identityProfile") or {}).get("kubeletidentity") or {})
                        .get("objectId", ""),
                        "node_resource_group": p.get("nodeResourceGroup", "")})
        return out

    def _private_endpoints(self) -> dict[str, str] | None:
        """The subnet of each private endpoint of the subscription, by the endpoint's id. None when they cannot be
        listed: what a closed resource lets in is then not fully known."""
        before = len(self.errors)
        found = {_key(e.get("id", "")): _key(((e.get("properties") or {}).get("subnet") or {}).get("id", ""))
                 for e in self._list("PrivateEndpoints_ListBySubscription")}
        return None if len(self.errors) > before else found

    @staticmethod
    def _lets_in(properties: dict, endpoints: dict[str, str] | None) -> dict:
        """Who a storage account or a key vault lets in when it is closed to public networks: the subnets of its
        virtual network rules (the rule of a subnet that was deleted, or that is not in place yet, does not count),
        its address ranges, and its approved private endpoints with their subnet when the endpoint is in this
        subscription."""
        acls = properties.get("networkAcls") or {}
        approved = [_key(((c.get("properties") or {}).get("privateEndpoint") or {}).get("id", ""))
                    for c in properties.get("privateEndpointConnections") or []
                    if str((((c.get("properties") or {}).get("privateLinkServiceConnectionState") or {}).get("status")
                            or "")).lower() == "approved"]
        return {
            "default_action": acls.get("defaultAction", ""), "bypass": acls.get("bypass") or "",
            "allowed_subnets": sorted(_key(r.get("id", "")) for r in acls.get("virtualNetworkRules") or []
                                      if r.get("id") and str(r.get("state") or "Succeeded").lower() == "succeeded"),
            "allowed_addresses": sorted(r["value"] for r in acls.get("ipRules") or [] if r.get("value")),
            "private_endpoints": [{"id": e, "subnet": (endpoints or {}).get(e, "")} for e in sorted(approved)],
            **({"private_endpoints_not_read": True} if endpoints is None else {})}

    def _storage(self, endpoints: dict[str, str] | None = None) -> list[dict]:
        out = []
        for a in self._list("StorageAccounts_List"):
            p = a.get("properties") or {}
            containers = self._list("BlobContainers_List", resourceGroupName=_group(a.get("id", "")),
                                    accountName=a.get("name", ""))
            out.append({"id": _key(a.get("id", "")), "name": a.get("name", ""),
                        "allow_blob_public_access": p.get("allowBlobPublicAccess"),
                        "shared_key": p.get("allowSharedKeyAccess") is not False,   # null is equivalent to true
                        "public_network_access": p.get("publicNetworkAccess", ""),
                        **self._lets_in(p, endpoints),
                        "https_only": p.get("supportsHttpsTrafficOnly"),
                        "containers": [{"name": c.get("name", ""),
                                        "public_access": (c.get("properties") or {}).get("publicAccess") or "None"}
                                       for c in containers]})
        return out

    def _vaults(self, endpoints: dict[str, str] | None = None) -> list[dict]:
        return [{"id": _key(v.get("id", "")), "name": v.get("name", ""),
                 "rbac": bool((v.get("properties") or {}).get("enableRbacAuthorization")),
                 "public_network_access": (v.get("properties") or {}).get("publicNetworkAccess", ""),
                 **self._lets_in(v.get("properties") or {}, endpoints),
                 "access_policies": [{"object_id": p.get("objectId", ""),
                                      "secrets": list((p.get("permissions") or {}).get("secrets") or []),
                                      "keys": list((p.get("permissions") or {}).get("keys") or [])}
                                     for p in (v.get("properties") or {}).get("accessPolicies") or []]}
                for v in self._list("Vaults_ListBySubscription")]

    def _registries(self) -> dict:
        """``registries``: who may pull from and connect to each registry. ``image_scan``: whether a Defender for Cloud
        plan of the subscription looks for flaws in the images; None when the plans could not be read. The plans are
        only asked for when there is a registry."""
        out = []
        for r in self._list("Registries_List"):
            p = r.get("properties") or {}
            out.append({"id": _key(r.get("id", "")), "name": r.get("name", ""), "login_server": p.get("loginServer", ""),
                        "admin_user": p.get("adminUserEnabled") is True,
                        "anonymous_pull": p.get("anonymousPullEnabled") is True,
                        "public_network_access": p.get("publicNetworkAccess", ""),
                        "default_action": (p.get("networkRuleSet") or {}).get("defaultAction", "")})
        if not out:
            return {"registries": out}
        before = len(self.errors)
        plans = self._list("Pricings_List", scopeId=f"subscriptions/{self.subscription}")
        return {"registries": out, "image_scan": None if self.errors[before:] else any(scans_images(p) for p in plans)}

    def _directory(self, assignments: list[dict]) -> dict:
        """``entra``: applications, service principals, directory roles and names read from Microsoft Graph, or
        None with ``entra_not_read`` saying why. The rest of the inventory does not depend on it."""
        if self.entra is None:
            return {"entra": None, "entra_not_read": "not asked for"}
        if not self.entra.token and not self.endpoint:
            return {"entra": None, "entra_not_read": "no Microsoft Graph token (AISEC_GRAPH_TOKEN, or the Azure CLI)"}
        got = self.entra.collect({a["principal_id"]: a["principal_type"] for a in assignments if a["principal_id"]})
        self.errors.extend(self.entra.errors)
        self.requests.extend(self.entra.requests)
        return {"entra": got} if got is not None else {"entra": None, "entra_not_read": "Microsoft Graph refused the request"}

    def collect(self) -> dict:
        assignments = [{"principal_id": (a.get("properties") or {}).get("principalId", ""),
                        "principal_type": (a.get("properties") or {}).get("principalType", ""),
                        "role_id": _role_id((a.get("properties") or {}).get("roleDefinitionId", "")),
                        "scope": (a.get("properties") or {}).get("scope", ""),
                        "conditional": bool((a.get("properties") or {}).get("condition"))}
                       for a in self._list("RoleAssignments_ListForSubscription")]
        eligible = self._eligible()
        held = assignments + eligible["eligible_assignments"]
        nsgs, subnets, nics, balancers, gateways = self._network()
        endpoints = self._private_endpoints()
        inv = {"format": FORMAT, "cloud": "azure", "subscription": self.subscription,
               # which Azure cloud was read, when it is not the public one
               **({"azure_cloud": self.cloud} if self.cloud != azure_clouds.PUBLIC else {}),
               "role_assignments": assignments, **eligible, "role_definitions": self._roles(held),
               "identities": self._identities(), "nsgs": nsgs, "vms": self._vms(nics),
               "scale_sets": self._scale_sets(subnets), "load_balancers": balancers,
               "application_gateways": gateways, "peerings": self.peerings,
               "aks_clusters": self._clusters(), "storage_accounts": self._storage(endpoints),
               "key_vaults": self._vaults(endpoints), **self._registries(),
               **self._directory(held), "errors": self.errors}
        for e in self.errors:
            log.warning("recon azure: %s answered %s %s", e["call"], e["status"], e["reason"])
        return inv


@register("recon-azure", keys={"subscription", "endpoint", "entra", "cloud"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``recon-azure``: read-only Azure subscription inventory -> attack paths (``subscription``; ``endpoint`` for
    the lab; ``entra: false`` to leave Microsoft Entra ID unread; ``cloud``: usgov, usgov-dod or china for a
    subscription of a national cloud)."""
    recon = AzureRecon(subscription=spec["subscription"], endpoint=spec.get("endpoint"),
                       entra=spec.get("entra", True) is not False, cloud=spec.get("cloud"))
    if not recon.endpoint and not recon.token:
        raise RuntimeError("no Azure access token: set AISEC_AZURE_TOKEN or log in with the Azure CLI")
    write_inventory(ctx.out, recon.collect())
    return ctx.out
