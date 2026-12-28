"""Read-only inventory of a GCP project for the attack graph (``aisec recon gcp``).

Plain REST calls on the contract Google publishes in its API Discovery documents: ``CALLS`` is the list of methods,
and tests/fixtures/gcp/discovery-extract.json (scripts/gcp_discovery_extract.py) holds their paths and response
schemas. Every call is a ``list``, a ``get``, a ``getIamPolicy`` or ``getAncestry`` (reads, although some are
POST): the identity needs Viewer and Security Reviewer, nothing that writes. What applies to the project from
above (the allow policies of its folders and organization, the deny policies attached at each level) is read when
the identity may; the levels that could not be read are listed in ``not_read``.

The inventory keeps names, flags and counts. A service-account key is its age, never its data; instance metadata
(startup scripts) is read only to name the kind of credential found in it.

The access token comes from ``AISEC_GCP_TOKEN`` or from ``gcloud auth print-access-token``.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import requests

from aisec.collectors.base import Context, register
from aisec.collectors.cloud.aws import USER_DATA_SECRETS
from aisec.core import net
from aisec.core.inventory import write_inventory
from aisec.core.targets import program
from aisec.paths import FORMAT
from aisec.paths.gcp import DEFAULT_COMPUTE_SA, WATCHED, condition_state

log = logging.getLogger(__name__)

HOSTS = {
    "iam": "https://iam.googleapis.com/",
    "iam2": "https://iam.googleapis.com/",                    # IAM v2: deny policies
    "crm": "https://cloudresourcemanager.googleapis.com/",
    "crm3": "https://cloudresourcemanager.googleapis.com/",   # Resource Manager v3: folders and organizations
    "compute": "https://compute.googleapis.com/",
    "container": "https://container.googleapis.com/",
    "storage": "https://storage.googleapis.com/",
    "secretmanager": "https://secretmanager.googleapis.com/",
    "artifactregistry": "https://artifactregistry.googleapis.com/",
    "cloudidentity": "https://cloudidentity.googleapis.com/",   # Cloud Identity: who is in a group
    "serviceusage": "https://serviceusage.googleapis.com/",     # Service Usage: is Vertex AI turned on
}
MAX_GROUPS = 50      # groups whose members are read
MAX_MEMBERS = 500    # members kept per group; a larger group is said to be read in part
# method id -> (HTTP verb, path): the same as the Discovery documents (a test compares them)
CALLS = {
    "crm.projects.get": ("GET", "v1/projects/{projectId}"),
    "crm.projects.getIamPolicy": ("POST", "v1/projects/{resource}:getIamPolicy"),
    "crm.projects.getAncestry": ("POST", "v1/projects/{projectId}:getAncestry"),
    "crm3.folders.getIamPolicy": ("POST", "v3/folders/{foldersId}:getIamPolicy"),
    "crm3.organizations.getIamPolicy": ("POST", "v3/organizations/{organizationsId}:getIamPolicy"),
    "iam2.policies.listPolicies": ("GET", "v2/policies/{policiesId}/{policiesId1}"),
    "iam2.policies.get": ("GET", "v2/policies/{policiesId}/{policiesId1}/{policiesId2}"),
    "iam.projects.serviceAccounts.list": ("GET", "v1/projects/{projectsId}/serviceAccounts"),
    "iam.projects.serviceAccounts.keys.list": ("GET", "v1/projects/{projectsId}/serviceAccounts/{serviceAccountsId}/keys"),
    "iam.projects.serviceAccounts.getIamPolicy":
        ("POST", "v1/projects/{projectsId}/serviceAccounts/{serviceAccountsId}:getIamPolicy"),
    "iam.roles.get": ("GET", "v1/roles/{rolesId}"),
    "iam.projects.roles.get": ("GET", "v1/projects/{projectsId}/roles/{rolesId}"),
    "iam.organizations.roles.get": ("GET", "v1/organizations/{organizationsId}/roles/{rolesId}"),
    "compute.firewalls.list": ("GET", "compute/v1/projects/{project}/global/firewalls"),
    # the hierarchical and the global network firewall policies that apply to each network of the project
    # the direct members of the groups the bindings name
    "cloudidentity.groups.lookup": ("GET", "v1/groups:lookup"),
    "cloudidentity.groups.memberships.list": ("GET", "v1/groups/{groupsId}/memberships"),
    "compute.networks.list": ("GET", "compute/v1/projects/{project}/global/networks"),
    "compute.networks.getEffectiveFirewalls": (
        "GET", "compute/v1/projects/{project}/global/networks/{network}/getEffectiveFirewalls"),
    "compute.regionNetworkFirewallPolicies.getEffectiveFirewalls": (
        "GET", "compute/v1/projects/{project}/regions/{region}/firewallPolicies/getEffectiveFirewalls"),
    "compute.instances.getEffectiveFirewalls": (
        "GET", "compute/v1/projects/{project}/zones/{zone}/instances/{instance}/getEffectiveFirewalls"),
    # the firewall policy associated to a folder or the organization (asked only when several hierarchical
    # policies apply to a network: their order is the order of their nodes)
    "compute.firewallPolicies.listAssociations": ("GET", "compute/v1/locations/global/firewallPolicies/listAssociations"),
    "compute.instances.aggregatedList": ("GET", "compute/v1/projects/{project}/aggregated/instances"),
    "container.projects.locations.clusters.list": ("GET", "v1/projects/{projectsId}/locations/{locationsId}/clusters"),
    "storage.buckets.list": ("GET", "storage/v1/b"),
    "storage.buckets.getIamPolicy": ("GET", "storage/v1/b/{bucket}/iam"),
    "secretmanager.projects.secrets.list": ("GET", "v1/projects/{projectsId}/secrets"),
    "secretmanager.projects.secrets.getIamPolicy": ("GET", "v1/projects/{projectsId}/secrets/{secretsId}:getIamPolicy"),
    # image registries, asked place by place (a region or a multi-region)
    "artifactregistry.projects.locations.list": ("GET", "v1/projects/{projectsId}/locations"),
    "artifactregistry.projects.locations.repositories.list": (
        "GET", "v1/projects/{projectsId}/locations/{locationsId}/repositories"),
    "artifactregistry.projects.locations.repositories.getIamPolicy": (
        "GET", "v1/projects/{projectsId}/locations/{locationsId}/repositories/{repositoriesId}:getIamPolicy"),
    "serviceusage.services.get": ("GET", "v1/{v1Id}/{v1Id1}/services/{servicesId}"),
}
VERTEX = "aiplatform.googleapis.com"
REGISTRY = "artifactregistry.googleapis.com"
HOLDERS = ("service_accounts", "buckets", "secrets", "repositories")   # what has an IAM policy of its own in the inventory
POLICY_VERSION = 3   # the version that shows conditional role bindings
DENY_KIND = "denypolicies"
ATTACHMENT = "cloudresourcemanager.googleapis.com/{}"   # full resource name a deny policy is attached to


def access_token() -> str:
    """AISEC_GCP_TOKEN, else the gcloud CLI's token. Empty when neither is there."""
    token = os.getenv("AISEC_GCP_TOKEN", "").strip()
    if token or not shutil.which("gcloud"):
        return token
    try:
        done = subprocess.run([program("gcloud"), "auth", "print-access-token"], capture_output=True,
                              encoding="utf-8", errors="replace", timeout=30,
                              check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def _audit_logs(policy: dict | None) -> list[dict] | None:
    """The Data Access audit logs an IAM policy turns on (``auditConfigs``): service, type of log, and the identities
    whose calls are left out. None when the policy could not be read."""
    if policy is None:
        return None
    return [{"service": str(config.get("service") or ""), "type": str(entry.get("logType") or ""),
             "exempted": sorted(map(str, entry.get("exemptedMembers") or []))}
            for config in policy.get("auditConfigs") or [] for entry in config.get("auditLogConfigs") or []]


def _bindings(policy: dict | None, now: datetime | None = None) -> list[dict]:
    """Role bindings as the graph reads them. A condition keeps its title and expression, and what it comes to
    at collection time when it only bounds the time (``condition_state``)."""
    out = []
    for b in (policy or {}).get("bindings") or []:
        entry = {"role": b.get("role", ""), "members": sorted(b.get("members") or []),
                 "conditional": bool(b.get("condition"))}
        if b.get("condition"):
            expression = str(b["condition"].get("expression") or "")
            entry["condition"] = {"title": str(b["condition"].get("title") or ""), "expression": expression,
                                  "state": condition_state(expression, now or datetime.now(timezone.utc))}
        out.append(entry)
    return out


def _last(url: str) -> str:
    return url.rstrip("/").rsplit("/", 1)[-1]


class GcpRecon:
    """``endpoint`` sends every API to one base URL (the lab server, an emulator); no token is sent then unless
    one is given."""

    def __init__(self, project: str, endpoint: str | None = None, token: str | None = None,
                 session: requests.Session | None = None, timeout: int = 30, now: datetime | None = None):
        self.project = project
        self.endpoint = endpoint.rstrip("/") + "/" if endpoint else None
        self.token = token if token is not None else ("" if endpoint else access_token())
        self.session = session or net.Session()
        self.timeout = timeout
        self.now = now or datetime.now(timezone.utc)
        self.errors: list[dict] = []
        self.requests: list[tuple[str, str]] = []   # (method id, URL path) of every call made

    def _call(self, method: str, params: dict | None = None, query: dict | None = None,
              body: dict | None = None) -> dict | None:
        verb, template = CALLS[method]
        path = template.format(**{k: quote(str(v), safe="") for k, v in (params or {}).items()})
        url = (self.endpoint or HOSTS[method.split(".", 1)[0]]) + path
        self.requests.append((method, path))
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        try:
            r = self.session.request(verb, url, params=query, json=body if verb == "POST" else None, headers=headers,
                                     timeout=self.timeout)
        except requests.RequestException as e:
            self.errors.append({"call": method, "status": 0, "reason": type(e).__name__})
            return None
        if r.status_code != 200:
            reason = ""
            try:
                reason = str(((r.json() or {}).get("error") or {}).get("status") or "")
            except ValueError:
                pass
            self.errors.append({"call": method, "status": r.status_code, "reason": reason})
            return None
        try:
            return r.json()
        except ValueError:
            self.errors.append({"call": method, "status": 200, "reason": "not JSON"})
            return None

    def _pages(self, method: str, key: str, params: dict | None = None, query: dict | None = None) -> list:
        items: list = []
        query = dict(query or {})
        while True:
            page = self._call(method, params, query)
            if page is None:
                return items
            got = page.get(key) or []
            items.extend(got.items() if isinstance(got, dict) else got)   # aggregated lists are maps by scope
            if not page.get("nextPageToken"):
                return items
            query["pageToken"] = page["nextPageToken"]

    def _age_days(self, stamp: str) -> int:
        try:
            return max((self.now - datetime.fromisoformat(stamp.replace("Z", "+00:00"))).days, 0)
        except (ValueError, TypeError):
            return 0

    def _expired(self, stamp: str) -> bool:
        try:
            return datetime.fromisoformat(stamp.replace("Z", "+00:00")) < self.now
        except (ValueError, TypeError, AttributeError):
            return False

    def _service_accounts(self) -> list[dict]:
        out = []
        for sa in self._pages("iam.projects.serviceAccounts.list", "accounts", {"projectsId": self.project}):
            email = sa.get("email", "")
            ids = {"projectsId": self.project, "serviceAccountsId": email}
            keys = (self._call("iam.projects.serviceAccounts.keys.list", ids, {"keyTypes": "USER_MANAGED"}) or {})
            policy = self._call("iam.projects.serviceAccounts.getIamPolicy", ids,
                                {"options.requestedPolicyVersion": POLICY_VERSION})
            out.append({"email": email, "name": sa.get("displayName", ""), "disabled": bool(sa.get("disabled")),
                        "default": email.endswith(DEFAULT_COMPUTE_SA),
                        "keys": [{"age_days": self._age_days(k.get("validAfterTime", "")),
                                  "expired": self._expired(k.get("validBeforeTime", "")),
                                  "disabled": bool(k.get("disabled"))} for k in keys.get("keys") or []],
                        "bindings": _bindings(policy, self.now)})
        return out

    def _role(self, role: str) -> list[str] | None:
        """The watched permissions of a role (predefined or custom of this project); None when it cannot be read."""
        if role.startswith("roles/"):
            got = self._call("iam.roles.get", {"rolesId": role.split("/", 1)[1]})
        elif role.startswith(f"projects/{self.project}/roles/"):
            got = self._call("iam.projects.roles.get", {"projectsId": self.project, "rolesId": _last(role)})
        elif role.startswith("organizations/") and role.count("/") == 3:   # needs access on the organization
            got = self._call("iam.organizations.roles.get",
                             {"organizationsId": role.split("/")[1], "rolesId": _last(role)})
        else:
            return None
        return None if got is None else sorted(WATCHED & set(got.get("includedPermissions") or []))

    def _firewalls(self) -> list[dict]:
        def ports(entries):
            return [{"protocol": str(e.get("IPProtocol", "")).lower(), "ports": list(e.get("ports") or [])}
                    for e in entries or []]

        return [{"name": f.get("name", ""), "network": _last(f.get("network", "")),
                 "direction": f.get("direction") or "INGRESS", "disabled": bool(f.get("disabled")),
                 "priority": f.get("priority", 1000), "source_ranges": list(f.get("sourceRanges") or []),
                 "target_tags": list(f.get("targetTags") or []),
                 "target_service_accounts": list(f.get("targetServiceAccounts") or []),
                 "allowed": ports(f.get("allowed")), "denied": ports(f.get("denied"))}
                for f in self._pages("compute.firewalls.list", "items", {"project": self.project})]

    def _groups(self, emails: list[str]) -> dict[str, dict]:
        """The direct members of the groups the bindings and the deny policies name, through the Cloud Identity API:
        the group is looked up by its address, then its memberships are listed. A member is kept as the IAM
        member it is (``user:``, ``serviceAccount:``, ``group:``); other kinds (devices, shared drives) are left
        out. Reading memberships takes a Groups administrator role or the ownership of the group: a refusal is
        the common case, so it is asked once and every group is then said not to be read."""
        kinds = {"USER": "user", "SERVICE_ACCOUNT": "serviceAccount", "GROUP": "group"}
        out: dict[str, dict] = {}
        refused = False
        for email in emails[:MAX_GROUPS]:
            if refused:
                out[email] = {"members_not_read": True}
                continue
            before = len(self.errors)
            found = self._call("cloudidentity.groups.lookup", query={"groupKey.id": email})
            name = str((found or {}).get("name") or "")
            if not name.startswith("groups/"):
                refused = bool(self.errors[before:]) and self.errors[-1]["status"] in (0, 401, 403)
                if self.errors[before:] and self.errors[-1]["status"] == 404:
                    del self.errors[before:]      # a group that is not found, or not visible to the caller: not an error
                out[email] = {"members_not_read": True}
                continue
            before = len(self.errors)
            listed = self._pages("cloudidentity.groups.memberships.list", "memberships", {"groupsId": name[len("groups/"):]},
                                 {"view": "FULL", "pageSize": "500"})
            if self.errors[before:]:
                out[email] = {"members_not_read": True}
                continue
            members = sorted({f"{kinds[m.get('type')]}:{(m.get('preferredMemberKey') or {}).get('id', '')}"
                              for m in listed if m.get("type") in kinds and (m.get("preferredMemberKey") or {}).get("id")})
            out[email] = {"members": members[:MAX_MEMBERS], **({"members_truncated": True} if len(members) > MAX_MEMBERS else {})}
        out.update({email: {"members_not_read": True} for email in emails[MAX_GROUPS:]})
        return out

    def _firewall_policies(self, instances: list[dict]) -> list[dict]:
        """Per network of the project: its enforcement order and the firewall policies that apply to it. Globally,
        as networks.getEffectiveFirewalls gives them (hierarchical policies of the organization and the folders,
        global network policies); and per region where the project has an instance in the network, as
        regionNetworkFirewallPolicies.getEffectiveFirewalls gives them (the same, plus the regional network and
        regional system policies of that region: Google's reference sends to that method for those). Of a rule:
        its action, what it matches and whom it targets, and the names of the source parameters that are not
        address ranges."""
        other = ("srcAddressGroups", "srcFqdns", "srcRegionCodes", "srcThreatIntelligences", "srcSecureTags", "srcNetworks")

        def rule(r: dict) -> dict:
            match = r.get("match") or {}
            return {"name": r.get("ruleName", ""), "priority": r.get("priority", 0), "action": r.get("action", ""),
                    "direction": r.get("direction") or "INGRESS", "disabled": bool(r.get("disabled")),
                    "source_ranges": list(match.get("srcIpRanges") or []),
                    "source_type": match.get("srcNetworkType") or match.get("srcNetworkContext") or "",
                    "other_sources": [name for name in other if match.get(name)],
                    "destination_ranges": bool(match.get("destIpRanges")),
                    "layer4": [{"protocol": str(l4.get("ipProtocol", "")).lower(), "ports": list(l4.get("ports") or [])}
                               for l4 in match.get("layer4Configs") or []],
                    "target_networks": [_last(n) for n in r.get("targetResources") or []],
                    "target_service_accounts": list(r.get("targetServiceAccounts") or []),
                    "target_secure_tags": len(r.get("targetSecureTags") or [])}

        def policies(got: dict | None) -> list[dict]:
            return [{"name": p.get("name", ""), "short_name": p.get("shortName") or p.get("displayName") or "",
                     "type": p.get("type", ""), "priority": p.get("priority"),
                     "rules": [rule(r) for r in p.get("rules") or []]} for p in (got or {}).get("firewallPolicys") or []]

        out = []
        for network in self._pages("compute.networks.list", "items", {"project": self.project}):
            name = network.get("name", "")
            got = self._call("compute.networks.getEffectiveFirewalls", {"project": self.project, "network": name})
            regional = {}
            # the regions where an instance of the project is in this network: the region of its subnetwork
            for region in sorted({i["region"] for i in instances if name in i["networks"] and i.get("region")}):
                there = self._call("compute.regionNetworkFirewallPolicies.getEffectiveFirewalls",
                                   {"project": self.project, "region": region},
                                   query={"network": network.get("selfLink") or name})
                regional[region] = {"not_read": True} if there is None else {"policies": policies(there)}
            out.append({"network": name,
                        "order": network.get("networkFirewallPolicyEnforcementOrder") or "AFTER_CLASSIC_FIREWALL",
                        **({"not_read": True} if got is None else {}), "policies": policies(got),
                        "regional": regional})
        return out

    def _tag_rules(self, instances: list[dict], settings: list[dict]) -> None:
        """Which firewall policy rules with secure tag targets apply to an instance. The tags bound to an instance
        are not read; instances.getEffectiveFirewalls is asked instead, for an interface: Google's reference says
        of its rules "Only rules that target the specific VM instance are returned" when targets are specified.
        Asked only for the instances that have a public address, in a network where a rule has such targets. Each
        gets ``tag_rules``: [policy name, rule priority] of the rules with secure tag targets that came back."""
        tagged = {s["network"] for s in settings
                  for pol in [*s.get("policies", []), *(p for there in (s.get("regional") or {}).values()
                                                         for p in there.get("policies") or [])]
                  if any(r.get("target_secure_tags") for r in pol.get("rules", []))}
        for inst in instances:
            if not inst.get("public_nics") or not tagged & set(inst.get("networks") or []):
                continue
            rules: set[tuple[str, int]] = set()
            for nic in inst["public_nics"]:
                got = self._call("compute.instances.getEffectiveFirewalls",
                                 {"project": self.project, "zone": inst["zone"], "instance": inst["name"]},
                                 query={"networkInterface": nic})
                if got is None:
                    inst["tag_rules_not_read"] = True
                    break
                rules |= {(p.get("name", ""), r.get("priority", 0)) for p in got.get("firewallPolicys") or []
                          for r in p.get("rules") or [] if r.get("targetSecureTags")}
            if not inst.get("tag_rules_not_read"):
                inst["tag_rules"] = [list(rule) for rule in sorted(rules)]

    def _instances(self) -> list[dict]:
        out = []
        for _scope, scoped in self._pages("compute.instances.aggregatedList", "items", {"project": self.project}):
            for i in (scoped or {}).get("instances") or []:
                nics = i.get("networkInterfaces") or []
                sa = (i.get("serviceAccounts") or [{}])[0]
                text = "\n".join(str(item.get("value", "")) for item in (i.get("metadata") or {}).get("items") or [])
                out.append({"name": i.get("name", ""), "zone": _last(i.get("zone", "")), "status": i.get("status", ""),
                            "tags": list((i.get("tags") or {}).get("items") or []),
                            "networks": sorted({_last(n.get("network", "")) for n in nics if n.get("network")}),
                            # from the URL of its first subnetwork (.../regions/REGION/subnetworks/NAME)
                            "region": next((m.group(1) for n in nics
                                            for m in [re.search(r"/regions/([^/]+)/subnetworks/", n.get("subnetwork") or "")]
                                            if m), ""),
                            "private_ip": next((n["networkIP"] for n in nics if n.get("networkIP")), ""),
                            "public_ips": sorted({c["natIP"] for n in nics for c in n.get("accessConfigs") or []
                                                  if c.get("natIP")}),
                            # the interfaces that have a public address, by name (nic0...)
                            "public_nics": sorted({n.get("name", "") for n in nics if n.get("name") and any(
                                c.get("natIP") for c in n.get("accessConfigs") or [])}),
                            "service_account": sa.get("email", ""), "scopes": list(sa.get("scopes") or []),
                            # kinds only, never the values
                            "metadata_secrets": sorted(k for k, rx in USER_DATA_SECRETS.items() if rx.search(text))})
        return out

    def _clusters(self) -> list[dict]:
        got = self._call("container.projects.locations.clusters.list",
                         {"projectsId": self.project, "locationsId": "-"}) or {}
        out = []
        for c in got.get("clusters") or []:
            ip = (c.get("controlPlaneEndpointsConfig") or {}).get("ipEndpointsConfig")
            private = c.get("privateClusterConfig") or {}
            if ip is not None:   # the current field; privateClusterConfig.enablePrivateEndpoint is its deprecated mirror
                public = bool(ip.get("enabled", True)) and bool(ip.get("enablePublicEndpoint", True))
                networks = ip.get("authorizedNetworksConfig") or c.get("masterAuthorizedNetworksConfig") or {}
            else:
                public = not private.get("enablePrivateEndpoint")
                networks = c.get("masterAuthorizedNetworksConfig") or {}
            out.append({
                "name": c.get("name", ""), "location": c.get("location", ""), "endpoint": c.get("endpoint", ""),
                "private_endpoint": private.get("privateEndpoint") or (ip or {}).get("privateEndpoint") or "",
                "version": c.get("currentMasterVersion", ""), "public": public,
                "authorized_networks": {"enabled": bool(networks.get("enabled")),
                                        "cidrs": [b.get("cidrBlock", "") for b in networks.get("cidrBlocks") or []]},
                "workload_pool": (c.get("workloadIdentityConfig") or {}).get("workloadPool", ""),
                "legacy_abac": bool((c.get("legacyAbac") or {}).get("enabled")),
                "autopilot": bool((c.get("autopilot") or {}).get("enabled")),
                "node_pools": [{"name": p.get("name", ""),
                                "service_account": (p.get("config") or {}).get("serviceAccount") or "default",
                                "scopes": list((p.get("config") or {}).get("oauthScopes") or []),
                                "metadata_mode": ((p.get("config") or {}).get("workloadMetadataConfig") or {})
                                .get("mode") or "MODE_UNSPECIFIED"} for p in c.get("nodePools") or []]})
        return out

    def _buckets(self) -> list[dict]:
        out = []
        for b in self._pages("storage.buckets.list", "items", query={"project": self.project}):
            iam = b.get("iamConfiguration") or {}
            policy = self._call("storage.buckets.getIamPolicy", {"bucket": b.get("name", "")},
                                {"optionsRequestedPolicyVersion": POLICY_VERSION})
            out.append({"name": b.get("name", ""), "location": b.get("location", ""),
                        "public_access_prevention": iam.get("publicAccessPrevention", ""),
                        "uniform": bool((iam.get("uniformBucketLevelAccess") or {}).get("enabled")),
                        "bindings": _bindings(policy, self.now)})
        return out

    def _secrets(self) -> list[dict]:
        out = []
        for s in self._pages("secretmanager.projects.secrets.list", "secrets", {"projectsId": self.project}):
            name = _last(s.get("name", ""))
            policy = self._call("secretmanager.projects.secrets.getIamPolicy",
                                {"projectsId": self.project, "secretsId": name},
                                {"options.requestedPolicyVersion": POLICY_VERSION})
            out.append({"name": name, "bindings": _bindings(policy, self.now)})   # the name and who reads it, never a version
        return out

    def _service(self, name: str) -> str | None:
        """ENABLED or DISABLED: is an API turned on in the project. None when it could not be read."""
        got = self._call("serviceusage.services.get", {"v1Id": "projects", "v1Id1": self.project, "servicesId": name})
        return str(got.get("state") or "") if got else None

    def _repositories(self) -> list[dict]:
        """The repositories of Artifact Registry: who may read and write them, and for the container images whether
        a tag can be moved and whether Google scans what is pushed."""
        out = []
        if self._service(REGISTRY) == "DISABLED":
            return out
        call = "artifactregistry.projects.locations"
        for place in self._pages(call + ".list", "locations", {"projectsId": self.project}):
            ids = {"projectsId": self.project, "locationsId": place.get("locationId", "")}
            for r in self._pages(call + ".repositories.list", "repositories", ids):
                name = _last(r.get("name", ""))
                policy = self._call(call + ".repositories.getIamPolicy", {**ids, "repositoriesId": name},
                                    {"options.requestedPolicyVersion": POLICY_VERSION})
                out.append({"name": f"{ids['locationsId']}/{name}", "format": r.get("format", ""),
                            "mode": r.get("mode", "").removesuffix("_REPOSITORY"),
                            "immutable_tags": bool((r.get("dockerConfig") or {}).get("immutableTags")),
                            "scan": (r.get("vulnerabilityScanningConfig") or {}).get("enablementState", ""),
                            "bindings": _bindings(policy, self.now)})
        return out

    def _ancestors(self) -> list[dict]:
        """The folders and the organization above the project, nearest first, each with the role bindings set on
        it (``bindings`` is None when the identity may not read that policy: they apply to the project all the
        same, so the graph is then missing them and the inventory says so)."""
        got = self._call("crm.projects.getAncestry", {"projectId": self.project}, body={})
        out = []
        for a in (got or {}).get("ancestor") or []:
            rid = a.get("resourceId") or {}
            kind, ident = str(rid.get("type") or ""), str(rid.get("id") or "")
            if kind not in ("folder", "organization") or not ident:
                continue   # the first entry is the project itself
            method, key = (("crm3.folders.getIamPolicy", "foldersId") if kind == "folder"
                           else ("crm3.organizations.getIamPolicy", "organizationsId"))
            policy = self._call(method, {key: ident}, body={"options": {"requestedPolicyVersion": POLICY_VERSION}})
            out.append({"type": kind, "id": ident,
                        "bindings": None if policy is None else _bindings(policy, self.now),
                        "audit_logs": _audit_logs(policy)})
        return out

    def _deny_policies(self, levels: list[tuple[str, str]]) -> tuple[list[dict], list[str]]:
        """(deny policies attached to the project and its ancestors, the levels whose policies could not be read).
        Listing gives names only; each policy is then read for its rules."""
        found, unread = [], []
        for label, resource in levels:
            point = ATTACHMENT.format(resource)
            before = len(self.errors)
            listed = self._pages("iam2.policies.listPolicies", "policies",
                                 {"policiesId": point, "policiesId1": DENY_KIND})
            if len(self.errors) > before:
                unread.append(label)
            for meta in listed:
                policy = self._call("iam2.policies.get", {"policiesId": point, "policiesId1": DENY_KIND,
                                                          "policiesId2": _last(meta.get("name", ""))})
                if policy is None:
                    unread.append(label) if label not in unread else None
                    continue
                rules = []
                for rule in policy.get("rules") or []:
                    deny = rule.get("denyRule") or {}
                    rules.append({"denied_principals": list(deny.get("deniedPrincipals") or []),
                                  "exception_principals": list(deny.get("exceptionPrincipals") or []),
                                  "denied_permissions": list(deny.get("deniedPermissions") or []),
                                  "exception_permissions": list(deny.get("exceptionPermissions") or []),
                                  "condition": str((deny.get("denialCondition") or {}).get("expression") or "")})
                found.append({"name": _last(policy.get("name", "")), "attached_to": label,
                              "title": policy.get("displayName", ""), "rules": rules})
        return found, unread

    def _associations(self, ancestors: list[dict], settings: list[dict]) -> None:
        """When several hierarchical firewall policies apply to a network, add to each folder and to the
        organization above the project the short names of the firewall policy associated to it
        (``firewall_policies``; None when the identity may not list them): Google evaluates those policies in the
        order of their nodes, and an effective policy and an association both carry "the short name of the firewall
        policy". ``targetResource`` is written as gcloud writes it (``organizations/<id>``, ``folders/<id>``)."""
        def several(policies: list[dict] | None) -> bool:
            return sum(1 for p in policies or [] if p.get("type") == "HIERARCHY") > 1

        if not any(several(s.get("policies")) or any(several((r or {}).get("policies")) for r in (s.get("regional") or {}).values())
                   for s in settings):
            return
        for a in ancestors:
            got = self._call("compute.firewallPolicies.listAssociations", query={"targetResource": f"{a['type']}s/{a['id']}"})
            a["firewall_policies"] = None if got is None else sorted(
                {str(x.get("shortName")) for x in got.get("associations") or [] if x.get("shortName")})

    def collect(self) -> dict:
        project = self._call("crm.projects.get", {"projectId": self.project}) or {}
        policy = self._call("crm.projects.getIamPolicy", {"resource": self.project},
                            body={"options": {"requestedPolicyVersion": POLICY_VERSION}})
        ancestors = self._ancestors()
        deny, deny_unread = self._deny_policies(
            [("project", f"projects/{self.project}")]
            + [(f"{a['type']} {a['id']}", f"{a['type']}s/{a['id']}") for a in ancestors])
        instances = self._instances()
        settings = self._firewall_policies(instances)
        self._tag_rules(instances, settings)
        self._associations(ancestors, settings)
        inv = {"format": FORMAT, "cloud": "gcp", "project": self.project,
               "project_number": str(project.get("projectNumber") or ""),
               "ancestors": ancestors, "deny_policies": deny,
               # what applies to the project but could not be read: the graph is an upper or a lower bound there
               "not_read": [f"allow policy of {a['type']} {a['id']}" for a in ancestors if a["bindings"] is None]
               + [f"deny policies of {label}" for label in deny_unread],
               # who calls a model on Vertex AI is only written when someone turned the Data Access logs on
               "audit_logs": _audit_logs(policy), "vertex_ai": self._service(VERTEX),
               "bindings": _bindings(policy, self.now), "service_accounts": self._service_accounts(),
               "firewalls": self._firewalls(), "firewall_policies": settings,
               "instances": instances, "gke_clusters": self._clusters(),
               "buckets": self._buckets(), "secrets": self._secrets(), "repositories": self._repositories()}
        # the groups a binding or a deny rule names: their direct members
        everywhere = [*inv["bindings"], *(b for a in ancestors for b in a["bindings"] or []),
                      *(b for kind in HOLDERS for item in inv[kind] for b in item["bindings"])]
        named = {m.partition(":")[2] for b in everywhere for m in b.get("members", []) if m.startswith("group:")}
        named |= {p.rsplit("/", 1)[-1] for d in deny for rule in d.get("rules") or []
                  for p in [*(rule.get("denied_principals") or []), *(rule.get("exception_principals") or [])]
                  if p.startswith("principalSet://goog/group/")}
        inv["groups"] = self._groups(sorted(named)) if named else {}
        bound = {b["role"] for b in inv["bindings"]} | {b["role"] for a in ancestors for b in a["bindings"] or []}
        for kind in HOLDERS:
            bound |= {b["role"] for item in inv[kind] for b in item["bindings"]}
        roles = {role: self._role(role) for role in sorted(bound) if role}
        inv["roles"] = {role: perms for role, perms in roles.items() if perms is not None}
        inv["errors"] = self.errors
        for e in self.errors:
            log.warning("recon gcp: %s answered %s %s", e["call"], e["status"], e["reason"])
        return inv


@register("recon-gcp", keys={"project", "endpoint"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``recon-gcp``: read-only GCP project inventory -> attack paths (``project``; ``endpoint`` for the lab)."""
    recon = GcpRecon(project=spec["project"], endpoint=spec.get("endpoint"))
    if not recon.endpoint and not recon.token:
        raise RuntimeError("no GCP access token: set AISEC_GCP_TOKEN or log in with gcloud")
    write_inventory(ctx.out, recon.collect())
    return ctx.out
