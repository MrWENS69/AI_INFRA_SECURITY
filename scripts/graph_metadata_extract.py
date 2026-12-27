"""Rebuild tests/fixtures/azure/graph-extract.json from Microsoft Graph's public metadata.

``aisec recon azure`` reads Microsoft Entra ID through Microsoft Graph v1.0. Graph publishes its contract as an
OData metadata document (https://graph.microsoft.com/v1.0/$metadata, public, no token): entity sets, entity
types, their properties and navigation properties. This script keeps the part the collector uses: for each
request, the path (walked through the metadata from an entity set or a singleton), whether it answers a list or
one object, and the type of each field it selects. A secret's value and its hint are never selected. Tests then check that the collector asks exactly these paths and fields, and that the lab server
only answers with them.

    uv run python scripts/graph_metadata_extract.py            # rewrite the fixture
    uv run python scripts/graph_metadata_extract.py --check    # exit 1 when Microsoft changed a path or a field

The document is parsed with defusedxml (a development dependency).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import requests
from defusedxml import ElementTree

OUT = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "azure" / "graph-extract.json"
URL = "https://graph.microsoft.com/v1.0/$metadata"
EDM = "{http://docs.oasis-open.org/odata/ns/edm}"
CREDENTIAL = ["keyId", "displayName", "startDateTime", "endDateTime"]
# every condition of a Conditional Access policy: the collector says which ones a policy sets
CONDITIONS = ["applications", "authenticationFlows", "clientAppTypes", "clientApplications", "devices",
              "insiderRiskLevels", "locations", "platforms", "servicePrincipalRiskLevels", "signInRiskLevels",
              "userRiskLevels", "users"]
# request -> (path from the service root, with {id} for a key; the fields selected; fields of nested complex types)
REQUESTS: dict[str, tuple[str, list[str], dict[str, list[str]]]] = {
    "applications": ("applications", ["id", "appId", "displayName", "passwordCredentials", "keyCredentials"],
                     {"passwordCredentials": CREDENTIAL, "keyCredentials": [*CREDENTIAL, "type", "usage"]}),
    "application_owners": ("applications/{id}/owners", ["id"], {}),
    "service_principals": ("servicePrincipals",
                           ["id", "appId", "displayName", "servicePrincipalType", "accountEnabled",
                            "passwordCredentials", "keyCredentials"],
                           {"passwordCredentials": CREDENTIAL, "keyCredentials": [*CREDENTIAL, "type", "usage"]}),
    "service_principal_owners": ("servicePrincipals/{id}/owners", ["id"], {}),
    # asked on the Microsoft Graph service principal of the tenant: every principal that was granted one of its
    # application permissions (app roles), in one list
    "graph_app_roles_granted": ("servicePrincipals/{id}/appRoleAssignedTo",
                                ["id", "appRoleId", "principalId", "principalType", "resourceId"], {}),
    # the delegated permissions granted on an API: asked with a filter on the Microsoft Graph service principal
    # (resourceId), which the list supports ("$filter (eq)")
    "graph_delegated_grants": ("oauth2PermissionGrants",
                               ["id", "clientId", "consentType", "principalId", "resourceId", "scope"], {}),
    # one user or group at a time, for the principals the graph names: a tenant's whole directory is never listed
    # userType and creationType: whether the account is a regular member of the tenant (a Conditional Access policy
    # may leave guests and external users out)
    "user": ("users/{id}", ["id", "displayName", "accountEnabled", "userType", "creationType"], {}),
    # isAssignableToRole: a role-assignable group, whose membership takes more than a group permission to change
    "group": ("groups/{id}", ["id", "displayName", "isAssignableToRole"], {}),
    # who is in a group the graph names, nested groups included. Asked without any query option (on this request
    # they need Graph's advanced query mode); only the id is read, and what each member is (its @odata.type)
    "group_members": ("groups/{id}/transitiveMembers", ["id"], {}),
    # what a user registered to sign in with, from the authentication methods report: one user at a time
    "registration": ("reports/authenticationMethods/userRegistrationDetails/{id}",
                     ["id", "isMfaRegistered", "isMfaCapable"], {}),
    # asked once per directory role the graph reads, with a filter on roleDefinitionId, as Microsoft's examples do
    "role_assignments": ("roleManagement/directory/roleAssignments",
                         ["id", "principalId", "roleDefinitionId", "directoryScopeId"], {}),
    # Conditional Access, read when a named user has no second factor: who a policy applies to, on what, from
    # where, and what it asks for. Asked without query option, as in the sample answer of Microsoft's reference,
    # where the authentication strength comes inline
    "conditional_access": ("identity/conditionalAccess/policies", ["id", "displayName", "state", "conditions",
                                                                    "grantControls"], {
        "conditions": CONDITIONS,
        "conditions.users": ["includeUsers", "excludeUsers", "includeGroups", "excludeGroups", "includeRoles",
                             "excludeRoles", "includeGuestsOrExternalUsers", "excludeGuestsOrExternalUsers"],
        "conditions.applications": ["includeApplications", "excludeApplications", "includeUserActions",
                                    "includeAuthenticationContextClassReferences", "applicationFilter"],
        "conditions.locations": ["includeLocations", "excludeLocations"],
        "conditions.platforms": ["includePlatforms", "excludePlatforms"],
        "grantControls": ["operator", "builtInControls", "customAuthenticationFactors", "termsOfUse",
                          "authenticationStrength"],
        "grantControls.authenticationStrength": ["id", "displayName", "requirementsSatisfied"]}),
    # security defaults: on or off
    "security_defaults": ("policies/identitySecurityDefaultsEnforcementPolicy", ["id", "isEnabled"], {}),
    # the named locations, read when a policy names one: what kind each is (see DERIVED)
    "named_locations": ("identity/conditionalAccess/namedLocations", ["id"], {}),
    # Privileged Identity Management for directory roles: who is eligible for a role without holding it
    "eligible_roles": ("roleManagement/directory/roleEligibilityScheduleInstances",
                       ["id", "principalId", "roleDefinitionId", "directoryScopeId", "memberType"], {}),
    # ... and what activating a role asks for: the policy of each directory role with its rules, asked with the
    # filter Microsoft's reference requires and the nested expansion of its example. No $select on this one
    "role_policies": ("policies/roleManagementPolicyAssignments",
                      ["id", "roleDefinitionId", "scopeId", "scopeType", "policy"],
                      {"policy": ["id", "rules"], "policy.rules": ["id"]}),
}
# the types an item of a list may be (its @odata.type), with the fields read of each: they must derive from the
# type of the list, or from the abstract type one of those fields holds
DERIVED = {
    "named_locations": {
        "ipNamedLocation": ["isTrusted", "ipRanges"],
        "countryNamedLocation": ["countryLookupMethod", "countriesAndRegions", "includeUnknownCountriesAndRegions"],
        "iPv4CidrRange": ["cidrAddress"], "iPv6CidrRange": ["cidrAddress"]},
    # the kinds of rule of a role management policy that say what the end user's activation asks for
    "role_policies": {
        "unifiedRoleManagementPolicyEnablementRule": ["enabledRules"],
        "unifiedRoleManagementPolicyApprovalRule": ["setting"],
        "unifiedRoleManagementPolicyAuthenticationContextRule": ["isEnabled"],
        "approvalSettings": ["isApprovalRequired"]},
}


# requests that take no OData query option (Microsoft's reference says so): the whole object comes back, and the
# extract then lists every property of its type, to check the lab's answer
PLAIN = {"registration", "group_members", "conditional_access", "security_defaults", "named_locations"}


class Metadata:
    def __init__(self, xml: str):
        self.types: dict = {}             # qualified type name -> its element
        self.roots: dict[str, str] = {}   # entity set or singleton -> its type
        # defusedxml: no entity expansion, no external entity, whatever the document says
        for schema in ElementTree.fromstring(xml).iter(EDM + "Schema"):
            ns = schema.get("Namespace", "")
            for el in schema:
                if el.tag in (EDM + "EntityType", EDM + "ComplexType"):
                    self.types[f"{ns}.{el.get('Name')}"] = el
                elif el.tag == EDM + "EntityContainer":
                    for item in el:
                        if item.tag == EDM + "EntitySet":
                            self.roots[item.get("Name", "")] = f"Collection({item.get('EntityType')})"
                        elif item.tag == EDM + "Singleton":
                            self.roots[item.get("Name", "")] = item.get("Type", "")

    @staticmethod
    def _name(kind: str) -> tuple[str, bool]:
        many = kind.startswith("Collection(")
        name = kind[len("Collection("):-1] if many else kind
        return ("microsoft.graph." + name[len("graph."):] if name.startswith("graph.") else name), many

    def members(self, type_name: str) -> dict[str, str]:
        """Property and navigation property -> type, through the base types."""
        found: dict[str, str] = {}
        el = self.types.get(type_name)
        while el is not None:
            for child in el:
                if child.tag in (EDM + "Property", EDM + "NavigationProperty") and child.get("Name") not in found:
                    found[child.get("Name", "")] = child.get("Type", "")
            base = el.get("BaseType")
            el = self.types.get(self._name(base)[0]) if base else None
        return found

    def walk(self, path: str) -> tuple[str, bool]:
        """(the entity type a path ends on, is it a collection?): ``applications/{id}/owners`` ->
        (microsoft.graph.directoryObject, True)."""
        first, *rest = path.split("/")
        if first not in self.roots:
            raise SystemExit(f"{path}: {first} is not an entity set or a singleton of the metadata")
        current, many = self._name(self.roots[first])
        for segment in rest:
            if segment == "{id}":
                if not many:
                    raise SystemExit(f"{path}: a key after something that is not a collection")
                many = False
                continue
            members = self.members(current)
            if segment not in members:
                raise SystemExit(f"{path}: {current} has no {segment}")
            current, many = self._name(members[segment])
        return current, many

    def inside(self, type_name: str, dotted: str, where: str) -> str:
        """The type a dotted field ends on: ``conditions.users`` of a policy -> conditionalAccessUsers."""
        current = type_name
        for part in dotted.split("."):
            members = self.members(current)
            if part not in members:
                raise SystemExit(f"{where}: {current} has no {part}")
            current = self._name(members[part])[0]
        return current

    def derives(self, type_name: str, bases: set[str]) -> bool:
        el = self.types.get(type_name)
        while el is not None:
            base = el.get("BaseType")
            if not base:
                return False
            if self._name(base)[0] in bases:
                return True
            el = self.types.get(self._name(base)[0])
        return False

    def fields(self, type_name: str, wanted: list[str], where: str) -> dict[str, str]:
        members = self.members(type_name)
        missing = [f for f in wanted if f not in members]
        if missing:
            raise SystemExit(f"{where}: no longer in the metadata: {', '.join(missing)}")
        return {f: members[f] for f in wanted}


def extract(xml: str) -> dict:
    meta = Metadata(xml)
    out = {"source": URL, "requests": {}}
    for name, (path, select, nested) in sorted(REQUESTS.items()):
        entity, many = meta.walk(path)
        fields = meta.fields(entity, select, name)
        out["requests"][name] = {
            "path": path, "entity": entity, "list": many, "query": name not in PLAIN, "select": fields,
            **({"properties": dict(sorted(meta.members(entity).items()))} if name in PLAIN else {}),
            "nested": {field: meta.fields(meta.inside(entity, field, f"{name}.{field}"), inner, f"{name}.{field}")
                       for field, inner in sorted(nested.items())}}
        derived = {}
        for short, wanted in sorted(DERIVED.get(name, {}).items()):
            kind = f"microsoft.graph.{short}"
            got = meta.fields(kind, wanted, f"{name}.{short}")
            derived[f"#{kind}"] = got
        # each one is a kind of the list's type or of the type a nested field holds, or the type a field of such a
        # kind holds (itself, or a kind of it)
        bases = {entity} | {meta._name(kind)[0] for got in derived.values() for kind in got.values()}
        bases |= {meta.inside(entity, field, f"{name}.{field}") for field in nested}
        for kind in derived:
            if kind[1:] not in bases and not meta.derives(kind[1:], bases):
                raise SystemExit(f"{name}: {kind} is not a kind of {', '.join(sorted(bases))}")
        if derived:
            out["requests"][name]["derived"] = derived
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="compare with the fixture instead of rewriting it")
    ap.add_argument("--from-file", help="read the metadata document from this file instead of the network")
    args = ap.parse_args()
    if args.from_file:
        xml = Path(args.from_file).read_text(encoding="utf-8")
    else:
        r = requests.get(URL, timeout=180)
        r.raise_for_status()
        xml = r.text
    new = extract(xml)
    if args.check:
        same = json.loads(OUT.read_text(encoding="utf-8")) == new
        print("contract unchanged" if same else "Microsoft Graph's metadata changed: rerun without --check and review the diff")
        return 0 if same else 1
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(new, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{len(new['requests'])} requests -> {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
