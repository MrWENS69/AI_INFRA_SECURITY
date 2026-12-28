"""Read-only view of Microsoft Entra ID for the Azure attack graph, through Microsoft Graph v1.0.

Plain GET requests on the contract Microsoft publishes in Graph's metadata document: ``REQUESTS`` lists the paths
and the fields selected, and tests/fixtures/azure/graph-extract.json (scripts/graph_metadata_extract.py) holds
their types. What is read: the tenant's applications and service principals with their credentials as dates
(never a value: a secret cannot be read back from Graph, and its three-character hint is not asked for), their
owners, who holds a few directory roles, and the display name of the users and groups the graph names. The
directory itself (every user, every group, memberships) is not listed.

Permissions: Application.Read.All and RoleManagement.Read.Directory; User.Read.All and Group.Read.All for the
display names; AuditLog.Read.All for the authentication methods report (whether a named user has a second factor
it may use: two booleans, nothing about the methods themselves); GroupMember.ReadBasic.All for the members of the
groups the graph names (their id and what they are; Member.Read.Hidden for a group with hidden membership); the
application permissions the kept service principals hold on Microsoft Graph (Application.Read.All is enough);
Policy.Read.All for Conditional Access, which is only read when a named user has no second factor: who each
policy applies to, on what, from where and what it asks for (aisec/paths/conditional_access.py decides what that
closes). Of the accounts a policy names, only the ones the graph already names are kept. The token comes from
``AISEC_GRAPH_TOKEN`` or from ``az account get-access-token --resource https://graph.microsoft.com/``. Without
one, or when Graph refuses, the Azure graph is built without it.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from datetime import datetime, timezone

import requests

from aisec.collectors.cloud import azure_clouds
from aisec.core import net
from aisec.core.targets import program

GRAPH = "https://graph.microsoft.com"
_GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")     # an object id, before it goes in a filter
VERSION = "v1.0"
CREDENTIAL = ("keyId", "displayName", "startDateTime", "endDateTime")
# request -> (path, fields selected): the same as the metadata extract (a test compares them)
REQUESTS = {
    "applications": ("applications", ("id", "appId", "displayName", "passwordCredentials", "keyCredentials")),
    "application_owners": ("applications/{id}/owners", ("id",)),
    "service_principals": ("servicePrincipals", ("id", "appId", "displayName", "servicePrincipalType", "accountEnabled",
                                                 "passwordCredentials", "keyCredentials")),
    "service_principal_owners": ("servicePrincipals/{id}/owners", ("id",)),
    "graph_app_roles_granted": ("servicePrincipals/{id}/appRoleAssignedTo",
                                ("id", "appRoleId", "principalId", "principalType", "resourceId")),
    "graph_delegated_grants": ("oauth2PermissionGrants",
                               ("id", "clientId", "consentType", "principalId", "resourceId", "scope")),
    "user": ("users/{id}", ("id", "displayName", "accountEnabled", "userType", "creationType")),
    "group": ("groups/{id}", ("id", "displayName", "isAssignableToRole")),
    "role_assignments": ("roleManagement/directory/roleAssignments", ("id", "principalId", "roleDefinitionId",
                                                                      "directoryScopeId")),
    # the authentication methods report, one user at a time: has this account a second factor it may use?
    "registration": ("reports/authenticationMethods/userRegistrationDetails/{id}", ("id", "isMfaRegistered",
                                                                                    "isMfaCapable")),
    # the members of a group the graph names, nested groups flattened: their id and what they are
    "group_members": ("groups/{id}/transitiveMembers", ("id",)),
    # Conditional Access policies and security defaults, when a named user has no second factor
    "conditional_access": ("identity/conditionalAccess/policies", ("id", "displayName", "state", "conditions",
                                                                   "grantControls")),
    "security_defaults": ("policies/identitySecurityDefaultsEnforcementPolicy", ("id", "isEnabled")),
    "named_locations": ("identity/conditionalAccess/namedLocations", ("id",)),
    "eligible_roles": ("roleManagement/directory/roleEligibilityScheduleInstances",
                       ("id", "principalId", "roleDefinitionId", "directoryScopeId", "memberType")),
    "role_policies": ("policies/roleManagementPolicyAssignments", ("id", "roleDefinitionId", "scopeId", "scopeType", "policy")),
}
# requests sent without any OData query option: the fields are read from the whole answer
PLAIN = {"registration", "group_members", "conditional_access", "security_defaults", "named_locations"}
# The application a Conditional Access policy names to target Azure management ("Windows Azure Service Management
# API" in the portal). Read in Microsoft's documentation sources (MicrosoftDocs/entra-docs): its dictionary of
# identifiers has "Azure Resource Manager" under this id, and the example of a policy read from the audit log has
# it as its only included application.
AZURE_MANAGEMENT = "797f4846-ba00-4fd7-ba43-dac1f8f63013"
# asked exactly as Microsoft's reference shows it: the filter it requires and the nested expansion of its example
AS_DOCUMENTED = {"role_policies"}
ROLE_POLICIES = {"$filter": "scopeId eq '/' and scopeType eq 'DirectoryRole'", "$expand": "policy($expand=rules)"}
# what is read inside a policy (the nested fields of the metadata extract; a test compares them)
POLICY_FIELDS = {
    "conditions": ("applications", "authenticationFlows", "clientAppTypes", "clientApplications", "devices",
                   "insiderRiskLevels", "locations", "platforms", "servicePrincipalRiskLevels", "signInRiskLevels",
                   "userRiskLevels", "users"),
    "conditions.users": ("includeUsers", "excludeUsers", "includeGroups", "excludeGroups", "includeRoles",
                         "excludeRoles", "includeGuestsOrExternalUsers", "excludeGuestsOrExternalUsers"),
    "conditions.applications": ("includeApplications", "excludeApplications", "includeUserActions",
                                "includeAuthenticationContextClassReferences", "applicationFilter"),
    "conditions.locations": ("includeLocations", "excludeLocations"),
    "conditions.platforms": ("includePlatforms", "excludePlatforms"),
    "grantControls": ("operator", "builtInControls", "customAuthenticationFactors", "termsOfUse",
                      "authenticationStrength"),
    "grantControls.authenticationStrength": ("id", "displayName", "requirementsSatisfied"),
}
# the conditions of a policy besides who, what, from where and with which client: named when a policy sets one
OTHER_CONDITIONS = ("authenticationFlows", "clientApplications", "devices", "insiderRiskLevels",
                    "servicePrincipalRiskLevels", "signInRiskLevels", "userRiskLevels")
EVERYONE = ("All", "None", "GuestsOrExternalUsers")   # what includeUsers may hold besides object ids
MAX_POLICY_GROUPS = 40   # groups whose members are read because a policy (or a role it names) points at them
MAX_POLICY_ROLES = 40    # directory roles a policy names whose holders are read
MEMBER_KINDS = {"#microsoft.graph.user": "user", "#microsoft.graph.group": "group",
                "#microsoft.graph.servicePrincipal": "service-principal"}
MAX_MEMBERS = 500   # members read per group; a larger group is said to be read in part
# directory roles the graph reads, by the template id Microsoft's role reference gives (a built-in role's
# definition id is its template id)
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
DIRECTORY_ROLES = {
    GLOBAL_ADMIN: "Global Administrator",
    "e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": "Application Administrator",
    "158c047a-c907-4556-b7ef-446551a6b5f7": "Cloud Application Administrator",
}
# Microsoft Graph in every tenant: the appId Microsoft's own examples use to find its service principal
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
# application permissions of Microsoft Graph that are kept, by the identifier of Microsoft's permissions
# reference: the three it puts a caution on (they grant privileges or manage credentials), the others its
# incident response playbook lists as "the highest risk impact permissions", and the one that is enough to change
# who is in a group. Any other permission is not kept
GRAPH_PERMISSIONS = {
    "dbaae8cf-10b5-4b86-a4a1-f871c94c6695": "GroupMember.ReadWrite.All",
    "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8": "RoleManagement.ReadWrite.Directory",
    "06b708a9-e830-4db3-a914-8e69da51d44f": "AppRoleAssignment.ReadWrite.All",
    "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9": "Application.ReadWrite.All",
    "19dbc75e-c2e2-444c-a770-ec69d8559fc7": "Directory.ReadWrite.All",
    "62a82d76-70ea-41e2-9197-370581804d09": "Group.ReadWrite.All",
    "741f803b-c850-494e-b5df-cde7c675a1ca": "User.ReadWrite.All",
}
PAGE = 999          # the maximum page size of the applications and servicePrincipals lists
MAX_PAGES = 200
MAX_GRANTS = 5000   # application permissions of Microsoft Graph read for the tenant; more is said to be read in part
MAX_NAMES = 500     # users and groups looked up by id for their display name


def graph_token(resource: str = GRAPH) -> str:
    """AISEC_GRAPH_TOKEN, else the Azure CLI's token for Microsoft Graph (``resource``: its address in the cloud
    that is read). Empty when neither is there."""
    token = os.getenv("AISEC_GRAPH_TOKEN", "").strip()
    if token or not shutil.which("az"):
        return token
    try:
        done = subprocess.run([program("az"), "account", "get-access-token", "--resource", resource + "/", "--query", "accessToken",
                               "--output", "tsv"], capture_output=True,
                               encoding="utf-8", errors="replace", timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


class EntraRecon:
    """``endpoint`` replaces https://graph.microsoft.com (the lab server); no token is sent then unless given.
    ``cloud``: the Azure cloud of the tenant (``azure_clouds.CLOUDS``), which says where Microsoft Graph is served."""

    def __init__(self, endpoint: str | None = None, token: str | None = None, session: requests.Session | None = None,
                 timeout: int = 30, now: datetime | None = None, cloud: str | None = None):
        graph = azure_clouds.cloud(cloud)["graph"]
        self.base = (endpoint or graph).rstrip("/")
        self.token = token if token is not None else ("" if endpoint else graph_token(graph))
        self.session = session or net.Session()
        self.timeout = timeout
        self.now = now or datetime.now(timezone.utc)
        self.errors: list[dict] = []
        self.requests: list[tuple[str, str]] = []   # (request name, URL) of every call made

    def _get(self, request: str, query: dict | None = None, limit: int | None = None, **params: str) -> list[dict] | None:
        """The items of a list request (following ``@odata.nextLink`` on the same host only, until ``limit`` items
        when one is given), or the one object of a get in a list. None when Graph refuses or cannot be reached:
        the caller goes on without that part."""
        path, select = REQUESTS[request]
        url = f"{self.base}/{VERSION}/{path.format(**params)}"
        # no $select where Microsoft's own example has none (the expansion would not come back with it for sure)
        query = None if request in PLAIN else dict(query or {}) if request in AS_DOCUMENTED else {
            "$select": ",".join(select), **(query or {})}
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        items: list[dict] = []
        for _ in range(MAX_PAGES):
            self.requests.append((request, url))
            try:
                r = self.session.get(url, params=query, headers=headers, timeout=self.timeout)
            except requests.RequestException as e:
                self.errors.append({"call": f"graph.{request}", "status": 0, "reason": type(e).__name__})
                return None
            if r.status_code != 200:
                code = ""
                try:
                    code = str(((r.json() or {}).get("error") or {}).get("code") or "")
                except ValueError:
                    pass
                self.errors.append({"call": f"graph.{request}", "status": r.status_code, "reason": code})
                return None
            try:
                page = r.json()
            except ValueError:
                self.errors.append({"call": f"graph.{request}", "status": 200, "reason": "not JSON"})
                return None
            if "value" not in page:
                return [page]
            items.extend(page.get("value") or [])
            url, query = page.get("@odata.nextLink") or "", None
            if not url or (limit is not None and len(items) > limit):
                break
            if not url.startswith(self.base + "/"):
                self.errors.append({"call": f"graph.{request}", "status": 200,
                                    "reason": "nextLink on another host: not followed"})
                break
        return items

    @staticmethod
    def _when(stamp: str | None) -> datetime | None:
        try:
            parsed = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
        except (ValueError, TypeError):
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)

    def _dates(self, entries: list[dict] | None) -> list[dict]:
        """What is kept of a client secret or a certificate: its age and what is left of it. Never its value, its
        hint or its name."""
        out = []
        for c in entries or []:
            start, end = self._when(c.get("startDateTime")), self._when(c.get("endDateTime"))
            out.append({"age_days": max((self.now - start).days, 0) if start else 0,
                        "expired": end is not None and end <= self.now,
                        "expires_in_days": None if end is None else (end - self.now).days})
        return out

    def _owners(self, request: str, object_id: str) -> list[str]:
        return sorted(o.get("id", "") for o in self._get(request, id=object_id) or [] if o.get("id"))

    def collect(self, principals: dict[str, str] | None = None) -> dict | None:
        """``principals``: object id -> "User" / "Group" / "ServicePrincipal", from the Azure role assignments: the
        principals the graph already names. None when the applications cannot even be listed."""
        apps = self._get("applications", {"$top": str(PAGE)})
        if apps is None:
            return None
        # client_keys: the client secrets (passwordCredentials), as dates
        applications = [{"id": a.get("id", ""), "app_id": a.get("appId", ""), "name": a.get("displayName", ""),
                         "client_keys": self._dates(a.get("passwordCredentials")),
                         "certificates": self._dates(a.get("keyCredentials")),
                         "owners": self._owners("application_owners", a.get("id", ""))} for a in apps]
        roles = []
        for template, name in DIRECTORY_ROLES.items():
            for a in self._get("role_assignments", {"$filter": f"roleDefinitionId eq '{template}'"}) or []:
                roles.append({"principal_id": a.get("principalId", ""), "role": name, "template_id": template,
                              "scope": a.get("directoryScopeId") or "/"})
        eligible, eligible_not_read = self._eligible_roles()
        named = dict(principals or {})
        ours = {a["app_id"] for a in applications}
        wanted = set(named) | {r["principal_id"] for r in roles} | {o for a in applications for o in a["owners"]}
        wanted |= {e["principal_id"] for e in eligible}
        listed = self._get("service_principals", {"$top": str(PAGE)}) or []
        # who holds a high-impact application permission on Microsoft Graph: asked once, on the Graph service
        # principal of the tenant (the one of the list with Microsoft Graph's appId), which "returns all service
        # principals that have been granted any app-only permissions to Microsoft Graph"
        graph_sp = next((sp.get("id", "") for sp in listed if sp.get("appId") == GRAPH_APP_ID), "")
        granted = self._get("graph_app_roles_granted", limit=MAX_GRANTS, id=graph_sp) if graph_sp else None
        holds: dict[str, set[str]] = {}
        for a in (granted or [])[:MAX_GRANTS]:
            if a.get("appRoleId") in GRAPH_PERMISSIONS and a.get("principalType") == "ServicePrincipal":
                holds.setdefault(a.get("principalId", ""), set()).add(GRAPH_PERMISSIONS[a["appRoleId"]])
        # the same permissions in their delegated form: what an application may do on behalf of a signed-in user.
        # A grant names its permissions by their value ("A space-separated list of the claim values"); AllPrincipals
        # "indicates authorization to impersonate all users", Principal a specific one (counted, the user not kept)
        consented = (self._get("graph_delegated_grants", {"$filter": f"resourceId eq '{graph_sp}'"}, limit=MAX_GRANTS)
                     if _GUID.fullmatch(graph_sp) else None)
        for_all: dict[str, set[str]] = {}
        for_one: dict[str, set[str]] = {}
        for grant in (consented or [])[:MAX_GRANTS]:
            names = set(str(grant.get("scope") or "").split()) & set(GRAPH_PERMISSIONS.values())
            if not names or grant.get("resourceId") != graph_sp:
                continue
            if grant.get("consentType") == "AllPrincipals":
                for_all.setdefault(grant.get("clientId", ""), set()).update(names)
            elif grant.get("consentType") == "Principal":
                for_one.setdefault(grant.get("clientId", ""), set()).add(str(grant.get("principalId") or ""))
        service_principals = []
        for sp in listed:
            own = self._dates(sp.get("passwordCredentials"))
            # kept: the ones of this tenant's applications, the ones the graph names, the ones with their own
            # secret, the ones with a high-impact permission on Microsoft Graph
            if (sp.get("appId") in ours or sp.get("id") in wanted or own or sp.get("id") in holds
                    or sp.get("id") in for_all or sp.get("id") in for_one):
                service_principals.append({
                    "id": sp.get("id", ""), "app_id": sp.get("appId", ""), "name": sp.get("displayName", ""),
                    "type": sp.get("servicePrincipalType", ""), "enabled": sp.get("accountEnabled") is not False,
                    "client_keys": own, "certificates": self._dates(sp.get("keyCredentials")),
                    # a managed identity is run by Azure for a resource: its owners are not asked for
                    "owners": self._owners("service_principal_owners", sp.get("id", ""))
                    if sp.get("servicePrincipalType") != "ManagedIdentity" else [],
                    **({"graph_permissions": sorted(holds[sp["id"]])} if sp.get("id") in holds else {}),
                    **({"graph_delegated": sorted(for_all[sp["id"]])} if sp.get("id") in for_all else {}),
                    **({"graph_delegated_users": len(for_one[sp["id"]])} if sp.get("id") in for_one else {})})
        known = {sp["id"] for sp in service_principals}
        wanted |= {o for sp in service_principals for o in sp["owners"]}
        users, groups = {}, {}
        state = {"report": ""}   # why the authentication methods report was not read, once Graph has refused it

        def resolve(oid: str, kinds: list[str]) -> None:
            """The display name of a user or a group and, for an enabled user, its line of the report."""
            if len(users) + len(groups) >= MAX_NAMES:
                return
            for kind in kinds:
                before = len(self.errors)
                got = self._get(kind, id=oid)
                if got:
                    (users if kind == "user" else groups)[oid] = (
                        {"name": got[0].get("displayName", ""), "enabled": got[0].get("accountEnabled") is not False,
                         **self._outside(got[0])}
                        if kind == "user" else {"name": got[0].get("displayName", ""),
                                                 "assignable_to_role": got[0].get("isAssignableToRole") is True})
                    break
                # an id that is not a user is not an error worth a warning: it is then asked as a group, or left
                del self.errors[before:]
            if oid in users and users[oid]["enabled"] and not state["report"]:   # no line for a disabled user
                before = len(self.errors)
                got = self._get("registration", id=oid)
                if got:
                    # capable: a strong method is registered and the tenant's policy allows it
                    users[oid]["mfa_capable"] = got[0].get("isMfaCapable")
                    users[oid]["mfa_registered"] = got[0].get("isMfaRegistered")
                elif self.errors[before:] and self.errors[-1]["status"] in (401, 403):
                    state["report"] = "Microsoft Graph refused the authentication methods report (AuditLog.Read.All)"
                else:   # no line for this user: nothing is known, and nothing is assumed
                    del self.errors[before:]

        for oid in sorted(wanted - known):
            # a role assignment says what its principal is; an owner or a directory role holder does not
            resolve(oid, {"Group": ["group"], "User": ["user"], None: ["user", "group"]}.get(named.get(oid), []))
        # the members of the groups the graph names: a role given to a group is held by each of them
        for oid, group in sorted(groups.items()):
            members = self._get("group_members", limit=MAX_MEMBERS, id=oid)
            if members is None:
                group["members_not_read"] = True
                continue
            kept = [{"id": m.get("id", ""), "kind": MEMBER_KINDS[m.get("@odata.type", "")]}
                    for m in members[:MAX_MEMBERS] if m.get("id") and m.get("@odata.type") in MEMBER_KINDS]
            group["members"] = sorted(kept, key=lambda m: m["id"])
            if len(members) > MAX_MEMBERS:
                group["members_truncated"] = True
        for group in list(groups.values()):
            for member in group.get("members", []):
                if member["kind"] == "user" and member["id"] not in users:
                    resolve(member["id"], ["user"])
        out = {"applications": applications, "service_principals": service_principals,
               "service_principals_seen": len(listed), "directory_roles": roles, "users": users, "groups": groups,
               **({"sign_in_not_read": state["report"]} if state["report"] else {}),
               "eligible_directory_roles": eligible,
               **({"eligible_directory_roles_not_read": True} if eligible_not_read else {}),
               # the application permissions on Microsoft Graph: not read (no Graph service principal in the list,
               # or the request refused), or read in part
               **({"graph_permissions_not_read": True} if granted is None else {}),
               **({"graph_permissions_truncated": True} if len(granted or []) > MAX_GRANTS else {}),
               # the delegated permissions on Microsoft Graph, the same way
               **({"graph_delegated_not_read": True} if consented is None else {}),
               **({"graph_delegated_truncated": True} if len(consented or []) > MAX_GRANTS else {})}
        # Conditional Access is read for one question only: is an account without a second factor asked for more
        # than its password? Without such an account among the named users, it is not read at all
        if any(u.get("enabled") and u.get("mfa_capable") is False for u in users.values()):
            access = self._conditional_access(users, groups, roles, {sp.get("id", "") for sp in listed})
            if access is None:
                out["conditional_access_not_read"] = ("Microsoft Graph did not give the Conditional Access policies "
                                                      "(Policy.Read.All)")
            else:
                out["conditional_access"] = access
        return out

    @staticmethod
    def _outside(user: dict) -> dict:
        """Nothing for a regular member of the tenant (userType Member, created as a work account). A guest or an
        account created another way may be one of the "guests or external users" of a policy: said so. When Graph
        did not return the type, that is not known."""
        if "userType" not in user:
            return {"guest_or_external": None}
        return {} if user.get("userType") == "Member" and user.get("creationType") is None else {"guest_or_external": True}

    @staticmethod
    def _policy(policy: dict, users: dict) -> dict:
        """What is kept of a Conditional Access policy. Of the users it names, only the ones the graph names; of the
        applications, whether it is all of them; of an authentication strength, whether it gives a multifactor claim."""
        cond = policy.get("conditions") or {}
        who, what = cond.get("users") or {}, cond.get("applications") or {}
        where, platforms, grant = cond.get("locations"), cond.get("platforms"), policy.get("grantControls")
        strength = (grant or {}).get("authenticationStrength")
        targets = what.get("includeApplications") or []

        def named(field: str) -> list[str]:
            return sorted(v for v in who.get(field) or [] if v in users or v in EVERYONE)

        return {
            "id": policy.get("id", ""), "name": policy.get("displayName", ""), "state": policy.get("state", ""),
            "users": {"include": named("includeUsers"), "exclude": named("excludeUsers"),
                      "include_groups": sorted(who.get("includeGroups") or []),
                      "exclude_groups": sorted(who.get("excludeGroups") or []),
                      "include_roles": sorted(who.get("includeRoles") or []),
                      "exclude_roles": sorted(who.get("excludeRoles") or []),
                      "include_guests": bool(who.get("includeGuestsOrExternalUsers")),
                      "exclude_guests": bool(who.get("excludeGuestsOrExternalUsers"))},
            "applications": {"all": "All" in targets, "selected": len([a for a in targets if a not in ("All", "None")]),
                             "excluded": len(what.get("excludeApplications") or []),
                             "filtered": bool(what.get("applicationFilter")),
                             "user_actions": sorted(what.get("includeUserActions") or []),
                             # the one selection that is decided: Azure management and nothing else (the ids of
                             # the other applications a policy selects are not kept)
                             **({"azure_management": True} if set(targets) == {AZURE_MANAGEMENT}
                                and not what.get("excludeApplications") and not what.get("applicationFilter") else {})},
            "client_apps": sorted(cond.get("clientAppTypes") or []),
            "locations": {"include": sorted(where.get("includeLocations") or []),
                          "exclude": sorted(where.get("excludeLocations") or [])} if where else None,
            "platforms": {"include": sorted(platforms.get("includePlatforms") or []),
                          "exclude": sorted(platforms.get("excludePlatforms") or [])} if platforms else None,
            "other_conditions": [name for name in OTHER_CONDITIONS if cond.get(name)],
            "grant": {"operator": str(grant.get("operator") or "AND").upper(),
                      "controls": sorted(grant.get("builtInControls") or []),
                      "strength": {"name": strength.get("displayName", ""),
                                   "satisfies": strength.get("requirementsSatisfied")} if strength else None,
                      "terms_of_use": bool(grant.get("termsOfUse")),
                      "custom": bool(grant.get("customAuthenticationFactors"))} if grant else None}

    def _eligible_roles(self) -> tuple[list[dict], bool]:
        """(who is eligible for one of the directory roles the graph reads without holding it, was the list
        refused?), with what activating the role asks for, from the rules of its role management policy: an
        approval, multifactor authentication, a justification, a ticket, an authentication context. The policy is
        the one of the role on the whole directory: an eligibility at a narrower scope is left without it."""
        listed = self._get("eligible_roles")
        if listed is None:
            return [], True
        out = [{"principal_id": e.get("principalId", ""), "role": DIRECTORY_ROLES[e["roleDefinitionId"]],
                "template_id": e["roleDefinitionId"], "scope": e.get("directoryScopeId") or "/",
                "member_type": e.get("memberType") or ""}
               for e in listed if e.get("roleDefinitionId") in DIRECTORY_ROLES]
        asked = {}
        for a in (self._get("role_policies", ROLE_POLICIES) or []) if out else []:
            rules = {r.get("id"): r for r in (a.get("policy") or {}).get("rules") or []}
            asked[a.get("roleDefinitionId")] = {
                "approval": bool(((rules.get("Approval_EndUser_Assignment") or {}).get("setting") or {})
                                 .get("isApprovalRequired")),
                "asks": sorted(str(x) for x in (rules.get("Enablement_EndUser_Assignment") or {}).get("enabledRules") or []),
                "context": bool((rules.get("AuthenticationContext_EndUser_Assignment") or {}).get("isEnabled"))}
        for e in out:
            if e["scope"] == "/" and e["template_id"] in asked:
                e["activation"] = asked[e["template_id"]]
        return out, False

    def _locations(self, live: list[dict]) -> dict:
        """The named locations the enforced or report-only policies name, as what each is: address ranges (how
        many, whether one of them is the whole internet, whether the location is marked trusted) or countries (how
        many, and how the country is looked up). The addresses and the countries themselves are not kept."""
        named = {i for p in live for i in ((p.get("locations") or {}).get("include") or [])
                 + ((p.get("locations") or {}).get("exclude") or [])} - {"All", "AllTrusted"}
        if not named:
            return {}
        listed = self._get("named_locations")
        if listed is None:
            return {"locations_not_read": True}
        out = {}
        for item in listed:
            if item.get("id") not in named:
                continue
            kind = str(item.get("@odata.type") or "")
            if kind.endswith(".ipNamedLocation"):
                ranges = [str(r.get("cidrAddress") or "") for r in item.get("ipRanges") or []]
                out[item["id"]] = {"kind": "ip", "trusted": item.get("isTrusted") is True, "ranges": len(ranges),
                                   "everything": any(r.endswith("/0") for r in ranges)}
            elif kind.endswith(".countryNamedLocation"):
                out[item["id"]] = {"kind": "country", "lookup": item.get("countryLookupMethod") or "",
                                   "countries": len(item.get("countriesAndRegions") or []),
                                   "unknown": item.get("includeUnknownCountriesAndRegions") is True}
            else:
                out[item["id"]] = {"kind": "other"}
        return {"locations": out}

    def _conditional_access(self, users: dict, groups: dict, roles: list[dict], workloads: set[str]) -> dict | None:
        """The policies, and what deciding them for the named users needs: which of those users are in the groups a
        policy names, and which hold the directory roles it names (themselves, at a narrower scope, or through a
        group). ``workloads``: the service principals' ids, which are not groups. None when the policies cannot be
        listed."""
        listed = self._get("conditional_access")
        if listed is None:
            return None
        policies = [self._policy(p, users) for p in listed]
        live = [p for p in policies if p["state"] != "disabled" and p["grant"]]
        memberships: dict[str, dict] = {}

        def members(gid: str) -> dict:
            """The named users in a group, nested groups included. An id that is not a group has none."""
            if gid in memberships:
                return memberships[gid]
            known = groups.get(gid) or {}
            if "members" in known:
                got = {"members": sorted(m["id"] for m in known["members"] if m["kind"] == "user" and m["id"] in users),
                       **({"truncated": True} if known.get("members_truncated") else {})}
            elif known.get("members_not_read") or len(memberships) >= MAX_POLICY_GROUPS:
                got = {"not_read": True}
            else:
                before = len(self.errors)
                answer = self._get("group_members", limit=MAX_MEMBERS, id=gid)
                if answer is None and self.errors[before:] and self.errors[-1]["status"] == 404:
                    del self.errors[before:]      # not a group, or a group that is gone: nobody is in it
                    got = {"members": []}
                elif answer is None:
                    got = {"not_read": True}
                else:
                    got = {"members": sorted({m.get("id", "") for m in answer[:MAX_MEMBERS]} & set(users)),
                           **({"truncated": True} if len(answer) > MAX_MEMBERS else {})}
            memberships[gid] = got
            return got

        named_groups = sorted({g for p in live for g in p["users"]["include_groups"] + p["users"]["exclude_groups"]})
        named_roles = sorted({r for p in live for r in p["users"]["include_roles"] + p["users"]["exclude_roles"]})
        in_groups = {gid: members(gid) for gid in named_groups}
        holders: dict[str, dict] = {}
        for template in named_roles:
            if template in DIRECTORY_ROLES:    # already read for the graph
                assigned = [{"principalId": r["principal_id"], "directoryScopeId": r["scope"]}
                            for r in roles if r["template_id"] == template]
            elif len(holders) >= MAX_POLICY_ROLES:
                assigned = None
            else:
                assigned = self._get("role_assignments", {"$filter": f"roleDefinitionId eq '{template}'"})
            if assigned is None:
                holders[template] = {"not_read": True}
                continue
            direct, scoped, through, partial = set(), set(), set(), False
            for a in assigned:
                pid, scope = a.get("principalId", ""), a.get("directoryScopeId") or "/"
                if pid in users:
                    (direct if scope == "/" else scoped).add(pid)
                    continue
                if pid in workloads:
                    continue
                inside = members(pid)             # the holder may be a group
                partial = partial or bool(inside.get("not_read") or inside.get("truncated"))
                through |= set(inside.get("members", []))
            holders[template] = {"direct": sorted(direct), "scoped": sorted(scoped - direct),
                                 "through_groups": sorted(through - direct), **({"partial": True} if partial else {})}
        defaults = self._get("security_defaults")
        return {"policies": policies, "groups": in_groups, "roles": holders,
                "security_defaults": defaults[0].get("isEnabled") if defaults else None,
                **self._locations(live)}
