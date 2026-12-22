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
groups the graph names (their id and what they are; Member.Read.Hidden for a group with hidden membership). The token comes from ``AISEC_GRAPH_TOKEN`` or from ``az account get-access-token --resource
https://graph.microsoft.com/``. Without one, or when Graph refuses, the Azure graph is built without it.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from datetime import datetime, timezone

import requests

GRAPH = "https://graph.microsoft.com"
VERSION = "v1.0"
CREDENTIAL = ("keyId", "displayName", "startDateTime", "endDateTime")
# request -> (path, fields selected): the same as the metadata extract (a test compares them)
REQUESTS = {
    "applications": ("applications", ("id", "appId", "displayName", "passwordCredentials", "keyCredentials")),
    "application_owners": ("applications/{id}/owners", ("id",)),
    "service_principals": ("servicePrincipals", ("id", "appId", "displayName", "servicePrincipalType", "accountEnabled",
                                                 "passwordCredentials", "keyCredentials")),
    "service_principal_owners": ("servicePrincipals/{id}/owners", ("id",)),
    "user": ("users/{id}", ("id", "displayName", "accountEnabled")),
    "group": ("groups/{id}", ("id", "displayName")),
    "role_assignments": ("roleManagement/directory/roleAssignments", ("id", "principalId", "roleDefinitionId",
                                                                      "directoryScopeId")),
    # the authentication methods report, one user at a time: has this account a second factor it may use?
    "registration": ("reports/authenticationMethods/userRegistrationDetails/{id}", ("id", "isMfaRegistered",
                                                                                    "isMfaCapable")),
    # the members of a group the graph names, nested groups flattened: their id and what they are
    "group_members": ("groups/{id}/transitiveMembers", ("id",)),
}
# requests sent without any OData query option: the fields are read from the whole answer
PLAIN = {"registration", "group_members"}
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
PAGE = 999          # the maximum page size of the applications and servicePrincipals lists
MAX_PAGES = 200
MAX_NAMES = 500     # users and groups looked up by id for their display name


def graph_token() -> str:
    """AISEC_GRAPH_TOKEN, else the Azure CLI's token for Microsoft Graph. Empty when neither is there."""
    token = os.getenv("AISEC_GRAPH_TOKEN", "").strip()
    if token or not shutil.which("az"):
        return token
    try:
        done = subprocess.run(["az", "account", "get-access-token", "--resource", GRAPH + "/", "--query", "accessToken",
                               "--output", "tsv"], capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


class EntraRecon:
    """``endpoint`` replaces https://graph.microsoft.com (the lab server); no token is sent then unless given."""

    def __init__(self, endpoint: str | None = None, token: str | None = None, session: requests.Session | None = None,
                 timeout: int = 30, now: datetime | None = None):
        self.base = (endpoint or GRAPH).rstrip("/")
        self.token = token if token is not None else ("" if endpoint else graph_token())
        self.session = session or requests.Session()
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
        query = None if request in PLAIN else {"$select": ",".join(select), **(query or {})}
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
        named = dict(principals or {})
        ours = {a["app_id"] for a in applications}
        wanted = set(named) | {r["principal_id"] for r in roles} | {o for a in applications for o in a["owners"]}
        listed = self._get("service_principals", {"$top": str(PAGE)}) or []
        service_principals = []
        for sp in listed:
            own = self._dates(sp.get("passwordCredentials"))
            # kept: the ones of this tenant's applications, the ones the graph names, the ones with their own secret
            if sp.get("appId") in ours or sp.get("id") in wanted or own:
                service_principals.append({
                    "id": sp.get("id", ""), "app_id": sp.get("appId", ""), "name": sp.get("displayName", ""),
                    "type": sp.get("servicePrincipalType", ""), "enabled": sp.get("accountEnabled") is not False,
                    "client_keys": own, "certificates": self._dates(sp.get("keyCredentials")),
                    # a managed identity is run by Azure for a resource: its owners are not asked for
                    "owners": self._owners("service_principal_owners", sp.get("id", ""))
                    if sp.get("servicePrincipalType") != "ManagedIdentity" else []})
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
                        {"name": got[0].get("displayName", ""), "enabled": got[0].get("accountEnabled") is not False}
                        if kind == "user" else {"name": got[0].get("displayName", "")})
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
        return {"applications": applications, "service_principals": service_principals,
                "service_principals_seen": len(listed), "directory_roles": roles, "users": users, "groups": groups,
                **({"sign_in_not_read": state["report"]} if state["report"] else {})}
