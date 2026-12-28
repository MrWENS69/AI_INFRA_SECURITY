"""Azure lab: one local server that answers the list operations of `aisec recon azure` for a deliberately vulnerable
subscription (lab/azure/scenario.json), on the same paths, API versions and response shapes as Azure Resource Manager.

    uv run python lab/azure/api_lab.py --port 18471
    uv run aisec recon azure --subscription 00000000-0000-0000-0000-000000000000 \
        --endpoint http://127.0.0.1:18471 --paths

It also answers the Microsoft Graph v1.0 requests of the same command under /v1.0 (applications, service
principals, owners, directory role assignments), from the `graph` part of the scenario and in the shapes of
Graph's metadata (tests/fixtures/azure/graph-extract.json).

It is not an emulator: nothing can be created or changed, and only the operations the collector calls exist. A
request without the published `api-version` is refused, as Resource Manager does. The paths, versions and field
names are checked against Microsoft's specifications by the tests (tests/fixtures/azure/arm-extract.json). Role
assignments are served five per page, so `nextLink` is exercised.
"""
from __future__ import annotations

import argparse
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlparse

HERE = Path(__file__).resolve().parent
SCENARIO = HERE / "scenario.json"
CONTRACT = HERE.parents[1] / "tests" / "fixtures" / "azure" / "arm-extract.json"
GRAPH_CONTRACT = HERE.parents[1] / "tests" / "fixtures" / "azure" / "graph-extract.json"
PAGE = 5
GRAPH_PAGE = 3   # service principals per page, so @odata.nextLink is exercised
# lists per parent resource: operation -> the path parameter that names the parent
PARENT = {"FederatedIdentityCredentials_List": "resourceName", "BlobContainers_List": "accountName",
          "NetworkInterfaces_ListVirtualMachineScaleSetNetworkInterfaces": "virtualMachineScaleSetName",
          "PublicIPAddresses_ListVirtualMachineScaleSetPublicIPAddresses": "virtualMachineScaleSetName",
          # the role management policies in effect at a scope: by that scope, as it is in the path
          "RoleManagementPolicyAssignments_ListForScope": "scope"}


def _routes(operations: dict) -> list[tuple[str, re.Pattern, str]]:
    """(operation, path pattern, API version) from the published paths; Resource Manager paths ignore case."""
    out = []
    for name, op in operations.items():
        pattern = re.sub(r"\\\{(\w+)\\\}", lambda m: f"(?P<{m.group(1)}>.+)" if m.group(1) in ("scope", "scopeId")
                         else f"(?P<{m.group(1)}>[^/]+)", re.escape(op["path"]))
        out.append((name, re.compile(pattern, re.IGNORECASE), op["api_version"]))
    return out


def _graph_routes(requests_: dict) -> list[tuple[str, re.Pattern, dict]]:
    """(request, path pattern, its entry of the metadata extract) for Microsoft Graph v1.0."""
    return [(name, re.compile("/v1\\.0/" + re.escape(spec["path"]).replace(r"\{id\}", "(?P<id>[^/]+)")), spec)
            for name, spec in requests_.items()]


def _graph(data: dict | None, name: str, spec: dict, key: str | None, query: dict, link: str) -> tuple[int, dict]:
    """One Microsoft Graph answer: only the fields asked with ``$select``, which must be fields of the metadata
    extract (Graph refuses a property it does not know); roleAssignments filtered by roleDefinitionId."""
    def error(code: int, name_: str, message: str) -> tuple[int, dict]:
        return code, {"error": {"code": name_, "message": message}}

    if data is None:   # "graph": null in a scenario = the caller has no permission on Microsoft Graph
        return error(403, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
    if not spec.get("query", True):   # asked without any OData query option: the whole answer, or nothing
        if [q for q in query if q != "$skiptoken"]:
            return error(400, "BadRequest", "This request is answered without OData query parameters by the lab.")
        keyed = "{id}" in spec["path"]
        table = data.get(name if spec["list"] or not keyed else name + "s")
        if table is None:   # null in a scenario = no permission (AuditLog.Read.All, GroupMember.ReadBasic.All, Policy.Read.All)
            return error(403, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
        found = table.get(key or "") if keyed else table   # a list or a singleton of the tenant has no key
        if found is None:
            return error(404, "Request_ResourceNotFound", f"Resource '{key}' does not exist.")
        if not spec["list"]:
            return 200, found
        start = int((query.get("$skiptoken") or ["0"])[0])
        page = {"value": found[start:start + GRAPH_PAGE]}
        if start + GRAPH_PAGE < len(found):
            page["@odata.nextLink"] = f"{link.split('?')[0]}?$skiptoken={start + GRAPH_PAGE}"
        return 200, page
    select = [f for f in (query.get("$select") or [""])[0].split(",") if f]
    unknown = [f for f in select if f not in spec["select"]]
    if unknown:
        return error(400, "BadRequest", f"Could not find a property named '{unknown[0]}'.")

    def shaped(item: dict) -> dict:
        return {k: v for k, v in item.items() if not select or k in select}

    if not spec["list"]:
        found = (data.get(name + "s") or {}).get(key or "")
        return (200, shaped(found)) if found else error(404, "Request_ResourceNotFound", f"Resource '{key}' does not exist.")
    items = data.get(name) or []
    if key is not None:   # the owners of one application or service principal: none is an empty list
        granted = name == "graph_app_roles_granted"   # asked on a service principal: who holds its app roles
        parents = data.get("service_principals" if granted else name.replace("_owners", "s")) or []
        if not any(parent.get("id") == key for parent in parents):
            return error(404, "Request_ResourceNotFound", f"Resource '{key}' does not exist.")
        if granted and data.get(name) is None:   # null in a scenario = no permission (Application.Read.All)
            return error(403, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
        items = (data.get(name) or {}).get(key) or []
    if name == "role_policies":    # Graph requires this filter; the policy comes with the nested expansion only
        if (query.get("$filter") or [""])[0] != "scopeId eq '/' and scopeType eq 'DirectoryRole'":
            return error(400, "BadRequest", "This request requires a filter on scopeId and scopeType.")
        if data.get(name) is None:
            return error(403, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
        expanded = (query.get("$expand") or [""])[0] == "policy($expand=rules)"
        return 200, {"value": [{k: v for k, v in item.items() if expanded or k != "policy"} for item in data[name]]}
    if name == "graph_delegated_grants":    # the delegated grants: null = no permission; "$filter (eq)" on resourceId
        if data.get(name) is None:
            return error(403, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
        on = re.fullmatch(r"resourceId eq '([^']+)'", (query.get("$filter") or [""])[0])
        if (query.get("$filter") or [""])[0] and not on:
            return error(400, "BadRequest", "The lab answers oauth2PermissionGrants with a filter on resourceId.")
        items = [i for i in items if not on or i["resourceId"] == on.group(1)]
    if name == "eligible_roles" and data.get(name) is None:      # null in a scenario = no permission
        return error(403, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
    wanted = re.fullmatch(r"roleDefinitionId eq '([^']+)'", (query.get("$filter") or [""])[0])
    if name == "role_assignments":
        if not wanted:   # as in Microsoft's examples: asked per role
            return error(400, "BadRequest", "The lab answers roleAssignments with a filter on roleDefinitionId.")
        items = [i for i in items if i["roleDefinitionId"] == wanted.group(1)]
    start = int((query.get("$skiptoken") or ["0"])[0])
    size = GRAPH_PAGE if name in ("service_principals", "graph_app_roles_granted", "graph_delegated_grants") else len(items) or 1
    page = {"value": [shaped(i) for i in items[start:start + size]]}
    if start + size < len(items):
        kept = (query.get("$filter") or [""])[0]        # the next page is the next page of the same question
        page["@odata.nextLink"] = (f"{link}&$skiptoken={start + size}"
                                   + (f"&$filter={quote(kept)}" if name == "graph_delegated_grants" and kept else ""))
    return 200, page


def serve(port: int = 0, host: str = "127.0.0.1", scenario: dict | None = None) -> ThreadingHTTPServer:
    """The server; ``server.seen`` lists every (verb, path, api-version) it was asked, ``server.graph`` every
    Microsoft Graph request as (path, query)."""
    data = scenario or json.loads(SCENARIO.read_text())
    routes = _routes(json.loads(CONTRACT.read_text())["operations"])
    graph_routes = _graph_routes(json.loads(GRAPH_CONTRACT.read_text())["requests"])

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: dict) -> None:
            raw = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _error(self, code: int, name: str, message: str) -> None:
            self._send(code, {"error": {"code": name, "message": message}})   # Resource Manager's error shape

        def do_GET(self):  # noqa: N802
            url = urlparse(self.path)
            path, query = unquote(url.path), parse_qs(url.query)
            if path.startswith("/v1.0/"):   # Microsoft Graph
                self.server.graph.append((path, {k: v[0] for k, v in query.items()}))
                for name, pattern, spec in graph_routes:
                    m = pattern.fullmatch(path)
                    if m:
                        select = (query.get("$select") or [""])[0]
                        link = f"http://{self.headers.get('Host')}{path}?$select={select}"
                        return self._send(*_graph(data.get("graph"), name, spec, m.groupdict().get("id"), query, link))
                return self._error(400, "BadRequest", f"Resource not found for the segment in {path}.")
            version = (query.get("api-version") or [""])[0]
            self.server.seen.append(("GET", path, version))
            for name, pattern, published in routes:
                m = pattern.fullmatch(path)
                if not m:
                    continue
                if not version:
                    return self._error(400, "MissingApiVersionParameter", "The api-version query parameter is required.")
                if version != published:
                    return self._error(400, "InvalidApiVersionParameter", f"The lab serves {name} at {published} only.")
                if m.groupdict().get("subscriptionId", data["subscription"]) != data["subscription"] and \
                        f"subscriptions/{data['subscription']}" not in path:
                    return self._error(404, "SubscriptionNotFound", "The subscription could not be found.")
                items = data.get(name)
                if name in PARENT and items is not None:
                    items = items.get(m.group(PARENT[name]), [])
                if items is None:   # "<operation>": null in a scenario = the caller may not list it
                    return self._error(403, "AuthorizationFailed", f"The client does not have authorization to perform {name}.")
                start = int((query.get("$skiptoken") or ["0"])[0])
                size = PAGE if name == "RoleAssignments_ListForSubscription" else len(items) or 1
                page = {"value": items[start:start + size]}
                if start + size < len(items):
                    page["nextLink"] = (f"http://{self.headers.get('Host')}{path}?api-version={version}"
                                        f"&$skiptoken={start + size}")
                return self._send(200, page)
            self._error(404, "InvalidResourceType", f"The lab has no GET {path}.")

        def _refuse(self):
            self.server.seen.append((self.command, unquote(urlparse(self.path).path), ""))
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self._error(405, "MethodNotAllowed", "The lab is read-only.")

        do_POST = do_PUT = do_PATCH = do_DELETE = _refuse  # noqa: N815

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer((host, port), Handler)
    server.seen, server.graph = [], []
    return server


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", type=int, default=18471)
    a = ap.parse_args()
    print(f"Azure lab (subscription 00000000-0000-0000-0000-000000000000) on http://127.0.0.1:{a.port}")
    serve(a.port).serve_forever()
