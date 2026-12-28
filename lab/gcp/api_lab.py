"""GCP lab: one local server that answers the read calls of `aisec recon gcp` for a deliberately vulnerable project
(lab/gcp/scenario.json), on the same paths and with the same response shapes as Google's APIs.

    uv run python lab/gcp/api_lab.py --port 18470
    uv run aisec recon gcp --project example-project --endpoint http://127.0.0.1:18470 --paths

It is not an emulator: nothing can be created or changed, and only the methods the collector calls exist (list,
get, getIamPolicy, getAncestry). The project sits under a folder and an organization, with their allow policies
and the deny policies attached at each level. The paths and field names are checked against Google's API Discovery documents by the tests
(tests/fixtures/gcp/discovery-extract.json). Service accounts are served three per page so paging is exercised.
"""
from __future__ import annotations

import argparse
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

SCENARIO = Path(__file__).resolve().parent / "scenario.json"
PAGE = 3
DENIED = (403, "PERMISSION_DENIED")   # what a handler answers for something the caller may not read


def _routes(s: dict) -> list[tuple[str, re.Pattern, object]]:
    project, number = s["project"]["projectId"], s["project"]["projectNumber"]
    p = f"(?:{re.escape(project)}|{number})"

    def policy(table: str):
        return lambda m, q: s[table].get(m.group(1), {"version": 1, "etag": "ACAB"})

    def accounts(m, q):
        start = int(q.get("pageToken", ["0"])[0])
        page = {"accounts": s["serviceAccounts"][start:start + PAGE]}
        if start + PAGE < len(s["serviceAccounts"]):
            page["nextPageToken"] = str(start + PAGE)
        return page

    def keys(m, q):
        wanted = q.get("keyTypes", [])
        found = [k for k in s["serviceAccountKeys"].get(m.group(1), []) if not wanted or k["keyType"] in wanted]
        return {"keys": found} if found else {}

    def role(prefix: str):
        return lambda m, q: s["roles"].get(prefix + m.group(1))

    def group_lookup(m, q):
        if s.get("groups") is None:
            return DENIED
        group = s["groups"].get(q.get("groupKey.id", [""])[0])
        return {"name": group["name"]} if group else None

    def group_members(m, q):
        if s.get("groups") is None:
            return DENIED
        group = next((g for g in s["groups"].values() if g["name"] == f"groups/{m.group(1)}"), None)
        if group is None:
            return None
        start = int(q.get("pageToken", ["0"])[0])
        page = {"memberships": group["memberships"][start:start + PAGE]}
        if start + PAGE < len(group["memberships"]):
            page["nextPageToken"] = str(start + PAGE)
        return page

    def instances(m, q):
        return {"kind": "compute#instanceAggregatedList", "id": f"projects/{project}/aggregated/instances",
                "items": {zone: ({"instances": found} if found else {}) for zone, found in s["instances"].items()}}

    def above(kind: str):   # a level missing from the scenario answers as one the caller may not read
        return lambda m, q: s.get("ancestorPolicies", {}).get(f"{kind}/{m.group(1)}", DENIED)

    def attached(m) -> list | None:
        kind, ident = m.group(1), m.group(2)
        key = f"projects/{number}" if kind == "projects" and ident in (project, number) else f"{kind}/{ident}"
        known = [f"projects/{number}"] + [f"{a['resourceId']['type']}s/{a['resourceId']['id']}"
                                          for a in s.get("ancestry", {}).get("ancestor", [])[1:]]
        return s.get("denyPolicies", {}).get(key, []) if key in known and key not in s.get("denyUnreadable", []) else None

    def deny_list(m, q):   # names and metadata only: the rules come with policies.get
        found = attached(m)
        return DENIED if found is None else \
            ({"policies": [{k: v for k, v in d.items() if k != "rules"} for d in found]} if found else {})

    def deny_get(m, q):
        return next((d for d in attached(m) or [] if d["name"].rsplit("/", 1)[-1] == m.group(3)), None)

    point = r"/v2/policies/cloudresourcemanager\.googleapis\.com/(projects|folders|organizations)/([^/]+)/denypolicies"
    return [
        ("GET", re.compile(rf"/v1/projects/{p}"), lambda m, q: s["project"]),
        ("POST", re.compile(rf"/v1/projects/{p}:getIamPolicy"), lambda m, q: s["projectPolicy"]),
        ("GET", re.compile(rf"/v1/projects/{p}/services/([^/]+)"), lambda m, q: {
            "name": f"projects/{number}/services/{m.group(1)}", "parent": f"projects/{number}",
            "state": "ENABLED" if m.group(1) in s.get("enabledServices", []) else "DISABLED"}),
        ("POST", re.compile(rf"/v1/projects/{p}:getAncestry"),
         lambda m, q: s.get("ancestry") or {"ancestor": [{"resourceId": {"type": "project", "id": project}}]}),
        ("POST", re.compile(r"/v3/folders/([^/:]+):getIamPolicy"), above("folders")),
        ("POST", re.compile(r"/v3/organizations/([^/:]+):getIamPolicy"), above("organizations")),
        ("GET", re.compile(point), deny_list),
        ("GET", re.compile(point + r"/([^/]+)"), deny_get),
        ("GET", re.compile(r"/v1/organizations/([^/]+)/roles/([^/]+)"),
         lambda m, q: s["roles"].get(f"organizations/{m.group(1)}/roles/{m.group(2)}", DENIED)),
        ("GET", re.compile(rf"/v1/projects/{p}/serviceAccounts"), accounts),
        ("GET", re.compile(rf"/v1/projects/{p}/serviceAccounts/([^/:]+)/keys"), keys),
        ("POST", re.compile(rf"/v1/projects/{p}/serviceAccounts/([^/:]+):getIamPolicy"), policy("serviceAccountPolicies")),
        ("GET", re.compile(r"/v1/roles/([^/]+)"), role("roles/")),
        ("GET", re.compile(rf"/v1/projects/{p}/roles/([^/]+)"), role(f"projects/{project}/roles/")),
        ("GET", re.compile(rf"/compute/v1/projects/{p}/global/firewalls"),
         lambda m, q: {"kind": "compute#firewallList", "id": f"projects/{project}/global/firewalls",
                       "items": s["firewalls"]}),
        # Cloud Identity. "groups": null in a scenario = the caller may not read groups; a group that is not in
        # it is not found. Memberships come three per page
        ("GET", re.compile(r"/v1/groups:lookup"), group_lookup),
        ("GET", re.compile(r"/v1/groups/([^/:]+)/memberships"), group_members),
        # "networks": null in a scenario = the caller may not list them; a network without an entry in
        # "effectiveFirewalls" = it may not read that network's effective firewalls
        ("GET", re.compile(rf"/compute/v1/projects/{p}/global/networks"),
         lambda m, q: DENIED if s.get("networks") is None else {
             "kind": "compute#networkList", "id": f"projects/{project}/global/networks", "items": s["networks"]}),
        # the firewall policy associated to a folder or the organization: "firewallPolicyAssociations" by target
        # (organizations/<id>, folders/<id>); a target without an entry = the caller may not list them
        ("GET", re.compile(r"/compute/v1/locations/global/firewallPolicies/listAssociations"),
         lambda m, q: (lambda got: DENIED if got is None else {
             "kind": "compute#firewallPoliciesListAssociationsResponse", "associations": got})(
                 (s.get("firewallPolicyAssociations") or {}).get((q.get("targetResource") or [""])[0])),),
        ("GET", re.compile(rf"/compute/v1/projects/{p}/global/networks/([^/]+)/getEffectiveFirewalls"),
         lambda m, q: (s.get("effectiveFirewalls") or {}).get(m.group(1), DENIED)),
        # per region: what "regionalEffectiveFirewalls" has for the region and the network asked (its URL, or its
        # name); a region or a network without an entry = the caller may not read them there
        ("GET", re.compile(rf"/compute/v1/projects/{p}/regions/([^/]+)/firewallPolicies/getEffectiveFirewalls"),
         lambda m, q: ((s.get("regionalEffectiveFirewalls") or {}).get(m.group(1)) or {}).get(
             (q.get("network") or [""])[0].rsplit("/", 1)[-1], DENIED)),
        # per instance: what "instanceEffectiveFirewalls" has for it (whatever the interface asked); an instance
        # without an entry = the caller may not read its effective firewalls
        ("GET", re.compile(rf"/compute/v1/projects/{p}/zones/[^/]+/instances/([^/]+)/getEffectiveFirewalls"),
         lambda m, q: (s.get("instanceEffectiveFirewalls") or {}).get(m.group(1), DENIED)
         if q.get("networkInterface") else None),
        ("GET", re.compile(rf"/compute/v1/projects/{p}/aggregated/instances"), instances),
        ("GET", re.compile(rf"/v1/projects/{p}/locations/-/clusters"), lambda m, q: {"clusters": s["clusters"]}),
        ("GET", re.compile(r"/storage/v1/b"), lambda m, q: {"kind": "storage#buckets", "items": s["buckets"]}),
        ("GET", re.compile(r"/storage/v1/b/([^/]+)/iam"), policy("bucketPolicies")),
        ("GET", re.compile(rf"/v1/projects/{p}/secrets"),   # "secrets": null in a scenario = the API is not enabled
         lambda m, q: None if s["secrets"] is None else {"secrets": s["secrets"]}),
        ("GET", re.compile(rf"/v1/projects/{p}/secrets/([^/:]+):getIamPolicy"), policy("secretPolicies")),
        # Artifact Registry: "repositories" by place; every place is listed, most of them are empty
        ("GET", re.compile(rf"/v1/projects/{p}/locations"), lambda m, q: {"locations": [
            {"name": f"projects/{project}/locations/{place}", "locationId": place}
            for place in ("europe", "europe-west1", "us")]}),
        ("GET", re.compile(rf"/v1/projects/{p}/locations/([^/]+)/repositories"), lambda m, q: (
            lambda found: {"repositories": found} if found else {})((s.get("repositories") or {}).get(m.group(1)))),
        ("GET", re.compile(rf"/v1/projects/{p}/locations/[^/]+/repositories/([^/:]+):getIamPolicy"),
         policy("repositoryPolicies")),
    ]


def serve(port: int = 0, host: str = "127.0.0.1", scenario: dict | None = None) -> ThreadingHTTPServer:
    """The server; ``server.seen`` lists every (verb, path) it was asked, ``server.raw`` the paths as they were sent."""
    routes = _routes(scenario or json.loads(SCENARIO.read_text()))

    class Handler(BaseHTTPRequestHandler):
        def _answer(self, verb: str) -> None:
            url = urlparse(self.path)
            path = unquote(url.path)
            self.server.seen.append((verb, path))
            self.server.raw.append((verb, url.path))   # as sent: a deny policy's attachment point keeps its %2F
            if verb == "POST":
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
            known = [(v, handler, rx.fullmatch(path)) for v, rx, handler in routes if rx.fullmatch(path)]
            hit = next(((handler, m) for v, handler, m in known if v == verb), None)
            body = hit[0](hit[1], parse_qs(url.query)) if hit else None
            if body is None or isinstance(body, tuple):   # the error shape of Google's APIs
                code, status = body or ((405, "METHOD_NOT_ALLOWED") if known and not hit else (404, "NOT_FOUND"))
                body = {"error": {"code": code, "status": status, "message": f"{verb} {path}"}}
            else:
                code = 200
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=UTF-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            self._answer("GET")

        def do_POST(self):  # noqa: N802
            self._answer("POST")

        def do_PUT(self):  # noqa: N802
            self._answer("PUT")

        do_PATCH = do_DELETE = do_PUT  # noqa: N815 - nothing can be changed: 404 / 405

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer((host, port), Handler)
    server.seen, server.raw = [], []
    return server


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", type=int, default=18470)
    a = ap.parse_args()
    print(f"GCP lab (project example-project) on http://127.0.0.1:{a.port}")
    serve(a.port).serve_forever()
