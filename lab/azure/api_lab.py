"""Azure lab: one local server that answers the list operations of `aisec recon azure` for a deliberately vulnerable
subscription (lab/azure/scenario.json), on the same paths, API versions and response shapes as Azure Resource Manager.

    uv run python lab/azure/api_lab.py --port 18471
    uv run aisec recon azure --subscription 00000000-0000-0000-0000-000000000000 \
        --endpoint http://127.0.0.1:18471 --paths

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
from urllib.parse import parse_qs, unquote, urlparse

HERE = Path(__file__).resolve().parent
SCENARIO = HERE / "scenario.json"
CONTRACT = HERE.parents[1] / "tests" / "fixtures" / "azure" / "arm-extract.json"
PAGE = 5
# lists per parent resource: operation -> the path parameter that names the parent
PARENT = {"FederatedIdentityCredentials_List": "resourceName", "BlobContainers_List": "accountName",
          "NetworkInterfaces_ListVirtualMachineScaleSetNetworkInterfaces": "virtualMachineScaleSetName",
          "PublicIPAddresses_ListVirtualMachineScaleSetPublicIPAddresses": "virtualMachineScaleSetName"}


def _routes(operations: dict) -> list[tuple[str, re.Pattern, str]]:
    """(operation, path pattern, API version) from the published paths; Resource Manager paths ignore case."""
    out = []
    for name, op in operations.items():
        pattern = re.sub(r"\\\{(\w+)\\\}", lambda m: f"(?P<{m.group(1)}>.+)" if m.group(1) == "scope"
                         else f"(?P<{m.group(1)}>[^/]+)", re.escape(op["path"]))
        out.append((name, re.compile(pattern, re.IGNORECASE), op["api_version"]))
    return out


def serve(port: int = 0, host: str = "127.0.0.1", scenario: dict | None = None) -> ThreadingHTTPServer:
    """The server; ``server.seen`` lists every (verb, path, api-version) it was asked."""
    data = scenario or json.loads(SCENARIO.read_text())
    routes = _routes(json.loads(CONTRACT.read_text())["operations"])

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
    server.seen = []
    return server


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", type=int, default=18471)
    a = ap.parse_args()
    print(f"Azure lab (subscription 00000000-0000-0000-0000-000000000000) on http://127.0.0.1:{a.port}")
    serve(a.port).serve_forever()
