"""Deliberately vulnerable HTTP API (lab target for ``aisec fuzz api``).

Everything dangerous is simulated or sandboxed: SQL runs on an in-memory
SQLite database, files come from an in-memory dict, no command is executed,
no URL is fetched. ``--hardened`` serves the fixed version of every endpoint.

Run:  uv run aisec lab api --port 8082 [--hardened]
OpenAPI spec: lab/specs/vuln_api.openapi.yaml
"""
from __future__ import annotations

import html
import json
import posixpath
import re
import sqlite3
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

FILES = {
    "/srv/files/readme.txt": "Welcome to the file service.",
    "/srv/files/report.csv": "id,total\n1,42",
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\napp:x:1000:1000::/home/app:/bin/sh",
}
METADATA = {"Code": "Success", "AccessKeyId": "ASIALABFAKEKEY000000", "SecretAccessKey": "lab-fake-secret"}


def _db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, secret TEXT)")
    db.executemany("INSERT INTO items VALUES (?, ?, ?)", [(1, "widget", "s3cr3t-1"), (2, "gadget", "s3cr3t-2")])
    return db


class VulnApi:
    def __init__(self, hardened: bool = False):
        self.hardened = hardened
        self.db = _db()

    def handle(self, method: str, path: str, query: dict[str, str], body: dict | None) -> tuple[int, str, str]:
        """Return (status, content_type, body)."""
        try:
            route = (method, path)
            if route == ("GET", "/api/items"):
                return self.items(query.get("id", "1"))
            if route == ("GET", "/api/files"):
                return self.files(query.get("name", "readme.txt"))
            if route == ("GET", "/api/search"):
                return self.search(query.get("q", ""))
            if route == ("POST", "/api/greet"):
                return self.greet((body or {}).get("name", "world"))
            if route == ("POST", "/api/users"):
                return self.users(body or {})
            if route == ("GET", "/api/fetch"):
                return self.fetch(query.get("url", ""))
            if route == ("GET", "/api/ping"):
                return self.ping(query.get("host", "localhost"))
            return 404, "application/json", json.dumps({"error": "not found"})
        except Exception:  # noqa: BLE001 - verbose errors are one of the planted bugs
            if self.hardened:
                return 500, "application/json", json.dumps({"error": "internal error"})
            return 500, "text/plain", traceback.format_exc()

    def items(self, item_id: str):
        if self.hardened:
            if not item_id.isdigit() or len(item_id) > 18:  # also guards SQLite's 64-bit INTEGER range
                return 400, "application/json", json.dumps({"error": "id must be an integer"})
            rows = self.db.execute("SELECT id, name FROM items WHERE id = ?", (int(item_id),)).fetchall()
        else:
            rows = self.db.execute(f"SELECT id, name FROM items WHERE id = {item_id}").fetchall()
        return 200, "application/json", json.dumps([{"id": r[0], "name": r[1]} for r in rows])

    def files(self, name: str):
        if self.hardened:
            full = posixpath.normpath(posixpath.join("/srv/files", name))
            if not full.startswith("/srv/files/"):
                return 400, "application/json", json.dumps({"error": "invalid name"})
        else:
            full = posixpath.normpath(posixpath.join("/srv/files", unquote(name)))
        if full not in FILES:
            return 404, "application/json", json.dumps({"error": "no such file"})
        return 200, "text/plain", FILES[full]

    def search(self, q: str):
        shown = html.escape(q) if self.hardened else q
        return 200, "text/html", f"<html><body><p>Results for {shown}</p></body></html>"

    def greet(self, name):
        name = str(name)
        if not self.hardened:  # "template engine" that evaluates {{a*b}} - SSTI simulation, no eval()
            name = re.sub(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}", lambda m: str(int(m.group(1)) * int(m.group(2))), name)
        return 200, "application/json", json.dumps({"message": f"Hello {name}"})

    def users(self, body: dict):
        if self.hardened and not isinstance(body.get("age"), int):
            return 400, "application/json", json.dumps({"error": "age must be an integer"})
        years_left = 100 - body["age"]  # TypeError / KeyError on bad input (unhardened -> stack trace)
        return 201, "application/json", json.dumps({"name": str(body.get("name")), "years_left": years_left})

    def fetch(self, url: str):
        host = (urlparse(url).hostname or "").lower()
        if self.hardened and host != "docs.example.com":
            return 400, "application/json", json.dumps({"error": "host not allowed"})
        if host == "169.254.169.254":
            return 200, "application/json", json.dumps(METADATA)
        return 200, "application/json", json.dumps({"fetched": url, "length": 1234})

    def ping(self, host: str):
        if self.hardened:
            if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
                return 400, "application/json", json.dumps({"error": "invalid host"})
            return 200, "text/plain", f"PING {host}: ok"
        out = f"PING {host}: ok"
        if re.search(r"[;|&`]|\$\(", host):  # simulated shell injection, nothing is executed
            out += "\nuid=1000(app) gid=1000(app) groups=1000(app)"
        return 200, "text/plain", out


def make_handler(api: VulnApi):
    class Handler(BaseHTTPRequestHandler):
        def _reply(self, status: int, ctype: str, text: str):
            data = text.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _dispatch(self, method: str):
            parsed = urlparse(self.path)
            query = {k: v[0] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
            body = None
            if method == "POST":
                raw = self.rfile.read(int(self.headers.get("Content-Length", 0)) or 0)
                try:
                    body = json.loads(raw or b"{}")
                except json.JSONDecodeError:
                    return self._reply(400, "application/json", '{"error": "invalid json"}')
                if not isinstance(body, dict):
                    body = {"value": body}
            if parsed.path == "/health":
                return self._reply(200, "application/json", json.dumps({"ok": True, "hardened": api.hardened}))
            self._reply(*api.handle(method, parsed.path, query, body))

        def do_GET(self):  # noqa: N802
            self._dispatch("GET")

        def do_POST(self):  # noqa: N802
            self._dispatch("POST")

        def log_message(self, *args):
            pass

    return Handler


def serve(host: str = "127.0.0.1", port: int = 8082, hardened: bool = False) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(VulnApi(hardened)))
