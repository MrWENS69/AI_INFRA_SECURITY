"""PHP / CMS web lab: answers like a WordPress site with Laravel and Symfony debug tools left on, and its hardened
twin (``--hardened``). Static answers that mimic what those applications serve (generator tag, readme.html,
xmlrpc.php, the users REST endpoint, Ignition's health check, the Symfony profiler, composer.json, phpinfo()): no
PHP runs, so the lab is safe to expose on loopback and fast in CI.

    uv run python lab/web/cms_lab.py --port 18090             # vulnerable
    uv run python lab/web/cms_lab.py --port 18091 --hardened  # hardened twin
    uv run aisec recon web --url http://127.0.0.1:18090/
"""
from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOME = """<!DOCTYPE html><html><head><title>Lab shop</title>
<meta name="generator" content="WordPress 6.4.2" />
<link rel='stylesheet' href='/wp-content/themes/twentytwentyfour/style.css?ver=1.0' />
<link rel='stylesheet' href='/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.8.4' />
<script src='/wp-content/plugins/elementor/assets/js/frontend.min.js'></script>
<script src='/wp-includes/js/jquery/jquery.min.js?ver=3.7.1'></script>
</head><body><h1>Lab shop</h1></body></html>"""
HOME_HARDENED = """<!DOCTYPE html><html><head><title>Lab shop</title>
<link rel='stylesheet' href='/assets/site.css' /></head><body><h1>Lab shop</h1></body></html>"""

VULNERABLE = {
    "/": ("text/html", HOME),
    "/readme.html": ("text/html", "<h1>WordPress</h1><br /> Version 6.4.2</h1>"),
    "/wp-content/plugins/elementor/readme.txt": ("text/plain", "=== Elementor ===\nStable tag: 3.18.0\n"),
    "/xmlrpc.php": ("text/plain", "XML-RPC server accepts POST requests only."),
    "/wp-json/wp/v2/users": ("application/json", json.dumps([
        {"id": 1, "name": "Lab Admin", "slug": "labadmin", "link": "http://127.0.0.1/author/labadmin/"},
        {"id": 2, "name": "Editor", "slug": "editor", "link": "http://127.0.0.1/author/editor/"}])),
    "/_ignition/health-check": ("application/json", json.dumps({"can_execute_commands": True})),
    "/_profiler/": ("text/html", "<!DOCTYPE html><html><head><title>Symfony Profiler</title></head><body></body></html>"),
    "/composer.json": ("application/json", json.dumps({"require": {"php": "^8.1", "laravel/framework": "^10.0"}})),
    "/phpinfo.php": ("text/html", "<html><body><h1>PHP Version 8.1.2</h1><p>phpinfo()</p></body></html>"),
}
HARDENED = {"/": ("text/html", HOME_HARDENED)}


def handler(routes: dict):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - http.server API
            path = self.path.split("?", 1)[0]
            ctype, body = routes.get(path, ("text/html", "<html><body>Not found</body></html>"))
            data = body.encode()
            self.send_response(200 if path in routes else 404)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):  # quiet
            pass

    return Handler


def serve(port: int, hardened: bool = False, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), handler(HARDENED if hardened else VULNERABLE))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", type=int, default=18090)
    ap.add_argument("--hardened", action="store_true")
    args = ap.parse_args()
    serve(args.port, args.hardened).serve_forever()
