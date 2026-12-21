"""recon web on PHP / CMS sites: WordPress, plugins, xmlrpc, user listing, debug tools (lab/web/cms_lab.py)."""
import runpy
import threading
from pathlib import Path

import pytest

from aisec.collectors.web.recon import WebRecon
from aisec.core import taxonomy
from aisec.core.models import Severity
from aisec.ingest import web

LAB = runpy.run_path(str(Path(__file__).resolve().parents[1] / "lab/web/cms_lab.py"))


@pytest.fixture()
def site(request):
    server = LAB["serve"](0, hardened=getattr(request, "param", False))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/"
    server.shutdown()


def _rules(inv):
    return {f.rule_id: f for f in web.parse(inv)}


def test_wordpress_with_debug_tools(site):
    inv = WebRecon(site).collect()
    cms = inv["cms"]
    assert cms["name"] == "WordPress" and cms["version"] == "6.4.2" and cms["source"] == "generator"
    assert {(c["kind"], c["slug"], c["version"]) for c in cms["components"]} == {
        ("theme", "twentytwentyfour", "1.0"), ("plugin", "contact-form-7", "5.8.4"),
        ("plugin", "elementor", "3.18.0")}  # elementor's version from its readme.txt (Stable tag)
    assert cms["xmlrpc"] and cms["users_listed"] == 2
    assert {d["tool"] for d in inv["debug_tools"]} == {"Laravel Ignition", "Symfony profiler"}
    rules = _rules(inv)
    assert rules["web-cms-detected"].severity is Severity.INFO and "plugin elementor 3.18.0" in \
        rules["web-cms-detected"].description
    assert rules["web-wordpress-xmlrpc"].severity is Severity.MEDIUM
    assert rules["web-wordpress-user-enumeration"].title == "WordPress lists 2 user(s) to anyone"
    assert "labadmin" not in str(inv) and "labadmin" not in rules["web-wordpress-user-enumeration"].description
    ignition = next(f for f in web.parse(inv) if "Ignition" in f.title)
    assert ignition.severity is Severity.CRITICAL and "CVE-2021-3129" in ignition.description
    assert ignition.cves == []  # the version is unknown: no KEV bonus on a guess
    exposed = {e["path"] for e in inv["exposed"]}
    assert {"composer.json", "phpinfo.php"} <= exposed
    assert not taxonomy.is_ai("web-wordpress-xmlrpc")


@pytest.mark.parametrize("site", [True], indirect=True)
def test_hardened_twin_reports_none_of_it(site):
    inv = WebRecon(site).collect()
    assert inv["cms"] is None and inv["debug_tools"] == [] and inv["exposed"] == []
    assert not {"web-cms-detected", "web-wordpress-xmlrpc", "web-debug-tool-exposed"} & set(_rules(inv))


def test_only_get_requests(site, monkeypatch):
    import requests

    calls = []
    original = requests.Session.request

    def spy(self, method, url, *a, **k):
        calls.append((method.upper(), url))
        return original(self, method, url, *a, **k)

    monkeypatch.setattr(requests.Session, "request", spy)
    WebRecon(site).collect()
    # GET everywhere; the only POST is the existing MCP probe (a read-only JSON-RPC tools/list, scope-checked)
    assert calls and all(m == "GET" or (m == "POST" and "/mcp" in url) for m, url in calls)
