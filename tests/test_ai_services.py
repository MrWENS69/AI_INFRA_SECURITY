"""AI services seen from outside: fingerprints replayed from the answers of the real services (recorded locally)."""
import json
import runpy
import threading

import pytest
from conftest import FIXTURES, ROOT

from aisec.collectors.web import advisories as adv
from aisec.collectors.web import ai_services
from aisec.collectors.web.recon import WebRecon
from aisec.core.osv import OsvClient
from aisec.ingest import web

LAB = runpy.run_path(str(ROOT / "lab" / "web" / "ai_services_lab.py"))
CMS = runpy.run_path(str(ROOT / "lab" / "web" / "cms_lab.py"))
RECORDED = json.loads((FIXTURES / "ai-services" / "recorded.json").read_text())

EXPECTED = {  # recorded service -> (service, open, version)
    "jupyter-open": ("jupyter", True, "2.17.0"), "jupyter-token": ("jupyter", False, "2.17.0"),
    "ray-open": ("ray", True, "2.61.0"), "ray-auth": ("ray", False, ""),
    "mlflow": ("mlflow", True, "3.19.0"), "gradio": ("gradio", True, "6.34.0"),
    "litellm-open": ("litellm", True, None), "litellm-key": ("litellm", False, None),
    "qdrant": ("qdrant", True, "1.20.4"), "chroma": ("chroma", True, "1.0.0"),
    "langflow-old": ("langflow", None, "1.2.0"), "langflow": ("langflow", None, "1.14.1"),
}


def _site(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}/"


def replay(name):
    answers = {r["path"]: r for r in RECORDED[name]}

    def get(path):
        r = answers.get(path)
        return (r["status"], r["content_type"], r["body"]) if r else (404, "application/json", '{"detail":"Not Found"}')
    return get


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_each_recorded_service(name):
    service, is_open, version = EXPECTED[name]
    (hit,) = ai_services.fingerprint(replay(name))
    assert (hit["service"], hit["open"]) == (service, is_open)
    if version is not None:
        assert hit["version"] == version


def test_recon_on_the_lab_and_the_findings():
    results = {}
    for name in ("jupyter-open", "ray-auth", "qdrant"):
        server = LAB["serve"](name)
        try:
            inv = WebRecon(_site(server)).collect()
        finally:
            server.shutdown()
        results[name] = {f.rule_id: f for f in web.parse(inv)}
    assert results["jupyter-open"]["web-ai-service-open:jupyter"].severity.label == "critical"
    assert results["ray-auth"]["web-ai-service-exposed:ray"].severity.label == "low"
    qdrant = results["qdrant"]["web-ai-service-open:qdrant"]
    assert qdrant.severity.label == "high" and "1.20.4" in qdrant.title and qdrant.remediation


def test_langflow_before_the_fix_is_known_exploited():
    found = {}
    for name in ("langflow-old", "langflow"):
        inv = {"url": "http://127.0.0.1/", "ai_endpoints": ai_services.fingerprint(replay(name))}
        found[name] = {f.rule_id: f for f in web.parse(inv)}
    old = found["langflow-old"]["web-ai-service-known-exploited:langflow"]
    assert old.severity.label == "critical" and "CVE-2025-3248" in old.title and "kev" in old.tags
    assert found["langflow"]["web-ai-service-reachable:langflow"].severity.label == "medium"


def test_an_ordinary_site_is_no_ai_service():
    server = CMS["serve"](0)
    try:
        inv = WebRecon(_site(server)).collect()
    finally:
        server.shutdown()
    assert not [e for e in inv["ai_endpoints"] if e["kind"] == "ai-service"]
    lookalike = {"/api": (200, "application/json", '{"version": "1.0"}')}   # {"version"} alone is not Jupyter
    assert ai_services.fingerprint(lambda p: lookalike.get(p, (404, "", ""))) == []


class _Resp:
    def __init__(self, data):
        self.data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self.data


class RecordedOsv:
    def __init__(self):
        self.sent = []

    def post(self, url, json=None, timeout=None):
        self.sent.append(json)
        return _Resp({"results": [{"vulns": [{"id": "DRUPAL-CORE-2024-001"}]}]})

    def get(self, url, timeout=None):
        return _Resp(json.loads((FIXTURES / "cms-advisories" / f"osv-{url.rsplit('/', 1)[1]}.json").read_text()))


def test_versions_are_looked_up_as_pypi_packages():
    session = RecordedOsv()
    endpoints = [{"kind": "ai-service", "service": "jupyter", "version": "2.17.0", "open": True},
                 {"kind": "ai-service", "service": "qdrant", "version": "1.20.4", "open": True},   # not on PyPI
                 {"kind": "ollama", "models": []}]
    found = adv.ai_services(endpoints, "http://127.0.0.1:18888/", osv=OsvClient(session=session))
    assert len(found) == 1 and found[0].rule_id == "ai-service-vulnerable-version"
    assert "pkg:pypi/jupyter-server@2.17.0" in json.dumps(session.sent) and "127.0.0.1" not in json.dumps(session.sent)
