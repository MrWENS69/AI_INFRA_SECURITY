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
    "weaviate-open": ("weaviate", True, "1.41.3"), "weaviate-key": ("weaviate", False, ""),
    "open-webui": ("open-webui", False, "0.14.3"), "open-webui-no-admin": ("open-webui", True, "0.14.3"),
    "open-webui-signup": ("open-webui", False, "0.14.3"), "open-webui-auth-off": ("open-webui", True, "0.14.3"),
    "n8n-no-owner": ("n8n", True, "2.50.17"), "n8n": ("n8n", False, "2.50.17"),
    "comfyui": ("comfyui", True, "0.49.0"), "comfyui-manager": ("comfyui", True, "0.49.0"),
    "vllm-open": ("vllm", True, "0.35.0"), "vllm-key": ("vllm", False, "0.35.0"), "tgi": ("tgi", None, "3.3.6-dev0"),
    "triton-open": ("triton", True, "2.77.0dev"), "triton-restricted": ("triton", False, "2.77.0dev"),
    "flowise": ("flowise", None, "3.1.4"), "flowise-v2": ("flowise", None, "2.2.8"),
    "localai": ("localai", True, "5.3.0"),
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


def test_weaviate_through_recon_web():
    """The whole chain on the replayed Weaviate: recon web, then the findings."""
    results = {}
    for name in ("weaviate-open", "weaviate-key"):
        server = LAB["serve"](name)
        try:
            inv = WebRecon(_site(server)).collect()
        finally:
            server.shutdown()
        results[name] = {f.rule_id: f for f in web.parse(inv)}
    opened = results["weaviate-open"]["web-ai-service-open:weaviate"]
    assert opened.severity.label == "high" and "1.41.3" in opened.title and "ANONYMOUS" in opened.remediation
    assert results["weaviate-key"]["web-ai-service-exposed:weaviate"].severity.label == "info"
    assert "web-ai-service-open:weaviate" not in results["weaviate-key"]


def test_weaviate_not_confused_with_other_401s():
    """A 401 without Weaviate's message, or a /v1 that is not Weaviate's, is not Weaviate."""
    def get(path):
        return {"/v1/meta": (401, "application/json", '{"message":"unauthorized"}'),
                "/v1": (200, "application/json", '[{"href":"/v1/meta"}]')}.get(path, (404, "text/plain", ""))
    assert ai_services.weaviate(get) is None

    def get2(path):
        return {"/v1/meta": (401, "text/plain", '{"code":401,"message":"anonymous access not enabled"}'),
                "/v1": (200, "application/json", '{"links":[{"href":"/v1/meta"}]}')}.get(path, (404, "text/plain", ""))
    assert ai_services.weaviate(get2) is None  # no Weaviate link


class NoVulnsOsv:
    def __init__(self):
        self.sent = []

    def post(self, url, json=None, timeout=None):
        self.sent.append(json)
        return _Resp({"results": [{} for _ in (json or {}).get("queries", [])]})


def test_weaviate_version_is_looked_up_as_a_go_package():
    session = NoVulnsOsv()
    endpoints = [{"kind": "ai-service", "service": "weaviate", "version": "1.25.0", "open": True}]
    assert adv.ai_services(endpoints, "http://127.0.0.1:18080/", osv=OsvClient(session=session)) == []
    assert "pkg:golang/github.com/weaviate/weaviate@1.25.0" in json.dumps(session.sent)


@pytest.mark.parametrize("name,rule,severity", [
    ("open-webui-auth-off", "web-ai-service-open:open-webui", "critical"),
    ("open-webui-no-admin", "web-ai-service-unclaimed:open-webui", "critical"),
    ("open-webui-signup", "web-ai-service-signup-open:open-webui", "medium"),
    ("open-webui", "web-ai-service-exposed:open-webui", "info"),
])
def test_open_webui_states(name, rule, severity):
    """Recorded from Open WebUI 0.14.3: authentication off, no admin yet, sign-up reopened, and set up."""
    found = web.parse({"url": "http://127.0.0.1:18081/", "ai_endpoints": ai_services.fingerprint(replay(name))})
    by_rule = {f.rule_id: f for f in found}
    assert set(by_rule) == {rule} and by_rule[rule].severity.label == severity
    assert "0.14.3" in by_rule[rule].title and (severity == "info" or by_rule[rule].remediation)


def test_open_webui_version_is_looked_up_on_pypi():
    session = NoVulnsOsv()
    endpoints = [{"kind": "ai-service", "service": "open-webui", "version": "0.6.5", "open": False, "state": ""}]
    adv.ai_services(endpoints, "http://127.0.0.1:18081/", osv=OsvClient(session=session))
    assert "pkg:pypi/open-webui@0.6.5" in json.dumps(session.sent)


def test_n8n_without_owner_is_critical():
    """Recorded from n8n 2.50.17 before and after the owner account was set up."""
    found = {f.rule_id: f for f in web.parse({"url": "http://127.0.0.1:15678/",
                                               "ai_endpoints": ai_services.fingerprint(replay("n8n-no-owner"))})}
    assert found["web-ai-service-unclaimed:n8n"].severity.label == "critical"
    owned = {f.rule_id for f in web.parse({"url": "http://127.0.0.1:15678/",
                                            "ai_endpoints": ai_services.fingerprint(replay("n8n"))})}
    assert owned == {"web-ai-service-exposed:n8n"}


def test_n8n_custom_rest_path_and_bad_meta():
    """The REST path comes from the page; a broken meta tag gives no version, never an error."""
    import base64

    rest = base64.b64encode(b"api-internal").decode()
    page = f'<meta name="n8n:config:rest-endpoint" content="{rest}"><meta name="n8n:config:sentry" content="!!">'
    settings = '{"data":{"settingsMode":"public","userManagement":{"showSetupOnFirstLoad":false}}}'

    def get(path):
        return {"/": (200, "text/html", page), "/api-internal/settings": (200, "application/json", settings)}.get(
            path, (404, "text/plain", ""))
    hit = ai_services.n8n(get)
    assert hit["evidence"] == "/api-internal/settings" and hit["version"] == "" and hit["open"] is False


def test_n8n_version_is_looked_up_on_npm():
    session = NoVulnsOsv()
    endpoints = [{"kind": "ai-service", "service": "n8n", "version": "1.120.0", "open": False, "state": ""}]
    adv.ai_services(endpoints, "http://127.0.0.1:15678/", osv=OsvClient(session=session))
    assert "pkg:npm/n8n@1.120.0" in json.dumps(session.sent)


def test_comfyui_open_and_with_its_manager():
    """Recorded from ComfyUI 0.49.0, alone and with comfyui-manager 4.7 (--enable-manager)."""
    plain = {f.rule_id: f for f in web.parse({"url": "http://127.0.0.1:18188/",
                                               "ai_endpoints": ai_services.fingerprint(replay("comfyui"))})}
    assert set(plain) == {"web-ai-service-open:comfyui"} and plain["web-ai-service-open:comfyui"].severity.label == "high"
    hits = ai_services.fingerprint(replay("comfyui-manager"))
    assert hits[0]["state"] == "manager" and hits[0]["manager_version"] == "4.7"
    managed = {f.rule_id: f for f in web.parse({"url": "http://127.0.0.1:18188/", "ai_endpoints": hits})}
    assert managed["web-ai-service-manager-open:comfyui"].severity.label == "critical"
    assert "strong" in managed["web-ai-service-manager-open:comfyui"].remediation


def test_comfyui_manager_version_is_looked_up_on_pypi():
    session = NoVulnsOsv()
    endpoints = [{"kind": "ai-service", "service": "comfyui", "version": "0.49.0", "open": True, "state": "manager",
                  "manager_version": "3.0"}]
    adv.ai_services(endpoints, "http://127.0.0.1:18188/", osv=OsvClient(session=session))
    sent = json.dumps(session.sent)
    assert "pkg:pypi/comfyui-manager@3.0" in sent and "comfyui@0.49.0" not in sent  # ComfyUI itself is not in OSV


class RecordedN8nOsv:
    """OSV answering the real GHSA record of CVE-2025-68613 (n8n expression injection) for any n8n query."""
    def __init__(self):
        self.sent = []

    def post(self, url, json=None, timeout=None):
        self.sent.append(json)
        return _Resp({"results": [{"vulns": [{"id": "GHSA-v98v-ff95-f3cp"}]} for _ in (json or {}).get("queries", [])]})

    def get(self, url, timeout=None):
        return _Resp(json.loads((FIXTURES / "cms-advisories" / f"osv-{url.rsplit('/', 1)[1]}.json").read_text()))


KEV_EXTRACT = FIXTURES / "kev" / "ai-services-extract.json"


def test_kev_vulnerability_makes_the_version_known_exploited(tmp_path):
    """CISA KEV (catalog 2026.12.18) lists CVE-2025-68613: an n8n before 1.120.4 is exploited in the wild."""
    from aisec.core.intel import ThreatIntel

    (tmp_path / "kev.json").write_text(KEV_EXTRACT.read_text())
    kev = ThreatIntel.load(tmp_path).kev
    assert {"CVE-2025-68613", "CVE-2025-62593", "CVE-2026-64849"} <= kev
    endpoints = [{"kind": "ai-service", "service": "n8n", "version": "1.120.0", "open": False, "state": ""}]
    (f,) = adv.ai_services(endpoints, "http://127.0.0.1:15678/", osv=OsvClient(session=RecordedN8nOsv()), kev=kev)
    assert f.severity.label == "critical" and "kev" in f.tags and f.exploit_maturity == "mature"
    assert f.title.endswith("1 exploited in the wild (CISA KEV)") and "CISA KEV: GHSA-v98v-ff95-f3cp" in f.description
    assert f.raw["advisories"][0]["kev"] is True


def test_without_a_kev_catalog_nothing_is_flagged():
    endpoints = [{"kind": "ai-service", "service": "n8n", "version": "1.120.0", "open": False, "state": ""}]
    (f,) = adv.ai_services(endpoints, "http://127.0.0.1:15678/", osv=OsvClient(session=RecordedN8nOsv()))
    assert "kev" not in f.tags and "exploited" not in f.title and f.exploit_maturity == ""


def test_add_advisories_reads_the_catalog_of_the_intel_dir(tmp_path, monkeypatch):
    """`aisec recon web --advisories --intel-dir D` caches OSV in D/cms and reads KEV from D/kev.json (offline)."""
    from aisec.collectors.web import recon as web_recon

    (tmp_path / "kev.json").write_text(KEV_EXTRACT.read_text())
    seen = {}

    def fake(endpoints, site, osv=None, cache_dir=None, kev=None):
        seen["kev"] = kev
        return []
    monkeypatch.setattr(adv, "ai_services", fake)
    web_recon.add_advisories({"url": "http://127.0.0.1:15678/", "ai_endpoints": []}, tmp_path / "cms")
    assert "CVE-2025-68613" in seen["kev"]
    web_recon.add_advisories({"url": "http://127.0.0.1:15678/", "ai_endpoints": []}, tmp_path / "empty" / "cms")
    assert seen["kev"] == set()


@pytest.mark.parametrize("name,rule,severity", [
    ("vllm-open", "web-ai-service-open:vllm", "high"),
    ("vllm-key", "web-ai-service-exposed:vllm", "info"),
    ("tgi", "web-ai-service-reachable:tgi", "medium"),
    ("triton-open", "web-ai-service-open:triton", "high"),
    ("triton-restricted", "web-ai-service-exposed:triton", "info"),
])
def test_model_servers(name, rule, severity):
    """vLLM, Text Generation Inference and Triton, answers built from their sources (they need a GPU)."""
    found = {f.rule_id: f for f in web.parse({"url": "http://127.0.0.1:18000/",
                                               "ai_endpoints": ai_services.fingerprint(replay(name))})}
    assert set(found) == {rule} and found[rule].severity.label == severity
    if name in ("vllm-open", "tgi"):
        assert "Qwen/Qwen2.5-0.5B-Instruct" in found[rule].description
    if name == "triton-open":
        assert "densenet_onnx" in found[rule].description


def test_model_server_lookalikes_are_not_recognized():
    """A bare {"version"} (Jupyter's /api answers the same) or a 401 without vLLM's body is not vLLM."""
    def get(path):
        return {"/version": (200, "application/json", '{"version": "1.0"}'),
                "/v1/models": (401, "application/json", '{"detail": "Not authenticated"}'),
                "/info": (200, "application/json", '{"model_id": "x", "version": "1"}'),
                "/v2": (200, "application/json", '{"name": "x", "version": "1", "extensions": []}')}.get(
            path, (404, "text/plain", ""))
    assert ai_services.vllm(get) is None and ai_services.tgi(get) is None and ai_services.triton(get) is None


def test_triton_with_restricted_metadata():
    def get(path):
        return (403, "application/json", '{"error":"This API is restricted, expecting header \'admin-key\'"}')
    assert ai_services.triton(get) == {"service": "triton", "version": "", "open": False, "evidence": "/v2"}


def test_vllm_version_is_looked_up_on_pypi():
    session = NoVulnsOsv()
    adv.ai_services([{"kind": "ai-service", "service": "vllm", "version": "0.6.4", "open": True}],
                    "http://127.0.0.1:18000/", osv=OsvClient(session=session))
    assert "pkg:pypi/vllm@0.6.4" in json.dumps(session.sent)


@pytest.mark.parametrize("name,version", [("flowise", "3.1.4"), ("flowise-v2", "2.2.8")])
def test_flowise_is_reachable(name, version):
    """Recorded from Flowise 2.2.8 and 3.1.4: /api/v1/version is public, the API routes are not, so it is reachable."""
    found = {f.rule_id: f for f in web.parse({"url": "http://127.0.0.1:13000/",
                                              "ai_endpoints": ai_services.fingerprint(replay(name))})}
    assert set(found) == {"web-ai-service-reachable:flowise"}
    assert version in found["web-ai-service-reachable:flowise"].title


def test_flowise_needs_both_the_version_and_the_title():
    """A bare {"version"} without the Flowise page title is not Flowise (it must not match vLLM or Jupyter)."""
    def get(path):
        return {"/api/v1/version": (200, "application/json", '{"version": "1.0"}'),
                "/": (200, "text/html", "<title>Something else</title>")}.get(path, (404, "text/plain", ""))
    assert ai_services.flowise(get) is None


def test_flowise_version_is_looked_up_on_npm():
    session = NoVulnsOsv()
    adv.ai_services([{"kind": "ai-service", "service": "flowise", "version": "2.2.8", "open": None}],
                    "http://127.0.0.1:13000/", osv=OsvClient(session=session))
    assert "pkg:npm/flowise@2.2.8" in json.dumps(session.sent)


def test_localai_is_recognized_and_open():
    """Recorded from LocalAI v5.3.0: /system lists backends and loaded models, /version carries the version."""
    hits = ai_services.fingerprint(replay("localai"))
    assert hits == [{"kind": "ai-service", "service": "localai", "version": "5.3.0", "open": True,
                     "evidence": "/v1/models"}]
    found = {f.rule_id: f for f in web.parse({"url": "http://127.0.0.1:18880/", "ai_endpoints": hits})}
    assert found["web-ai-service-open:localai"].severity.label == "high" and "5.3.0" in found["web-ai-service-open:localai"].title


def test_localai_not_matched_without_its_system_shape():
    def get(path):
        return {"/system": (200, "application/json", '{"foo": 1}'),
                "/version": (200, "application/json", '{"version": "v5.3.0"}')}.get(path, (404, "text/plain", ""))
    assert ai_services.localai(get) is None


def test_generic_model_api_is_a_last_resort():
    """When a named model server (here LocalAI) is found, the generic web-model-api-exposed is not also reported."""
    endpoints = ai_services.fingerprint(replay("localai")) + [
        {"kind": "openai-compatible", "path": "/v1/models", "models": []}]
    rules = {f.rule_id for f in web.parse({"url": "http://127.0.0.1:18880/", "ai_endpoints": endpoints})}
    assert "web-ai-service-open:localai" in rules and "web-model-api-exposed" not in rules


def test_generic_model_api_still_fires_when_unnamed():
    """An OpenAI-compatible server that no named fingerprint matched still gives the generic finding."""
    endpoints = [{"kind": "openai-compatible", "path": "/v1/models", "models": ["some-model"]}]
    rules = {f.rule_id for f in web.parse({"url": "http://127.0.0.1:1234/", "ai_endpoints": endpoints})}
    assert rules == {"web-model-api-exposed"}
