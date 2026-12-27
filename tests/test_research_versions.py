"""aisec research versions: product versions from any inventory -> OSV advisories (recorded answers)."""
import json
from pathlib import Path

import pytest

from aisec import ingest
from aisec.collectors.intel import versions
from aisec.core.models import Severity
from aisec.core.osv import OsvClient

FIX = Path(__file__).resolve().parent / "fixtures"
RECORDED = json.loads((FIX / "correlate" / "osv-recorded.json").read_text())
WEAVIATE = "pkg:golang/github.com/weaviate/weaviate@v1.24.0"
PROMETHEUS = "pkg:golang/github.com/prometheus/prometheus@v2.40.0"


class _Resp:
    def __init__(self, data):
        self.data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self.data


class Recorded:
    """api.osv.dev as recorded; keeps what was sent, to check that only package names and versions leave."""

    def __init__(self):
        self.sent = []

    def post(self, url, json=None, timeout=None):
        purls = [q["package"]["purl"] for q in json["queries"]]
        self.sent += purls
        return _Resp({"results": [{"vulns": [{"id": i} for i in RECORDED["querybatch"].get(p, [])]} for p in purls]})

    def get(self, url, timeout=None):
        return _Resp(RECORDED["vulns"][url.rsplit("/", 1)[-1]])


def _inventories():
    k8s = {"format": "aisec-inventory", "cloud": "kubernetes", "cluster": "lab:6443", "pods": [
        {"namespace": "rag", "name": "weaviate-0", "images": ["cr.weaviate.io/semitechnologies/weaviate:1.24.0"]},
        {"namespace": "rag", "name": "weaviate-1", "images": ["semitechnologies/weaviate:1.24.0"]},
        {"namespace": "monitoring", "name": "prometheus-0",
         "images": ["quay.io/prometheus/prometheus:v2.40.0@sha256:" + "0" * 64, "nginx:1.27"]},
        {"namespace": "apps", "name": "tool", "images": ["registry.example.com/team/tool:latest", "busybox:1.36"]}]}
    host = {"format": "aisec-host-inventory", "host": "gpu-1", "docker": {"containers": [
        {"name": "vectors", "image": "semitechnologies/weaviate:1.24.0"}]}}
    web = {"format": "aisec-web-inventory", "url": "https://ml.example.com/", "ai_endpoints": [
        {"kind": "ai-service", "service": "mlflow", "version": "99.0.0"},
        {"kind": "ai-service", "service": "tgi", "version": "3.0.1"},
        {"kind": "ollama", "version": ""}]}
    net = {"format": "aisec-network-inventory", "hosts": [{"ip": "192.0.2.10", "public": True, "ports": [
        {"port": 9090, "service": "prometheus"},
        {"port": 8080, "web": {"ai_endpoints": [{"kind": "ai-service", "service": "weaviate", "version": "1.24.0"}]}}]}]}
    return [k8s, host, web, net]


def test_package_names_and_versions():
    assert versions.purl("argo-cd", "v2.13.0") == "pkg:golang/github.com/argoproj/argo-cd/v2@v2.13.0"
    assert versions.purl("argo-cd", "1.8.7") == "pkg:golang/github.com/argoproj/argo-cd@v1.8.7"   # no suffix before v2
    assert versions.purl("traefik", "3.1") == "pkg:golang/github.com/traefik/traefik/v3@v3.1"
    assert versions.purl("airflow", "2.9.0-python3.11") == "pkg:pypi/apache-airflow@2.9.0"
    assert versions.purl("jenkins", "2.479.1-lts-jdk17") == "pkg:maven/org.jenkins-ci.main/jenkins-core@2.479.1"
    for bad in ("latest", "3", "stable", "", "main-1a2b3c", "sha-0123456"):
        assert versions.purl("mlflow", bad) is None, bad
    assert versions.purl("something-else", "1.2.3") is None
    assert versions.image_product("ghcr.io/mlflow/mlflow:v2.9.2") == ("mlflow", "2.9.2")
    assert versions.image_product("registry.k8s.io/ingress-nginx/controller:v1.11.0@sha256:abc") == ("ingress-nginx", "1.11.0")
    assert versions.image_product("localhost:5000/semitechnologies/weaviate:1.24.0") == ("weaviate", "1.24.0")
    assert versions.image_product("nginx:1.27") == (None, "1.27") and versions.image_product("traefik") == ("traefik", "")
    # every package is a valid purl template, and no repository names two products
    assert all(spec[1].startswith("pkg:") and "{v}" in spec[1] for spec in versions.SOFTWARE.values())
    assert sum(len(spec[2]) for spec in versions.SOFTWARE.values()) == len(versions.IMAGES)
    assert set(versions.SERVICES.values()) <= set(versions.SOFTWARE)


def test_one_finding_per_product_version_with_every_place(tmp_path):
    session = Recorded()
    doc = versions.correlate(_inventories(), OsvClient(session=session))
    found = {f["resource"]: f for f in doc["findings"]}
    assert set(found) == {"weaviate@1.24.0", "prometheus@2.40.0"}   # MLflow 99.0.0 was looked up: nothing known
    w = found["weaviate@1.24.0"]
    assert w["rule_id"] == "component-vulnerable-version" and w["source"] == "osv" and w["category"] == "sca"
    assert w["title"].startswith("Weaviate 1.24.0: 2 known vulnerabilities")   # GHSA and GO ids of one flaw are merged
    assert {"CVE-2025-67818", "CVE-2026-11500"} <= set(w["cves"]) and w["public"] is True   # seen from outside too
    assert w["location"] == "lab:6443: pod rag/weaviate-0 (+3 more)"
    assert "host gpu-1: docker vectors" in w["description"] and "192.0.2.10:8080" in w["description"]
    assert "Update Weaviate to" in w["remediation"] and "version-correlation" in w["tags"]
    assert found["prometheus@2.40.0"]["public"] is False
    # an advisory names 0.311.3, the fix of another branch: a version older than the one in use is no advice
    assert found["prometheus@2.40.0"]["remediation"].startswith("Update Prometheus to 2.40.4 or later; 1 advisory names no fixed version")
    looked = {c["purl"]: c for c in doc["looked_up"]}
    assert set(looked) == {WEAVIATE, PROMETHEUS, "pkg:pypi/mlflow@99.0.0"} and looked["pkg:pypi/mlflow@99.0.0"]["exposed"]
    assert len(looked[WEAVIATE]["where"]) == 4
    # a version without a known package is not guessed: it is listed
    assert [(u["name"], u["version"]) for u in doc["not_looked_up"]] == [("busybox", "1.36"), ("nginx", "1.27"),
                                                                        ("tgi", "3.0.1")]
    # tgi has no package anywhere; nginx and busybox are in the NVD, but 1.27 and 1.36 are floating tags
    assert {u["name"]: u["reason"] for u in doc["not_looked_up"]} == {
        "busybox": versions.FLOATING, "nginx": versions.FLOATING, "tgi": versions.NO_PACKAGE}
    (tmp_path / "doc.json").write_text(json.dumps(doc, default=str))
    assert {f.resource for f in ingest.load_file(tmp_path / "doc.json")} == set(found)   # read back by aisec run -i
    # only package names and versions left the machine
    assert sorted(set(session.sent)) == sorted(looked) and all(p.startswith("pkg:") for p in session.sent)


def test_a_floating_tag_is_not_an_exact_version():
    k8s = {"format": "aisec-inventory", "cloud": "kubernetes", "cluster": "lab:6443", "pods": [
        {"namespace": "edge", "name": "proxy", "images": ["traefik:v2.10"]},                   # follows the latest 2.10.x
        {"namespace": "rag", "name": "db", "images": ["semitechnologies/weaviate:1.24"]},
        {"namespace": "rag", "name": "db-pinned", "images": ["semitechnologies/weaviate:1.24.0"]},
        {"namespace": "ci", "name": "builder", "images": ["jenkins/jenkins:2.479"]}]}          # weekly releases have two parts
    looked, unknown = versions.components([k8s])
    assert {c.purl for c in looked} == {WEAVIATE, "pkg:maven/org.jenkins-ci.main/jenkins-core@2.479"}
    assert [(u["name"], u["version"], u["reason"]) for u in unknown] == [
        ("semitechnologies/weaviate", "1.24", versions.FLOATING), ("traefik", "2.10", versions.FLOATING)]
    # a version a running service states itself is exact, whatever its number of parts
    web = {"format": "aisec-web-inventory", "url": "https://x.example.com/",
           "ai_endpoints": [{"kind": "ai-service", "service": "weaviate", "version": "1.24"}]}
    assert [c.purl for c in versions.components([web])[0]] == ["pkg:golang/github.com/weaviate/weaviate@v1.24"]


def test_exploited_in_the_wild_comes_first():
    doc = versions.correlate(_inventories(), OsvClient(session=Recorded()), kev={"CVE-2025-67818"})
    w = next(f for f in doc["findings"] if f["resource"] == "weaviate@1.24.0")
    assert Severity.parse(w["severity"]) == Severity.CRITICAL and "kev" in w["tags"]
    assert "1 exploited in the wild (CISA KEV)" in w["title"] and w["exploit_maturity"] == "mature"
    p = next(f for f in doc["findings"] if f["resource"] == "prometheus@2.40.0")
    assert "kev" not in p["tags"]


def test_combined_inventories_and_nothing_to_look_up():
    k8s = _inventories()[0]
    combined = {"format": "aisec-inventory", "cloud": "combined", "parts": [{"format": "aisec-inventory", "cloud": "aws"}, k8s]}
    looked, _ = versions.components([combined])
    assert {c.purl for c in looked} == {WEAVIATE, PROMETHEUS}
    doc = versions.correlate([{"format": "aisec-inventory", "cloud": "aws"}], OsvClient(session=Recorded()))
    assert doc["findings"] == [] and doc["looked_up"] == [] and doc["not_looked_up"] == []


def test_cli_and_collector(tmp_path, capsys, monkeypatch):
    from aisec.cli import main
    from aisec.collectors import base

    files = []
    for i, inv in enumerate(_inventories()):
        files.append(tmp_path / f"inv{i}.json")
        files[-1].write_text(json.dumps(inv))
    intel = tmp_path / "intel"
    intel.mkdir()
    (intel / "kev.json").write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2025-67818"}]}))
    monkeypatch.setattr(versions, "OsvClient", lambda cache_dir=None: OsvClient(session=Recorded()))
    out = tmp_path / "versions.json"
    code = main(["research", "versions", *map(str, files), "--intel", str(intel), "--cache", str(tmp_path / "cache"),
                 "--out", str(out), "--fail-on", "critical"])
    printed = capsys.readouterr().out
    assert code == 1   # a KEV vulnerability on something that runs here
    assert "3 product version(s) looked up in OSV: 2 with known vulnerabilities; 1 finding(s) with a vulnerability " \
           "exploited in the wild (CISA KEV)" in printed
    assert "[CRITICAL] Weaviate 1.24.0" in printed
    assert "2 whose image tag is not an exact version (it follows the latest patch release), not looked up: " \
           "busybox 1.36, nginx 1.27" in printed
    assert "1 with a version but no known package in OSV, not looked up: tgi 3.0.1" in printed
    assert {f.source for f in ingest.load_file(out)} == {"osv"}
    assert main(["research", "versions", str(files[0]), "--intel", str(tmp_path / "none"), "--cache", str(tmp_path)]) == 0
    assert base.get("version-match").keys >= {"inventories_from", "inventories", "cache"}
    with pytest.raises(ValueError, match="unknown keys"):
        base.check({"kind": "version-match", "inventory": "x.json"})
