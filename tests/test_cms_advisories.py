"""CMS advisories: detected WordPress / Drupal / Joomla versions matched with WPVulnerability and OSV (recorded)."""
import json
import runpy
import threading

import pytest
from conftest import FIXTURES, ROOT

from aisec.cli import main
from aisec.collectors.web import advisories as adv
from aisec.collectors.web.recon import WebRecon, add_advisories
from aisec.core.osv import OsvClient
from aisec.ingest import web

FIX = FIXTURES / "cms-advisories"
LAB = runpy.run_path(str(ROOT / "lab" / "web" / "cms_lab.py"))


class RecordedWpv:
    """Serves the recorded WPVulnerability answers; records what would have left the machine."""

    def __init__(self):
        self.asked = []

    def vulnerabilities(self, kind, key):
        self.asked.append((kind, key))
        f = FIX / f"{kind}_{key}.json"
        return json.loads(f.read_text())["data"]["vulnerability"] if f.is_file() else []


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
        return _Resp({"results": [{"vulns": [{"id": "DRUPAL-CORE-2024-001"}, {"id": "DRUPAL-CORE-2023-006"}]}]})

    def get(self, url, timeout=None):
        return _Resp(json.loads((FIX / f"osv-{url.rsplit('/', 1)[1]}.json").read_text()))


@pytest.mark.parametrize("op,version,expected", [
    (None, "6.4.2", True),                                                            # core: already filtered
    ({"max_version": "5.3.2", "max_operator": "lt"}, "5.3.1", True),
    ({"max_version": "5.3.2", "max_operator": "lt"}, "5.3.2", False),
    ({"max_version": "5.3.2", "max_operator": "le"}, "5.3.2", True),
    ({"min_version": "3.3.0", "min_operator": "ge", "max_version": "3.18.1", "max_operator": "le"}, "3.18.0", True),
    ({"min_version": "3.3.0", "min_operator": "ge", "max_version": "3.18.1", "max_operator": "le"}, "3.2.9", False),
    ({"min_version": "2.0", "min_operator": "gt", "unfixed": "1"}, "2.0", False),
    ({"min_version": "2.0", "min_operator": "gt", "unfixed": "1"}, "9.9", True),
    ({"unfixed": "1"}, "1.0", True),
    ({"unfixed": "0"}, "1.0", False),                                                 # no range at all
])
def test_version_ranges(op, version, expected):
    assert adv.affects(op, version) is expected


def test_wordpress_core_plugins_one_finding_per_component():
    cms = {"name": "WordPress", "version": "6.4.2", "components": [
        {"kind": "plugin", "slug": "contact-form-7", "version": "5.8.4"},
        {"kind": "plugin", "slug": "elementor", "version": "3.18.0"},
        {"kind": "theme", "slug": "twentytwentyfour", "version": "1.0"},
        {"kind": "plugin", "slug": "contact-form-7", "version": ""}]}
    found = adv.lookup(cms, "https://shop.example.com/", wpv=RecordedWpv())
    by = {f.resource.split(" ", 1)[1]: f for f in found}
    assert set(by) == {"WordPress@6.4.2", "WordPress plugin contact-form-7@5.8.4", "WordPress plugin elementor@3.18.0",
                       "WordPress plugin contact-form-7"}
    elementor = by["WordPress plugin elementor@3.18.0"]
    assert elementor.severity.label == "critical" and "CVE-2023-48777" in elementor.cves
    assert elementor.rule_id == "cms-vulnerable-component" and elementor.public
    assert elementor.remediation.startswith("Update WordPress plugin elementor to ")
    assert by["WordPress@6.4.2"].title.startswith("WordPress 6.4.2: 92 known vulnerabilities")
    assert by["WordPress plugin contact-form-7"].rule_id == "cms-component-version-hidden"


def test_drupal_from_osv_and_nothing_but_coordinates_leaves():
    session = RecordedOsv()
    found = adv.lookup({"name": "Drupal", "version": "10.1.0"}, "https://site.example.com/",
                       osv=OsvClient(session=session))
    assert len(found) == 1 and found[0].source == "osv"
    assert {"CVE-2024-11941", "CVE-2023-5256"} <= set(found[0].cves)
    assert found[0].title.startswith("Drupal 10.1.0: 2 known vulnerabilities")
    assert "example.com" not in json.dumps(session.sent) and "pkg:composer/drupal/core@10.1.0" in json.dumps(session.sent)
    assert adv.lookup({"name": "Drupal", "version": "10.1.0; rm"}, "x", osv=OsvClient(session=session)) == []


def test_client_validates_keys_and_caches(tmp_path):
    calls = []

    class Session:
        def get(self, url, timeout=None, headers=None):
            calls.append(url)
            return _Resp(json.loads((FIX / "plugin_contact-form-7.json").read_text()))

    client = adv.WpVulnerability(session=Session(), cache_dir=tmp_path)
    assert client.vulnerabilities("plugin", "../../etc") == [] and client.vulnerabilities("core", "6.4; x") == []
    assert len(client.vulnerabilities("plugin", "contact-form-7")) == 15
    assert len(client.vulnerabilities("plugin", "contact-form-7")) == 15 and len(calls) == 1   # cached
    assert calls == ["https://www.wpvulnerability.net/plugin/contact-form-7/"]


def test_lab_site_end_to_end(monkeypatch):
    """recon web on the CMS lab, advisories added: the inventory carries them and reading it stays offline."""
    wpv = RecordedWpv()
    monkeypatch.setattr(adv, "WpVulnerability", lambda **kw: wpv)
    server = LAB["serve"](0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        site = f"http://127.0.0.1:{server.server_address[1]}/"
        inv = add_advisories(WebRecon(site).collect())
    finally:
        server.shutdown()
    assert ("core", "6.4.2") in wpv.asked and ("plugin", "elementor") in wpv.asked
    assert all("127.0.0.1" not in key for _, key in wpv.asked)          # never the site's address
    rules = [f.rule_id for f in web.parse(json.loads(json.dumps(inv)))]
    assert rules.count("cms-vulnerable-component") == 3                  # core, contact-form-7, elementor


def test_cli_flag(monkeypatch, tmp_path):
    wpv = RecordedWpv()
    monkeypatch.setattr(adv, "WpVulnerability", lambda **kw: wpv)
    server = LAB["serve"](0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        out = tmp_path / "web.json"
        site = f"http://127.0.0.1:{server.server_address[1]}/"
        assert main(["recon", "web", "--url", site, "--advisories", "--intel-dir", str(tmp_path), "--out", str(out)]) == 0
    finally:
        server.shutdown()
    assert len(json.loads(out.read_text())["cms"]["advisories"]) == 3
