"""The security updates a Windows host is missing, told from its build (#398).

The fixtures of ``tests/fixtures/msrc`` are what Microsoft's API returned in December 2026: the index of its
monthly documents (three entries) and the three documents reduced by ``scripts/msrc_extract.py`` to the Windows
Server 2022 and 2025 products and, for each of their KB articles, the first two vulnerabilities (the "Early
Security Updates" document has none of these products: it is kept to show that). The two hosts are the real ones of ``tests/test_recon_windows.py``:
on both, the build the registry gives is the fixed build of the newest update Microsoft's document lists."""
import json

import pytest
from conftest import FIXTURES, ROOT

from aisec.cli import main
from aisec.collectors.host import windows
from aisec.collectors.intel import versions
from aisec.collectors.intel import windows_updates as wu
from aisec.core import msrc

MSRC = FIXTURES / "msrc"


class Published:
    """Microsoft's API, answered from the fixtures; every address asked is kept."""

    def __init__(self):
        self.asked = []
        self.revised: dict[str, str] = {}

    def __call__(self, url: str) -> dict:
        self.asked.append(url)
        assert url.startswith("https://api.msrc.microsoft.com/cvrf/v3.0/")
        name = url.rsplit("/", 1)[-1]
        doc = json.loads((MSRC / f"{name}.json").read_text())
        if name == "updates":
            for entry in doc["value"]:
                entry["CurrentReleaseDate"] = self.revised.get(entry["ID"], entry["CurrentReleaseDate"])
        return doc


def _client(tmp_path=None) -> msrc.MsrcClient:
    return msrc.MsrcClient(cache_dir=tmp_path, get=Published())


def _host(label: str, ubr: int | None = None, name: str = "srv") -> dict:
    raw = json.loads((FIXTURES / "host" / f"{label}-windows-raw.json").read_text())
    inv = windows.parse(raw, name, 1)
    if ubr is not None:
        inv["os"]["build"] = f"{inv['os']['current_build']}.{ubr}"
    return inv


def test_a_month_is_reduced_to_the_windows_products_the_lookup_matches():
    client = _client()
    assert [e["id"] for e in client.index()] == ["2026-Dec", "Dec-2026", "2026-Nov"]      # newest first
    december = client.month(client.index()[0])
    assert december["title"] == "December 2026 Security Updates"
    assert december["products"] == {"11923": "Windows Server 2022", "11924": "Windows Server 2022 (Server Core installation)",
                                    "12436": "Windows Server 2025", "12437": "Windows Server 2025 (Server Core installation)",
                                    "20437": "Windows 11 Version 25H2 for ARM64-based Systems",
                                    "20438": "Windows 11 Version 25H2 for x64-based Systems",
                                    "20853": "Windows 11 version 26H1 for x64-based Systems"}    # written so by Microsoft
    assert "Windows Admin Center" not in " ".join(december["products"].values())                # not an operating system
    row = next(r for r in december["rows"] if r["kb"] == "5143584")
    assert row["build"] == "10.0.20348.6019" and row["supersedes"] == "5133464" and row["subtype"] == "Security Update"
    assert row["severity"] == {"11923": "Critical", "11924": "Critical"} and row["cve"].startswith("CVE-2026-")
    assert {r["subtype"] for r in december["rows"]} == {"Security Update", "Security Hotpatch Update"}
    early = client.month(client.index()[1])                # the "Early Security Updates" document: no Windows product
    assert early["products"] == {} and early["rows"] == []


@pytest.mark.parametrize("label, product, build, kb", [
    ("windows-server-2022", "Windows Server 2022", "20348.6019", "5143584"),
    ("windows-server-2025", "Windows Server 2025", "26100.34034", "5143580"),
    # Microsoft's Server Core container image of each release, read on GitHub's Windows machines (#414)
    ("windows-server-2022-core", "Windows Server 2022 (Server Core installation)", "20348.6019", "5143584"),
    ("windows-server-2025-core", "Windows Server 2025 (Server Core installation)", "26100.34034", "5143580")])
def test_the_two_real_hosts_have_every_update(label, product, build, kb):
    """Their build is the fixed build of the newest update of December, which ``Get-HotFix`` lists on each."""
    inv = _host(label)
    assert kb in {u["id"].removeprefix("KB") for u in inv["windows"]["updates"]["installed"]}
    result = wu.missing(inv["os"], _client())
    assert result == {"looked_up": True, "product": product, "build": build, "months": ["2026-Dec"], "truncated": False,
                      "missing": [], "undecided": [], "newest": {"kb": kb, "build": build}}
    findings, summary = wu.host_findings(inv, _client())
    assert findings == [] and summary["missing"] == 0 and summary["newest"] == {"kb": kb, "build": build}


def test_a_host_behind_is_told_what_it_does_not_have():
    one_behind = wu.missing(_host("windows-server-2022", 6016)["os"], _client())
    assert [(m["cve"], m["kb"], m["build"], m["rating"]) for m in one_behind["missing"]] == [
        ("CVE-2026-105519", "5143584", "20348.6019", "Critical")]
    assert one_behind["months"] == ["2026-Dec", "2026-Nov"]            # November is read, and has nothing above the host
    older = wu.missing(_host("windows-server-2022", 5800)["os"], _client())
    assert sorted((kb, n) for kb, n in __import__("collections").Counter(m["kb"] for m in older["missing"]).items()) == [
        ("5131090", 6), ("5133464", 5), ("5143584", 1)]
    findings, summary = wu.host_findings(_host("windows-server-2022", 5800, "old"), _client(), kev={"CVE-2026-105576"})
    (f,) = findings
    assert f.source == "msrc" and f.rule_id == "windows-missing-security-updates" and f.category == "host"
    assert f.title == ("Windows Server 2022 build 20348.5800: 12 known vulnerabilities (3 critical, 9 high), "
                       "1 exploited in the wild (CISA KEV)")
    assert f.severity.label == "critical" and "kev" in f.tags and f.resource == "host old"
    assert f.remediation == ("Install KB5143584 (build 20348.6019), the newest update Microsoft's documents list for "
                             "Windows Server 2022, or a later one.")
    assert len(f.cves) == 12 and summary["missing"] == 12
    assert f.raw["updates"] == [("5131090", "20348.5870"), ("5133464", "20348.6016"), ("5143584", "20348.6019")]
    assert "over 2 monthly document(s) (2026-Dec, 2026-Nov)" in f.description


def test_a_host_that_may_follow_the_hotpatch_updates_is_not_decided():
    """Windows Server 2025 has two updates for the same vulnerability, whose builds interleave: a host below the
    Security Update and at or above the Security Hotpatch Update is neither fixed nor missing by its build alone."""
    result = wu.missing(_host("windows-server-2025", 33920)["os"], _client())
    assert sorted((u["cve"], u["build"], u["hotpatch_build"]) for u in result["undecided"]) == [
        ("CVE-2026-103566", "26100.34029", "26100.33917"), ("CVE-2026-105576", "26100.34029", "26100.33917"),
        ("CVE-2026-116709", "26100.34029", "26100.33917"), ("CVE-2026-122215", "26100.34029", "26100.33919")]
    assert {m["kb"] for m in result["missing"]} == {"5143580", "5134635"}       # those have no hotpatch update at or below
    findings, summary = wu.host_findings(_host("windows-server-2025", 33920), _client())
    assert [f.rule_id for f in findings] == ["windows-missing-security-updates", "not-tested:windows-hotpatch"]
    assert findings[1].severity.label == "info" and "not-tested" in findings[1].tags and summary["undecided"] == 4
    assert "4 vulnerabilities not decided" in findings[1].title
    # below every hotpatch build too: nothing to hesitate about
    assert wu.missing(_host("windows-server-2025", 33000)["os"], _client())["undecided"] == []


def test_what_cannot_be_compared_is_not_looked_up():
    os_ = _host("windows-server-2022")["os"]
    assert wu.product_name(os_) == "Windows Server 2022"
    assert wu.product_name({**os_, "installation_type": "Server Core"}) == "Windows Server 2022 (Server Core installation)"
    assert wu.product_name({**os_, "name": "Windows Server 2012 R2 Standard"}) == "Windows Server 2012 R2"
    for changed, why in (({"name": "Windows 11 Pro", "installation_type": "Client", "version": None},
                          "no product of Microsoft's documents is matched for 'Windows 11 Pro' (installation_type 'Client', "
                          "version None, architecture '64-bit')"),
                         ({"name": "Windows 11 Pro", "installation_type": "Client", "architecture": "IA64"},
                          "no product of Microsoft's documents"),
                         ({"name": "Windows 8.1 Pro", "installation_type": "Client"}, "no product of Microsoft's documents"),
                         ({"installation_type": "Nano"}, "no product of Microsoft's documents"),
                         ({"build": None}, "the full build of the host")):
        result = wu.missing({**os_, **changed}, _client())
        assert result["looked_up"] is False and why in result["reason"]
    findings, summary = wu.host_findings(_host("windows-server-2022"), None)
    assert findings == [] and summary == {"host": "srv", "windows": True, "looked_up": False,
                                          "reason": "Microsoft's security updates were not asked for"}
    assert wu.build("10.0.20348.6019") == wu.build("20348.6019") == (20348, 6019) and wu.build("21H2") is None


def test_a_month_is_fetched_once_and_again_when_microsoft_revises_it(tmp_path):
    published = Published()
    client = msrc.MsrcClient(cache_dir=tmp_path, get=published)
    wu.missing(_host("windows-server-2022", 6016)["os"], client)
    months = [u.rsplit("/", 1)[-1] for u in published.asked]
    assert months == ["updates", "2026-Dec", "Dec-2026", "2026-Nov"]
    again = Published()
    wu.missing(_host("windows-server-2022", 6016)["os"], msrc.MsrcClient(cache_dir=tmp_path, get=again))
    assert [u.rsplit("/", 1)[-1] for u in again.asked] == ["updates"]              # the months come from the cache
    revised = Published()
    revised.revised["2026-Dec"] = "2026-12-23T08:00:00Z"
    wu.missing(_host("windows-server-2022", 6016)["os"], msrc.MsrcClient(cache_dir=tmp_path, get=revised))
    assert [u.rsplit("/", 1)[-1] for u in revised.asked] == ["updates", "2026-Dec"]  # only the month that changed


def test_research_versions_looks_a_windows_host_up(tmp_path, capsys, monkeypatch):
    """Before, a Windows inventory has no package list and was passed over without a word."""
    behind, current = tmp_path / "behind.json", tmp_path / "current.json"
    behind.write_text(json.dumps(_host("windows-server-2022", 6016, "behind")))
    current.write_text(json.dumps(_host("windows-server-2025", None, "current")))
    monkeypatch.setattr(versions, "MsrcClient", lambda cache_dir=None: msrc.MsrcClient(cache_dir=cache_dir, get=Published()))
    out = tmp_path / "versions.json"
    intel = str(tmp_path / "intel")        # an empty one: the catalog of exploited vulnerabilities is not the subject
    assert main(["research", "versions", str(behind), str(current), "--cache", str(tmp_path / "cache"),
                 "--intel", intel, "--out", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "[CRITICAL] Windows Server 2022 build 20348.6016: 1 known vulnerability (1 critical)  (host behind)" in printed
    assert ("host behind (Windows Server 2022, build 20348.6016): 1 vulnerability not fixed; newest update: KB5143584, "
            "build 20348.6019; 2 monthly document(s) of Microsoft read") in printed
    assert ("host current (Windows Server 2025, build 26100.34034): no security update missing; newest update: "
            "KB5143580, build 26100.34034; 1 monthly document(s) of Microsoft read") in printed
    doc = json.loads(out.read_text())
    assert [f["rule_id"] for f in doc["findings"]] == ["windows-missing-security-updates"]
    assert [h["host"] for h in doc["hosts"]] == ["behind", "current"] and (tmp_path / "cache" / "msrc").is_dir()
    # a host that is not matched is said, not passed over
    other = tmp_path / "client.json"
    client_host = _host("windows-server-2022", None, "desk")
    client_host["os"].update(name="Windows 8.1 Pro", installation_type="Client")
    other.write_text(json.dumps(client_host))
    assert main(["research", "versions", str(other), "--cache", str(tmp_path / "cache"), "--intel", intel]) == 0
    assert "host desk (Windows): not looked up (no product of Microsoft's documents is matched for 'Windows 8.1 Pro'" in capsys.readouterr().out


# ------------------------------------------------- Microsoft's API that cannot be read (#404)
class Unreachable:
    """Microsoft's API on a port nothing listens on: every request really fails."""

    def __init__(self, port: int):
        self.port = port

    def __call__(self, cache_dir=None):
        def get(url: str) -> dict:
            import requests

            return requests.get(url.replace("https://api.msrc.microsoft.com", f"http://127.0.0.1:{self.port}"),
                                timeout=5).json()

        return msrc.MsrcClient(cache_dir=cache_dir, get=get)


def test_an_api_that_cannot_be_read_is_a_host_not_looked_up_not_a_traceback(tmp_path, capsys, monkeypatch):
    """Measured before: a traceback, exit code 1, and nothing written, the other inventories lost with it."""
    from conftest import closed_port

    windows_host, linux_host = tmp_path / "win.json", tmp_path / "linux.json"
    windows_host.write_text(json.dumps(_host("windows-server-2022", None, "win")))
    linux_host.write_text(json.dumps({"format": "aisec-host-inventory", "host": "nothing-listed", "os": {"id": "ubuntu"}}))
    out, intel = tmp_path / "versions.json", str(tmp_path / "intel")
    with closed_port() as port:
        monkeypatch.setattr(versions, "MsrcClient", Unreachable(port))
        code = main(["research", "versions", str(windows_host), str(linux_host), "--cache", str(tmp_path / "cache"),
                     "--intel", intel, "--out", str(out)])
        captured = capsys.readouterr()
        assert code == 2
        assert "host win (Windows): not looked up (Microsoft's security updates could not be read: ConnectionError" in captured.out
        assert "no security update missing" not in captured.out
        assert "1 host(s) could not be looked up (win): not everything was looked at" in captured.err
        doc = json.loads(out.read_text())                  # what was looked up is written all the same
        assert [(h["host"], h["looked_up"], h.get("failed")) for h in doc["hosts"]] == [("win", False, True)]
        assert doc["findings"] == []
        # the collector fails its run, so that the always-on mode reports it and no empty result is recorded
        from aisec.collectors.base import Context

        ctx = Context(out=tmp_path / "collected.json", name="version-match", kb=None, intel_dir=intel)
        with pytest.raises(RuntimeError, match="not looked up: win: Microsoft's security updates could not be read"):
            versions.scheduled({"inventories": [str(windows_host)], "cache": str(tmp_path / "cache")}, ctx)
        assert not ctx.out.exists()


def test_an_answer_that_is_not_a_document_is_not_a_host_up_to_date():
    def html(url: str) -> dict:
        return json.loads("<html>maintenance</html>")

    findings, summary = wu.host_findings(_host("windows-server-2022"), msrc.MsrcClient(get=html))
    assert findings == [] and summary["looked_up"] is False and summary["failed"] is True
    assert "could not be read: JSONDecodeError" in summary["reason"]


def test_the_client_says_what_it_is_and_asks_for_json(monkeypatch):
    """#402. Microsoft publishes no terms for this API: the client keeps to little and says what it is."""
    from aisec.core import feeds

    asked = []

    class Answer:
        status_code, headers = 200, {}
        content = (MSRC / "updates.json").read_bytes()

        def raise_for_status(self):
            return None

    def get(url, timeout=None, headers=None):
        asked.append((url, headers))
        return Answer()

    monkeypatch.setattr(feeds.net, "get", get)
    index = msrc.MsrcClient().index()
    assert [e["id"] for e in index] == ["2026-Dec", "Dec-2026", "2026-Nov"]
    assert asked == [("https://api.msrc.microsoft.com/cvrf/v3.0/updates",
                      {"Accept": "application/json", "User-Agent": "aisec-msrc"})]
    # Microsoft's own notice is kept with what the fixtures hold of its documents
    for name in ("2026-Dec", "2026-Nov", "Dec-2026"):
        (note,) = json.loads((MSRC / f"{name}.json").read_text())["DocumentNotes"]
        assert note["Title"] == "Legal Disclaimer" and 'provided "as is" without warranty of any kind' in note["Value"]


# ------------------------------------------------- a system the documents do not hold (#406)
def test_a_system_the_documents_do_not_hold_is_not_a_host_with_nothing_missing(tmp_path, capsys, monkeypatch):
    """Measured before on Microsoft's real documents: "no security update missing; newest update: none found;
    0 monthly document(s) of Microsoft read", exit 0, after reading 36 documents."""
    os_ = _host("windows-server-2022")["os"]
    published = Published()
    other_line = wu.missing({**os_, "build": "19045.5000"}, msrc.MsrcClient(get=published))
    assert other_line == {"looked_up": False, "reason": (
        "none of Microsoft's 3 newest documents lists an update for the build line 19045 of Windows Server 2022: "
        "a system Microsoft no longer publishes updates for, or one this lookup does not match")}
    gone = wu.missing({**os_, "name": "Windows Server 2003 Standard", "build": "3790.5000"}, _client())
    assert gone["looked_up"] is False and "lists a product named 'Windows Server 2003'" in gone["reason"]

    # the documents after the newest three are not read to say so
    class Long(Published):
        def __call__(self, url):
            doc = super().__call__(url)
            if url.endswith("/updates"):
                doc["value"] += [{**doc["value"][0], "ID": f"2020-{n:02d}", "InitialReleaseDate": f"2020-{n:02d}-10T08:00:00Z"}
                                 for n in range(1, 10)]
            return doc

    long_index = Long()
    assert wu.missing({**os_, "build": "19045.5000"}, msrc.MsrcClient(get=long_index))["looked_up"] is False
    assert [u.rsplit("/", 1)[-1] for u in long_index.asked] == ["updates", "2026-Dec", "Dec-2026", "2026-Nov"]

    host = tmp_path / "host.json"
    inv = _host("windows-server-2022", None, "other-line")
    inv["os"]["build"] = "19045.5000"
    host.write_text(json.dumps(inv))
    monkeypatch.setattr(versions, "MsrcClient", lambda cache_dir=None: msrc.MsrcClient(cache_dir=cache_dir, get=Published()))
    main(["research", "versions", str(host), "--cache", str(tmp_path / "cache"), "--intel", str(tmp_path / "intel")])
    printed = capsys.readouterr().out
    assert "host other-line (Windows): not looked up (none of Microsoft's 3 newest documents lists" in printed
    assert "no security update missing" not in printed


def test_a_lookup_that_stops_at_its_limit_of_months_says_at_least():
    """Measured on the real documents: a Windows Server 2012 R2 far behind reaches the limit of 36 months, and the
    count was given as if nothing older existed."""
    behind = _host("windows-server-2022", 5800, "old")
    full = wu.missing(behind["os"], _client())
    assert full["truncated"] is False and full["months"] == ["2026-Dec", "2026-Nov"]     # the index ends: all was read
    cut = wu.missing(behind["os"], _client(), max_months=1)
    assert cut["truncated"] is True and cut["months"] == ["2026-Dec"] and len(cut["missing"]) < len(full["missing"])
    assert wu.missing(_host("windows-server-2022")["os"], _client(), max_months=1)["truncated"] is False   # up to date

    import aisec.collectors.intel.windows_updates as module

    original = module.missing
    module.missing = lambda os_, client: original(os_, client, max_months=1)
    try:
        (finding,), summary = wu.host_findings(behind, _client())
    finally:
        module.missing = original
    assert finding.title.startswith("Windows Server 2022 build 20348.5800: at least ") and summary["truncated"] is True
    assert "The lookup stops at 36 documents and this host is older than all of them" in finding.description


# ------------------------------------------------- a client Windows (#401)
def test_a_real_windows_11_is_named_and_matched_from_what_it_says():
    """The fixture is what GitHub's Windows 11 runner returned. Its registry says "Windows 10 Enterprise"; the
    name comes from Get-ComputerInfo, and the product of Microsoft's documents from the name, the version and the
    architecture. Its build is the fixed build of the newest update of that product, which it lists itself."""
    inv = _host("windows-11", None, "desk")
    os_ = inv["os"]
    assert (os_["name"], os_["product_name"], os_["version"], os_["build"]) == (
        "Windows 11 Enterprise", "Windows 10 Enterprise", "25H2", "26200.10251")
    assert (os_["installation_type"], os_["architecture"], os_["product_type"]) == ("Client", "ARM 64-bit Processor", "WorkStation")
    assert wu.product_name(os_) == "Windows 11 Version 25H2 for ARM64-based Systems"
    assert "KB5143579" in {u["id"] for u in inv["windows"]["updates"]["installed"]}
    result = wu.missing(os_, _client())
    assert result == {"looked_up": True, "product": "Windows 11 Version 25H2 for ARM64-based Systems", "build": "26200.10251",
                      "months": ["2026-Dec"], "truncated": False, "missing": [], "undecided": [],
                      "newest": {"kb": "5143579", "build": "26200.10251"}}
    # one regular update behind, and above the hotpatch update of the same vulnerability: not decided
    behind = wu.missing({**os_, "build": "26200.10248"}, _client())
    assert behind["missing"] == [] and [(u["cve"], u["hotpatch_build"]) for u in behind["undecided"]] == [("CVE-2026-105519", "26200.10187")]
    older = wu.missing({**os_, "build": "26200.10186"}, _client())
    assert [(m["cve"], m["kb"], m["rating"]) for m in older["missing"]][0] == ("CVE-2026-105519", "5143579", "Critical")
    findings, _ = wu.host_findings({**inv, "os": {**os_, "build": "26200.9000"}}, _client())
    assert findings[0].title.startswith("Windows 11 Version 25H2 for ARM64-based Systems build 26200.9000: 24 known vulnerabilities")
    assert "Install KB5143579 (build 26200.10251)" in findings[0].remediation


def test_the_wording_of_the_documents_for_each_architecture_and_case():
    os_ = _host("windows-11")["os"]
    assert wu.product_name({**os_, "architecture": "64-bit"}) == "Windows 11 Version 25H2 for x64-based Systems"   # as servers say it
    assert wu.product_name({**os_, "architecture": "32-bit", "name": "Windows 10 Pro", "version": "22H2"}) == (
        "Windows 10 Version 22H2 for 32-bit Systems")              # the text is Windows' own (cimwin32.dll.mui), #414
    # Microsoft wrote "Windows 11 version 26H1 for x64-based Systems": the comparison leaves the case out
    result = wu.missing({**os_, "version": "26H1", "architecture": "64-bit", "build": "28000.1"}, _client())
    assert result["looked_up"] is True and result["product"] == "Windows 11 Version 26H1 for x64-based Systems"
    assert result["missing"] and all(m["build"].startswith("28000.") for m in result["missing"])
    # a server keeps the name it had: Get-ComputerInfo and the registry agree on it
    server = _host("windows-server-2022")["os"]
    assert server["name"] == server["product_name"] == "Windows Server 2022 Datacenter"


def test_a_month_cached_by_an_older_reduction_is_read_again(tmp_path):
    """The reduction of #398 kept the servers only: a month it cached has no client product in it."""
    client = msrc.MsrcClient(cache_dir=tmp_path, get=Published())
    entry = client.index()[0]
    client.month(entry)
    path = tmp_path / "msrc-2026-Dec.json"
    kept = json.loads(path.read_text())
    assert kept["schema"] == msrc.SCHEMA
    path.write_text(json.dumps({**kept, "schema": 1, "products": {}, "rows": []}))
    again = Published()
    month = msrc.MsrcClient(cache_dir=tmp_path, get=again).month(entry)
    assert [u.rsplit("/", 1)[-1] for u in again.asked] == ["2026-Dec"] and "20437" in month["products"]


def test_the_raw_output_of_the_script_becomes_an_inventory_that_names_its_system(tmp_path, capsys):
    """scripts/windows_raw_inventory.py, for a system where the script runs and aisec does not: Microsoft's Server
    Core image has Windows PowerShell and no Python (#414)."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("windows_raw_inventory", ROOT / "scripts" / "windows_raw_inventory.py")
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    raw = ROOT / "tests" / "fixtures" / "host" / "windows-server-2022-windows-raw.json"
    out = tmp_path / "inventory.json"
    assert script.main([str(raw), str(out), "--name", "lab"]) == 0
    printed = capsys.readouterr().out
    assert '"installation_type": "Server"' in printed
    assert "product in Microsoft's documents: Windows Server 2022\n" in printed
    inventory = json.loads(out.read_text())
    assert inventory["format"] == "aisec-host-inventory" and inventory["os"]["build"] == "20348.6019"
    # a server with the desktop is not a Server Core installation: the check the CI job makes fails on it
    assert script.main([str(raw), str(out), "--expect-server-core"]) == 1
    assert "expected a Server Core installation" in capsys.readouterr().err
    # a file that is not the script's output is said, not turned into an empty inventory
    (tmp_path / "other.json").write_text('{"hello": 1}')
    assert script.main([str(tmp_path / "other.json"), str(out)]) == 2
    assert script.main([str(tmp_path / "missing.json"), str(out)]) == 2


@pytest.mark.parametrize("label", ["windows-server-2022-core", "windows-server-2025-core"])
def test_a_server_core_installation_says_so_and_a_container_says_what_it_does_not_answer(label):
    """#414. What Microsoft's Server Core image really gives: the installation type "Server Core", where a server
    with the desktop gives "Server". The product name of the lookup rested on the documents' wording until this was
    read. The image is a container: its firewall, its shares and Defender do not answer the script, and each is
    reported as not looked at, never as a part with nothing wrong."""
    from aisec.ingest import host

    raw = json.loads((FIXTURES / "host" / f"{label}-windows-raw.json").read_text())
    assert raw["version"]["value"][0]["InstallationType"] == "Server Core"
    inv = _host(label)
    assert inv["os"]["installation_type"] == "Server Core" and inv["os"]["name"].startswith("Windows Server 20")
    assert wu.product_name(inv["os"]).endswith("(Server Core installation)")
    silent = sorted(part for part, value in raw.items() if isinstance(value, dict) and value.get("ok") is False)
    assert silent == ["defender_exclusions", "defender_preferences", "defender_status", "firewall", "firewall_active",
                      "firewall_rules", "networks", "share_access", "share_paths", "shares", "smb_server"]
    not_looked_at = {f.rule_id for f in host.parse(inv) if f.rule_id.startswith("not-tested:")}
    assert not_looked_at == {"not-tested:windows-firewall", "not-tested:windows-shares",
                             "not-tested:windows-smb-server", "not-tested:windows-defender-status"}


# ------------------------------------------------- Windows 10, a 32-bit Windows, a Windows in another language (#414)
@pytest.mark.parametrize(("release", "build", "product"), [
    ("1809", "17763.7919", "Windows 10 Version 1809 for x64-based Systems"),
    ("20H2", "19042.508", "Windows 10 Version 20H2 for x64-based Systems")])
def test_a_windows_10_is_matched_from_what_its_registry_says(release, build, product):
    """The registry of Microsoft's own Windows 10 images. 1809 has no DisplayVersion, only ReleaseId: its version was
    None and its updates were not looked up. After 20H2, ReleaseId stays at "2009" and is not the version."""
    from aisec.collectors.host import windows

    real = json.loads((FIXTURES / "host" / "windows-10-registry.json").read_text())[release]["version"]
    raw = {"format": "aisec-windows-raw/1", "version": {"ok": True, "value": [real]}}
    os_ = windows.parse(raw, "pc", 1)["os"]
    assert (os_["version"], os_["build"], os_["installation_type"]) == (release, build, "Client")
    assert os_["architecture"] is None and wu.product_name(os_) == product       # Get-ComputerInfo was not there to answer
    assert wu.product_name({**os_, "processor_architecture": "x86"}) == product.replace("x64-based", "32-bit")


def _windows_10() -> dict:
    from aisec.collectors.host import windows

    real = json.loads((FIXTURES / "host" / "windows-10-registry.json").read_text(encoding="utf-8"))["22H2"]
    return windows.parse({"format": "aisec-windows-raw/1", "version": {"ok": True, "value": real["version"]},
                          "system": {"ok": True, "value": real["system"]}}, "pc", 1)


def test_a_real_windows_10_in_french_is_matched():
    """Its name and its architecture are in the language of the system: "Professionnel", "64 bits"."""
    os_ = _windows_10()["os"]
    assert (os_["name"], os_["architecture"], os_["product_type"]) == ("Windows 10 Professionnel", "64 bits", "WorkStation")
    assert (os_["version"], os_["build"], os_["installation_type"]) == ("22H2", "19045.6466", "Client")
    assert wu.product_name(os_) == "Windows 10 Version 22H2 for x64-based Systems"
    assert wu.product_name({**os_, "processor_architecture": None}) == "Windows 10 Version 22H2 for x64-based Systems"


def test_a_windows_10_out_of_support_is_told_how_its_updates_come():
    """Told to install an update that Windows Update does not offer, its owner is not helped."""
    class December:                         # what the documents say of this product: one vulnerability of the month
        def index(self):
            return [{"id": "2026-Dec"}]

        def month(self, entry):
            return {"products": {"1": "Windows 10 Version 22H2 for x64-based Systems"}, "rows": [
                {"cve": "CVE-2026-105519", "kb": "5143583", "build": "10.0.19045.7943", "products": ["1"], "subtype": "Security Update",
                 "title": "IIS", "severity": {"1": "Critical"}, "impact": {}, "score": {"1": 9.8}, "cwes": [], "url": ""}]}

    inv = _windows_10()
    (finding,), _ = wu.host_findings(inv, December())
    assert finding.remediation.startswith("Install KB5143583 (build 19045.7943)")
    assert "ended on October 14, 2025" in finding.remediation and "Extended Security Updates program" in finding.remediation
    # the long-term editions, whose support goes on, and what does not say its edition
    for edition in ("EnterpriseS", "IoTEnterpriseS", "EnterpriseSN", None):
        (finding,), _ = wu.host_findings({**inv, "os": {**inv["os"], "edition": edition}}, December())
        assert "Extended Security Updates" not in finding.remediation, edition
    assert not wu.extended_updates_only(_host("windows-11")["os"])          # its registry says "Windows 10 Enterprise"


def test_the_architecture_does_not_depend_on_the_language_of_the_system():
    """OsArchitecture is a text of the system, translated; the registry's value is not. An inventory made before that
    value was read has the text alone: a translation keeps the number."""
    os_ = {"name": "Windows 11 Pro", "version": "25H2", "installation_type": "Client"}
    said = {"64-bit": "x64-based", "64 bits": "x64-based", "32-bit": "32-bit", "32 bits": "32-bit",
            "ARM 64-bit Processor": "ARM64-based"}
    for text, words in said.items():
        assert wu.product_name({**os_, "architecture": text}) == f"Windows 11 Version 25H2 for {words} Systems", text
    assert wu.product_name({**os_, "architecture": "?", "processor_architecture": "ARM64"}).endswith("for ARM64-based Systems")
    assert wu.product_name({**os_, "architecture": None, "processor_architecture": None}) is None
