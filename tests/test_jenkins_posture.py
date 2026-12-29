"""aisec recon jenkins: the answers recorded on a Jenkins 2.580.3 set wrong on purpose for this, read as an account that only
reads, and on a 2.303.3; the rules; what the collector keeps; and the published warnings of its plugins."""
import json

import pytest
from conftest import FIXTURES

from aisec.cli import main
from aisec.collectors.intel import jenkins_warnings, versions
from aisec.collectors.jenkins import posture
from aisec.ingest import detect_format, jenkins_posture

SERVER = "https://jenkins.example.com"
KEY = "aB3" + "xY7qLm9Z" * 4
RECORDED = json.loads((FIXTURES / "jenkins" / "answers-2.580.json").read_text(encoding="utf-8").replace("@KEY@", KEY))
OLDER = json.loads((FIXTURES / "jenkins" / "answers-2.303.json").read_text(encoding="utf-8"))
ROOT = next(p for p in RECORDED["account"] if p.startswith("/api/json"))
OUTSIDE = next(p for p in RECORDED["stranger"] if p.startswith("/api/json"))
PLUGINS = next(p for p in RECORDED["account"] if p.startswith("/pluginManager"))
NODES = next(p for p in RECORDED["account"] if p.startswith("/computer"))
SECURITY = "/manage/configureSecurity/"


def fake(where, changes=None):
    answers = RECORDED[where] | (changes or {})
    return lambda url: tuple(answers.get(url.removeprefix(SERVER), (404, None, None)))


@pytest.fixture(autouse=True)
def account(monkeypatch):
    monkeypatch.setenv("JENKINS_USERNAME", "audit")
    monkeypatch.setenv("JENKINS_TOKEN", "x")


def read(changes=None, outside=None, jobs=()):
    return posture.collect(list(jobs), SERVER, fetch=fake("account", changes), stranger=fake("stranger", outside))


def of(inv):
    return {(f.rule_id.removeprefix("jenkins-"), f.location.removeprefix("jenkins.example.com").lstrip("/")): f.severity.label
            for f in jenkins_posture.parse(inv)}


LAB = {("open-sign-up", ""): "medium", ("anonymous-read", ""): "medium", ("start-token", ""): "medium",
       ("builds-on-controller", ""): "medium", ("fork-trusted", "forks"): "high", ("job-key", "team/deploy app"): "high"}


def test_the_lab():
    inv = read()
    assert detect_format(inv) == "jenkins-posture" and inv["instance"] == {"software": "jenkins", "version": "2.580.3"}
    assert inv["unreadable"] == [] and [j["name"] for j in inv["jobs"]] == ["forks", "release", "remote-trigger", "team", "team/deploy app"]
    assert of(inv) == LAB
    said = {f.rule_id: f.description for f in jenkins_posture.parse(inv)}
    assert "remote-trigger can be started" in said["jenkins-start-token"]
    assert "parameter API_TOKEN, Shell > command" in said["jenkins-job-key"]


def test_a_key_is_said_to_be_there_and_is_not_kept():
    inv = read()
    assert KEY in json.dumps(RECORDED) and KEY not in json.dumps(inv)
    assert KEY not in json.dumps([f.to_dict() for f in jenkins_posture.parse(inv)])


def test_a_server_without_security():
    console = {"/script": (200, '<textarea id="script" name="script" class="script">', "2.580.3")}
    assert of(read(outside=console)) == {("anonymous-admin", ""): "critical", ("builds-on-controller", ""): "medium",
                                         ("fork-trusted", "forks"): "high", ("job-key", "team/deploy app"): "high"}
    # the sign-in page of a proxy in front of the server answers 200 too: it is not the console, nor a list of jobs
    page = (200, "<html>Sign in</html>", None)
    assert of(read(outside={"/script": page, "/signup": page, OUTSIDE: page})) == {
        k: v for k, v in LAB.items() if k[0] not in ("open-sign-up", "anonymous-read", "start-token")}


def test_who_is_an_administrator():
    def chosen(label):
        return {SECURITY: (200, f'<option value="1" selected="true">None<\n<option value="2" selected="true">{label}<', "2.580.3")}
    closed = {"/signup": (404, None, None)}
    everybody = "Logged-in users can do anything"
    assert of(read(chosen(everybody)))[("open-sign-up", "")] == "critical"
    assert of(read(chosen(everybody), closed))[("every-account-admin", "")] == "high"
    known = of(read(chosen("Role-Based Strategy"), closed))
    assert not {k[0] for k in known} & {"open-sign-up", "every-account-admin", "posture-unreadable"}
    unknown = of(read(chosen("Something a plugin adds")))
    assert unknown[("open-sign-up", "")] == "high" and unknown[("posture-unreadable", "")] == "info"


def test_other_settings():
    root = RECORDED["account"][ROOT]
    assert of(read({ROOT: [200, root[1] | {"useCrumbs": False}, root[2]]}))[("csrf-off", "")] == "medium"
    nodes = {"computer": [{"_class": "hudson.model.Hudson$MasterComputer", "numExecutors": 0},
                          {"_class": "hudson.slaves.SlaveComputer", "numExecutors": 4}]}
    assert ("builds-on-controller", "") not in of(read({NODES: [200, nodes, "2.580.3"]}))
    hidden = {OUTSIDE: (403, None, "2.580.3")}          # the token of a job is not enough when the job cannot be seen
    assert not {"anonymous-read", "start-token"} & {k[0] for k in of(read(outside=hidden))}


def test_what_the_account_may_not_read_is_said():
    refused = (403, None, "2.580.3")
    inv = read({PLUGINS: refused, NODES: refused, "/job/forks/config.xml": refused})
    assert len(inv["unreadable"]) == 3 and inv["plugins"] is None and inv["controller_executors"] is None
    assert of(inv)[("posture-unreadable", "")] == "info"
    only = read(jobs=["team/deploy app", "nothing"])
    assert [j["name"] for j in only["jobs"]] == ["team/deploy app"] and only["unreadable"] == ["job nothing: not shown to this account"]


@pytest.mark.parametrize("text", ["", "<project", "<html><body>Sign in</body>",
                                  '<!DOCTYPE x [<!ENTITY a "b">]><project><authToken>&a;</authToken></project>'])
def test_what_is_not_the_configuration_of_a_job(text):
    assert posture.read_job(text) is None


def test_the_command(tmp_path, capsys, monkeypatch):
    stranger = {ROOT: RECORDED["stranger"][OUTSIDE]}     # the same question, asked without an account
    monkeypatch.setattr(posture, "http_fetch", lambda user, token, ca: fake("account") if token else fake("stranger", stranger))
    out = tmp_path / "jenkins.json"
    assert main(["recon", "jenkins", "--api", SERVER, "--out", str(out)]) == 0
    assert "5 job(s) read, 6 finding(s)" in capsys.readouterr().out and out.is_file()
    monkeypatch.delenv("JENKINS_TOKEN")
    assert main(["recon", "jenkins", "--api", SERVER, "--out", str(out)]) == 2
    assert "set both JENKINS_USERNAME and JENKINS_TOKEN" in capsys.readouterr().err
    monkeypatch.delenv("JENKINS_USERNAME")              # what a stranger sees is worth reading, and is said to be partial
    assert main(["recon", "jenkins", "--api", SERVER, "--out", str(out)]) == 0
    assert "Anybody can read jobs" in capsys.readouterr().out
    assert main(["recon", "jenkins", "--api", SERVER, "--job", "../x?y", "--out", str(out)]) == 2


def test_a_server_that_is_not_jenkins_or_refuses():
    for changes, said in (({ROOT: (401, None, None)}, "did not accept"), ({ROOT: (200, {"jobs": []}, None)}, "did not answer as")):
        with pytest.raises(ValueError, match=said):
            read(changes)


# ---------------------------------------------------------------- the published warnings

PUBLISHED = {
    "plugins": {"htmlpublisher": {"gav": "org.jenkins-ci.plugins:htmlpublisher:429"}, "git": {"gav": "org.jenkins-ci.plugins:git:5.10"}},
    "warnings": [
        {"id": "SECURITY-3303", "name": "htmlpublisher", "type": "plugin", "message": "Path traversal vulnerability",
         "url": "https://www.jenkins.io/security/advisory/2024-03-06/#SECURITY-3303",
         "versions": [{"lastVersion": "1.32", "pattern": "(0|1[.][0-9]|1[.]1[0-9]|1[.]2[0-9]|1[.]3[01])(|[.-].+)|(1[.]32)"}]},
        {"id": "SECURITY-9999", "name": "htmlpublisher", "type": "plugin", "message": "Not in OSV yet",
         "url": "https://www.jenkins.io/security/advisory/2026-12-01/#SECURITY-9999", "versions": [{"pattern": "1[.].*"}]},
        {"id": "SECURITY-1", "name": "git", "type": "plugin", "message": "Old", "url": "https://www.jenkins.io/", "versions": [{"pattern": "1[.].*"}]}]}


class Osv:
    asked: list = []

    def querybatch(self, purls):
        self.asked = [*self.asked, *purls]
        return {p: ["GHSA-aaaa-bbbb-cccc"] for p in purls if "htmlpublisher" in p}

    def vuln(self, vid):
        return {"id": vid, "aliases": ["CVE-2024-28150"], "summary": "Path traversal", "database_specific": {"severity": "HIGH"},
                "affected": [], "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-28150"},
                                               {"url": "https://www.jenkins.io/security/advisory/2024-03-06/#SECURITY-3303"}]}


def test_the_warnings_of_the_plugins(tmp_path):
    osv, downloads = Osv(), []
    center = jenkins_warnings.UpdateCenter(tmp_path, get=lambda: downloads.append(1) or PUBLISHED)
    doc = versions.correlate([read()], osv, jenkins=center)
    [found] = doc["findings"]
    assert "htmlpublisher 1.32: 2 known vulnerabilities (1 high, 1 medium)" in found["title"]
    assert "SECURITY-9999" in found["description"] and "SECURITY-3303" not in found["description"]     # said once, by OSV
    assert found["cves"] == ["CVE-2024-28150"] and "which gives no severity" in found["description"]
    assert doc["jenkins"][0] | {"plugins": 0} == {"server": "jenkins.example.com", "version": "2.580.3", "plugins": 0, "looked_up": True,
                                                  "affected": 1}
    assert all("htmlpublisher" in p for p in osv.asked)             # nothing is asked of a plugin that has no warning
    jenkins_warnings.UpdateCenter(tmp_path, get=lambda: downloads.append(1) or PUBLISHED).read()
    assert downloads == [1]                                         # kept one day


@pytest.mark.parametrize("answer", [{}, [], {"plugins": {}, "warnings": []}])
def test_warnings_that_could_not_be_read_are_not_a_server_without_any(answer, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(jenkins_warnings, "_fetch", lambda: answer)
    monkeypatch.setattr(jenkins_warnings.UpdateCenter.__init__, "__defaults__", (None, lambda: answer, lambda: 0.0))
    inventory = tmp_path / "jenkins.json"
    inventory.write_text(json.dumps(read()), encoding="utf-8")
    assert main(["research", "versions", str(inventory), "--cache", str(tmp_path / "cache")]) == 2
    said = capsys.readouterr()
    assert "not looked up (the warnings of Jenkins could not be read" in said.out and "not everything was looked at" in said.err


def read_older(changes=None, outside=None):
    """The answers of the 2.303.3, where every account is an administrator."""
    def answers(where, more):
        found = OLDER[where] | (more or {})
        return lambda url: tuple(found.get(url.removeprefix(SERVER), (404, None, None)))
    return posture.collect([], SERVER, fetch=answers("account", changes), stranger=answers("stranger", outside))


def test_the_security_page_of_an_older_server():
    """Until 2.346 it is at another address, and until 2.319 the choice is made with buttons (#724)."""
    inv = read_older()
    assert inv["instance"]["version"] == "2.303.3" and inv["strategy"] == "logged-in" and inv["unreadable"] == []
    assert of(inv)["open-sign-up", ""] == "critical"                                       # high, as long as the strategy was not read
    assert of(read_older(outside={"/signup": (404, None, None)}))["every-account-admin", ""] == "high"      # nothing was said


def test_a_button_that_is_not_chosen_is_not_the_strategy():
    page = OLDER["account"]["/configureSecurity/"][1].replace(' checked="true"', "")
    inv = read_older({"/configureSecurity/": (200, page, "2.303.3")})
    assert inv["strategy"] is None and inv["unreadable"] == ["/configureSecurity/: HTTP 200 (no strategy known here)"]


def test_a_refused_page_is_not_looked_for_elsewhere():
    inv = read({SECURITY: (403, None, "2.580.3"), "/configureSecurity/": OLDER["account"]["/configureSecurity/"]})
    assert inv["strategy"] is None and inv["unreadable"] == [f"{SECURITY}: HTTP 403"]


def test_what_the_agents_ask_of_an_older_server():
    nodes = {next(p for p in OLDER["account"] if p.startswith("/computer")): (200, {"computer": [
        {"_class": "hudson.model.Hudson$MasterComputer", "numExecutors": 0}, {"_class": "hudson.slaves.SlaveComputer", "numExecutors": 4}]}, "2.303.3")}
    assert of(read_older())["agents-not-checked", ""] == "medium" and of(read_older(nodes))["agents-not-checked", ""] == "high"
    assert "agents-not-checked" not in {rule for rule, _ in of(read_older({"/configureSecurity/": OLDER["agents_checked"]}))}
    assert read()["agents_checked"] is None and "agents-not-checked" not in {rule for rule, _ in of(read())}    # always checked now
