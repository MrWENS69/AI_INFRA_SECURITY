"""The modules of aisec, `aisec modules`, `aisec init` and the Modules pages of the dashboard (#591)."""
import builtins
import importlib.util
import json
import os
import re
import shutil
import stat
import sys

import pytest
import yaml
from conftest import ROOT
from jsonschema import Draft202012Validator

from aisec import catalogue, doctor, settings
from aisec.cli import main
from aisec.collectors import base
from aisec.core import components, modules
from aisec.exports import dashboard

ALL = modules.modules()
IDS = [m.id for m in ALL]


# --- the table ---------------------------------------------------------------------------------------------------

def _closed(file) -> bool:
    """Readable by its user alone. Windows has no such mode: a file has the rights of its folder there."""
    return os.name == "nt" or stat.S_IMODE(file.stat().st_mode) == 0o600


def test_every_collector_kind_belongs_to_exactly_one_module():
    placed = [kind for m in ALL for kind in m.collectors]
    assert sorted(placed) == sorted(base.BUILTIN), "a new collector kind needs its module in aisec/data/modules.yaml"
    assert len(placed) == len(set(placed))
    assert all(modules.of_kind(kind).id == m.id for m in ALL for kind in m.collectors)
    assert modules.of_kind("recon-mainframe") is None          # a collector of another package has no module


def test_the_table_is_well_formed():
    assert len(IDS) == len(set(IDS)) and all(re.fullmatch(r"[a-z][a-z0-9-]*", i) for i in IDS)
    orders = [m.order for m in ALL]
    assert len(orders) == len(set(orders)) and all(0 < o < 100 for o in orders)      # two digits: byte order
    assert orders == sorted(orders)
    assert [m.file for m in ALL[:2]] == ["05-intel.yaml", "10-host.yaml"]
    assert {p for m in ALL for p in m.profiles} == set(modules.profiles())
    assert list(modules.profiles()) == ["host", "containers", "ai-agents", "web", "k8s", "cloud", "code"]
    for m in ALL:
        assert m.mode in modules.MODES and m.title and m.covers and not m.covers.endswith(".")
        assert all(re.fullmatch(r"[A-Z][A-Z0-9_]*", v.name) and v.why and v.permission for v in m.variables)
    # an inventory before what reads it: the host before its containers, and what reads every inventory last
    assert modules.get("host").order < modules.get("containers").order < modules.get("known-vulnerabilities").order
    assert ALL[-1].id == "known-vulnerabilities"
    with pytest.raises(KeyError, match="unknown module 'mainframe'"):
        modules.get("mainframe")
    with pytest.raises(KeyError, match="unknown profile 'mainframe'"):
        modules.of_profiles(["host", "mainframe"])


def test_each_profile_writes_threat_intelligence_and_something_of_its_own():
    for name in modules.profiles():
        written = [m.id for m in modules.of_profiles([name])]
        assert written[0] == "intel" and len(written) > 1, name
    assert [m.id for m in modules.of_profiles(["cloud"])] == ["intel", "cloud-aws", "cloud-gcp", "cloud-azure"]
    assert [m.id for m in modules.of_profiles(["host", "containers"])] == ["intel", "host", "containers"]


def test_a_module_that_sends_requests_goes_through_the_scope_guard():
    for m in ALL:
        takes = any("authorized" in base.get(kind).keys for kind in m.collectors)
        if m.mode == "active":
            assert takes, f"{m.id} is active and none of its collectors takes `authorized`"
    assert {m.id for m in ALL if m.mode == "active"} == {"secret-store", "web", "web-nuclei", "web-zap", "network"}


def test_the_settings_a_fragment_shows_commented_out_exist():
    """They are there to be uncommented: ``env`` was shown for Open WebUI, whose collector takes ``env_file`` (#729)."""
    wrong, seen = [], 0
    for m in ALL:
        kind = None
        for line in m.fragment.splitlines():
            if found := re.search(r"- kind: (\S+)", line):
                kind = found[1]
            shown = re.match(r"\s*# ([a-z_]+): *[<\[\w]", line)
            if kind and shown:
                seen += 1
                if shown[1] not in base.get(kind).keys:
                    wrong.append(f"{m.id}: {kind} takes no {shown[1]}")
    assert seen > 10 and not wrong, wrong


@pytest.mark.parametrize("module_id", IDS)
def test_the_fragment_of_a_module_is_a_valid_fragment_that_never_authorizes(tmp_path, module_id):
    m = modules.get(module_id)
    text = catalogue.fragment_text(m)
    doc = yaml.safe_load(text)
    assert [str(e.message) for e in Draft202012Validator(settings.schema(fragment=True)).iter_errors(doc)] == []
    assert [c["kind"] for c in doc["collect"]] == list(m.collectors)
    # the authorization of a target is its owner's decision: no fragment gives it
    assert not re.search(r"^\s*authorized:\s*true", text, re.M) and not any(c.get("authorized") for c in doc["collect"])
    assert text.startswith(catalogue.SCHEMA_LINE + "config.d.schema.json\n")
    (tmp_path / "config.d").mkdir()
    (tmp_path / "aisec.yaml").write_text("")
    (tmp_path / "config.d" / m.file).write_text(text)
    assert len(settings.load(tmp_path / "aisec.yaml", placeholders=True).data["collect"]) == len(m.collectors)
    if settings.PLACEHOLDER.search(m.fragment.split("#")[0]) or catalogue.placeholders(tmp_path):
        with pytest.raises(settings.ConfigError, match="still holds the placeholder"):
            settings.load(tmp_path / "aisec.yaml")


def test_what_a_module_needs_agrees_with_what_the_code_checks():
    for kind, program in doctor.COLLECTOR_TOOLS.items():
        assert any(program in item.split("|") for item in modules.of_kind(kind).programs), (kind, program)
    for kind, package in components.COLLECTOR_PACKAGES.items():
        assert modules.of_kind(kind).package == package
    assert {m.package for m in ALL if m.package} <= set(components.COMPONENTS)
    # a program the image can be built with is one aisec knows how to get
    for m in ALL:
        for item in m.programs:
            assert all(re.fullmatch(r"[a-z0-9-]+", name) for name in item.split("|")), item


def test_the_variables_of_the_deployment_example_are_the_ones_init_writes():
    example = set(re.findall(r"^([A-Z][A-Z0-9_]*)=", (ROOT / "deploy" / "aisec.env.example").read_text(), re.M))
    written = set(re.findall(r"^([A-Z][A-Z0-9_]*)=", catalogue.env_text(list(ALL)), re.M))
    assert example <= written, sorted(example - written)


# --- what the machine shows, and the state of each module -------------------------------------------------------

def test_a_look_at_the_machine_proposes_the_modules_that_fit(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".kube").mkdir(parents=True)
    (home / ".kube" / "config").write_text("")
    project = tmp_path / "project"
    project.mkdir()
    (project / "AGENTS.md").write_text("")
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}" if name in ("podman", "sshd") else None)
    found = catalogue.discover(project, env={"AWS_PROFILE": "audit", "AISEC_GCP_TOKEN": ""}, home=home,
                               listening=lambda: [22, 8200])
    found["files"] = [f for f in found["files"] if not f.startswith("/")]       # the logs this machine happens to have
    assert all(f.startswith("/") for f in found.pop("closed"))                  # and the ones this account may not see
    assert found == {"programs": ["podman", "sshd"], "files": ["AGENTS.md", "~/.kube/config"],
                     "variables": ["AWS_PROFILE"], "ports": [22, 8200], "in_container": found["in_container"]}
    assert catalogue.suggested(found) == {
        "host": "sshd is installed", "secret-store": "something listens on port 8200",
        "containers": "podman is installed", "ai-agents": "AGENTS.md is here",
        "k8s": "~/.kube/config is here", "cloud-aws": "AWS_PROFILE is set"}
    # ports that cannot be read are said as such, and propose nothing
    unread = catalogue.discover(project, env={}, home=home, listening=lambda: None)
    assert unread["ports"] is None and "secret-store" not in catalogue.suggested(unread)


def test_the_state_of_a_module_is_what_the_configuration_and_the_installation_say(tmp_path, monkeypatch):
    (tmp_path / "config.d").mkdir()
    (tmp_path / "aisec.yaml").write_text("collect:\n  - {kind: intel}\n")
    (tmp_path / "config.d" / "42-web-nuclei.yaml").write_text(
        "collect:\n  - {kind: scan-nuclei, name: site, urls: ['http://127.0.0.1:8080']}\n"
        "  - {kind: recon-aws, name: prod, region: eu-west-1}\n")
    monkeypatch.setattr(shutil, "which", lambda name: None)
    find = importlib.util.find_spec
    monkeypatch.setattr(importlib.util, "find_spec", lambda name, *a: None if name == "boto3" else find(name, *a))
    by_id = {r.module.id: r for r in catalogue.rows(settings.load(tmp_path / "aisec.yaml"), {"programs": ["podman"]})}
    assert by_id["intel"].state == "enabled" and by_id["intel"].enabled == ["intel"]
    assert by_id["web-nuclei"].state == "enabled, cannot run" and by_id["web-nuclei"].enabled == ["site"]
    assert "WITH_NUCLEI=1" in by_id["web-nuclei"].missing[0]
    assert by_id["cloud-aws"].state == "enabled, cannot run" and "WITH_AWS=1" in by_id["cloud-aws"].missing[0]
    assert by_id["containers"].state == "needs trivy" and by_id["containers"].suggested == "podman is installed"
    assert by_id["web-zap"].state == "needs docker or podman"
    assert by_id["web"].state == "available" and by_id["web"].asks_authorization
    assert not by_id["cloud-gcp"].asks_authorization and by_id["host"].asks_authorization
    # with no configuration every module is listed, none enabled
    assert not any(r.enabled for r in catalogue.rows(None))


# --- aisec init ----------------------------------------------------------------------------------------------------

def test_init_writes_a_configuration_that_loads_once_filled_and_an_env_file_with_names_only(tmp_path, capsys):
    target = tmp_path / "config"
    assert main(["init", "--dir", str(target), "--profile", "host", "--profile", "web"]) == 0
    out = capsys.readouterr().out
    assert sorted(p.name for p in (target / "config.d").iterdir()) == [
        "05-intel.yaml", "10-host.yaml", "40-web.yaml", "42-web-nuclei.yaml"]
    assert "aisec init: 4 module(s)" in out and "10-host.yaml: <server name>" in out
    # the main file: the single values, and nothing that is watched
    main_file = yaml.safe_load((target / "aisec.yaml").read_text())
    assert main_file == {"kb_path": "data/aisec.db", "out_dir": "out", "inbox": "inbox", "intel_dir": "data/intel",
                         "notify": False}
    assert not list(Draft202012Validator(settings.schema()).iter_errors(main_file))
    # aisec.env: names only, closed to others from the moment it exists
    env = target / "aisec.env"
    assert _closed(env)
    for line in env.read_text().splitlines():
        assert not line or line.startswith("#") or re.fullmatch(r"[A-Z][A-Z0-9_]*=", line) or line == "AISEC_LLM=none", line
    assert "NVD_API_KEY=\n" in env.read_text() and "SLACK_WEBHOOK_URL=\n" in env.read_text()
    # no target is authorized for the owner
    written = "".join(p.read_text() for p in (target / "config.d").iterdir())
    assert "authorized: false" in written and not re.search(r"^\s*authorized:\s*true", written, re.M)
    # it does not start until its <...> are replaced, and says which one is left
    with pytest.raises(settings.ConfigError, match=r"10-host.yaml: collect\[0\] .*placeholder <server name>"):
        settings.load(target / "aisec.yaml")
    assert main(["config", "check", "-c", str(target / "aisec.yaml")]) == 1
    # filled, it is a valid configuration
    for path in (target / "config.d").iterdir():
        text = path.read_text()
        for old, new in (("<server name>", "web-1"), ("<user>", "ops"), ("<host>", "127.0.0.1"),
                         ("<path to a private key file>", "/ssh/id"), ("<path to a known_hosts file>", "/ssh/known"),
                         ("<site name>", "lab"), ("https://<site>/", "http://127.0.0.1:8080/"), ("<site host>", "127.0.0.1")):
            text = text.replace(old, new)
        path.write_text(text)
    loaded = settings.load(target / "aisec.yaml")
    assert [name for name, _, _ in loaded.collectors()] == ["intel", "web-1", "lab", "nuclei"]
    assert main(["config", "check", "-c", str(target / "aisec.yaml")]) == 0


def test_init_never_replaces_a_file_unless_asked_and_then_keeps_it(tmp_path, capsys):
    target = tmp_path / "config"
    assert main(["init", "--dir", str(target), "--profile", "host"]) == 0
    (target / "config.d" / "10-host.yaml").write_text("collect:\n  - {kind: recon-host, name: mine, target: 'ssh://ops@127.0.0.1'}\n")
    before = {p: p.read_bytes() for p in target.rglob("*") if p.is_file()}
    capsys.readouterr()
    assert main(["init", "--dir", str(target), "--profile", "host", "--profile", "web"]) == 2
    err = capsys.readouterr().err
    assert "nothing was written: these files are already there" in err and "10-host.yaml" in err and "--force" in err
    assert {p: p.read_bytes() for p in target.rglob("*") if p.is_file()} == before        # the web fragment neither
    assert main(["init", "--dir", str(target), "--profile", "host", "--force"]) == 0
    kept = target / "config.d" / "10-host.yaml.bak"
    assert "name: mine" in kept.read_text() and "<server name>" in (target / "config.d" / "10-host.yaml").read_text()
    assert (target / "aisec.env.bak").exists() and _closed(target / "aisec.env")
    # what was kept is not read
    assert [f.name for f in settings.load(target / "aisec.yaml", placeholders=True).files] == [
        "aisec.yaml", "05-intel.yaml", "10-host.yaml"]


def test_init_asks_nothing_when_it_cannot_and_refuses_what_it_does_not_know(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    assert main(["init", "--dir", str(tmp_path / "a")]) == 2
    assert "no --profile and no terminal to ask on" in capsys.readouterr().err
    assert main(["init", "--dir", str(tmp_path / "a"), "--profile", "mainframe"]) == 2
    assert "unknown profile 'mainframe'" in capsys.readouterr().err
    assert main(["init", "--dir", str(tmp_path / "a"), "--module", "mainframe"]) == 2
    assert "unknown module 'mainframe'" in capsys.readouterr().err
    assert not (tmp_path / "a").exists()


def test_init_by_module_and_for_the_image(tmp_path, capsys):
    target = tmp_path / "config"
    assert main(["init", "--dir", str(target), "--module", "secret-store", "--data", "/data/"]) == 0
    assert sorted(p.name for p in (target / "config.d").iterdir()) == ["05-intel.yaml", "15-secret-store.yaml"]
    values = yaml.safe_load((target / "aisec.yaml").read_text())
    assert (values["kb_path"], values["out_dir"], values["inbox"], values["intel_dir"]) == (
        "/data/aisec.db", "/data/out", "/data/inbox", "/data/intel")
    assert "VAULT_AUDIT_TOKEN=\n" in (target / "aisec.env").read_text()
    assert "read and sudo on sys/audit" in (target / "aisec.env").read_text()


def test_init_on_a_terminal_shows_what_it_found_and_asks(tmp_path, capsys, monkeypatch):
    found = {"programs": ["podman"], "files": ["AGENTS.md"], "variables": [], "ports": None, "in_container": True}
    monkeypatch.setattr(catalogue, "discover", lambda *a, **k: found)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    asked = []
    monkeypatch.setattr(builtins, "input", lambda prompt="": asked.append(prompt) or "")
    assert main(["init", "--dir", str(tmp_path / "a")]) == 0
    out = capsys.readouterr().out
    assert asked == ["profiles to set up, separated by commas [containers,ai-agents]: "]
    assert "a container: it sees the container, not its host" in out and "listening ports: not read: " in out
    assert "<- podman is installed" in out and "<- AGENTS.md is here" in out
    assert sorted(p.name for p in (tmp_path / "a" / "config.d").iterdir()) == [
        "05-intel.yaml", "20-containers.yaml", "30-ai-agents.yaml", "32-ai-data.yaml"]
    # an answer replaces what was proposed; no answer at all writes nothing
    monkeypatch.setattr(builtins, "input", lambda prompt="": " web , code ")
    assert main(["init", "--dir", str(tmp_path / "b")]) == 0
    assert sorted(p.name for p in (tmp_path / "b" / "config.d").iterdir()) == [
        "05-intel.yaml", "40-web.yaml", "42-web-nuclei.yaml", "70-code.yaml", "74-github.yaml"]

    def gone(prompt=""):
        raise EOFError

    monkeypatch.setattr(builtins, "input", gone)
    assert main(["init", "--dir", str(tmp_path / "c")]) == 2 and not (tmp_path / "c").exists()


# --- aisec modules -------------------------------------------------------------------------------------------------

def test_modules_lists_every_module_with_its_state(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(catalogue, "discover", lambda *a, **k: {"programs": ["podman"], "files": [], "variables": [], "ports": []})
    assert main(["init", "--dir", str(tmp_path), "--profile", "host"]) == 0
    capsys.readouterr()
    # a configuration that init has just written still holds its <...>: the catalogue reads it all the same
    assert main(["modules", "-c", str(tmp_path / "aisec.yaml")]) == 0
    out = capsys.readouterr().out
    assert f"modules: {len(ALL)} | configuration: {tmp_path / 'aisec.yaml'} (2 enabled)" in out
    assert re.search(r"^  on host +read-only +enabled", out, re.M) and re.search(r"^  on intel ", out, re.M)
    assert "suggested here: podman is installed" in out
    assert all(re.search(rf"^  .. {re.escape(i)} ", out, re.M) for i in IDS)
    assert main(["modules", "-c", str(tmp_path / "nowhere.yaml")]) == 0
    assert "configuration: none yet (`aisec init`)" in capsys.readouterr().out
    assert main(["modules", "-c", str(tmp_path / "aisec.yaml"), "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [m["id"] for m in listed] == IDS and listed[1]["enabled"] == ["<server name>"]
    assert {"state", "missing", "suggested", "asks_authorization", "fragment", "mode"} <= set(listed[0])


def test_modules_show_and_enable(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("VAULT_AUDIT_TOKEN", "the-value-that-must-not-be-shown")
    assert main(["modules", "show", "mainframe"]) == 2
    assert "unknown module 'mainframe'" in capsys.readouterr().err
    assert main(["modules", "show", "secret-store", "-c", str(tmp_path / "aisec.yaml")]) == 0
    out = capsys.readouterr().out
    assert "secret-store: Vault-compatible secret store" in out and "mode: active" in out
    assert "reads VAULT_AUDIT_TOKEN (set):" in out and "read and sudo on sys/audit" in out
    assert "config.d/15-secret-store.yaml:" in out and "kind: recon-vault" in out
    assert "the-value-that-must-not-be-shown" not in out
    # enable: beside a configuration that exists, never over a fragment that exists
    assert main(["modules", "enable", "secret-store", "-c", str(tmp_path / "aisec.yaml")]) == 2
    assert "is not there" in capsys.readouterr().err and not (tmp_path / "config.d").exists()
    (tmp_path / "aisec.yaml").write_text("")
    assert main(["modules", "enable", "secret-store", "-c", str(tmp_path / "aisec.yaml")]) == 0
    out = capsys.readouterr().out
    fragment = tmp_path / "config.d" / "15-secret-store.yaml"
    assert fragment.is_file() and "15-secret-store.yaml: <store name>" in out and "aisec config check" in out
    assert "the-value-that-must-not-be-shown" not in out
    fragment.write_text(fragment.read_text().replace("<store name>", "vault"))
    assert main(["modules", "enable", "secret-store", "-c", str(tmp_path / "aisec.yaml")]) == 2
    assert "name: vault" in fragment.read_text()
    assert main(["modules", "enable", "secret-store", "-c", str(tmp_path / "aisec.yaml"), "--force"]) == 0
    assert "name: vault" in (tmp_path / "config.d" / "15-secret-store.yaml.bak").read_text()


def test_config_check_names_the_variables_the_enabled_modules_read(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("HF_TOKEN", raising=False)
    (tmp_path / "aisec.yaml").write_text("collect:\n  - {kind: hf-models, repos: [wens/model]}\n")
    assert main(["config", "check", "-c", str(tmp_path / "aisec.yaml")]) == 0
    assert "HF_TOKEN  (ai-data): not set - optional: gated or private Hugging Face repositories" in capsys.readouterr().out


# --- the documentation page --------------------------------------------------------------------------------------

def test_the_modules_page_of_the_docs_is_generated_from_the_table(capsys):
    """`uv run aisec modules --markdown > docs/MODULES.md` after a change of aisec/data/modules.yaml."""
    assert (ROOT / "docs" / "MODULES.md").read_text() == catalogue.markdown() + "\n"
    assert main(["modules", "--markdown"]) == 0
    assert capsys.readouterr().out == (ROOT / "docs" / "MODULES.md").read_text()
    page = catalogue.markdown()
    assert all(f"## {i}\n" in page and f"[`{i}`](#{i})" in page for i in IDS)
    assert "MODULES.md" in (ROOT / "mkdocs.yml").read_text()


# --- the Modules pages of the dashboard --------------------------------------------------------------------------

def test_the_dashboard_lists_the_modules_and_only_reads(tmp_path):
    (tmp_path / "aisec.yaml").write_text(
        "collect:\n  - {kind: recon-web, name: '<img src=x onerror=alert(1)>', url: 'http://127.0.0.1:8080'}\n")
    rows = catalogue.rows(settings.load(tmp_path / "aisec.yaml", placeholders=True), {"files": ["AGENTS.md"]})
    page = dashboard.render(None, "/modules", modules=rows)
    assert f"{len(ALL)} module(s), 1 in your configuration" in page
    assert all(f'<a href="/module/{i}">{i}</a>' in page for i in IDS) and "AGENTS.md is here" in page
    detail = dashboard.render(None, "/module/web", modules=rows)
    assert "aisec modules enable web" in detail and "config.d/40-web.yaml" in detail
    assert "urls: [https://&lt;site&gt;/]" in detail and "authorized: false" in detail
    # the name of a collector comes from the configuration: it is text, never markup
    assert "&lt;img src=x onerror=alert(1)&gt;" in detail and "<img" not in detail
    secret = dashboard.render(None, "/module/secret-store", modules=rows)
    assert "<code>VAULT_AUDIT_TOKEN</code>" in secret and "read and sudo on sys/audit" in secret
    for html in (page, detail, secret):
        # nothing is turned on or installed from a page: no form, no button, and every link is one of its routes
        assert not re.search(r"<(form|button|input|script|iframe)\b", html, re.I) and html.count("<style>") == 1
        for target in re.findall(r'href="([^"]*)"', html):
            assert re.fullmatch(r"/|/findings|/proposals|/audit|/modules|/module/[a-z][a-z0-9-]*", target), target
    assert dashboard.render(None, "/module/mainframe", modules=rows) is None
    assert dashboard.render(None, "/module/..%2f", modules=rows) is None
    assert dashboard.render(None, "/module/web", modules=None) is None
    assert "was not given to this page" in dashboard.render(None, "/modules", modules=None)


# --- a folder that cannot be written is said in a line (#665) -------------------------------------------------------
def test_a_refusal_of_the_system_is_one_line_and_never_a_traceback(tmp_path, capsys, monkeypatch):
    """Found in a field test: `aisec init` in the container image, on a volume owned by the host's user, ended in a
    traceback from pathlib. Whatever the system: the refusal is simulated where the folder would be created."""
    from pathlib import Path as P

    real = P.mkdir

    def refused(self, *args, **kwargs):
        if self.name == "config":
            raise PermissionError(13, "Permission denied", str(self))
        return real(self, *args, **kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(P, "mkdir", refused)
    assert main(["init", "--profile", "host"]) == 2
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and "Traceback" not in err
    assert err.startswith("permission denied: config cannot be written. This command runs as ")
    assert f"may not write in {tmp_path.resolve()}" in err and not (tmp_path / "config").exists()


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root may write anywhere: nothing refuses")
@pytest.mark.parametrize("command", [["init", "--profile", "host"],
                                     ["modules", "enable", "secret-store", "-c", "kept/aisec.yaml"]])
def test_the_commands_that_write_a_configuration_say_it_on_a_real_folder(tmp_path, capsys, monkeypatch, command):
    monkeypatch.chdir(tmp_path)
    assert main(["init", "--profile", "host", "--dir", "kept"]) == 0
    capsys.readouterr()
    locked = tmp_path if command[0] == "init" else tmp_path / "kept" / "config.d"
    locked.chmod(0o555)
    try:
        assert main(command) == 2
    finally:
        locked.chmod(0o755)
    err = capsys.readouterr().err
    assert err.startswith("permission denied: ") and "cannot be written" in err and "Traceback" not in err


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root may write anywhere: nothing refuses")
@pytest.mark.parametrize(("file", "folder", "said"), [(0o444, 0o755, "aisec.db cannot be written. This command runs as "),
                                                      (0o000, 0o755, "aisec.db cannot be read. This command runs as "),
                                                      (0o644, 0o555, "data cannot be written. This command runs as ")])
def test_a_knowledge_base_this_account_may_not_write_is_said_in_a_line(tmp_path, capsys, monkeypatch, file, folder, said):
    """Found by following the guide: `sudo aisec run`, then `aisec run` in the same folder, ended in a traceback of
    SQLite ("attempt to write a readonly database")."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "in.json").write_text('{"version": "2.1.0", "runs": []}', encoding="utf-8")
    main(["run", "-i", "in.json"])
    capsys.readouterr()
    base = tmp_path / "data" / "aisec.db"
    base.chmod(file)
    base.parent.chmod(folder)
    try:
        assert main(["run", "-i", "in.json"]) == 2
    finally:
        base.parent.chmod(0o755)
        base.chmod(0o644)
    err = capsys.readouterr().err
    assert err.startswith("permission denied: ") and said in err and "Traceback" not in err


def test_a_log_folder_closed_to_this_account_does_not_stop_the_look_at_the_machine(tmp_path, monkeypatch):
    """Found as an ordinary account on Debian, where /var/log/apache2 is closed: `aisec modules` and `aisec init` ended
    in a traceback, and so did the sentence that says a refusal."""
    from pathlib import Path

    from aisec import catalogue, cli

    real = Path.stat

    def stat(self, **kwargs):
        if self.as_posix().endswith("/var/log/apache2/access.log"):
            raise PermissionError(13, "Permission denied", str(self))
        return real(self, **kwargs)

    monkeypatch.setattr(Path, "stat", stat)
    found = catalogue.discover(tmp_path, env={}, home=tmp_path, listening=lambda: [])
    assert "/var/log/apache2/access.log" in found["closed"] and "/var/log/apache2/access.log" not in found["files"]
    assert catalogue.suggested({"closed": ["/var/log/apache2/access.log"]}) == {
        "ai-scans": "/var/log/apache2/access.log may be here, its folder is closed to this account"}
    monkeypatch.setattr(Path, "exists", lambda self: bool(self.stat()))
    said = cli.denied(PermissionError(13, "Permission denied", "/var/log/apache2/access.log"))
    assert "cannot be read" in said and "may not enter its folder" in said


def test_what_sqlite_refuses_is_a_refusal_of_the_system(tmp_path, monkeypatch):
    import sqlite3

    from aisec.cli import denied
    from aisec.core import kb

    base = tmp_path / "aisec.db"
    base.touch()

    def refuse(code):
        exc = sqlite3.OperationalError("attempt to write a readonly database")
        exc.sqlite_errorcode = code
        with kb._refusals(str(base)):
            raise exc

    with pytest.raises(sqlite3.OperationalError):            # the file may be written: something else is wrong
        refuse(sqlite3.SQLITE_READONLY)
    monkeypatch.setattr(kb.os, "access", lambda path, mode: str(path) != str(base) or mode == os.R_OK)
    with pytest.raises(PermissionError) as refused:
        refuse(sqlite3.SQLITE_READONLY)
    assert refused.value.filename == str(base) and "cannot be written" in denied(refused.value)
    with pytest.raises(sqlite3.OperationalError):
        refuse(sqlite3.SQLITE_BUSY)


@pytest.mark.skipif(not hasattr(os, "getuid"), reason="no owner of this kind on Windows")
def test_the_owner_of_the_file_is_named_and_sudo_when_it_is_root(tmp_path, monkeypatch):
    from aisec import cli

    base = tmp_path / "aisec.db"
    base.touch()
    refusal = PermissionError(13, "Permission denied", str(base))
    mine = base.stat().st_uid
    monkeypatch.setattr(cli.os, "getuid", lambda: 4242)
    said = cli.denied(refusal)
    assert f"runs as uid 4242, and the file belongs to uid {mine}." in said and ("sudo" in said) == (mine == 0)


@pytest.mark.skipif(not hasattr(os, "geteuid"), reason="no root of this kind on Windows")
def test_a_run_with_sudo_leaves_no_file_of_root_in_an_installation(tmp_path, monkeypatch):
    """Found on a real one: `sudo <path>/aisec run`, then `uv tool upgrade` stopped halfway on files of root and left a
    command that no longer started."""
    import sys
    from types import SimpleNamespace

    import aisec

    package = tmp_path / "site-packages" / "aisec"
    for folder in (package, package.parent):
        (folder / "__pycache__").mkdir(parents=True)
        (folder / "__pycache__" / "x.pyc").touch()
    (package / "__init__.py").touch()
    (package / "cli.py").touch()
    given: list = []
    monkeypatch.setattr(aisec, "__file__", str(package / "__init__.py"))
    monkeypatch.setattr(aisec._os, "stat", lambda path: SimpleNamespace(st_uid=1000, st_gid=1001))
    monkeypatch.setattr(aisec._os, "lstat", lambda path: SimpleNamespace(st_uid=0))
    monkeypatch.setattr(aisec._os, "chown", lambda path, uid, gid, follow_symlinks: given.append((path, uid, gid, follow_symlinks)))
    monkeypatch.setattr(sys, "dont_write_bytecode", False)
    aisec._keep_the_owner()
    assert sys.dont_write_bytecode is True
    assert sorted(given) == sorted((str(p), 1000, 1001, False) for folder in (package, package.parent)
                                   for p in (folder / "__pycache__", folder / "__pycache__" / "x.pyc"))
    given.clear()
    monkeypatch.setattr(sys, "dont_write_bytecode", False)
    monkeypatch.setattr(aisec._os, "stat", lambda path: SimpleNamespace(st_uid=0, st_gid=0))
    aisec._keep_the_owner()                                  # an installation of root: nothing changes
    assert sys.dont_write_bytecode is False and not given


def test_a_file_that_cannot_be_read_is_said_as_such(tmp_path):
    from aisec.cli import denied

    kept = tmp_path / "kept.json"
    kept.write_text("{}")
    said = denied(PermissionError(13, "Permission denied", str(tmp_path / "absent" / "new.json")))
    assert "cannot be written" in said and str(tmp_path / "absent") in said
    assert denied(PermissionError(13, "Permission denied")).startswith("a path the system did not name")


@pytest.mark.parametrize("command", [
    ["fuzz", "llm", "--openai-base-url", "https://api.example.com/v1", "--openai-model", "x"],
    ["fuzz", "llm", "--url", "https://api.example.com/chat"],
    ["fuzz", "api", "--base-url", "https://api.example.com", "--spec", "SPEC"],
])
def test_a_target_out_of_scope_is_not_a_folder_that_cannot_be_written(tmp_path, capsys, command):
    """A refusal of the scope is a PermissionError as well: since #665 it was told as a problem of folders."""
    from aisec.cli import main
    (tmp_path / "spec.yaml").write_text("openapi: 3.0.0\npaths: {/items: {get: {}}}\n")
    assert main([str(tmp_path / "spec.yaml") if a == "SPEC" else a for a in command]) == 2
    said = capsys.readouterr().err
    assert said.startswith("refused: api.example.com is out of scope") and "written permission" in said
    assert "folder" not in said


def test_a_specification_that_is_not_there_is_said_in_a_line(tmp_path, capsys):
    from aisec.cli import main
    assert main(["fuzz", "api", "--spec", str(tmp_path / "gone.yaml")]) == 2
    assert "gone.yaml is not there" in capsys.readouterr().err
