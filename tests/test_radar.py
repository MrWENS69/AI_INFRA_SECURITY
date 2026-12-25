"""The module radar: what runs here that no module watches yet (#593), and the optional LLM of #591."""
import json
import os
import re
import stat

import pytest
import yaml
from test_recon_host import FixtureRunner

from aisec import catalogue, radar, settings
from aisec.cli import main
from aisec.collectors import base
from aisec.collectors.host.linux import HostRecon
from aisec.core import modules
from aisec.core.kb import KnowledgeBase
from aisec.orchestrator import Config, Orchestrator

TOKEN = "ghp_" + "a1B2" * 9          # the shape of a token, made here
NOTHING = {"programs": [], "files": [], "variables": [], "ports": [], "in_container": False}


@pytest.fixture
def setup(tmp_path, monkeypatch):
    """A configuration with a host collector whose last output is a real inventory (recorded answers of a host
    with Docker: six containers, ports 80 and 443)."""
    monkeypatch.setattr(catalogue, "discover", lambda *a, **k: dict(NOTHING))
    monkeypatch.setattr(catalogue, "missing", lambda module: [])
    config = tmp_path / "etc"
    (config / "config.d").mkdir(parents=True)
    (config / "aisec.yaml").write_text(f"kb_path: {tmp_path}/kb.db\nout_dir: {tmp_path}/out\ninbox: {tmp_path}/in\n"
                                       f"intel_dir: {tmp_path}/intel\n")
    (config / "config.d" / "10-host.yaml").write_text(
        "collect:\n  - {kind: recon-host, name: web-1, target: 'ssh://ops@127.0.0.1', every_hours: 100000}\n")
    inventory = tmp_path / "web-1.json"
    inventory.write_text(json.dumps(HostRecon(FixtureRunner("docker"), "web-1").collect()))
    kb = KnowledgeBase(str(tmp_path / "kb.db"))
    kb.log(None, "collector", "web-1:done", {"output": str(inventory)})
    kb.close()
    return config / "aisec.yaml", inventory


def suggestions(main_file, found=None, declared=(), root=None):
    loaded = settings.load(main_file)
    kb = KnowledgeBase.read_only(str(loaded.data["kb_path"]))
    try:
        return {s.module.id: s for s in radar.scan(loaded, found or NOTHING, radar.host_inventories(loaded, kb),
                                                   declared=declared, root=root)}
    finally:
        kb.close()


def test_the_radar_reads_the_machine_the_inventories_and_what_is_declared(setup, tmp_path):
    main_file, _ = setup
    found = {**NOTHING, "files": ["AGENTS.md"], "ports": [8200]}
    got = suggestions(main_file, found, declared=["Vault", " nginx "], root=tmp_path)
    assert list(got) == ["secret-store", "containers", "ai-agents", "web", "known-vulnerabilities"]
    assert got["secret-store"].why == ["something listens on port 8200", "you declared vault"]
    assert got["containers"].why == ["web-1 runs 6 container(s), and no collector reads their images"]
    assert got["web"].why == ["you declared nginx", "on web-1, something listens on port 80, 443"]
    assert got["known-vulnerabilities"].why == ["the inventories of web-1 are not looked up for known vulnerabilities"]
    # what the evidence gives is filled in; the rest stays to fill
    assert got["containers"].left == [] and "images_from: web-1 " in got["containers"].fragment
    assert got["known-vulnerabilities"].left == [] and "inventories_from: [web-1]" in got["known-vulnerabilities"].fragment
    assert got["ai-agents"].left == ["<approved state file>"] and f"paths: [{tmp_path.resolve()}]" in got["ai-agents"].fragment
    assert got["web"].left == ["<site name>", "<site>", "<site host>"]
    # the host module is on: it is not suggested, and a module with no evidence is not either
    assert "host" not in got and "cloud-aws" not in got
    assert radar.unknown(["Vault", "cobol", ""]) == ["cobol"]


def test_what_the_configuration_already_watches_is_not_suggested(setup):
    main_file, _ = setup
    (main_file.parent / "config.d" / "20-containers.yaml").write_text(
        "collect:\n  - {kind: sbom, name: runtime, images_from: web-1}\n  - {kind: version-match, inventories_from: [web-1]}\n")
    got = suggestions(main_file)
    assert "containers" not in got and "known-vulnerabilities" not in got and list(got) == ["web"]
    # a second host whose containers nothing reads: the module is on, and still incomplete
    (main_file.parent / "config.d" / "20-containers.yaml").write_text(
        "collect:\n  - {kind: sbom, name: runtime, images_from: another-host}\n")
    assert suggestions(main_file)["containers"].values == {"<server name>": "web-1"}


def test_only_a_module_marked_so_may_be_turned_on_without_a_person():
    marked = [m for m in modules.modules() if m.autonomous]
    assert [m.id for m in marked] == ["runtime-falco", "known-vulnerabilities"]
    for m in marked:
        # it only reads, reaches no target, and needs no credential
        assert m.mode == "read-only" and not m.variables
        assert not any("authorized" in base.get(kind).keys for kind in m.collectors)
        assert not any(base.KEY_TYPES.get(k) == "variable" for kind in m.collectors for k in base.get(kind).keys)
    web = radar.Suggestion(modules.get("web"), ["declared"], {"<site name>": "a", "<site>": "b", "<site host>": "b"})
    assert not web.left and not web.safe                            # filled entirely, and still a person's decision
    falco = radar.Suggestion(modules.get("runtime-falco"), ["the log is here"])
    assert falco.safe and not radar.Suggestion(modules.get("runtime-falco"), ["x"], missing=["falco: install it"]).safe
    assert not radar.Suggestion(modules.get("known-vulnerabilities"), ["x"]).safe      # a <...> is left


def test_supervised_the_radar_writes_proposals_that_nothing_reads(setup):
    main_file, _ = setup
    before = {p: p.read_bytes() for p in main_file.parent.rglob("*") if p.is_file()}
    got = list(suggestions(main_file).values())
    written = radar.propose(main_file, got)
    assert [p.name for p in written] == ["20-containers.yaml", "40-web.yaml", "90-known-vulnerabilities.yaml"]
    assert all(p.parent == main_file.parent / "config.d" / "proposed" for p in written)
    assert {p: p.read_bytes() for p in before} == before                         # the active files did not move
    loaded = settings.load(main_file)
    assert [f.name for f in loaded.files] == ["aisec.yaml", "10-host.yaml"] and len(loaded.proposed) == 3
    assert not any(re.search(r"^\s*authorized:\s*true", p.read_text(), re.M) for p in written)
    with pytest.raises(catalogue.Exists):                                         # and never over one that exists
        radar.propose(main_file, got)
    assert radar.propose(main_file, got, force=True) and (written[0].with_name(written[0].name + ".bak")).exists()


def test_on_its_own_the_radar_turns_on_what_it_may_and_nothing_else(setup):
    main_file, _ = setup
    got = list(suggestions(main_file).values())
    done = radar.enable_safe(main_file, got, today="2026-12-24")
    assert [(s.module.id, path.name) for s, path in done] == [("known-vulnerabilities", "90-known-vulnerabilities.yaml")]
    text = done[0][1].read_text()
    assert text.startswith(catalogue.SCHEMA_LINE + "config.d.schema.json\n# Turned on by the radar of aisec on 2026-12-24: ")
    assert "Replace every <...>" not in text and "inventories_from: [web-1]" in text
    loaded = settings.load(main_file)                                             # valid, with nothing left to fill
    assert [name for name, _, _ in loaded.collectors()] == ["web-1", "version-match", "kev-match"]
    assert sorted(p.name for p in (main_file.parent / "config.d").iterdir()) == ["10-host.yaml", "90-known-vulnerabilities.yaml"]
    assert radar.enable_safe(main_file, got) == []                                # never twice, never over a file


@pytest.mark.parametrize("text,why", [
    ("collect:\n  - {kind: recon-web, url: 'https://example.com', authorized: true}\n", "authorizes a target"),
    ("fuzz:\n  - {kind: llm, authorized: true}\n", "authorizes a target"),
    ("collect:\n  - {kind: github-posture, repos: [wens/app], api: 'https://api.github.com/?t=" + TOKEN + "'}\n", "credential"),
    ("collect:\n  - {kind: recon-mainframe}\n", "unknown collector kind"),
    ("llm_provider: anthropic\n", "single value"),
])
def test_a_fragment_the_radar_would_write_is_checked_like_any_other(text, why):
    with pytest.raises(settings.ConfigError, match=why) as refused:
        radar._valid(text)
    assert TOKEN not in str(refused.value)


class FakeLLM:
    name = "fake"

    def __init__(self, answer):
        self.answer, self.asked = answer, []

    def complete(self, system, user, max_tokens=4000):
        self.asked.append((system, user))
        return self.answer


def test_what_an_llm_proposes_is_checked_and_lands_where_nothing_reads_it(setup):
    main_file, _ = setup
    answer = "\n".join([
        "Here are my fragments.",
        "```yaml\n# file: 34-ai-traffic.yaml\ncollect:\n  - kind: llm-gateway-log\n    path: <gateway log>.jsonl\n```",
        "```yaml\n# file: 40-web.yaml\ncollect:\n  - kind: recon-web\n    url: https://example.com\n    authorized: true\n```",
        f"```yaml\n# file: 74-github.yaml\ncollect:\n  - kind: github-posture\n    repos: [wens/app]\n    api: https://x/?t={TOKEN}\n```",
        "```yaml\ncollect:\n  - kind: intel\n```",
        "```yaml\n# file: 99-made-up.yaml\ncollect:\n  - kind: recon-mainframe\n```",
    ])
    llm = FakeLLM(answer)
    found = {**NOTHING, "programs": ["podman"], "variables": ["AWS_PROFILE"]}
    kept, dropped = radar.assist(llm, found, [])
    assert [name for name, _ in kept] == ["34-ai-traffic.yaml"]
    assert len(dropped) == 4 and TOKEN not in " ".join(dropped)
    assert [d.split(":")[0] for d in dropped] == ["40-web.yaml", "74-github.yaml", "fragment 4", "99-made-up.yaml"]
    # what is sent to the model: names, never a value of the environment
    system, user = llm.asked[0]
    assert "never write `authorized: true`" in system and '"variables": ["AWS_PROFILE"]' in user
    assert not any(value and value in user for name, value in os.environ.items() if name.endswith(("TOKEN", "KEY", "SECRET")) and len(value) > 8)
    written = radar.propose_assisted(main_file, kept)
    assert [p.name for p in written] == ["llm-34-ai-traffic.yaml"] and written[0].parent.name == "proposed"
    assert written[0].read_text().startswith("# Proposed by an LLM: read it before you move it up a folder.")
    assert [f.name for f in settings.load(main_file).files] == ["aisec.yaml", "10-host.yaml"]
    assert radar.assist(FakeLLM(None), found, []) == ([], ["the model gave no answer"])
    assert radar.assist(FakeLLM("I cannot help."), found, []) == ([], ["the answer held no fragment"])


# --- the command -------------------------------------------------------------------------------------------------

def test_doctor_suggest_recommends_and_changes_nothing(setup, tmp_path, capsys):
    main_file, _ = setup
    before = {p: p.read_bytes() for p in main_file.parent.rglob("*") if p.is_file()}
    assert main(["doctor", "--suggest", "-c", str(main_file), "--installed", "vault", "--installed", "cobol"]) == 0
    out = capsys.readouterr().out
    assert "1 host inventory(ies), declared: vault, cobol" in out
    assert "!! no module is known for 'cobol'" in out
    assert "++ secret-store: Vault-compatible secret store (active)" in out and "because you declared vault" in out
    assert "`authorized: true` stays yours to write" in out
    assert re.search(r"reads VAULT_AUDIT_TOKEN \((set|not set)\): .*Least permission: read and sudo on sys/audit", out)
    assert "because web-1 runs 6 container(s)" in out and "to fill: nothing, the evidence fills its fragment" in out
    assert {p: p.read_bytes() for p in main_file.parent.rglob("*") if p.is_file()} == before
    assert main(["doctor", "--suggest", "-c", str(main_file), "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [s["module"] for s in listed["suggestions"]] == ["containers", "web", "known-vulnerabilities"]
    assert listed["suggestions"][2]["safe"] is True and listed["looked_at"]["host_inventories"] == ["web-1"]
    # --write: proposals, and the configuration still reads the same files
    assert main(["doctor", "--suggest", "-c", str(main_file), "--write"]) == 0
    assert capsys.readouterr().out.count("proposal written, not read until you move it up a folder") == 3
    assert [f.name for f in settings.load(main_file).files] == ["aisec.yaml", "10-host.yaml"]
    assert main(["doctor", "--suggest", "-c", str(main_file), "--write"]) == 2          # never over a proposal
    assert "nothing was written" in capsys.readouterr().err
    # without a configuration it still recommends, and writes nothing
    assert main(["doctor", "--suggest", "-c", str(tmp_path / "none.yaml"), "--installed", "falco", "--write"]) == 2
    captured = capsys.readouterr()
    assert "++ runtime-falco" in captured.out and "is not there" in captured.err


def test_assist_without_a_model_says_so_and_asks_nothing(setup, capsys, monkeypatch):
    main_file, _ = setup
    monkeypatch.delenv("AISEC_LLM", raising=False)
    assert main(["doctor", "--suggest", "-c", str(main_file), "--assist"]) == 0
    assert "--assist: no LLM is configured" in capsys.readouterr().out
    assert not (main_file.parent / "config.d" / "proposed").exists()


# --- in a cycle --------------------------------------------------------------------------------------------------

def cycle(main_file, inventory):
    orch = Orchestrator(Config.load(main_file))
    try:
        result = orch.run_cycle([inventory])
        return result, [e for e in orch.kb.events() if e["agent"] == "radar"]
    finally:
        orch.kb.close()


def test_a_cycle_says_what_is_worth_adding_and_turns_nothing_on(setup, tmp_path):
    main_file, inventory = setup
    result, events = cycle(main_file, inventory)
    assert result.summary["modules_suggested"] == ["containers", "web", "known-vulnerabilities"]
    assert result.summary["modules_enabled_by_radar"] == []
    report = (tmp_path / "out" / "latest-report.md").read_text()
    assert "## Modules worth adding" in report and "## Modules turned on by the radar" not in report
    assert "| `containers` | web-1 runs 6 container\\(s\\), and no collector reads their images | - | - |" in report
    assert "Modules worth adding" in (tmp_path / "out" / "latest-report.html").read_text()
    assert sorted(p.name for p in (main_file.parent / "config.d").iterdir()) == ["10-host.yaml"]
    assert [e["action"] for e in events] == ["suggested:containers", "suggested:web", "suggested:known-vulnerabilities"]
    # the next cycle says it again in its report, and writes it once in the audit trail
    _, events = cycle(main_file, inventory)
    assert len(events) == 3


def test_a_cycle_turns_on_what_it_may_only_when_asked(setup, tmp_path):
    main_file, inventory = setup
    main_file.write_text(main_file.read_text() + "radar: enable-read-only\n")
    result, events = cycle(main_file, inventory)
    assert result.summary["modules_enabled_by_radar"] == ["known-vulnerabilities"]
    fragment = main_file.parent / "config.d" / "90-known-vulnerabilities.yaml"
    assert fragment.is_file() and "inventories_from: [web-1]" in fragment.read_text()
    assert sorted(p.name for p in (main_file.parent / "config.d").iterdir()) == ["10-host.yaml", "90-known-vulnerabilities.yaml"]
    report = (tmp_path / "out" / "latest-report.md").read_text()
    assert "## Modules turned on by the radar" in report and "- `known-vulnerabilities` (" in report
    assert "enabled:known-vulnerabilities" in [e["action"] for e in events]
    assert json.loads(events[-1]["detail"])["file"] == str(fragment)
    assert settings.load(main_file).collectors()[-1][0] == "kev-match"            # valid, and read at the next start
    result, _ = cycle(main_file, inventory)
    assert result.summary["modules_enabled_by_radar"] == [] and "known-vulnerabilities" not in result.summary["modules_suggested"]


def test_a_configuration_that_cannot_be_written_keeps_the_suggestions(setup, tmp_path):
    """The container deployment mounts the configuration read-only: nothing is turned on, and nothing is lost."""
    main_file, inventory = setup
    main_file.write_text(main_file.read_text() + "radar: enable-read-only\n")
    folder = main_file.parent / "config.d"
    folder.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        if os.access(folder, os.W_OK):
            pytest.skip("this user writes in a folder that is closed to it (root)")
        result, _ = cycle(main_file, inventory)
    finally:
        folder.chmod(stat.S_IRWXU)
    assert result.summary["modules_enabled_by_radar"] == []
    assert "known-vulnerabilities" in result.summary["modules_suggested"]


def test_the_radar_can_be_turned_off_and_only_the_main_file_decides(setup, tmp_path):
    main_file, inventory = setup
    main_file.write_text(main_file.read_text() + "radar: 'off'\n")
    result, events = cycle(main_file, inventory)
    assert result.summary["modules_suggested"] == [] and events == []
    assert "Modules worth adding" not in (tmp_path / "out" / "latest-report.md").read_text()
    # a fragment cannot give the radar the right to turn modules on
    (main_file.parent / "config.d" / "99-radar.yaml").write_text("radar: enable-read-only\n")
    with pytest.raises(settings.ConfigError, match="`radar` is a single value: it is set in aisec.yaml alone"):
        settings.load(main_file)
    (main_file.parent / "config.d" / "99-radar.yaml").unlink()
    main_file.write_text(main_file.read_text().replace("radar: 'off'", "radar: sometimes"))
    with pytest.raises(settings.ConfigError, match="`radar` is one of off, suggest, enable-read-only"):
        settings.load(main_file)
    assert yaml.safe_load((main_file.parent / "config.d" / "10-host.yaml").read_text())["collect"][0]["name"] == "web-1"


# --- listening ports that could not be read: why, and what follows (#669) --------------------------------------------
def test_the_radar_says_why_the_listening_ports_were_not_read_and_what_follows(tmp_path, capsys, monkeypatch):
    """Found in a field test, in the container image: `listening ports not read`, and no more. The image has no
    `ss`; a module whose only sign is a port that listens is then not suggested, and nothing said so."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(catalogue, "discover", lambda *a, **k: {**NOTHING, "ports": None})
    monkeypatch.setattr(catalogue.shutil, "which", lambda name: None)
    assert main(["doctor", "--suggest", "-c", str(tmp_path / "absent.yaml")]) == 0
    out = capsys.readouterr().out
    assert "listening ports not read: there is no `ss` program here (the iproute2 package)" in out
    assert ("!! the listening ports were not read, so a module whose only sign is a port that listens is not "
            "suggested: name what is installed with `--installed`, or run this where `ss` is") in out
    monkeypatch.setattr(catalogue.shutil, "which", lambda name: "/usr/sbin/ss")
    assert main(["doctor", "--suggest", "-c", str(tmp_path / "absent.yaml")]) == 0
    assert "listening ports not read: `ss` did not answer" in capsys.readouterr().out
    monkeypatch.setattr(catalogue, "discover", lambda *a, **k: {**NOTHING, "ports": [22]})
    assert main(["doctor", "--suggest", "-c", str(tmp_path / "absent.yaml")]) == 0
    out = capsys.readouterr().out
    assert "1 listening port(s)" in out and "were not read" not in out
