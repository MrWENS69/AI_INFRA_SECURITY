"""The configuration: one main file and the fragments of config.d/ beside it (#591), with a defect found while
writing it: collectors that share a name (#600)."""
import json
import re
from pathlib import Path

import pytest
import yaml
from conftest import ROOT
from jsonschema import Draft202012Validator

from aisec import settings
from aisec.cli import main
from aisec.collectors import base
from aisec.orchestrator import Config

TOKEN = "ghp_" + "a1B2" * 9      # the shape of a token, made here: no credential is written in this repository
PASSWORD = "hunter2" + "secret"


def write(tmp_path, main_text="", **fragments):
    """A main file and its fragments (``a_10_host="..."`` is config.d/10-host.yaml)."""
    (tmp_path / "config.d").mkdir(exist_ok=True)
    (tmp_path / "aisec.yaml").write_text(main_text)
    for name, text in fragments.items():
        (tmp_path / "config.d" / (name.removeprefix("f_").replace("_", "-") + ".yaml")).write_text(text)
    return tmp_path / "aisec.yaml"


def test_the_fragments_are_read_after_the_main_file_in_the_byte_order_of_their_names(tmp_path):
    path = write(tmp_path, "kb_path: kb.db\ncollect:\n  - {kind: scan-docs, name: main, paths: [/a]}\nscope: [a.example.com]\n",
                 f_9_last="collect:\n  - {kind: scan-docs, name: nine, paths: [/b]}\nscope: [b.example.com, a.example.com]\n",
                 f_10_first="collect:\n  - {kind: scan-docs, name: ten, paths: [/c]}\nvex: [vex/]\ncrown_jewels: ['namespace:prod-*']\n",
                 f_Upper="collect:\n  - {kind: scan-docs, name: upper, paths: [/d]}\n")
    loaded = settings.load(path)
    # "10-" before "9-", and an upper-case name before both: bytes, whatever the locale of the machine
    assert [f.name for f in loaded.files] == ["aisec.yaml", "10-first.yaml", "9-last.yaml", "Upper.yaml"][:1] + sorted(
        ["10-first.yaml", "9-last.yaml", "Upper.yaml"], key=str.encode)
    assert [f.name for f in loaded.files] == ["aisec.yaml", "10-first.yaml", "9-last.yaml", "Upper.yaml"]
    assert [name for name, _, _ in loaded.collectors()] == ["main", "ten", "nine", "upper"]
    assert loaded.data["scope"] == ["a.example.com", "b.example.com"]            # a host named twice is kept once
    assert loaded.origin["nine"].endswith(f"{Path('config.d/9-last.yaml')}: collect[0]")
    cfg = Config.load(path)
    assert [c["name"] for c in cfg.collect] == ["main", "ten", "nine", "upper"]
    assert cfg.kb_path == "kb.db" and cfg.vex == ["vex/"] and cfg.crown_jewels == ["namespace:prod-*"]


def test_what_is_not_a_fragment_is_not_read(tmp_path):
    path = write(tmp_path, "", f_10_a="collect:\n  - {kind: scan-docs, paths: [/a]}\n")
    folder = tmp_path / "config.d"
    (folder / "notes.txt").write_text("not yaml: [\n")
    (folder / "10-a.yaml.disabled").write_text("not yaml: [\n")
    (folder / ".hidden.yaml").write_text("not yaml: [\n")
    (folder / "20-b.yml").write_text("scope: [b.example.com]\n")
    (folder / "proposed").mkdir()
    (folder / "proposed" / "30-web.yaml").write_text("collect:\n  - {kind: recon-web, url: 'https://<your site>'}\n")
    loaded = settings.load(path)
    assert [f.name for f in loaded.files] == ["aisec.yaml", "10-a.yaml", "20-b.yml"]
    assert [f.name for f in loaded.proposed] == ["30-web.yaml"]                   # there, shown, and not read
    assert len(loaded.data["collect"]) == 1 and loaded.data["scope"] == ["b.example.com"]


def test_no_folder_and_empty_files_are_a_configuration(tmp_path):
    (tmp_path / "aisec.yaml").write_text("")
    assert settings.load(tmp_path / "aisec.yaml").data == {}
    assert Config.load(tmp_path / "aisec.yaml") == Config(path=str(tmp_path / "aisec.yaml"))   # it knows its file
    path = write(tmp_path, "collect:\nscope:\nfail_on: ''\nllm_provider:\n", f_10_a="")
    cfg = Config.load(path)                       # lists left empty are empty lists, not None: a cycle iterates them
    assert cfg.collect == [] and cfg.scope == [] and cfg.fail_on is None and cfg.llm_provider is None


COLLECT = "collect:\n  - kind: "
REFUSED = {
    # title: (main file, fragment, what the sentence says)
    "same name in two files": ("collect:\n  - {kind: scan-docs, paths: [/a]}\n", "collect:\n  - {kind: scan-docs, paths: [/b]}\n",
                               r"two collectors are named scan-docs \(.*aisec.yaml: collect\[0\] and .*10-a.yaml: collect\[0\]\)"),
    "same name in one file": ("collect:\n  - {kind: scan-docs, paths: [/a]}\n  - {kind: scan-docs, paths: [/b]}\n", "",
                              r"two collectors are named scan-docs .*collect\[0\] and .*collect\[1\].*never run"),
    "same name, one given and one by kind": ("collect:\n  - {kind: scan-docs, paths: [/a]}\n  - {kind: sast, name: scan-docs, path: /b}\n", "",
                                             "two collectors are named scan-docs"),
    "flag in quotes": ("", COLLECT + "recon-web\n    url: https://example.com\n    authorized: 'false'\n",
                       r"10-a.yaml: collect\[0\]: collector recon-web: `authorized` takes true or false, and holds a text"),
    "flag as a number": ("", COLLECT + "recon-web\n    url: https://example.com\n    authorized: 1\n", "takes true or false, and holds a number"),
    "campaign flag in quotes": ("fuzz:\n  - {kind: llm, authorized: 'no'}\n", "", r"fuzz\[0\]: `authorized` takes true or false"),
    "single value in a fragment": ("", "llm_provider: anthropic\n", r"10-a.yaml: `llm_provider` is a single value: it is set in aisec.yaml alone"),
    "no cycle kept": ("keep_runs: 0\n", "", r"aisec.yaml: `keep_runs` takes a whole number, 1 or more, and holds a number"),
    "half a cycle kept": ("keep_runs: 1.5\n", "", "`keep_runs` takes a whole number"),
    "cycles kept, in quotes": ("keep_runs: '30'\n", "", "`keep_runs` takes a whole number, 1 or more, and holds a text"),
    "unknown key in a fragment": ("", "colect: []\n", r"10-a.yaml: unknown config keys: \['colect'\]"),
    "unknown key in the main file": ("colect: []\n", "", r"aisec.yaml: unknown config keys: \['colect'\]"),
    "unknown setting": ("", COLLECT + "recon-aws\n    regoin: eu-west-1\n", r"collect\[0\]: collector recon-aws: unknown keys \['regoin'\]"),
    "unknown kind": ("", COLLECT + "recon-mainframe\n", "unknown collector kind 'recon-mainframe'"),
    "placeholder left": ("", COLLECT + "recon-host\n    target: ssh://<user>@<host>\n", r"\(recon-host\): `target` still holds the placeholder <user>"),
    "placeholder in the scope": ("scope: ['<site host>']\n", "", r"scope\[0\] still holds the placeholder <site host>"),
    "token in a value": ("", COLLECT + f"github-posture\n    repos: [wens/app]\n    api: https://api.github.com/?t={TOKEN}\n",
                         r"\(github-posture\): `api` holds what looks like a credential.*environment"),
    "token in a list": ("", COLLECT + f"scan-docs\n    paths: [/a, '{TOKEN}']\n", "`paths` holds what looks like a credential"),
    "token where a variable name goes": ("", COLLECT + f"recon-vault\n    url: http://127.0.0.1:8200\n    token_env: {TOKEN}\n",
                                         "`token_env` holds what looks like a credential"),
    "a secret that is not a name": ("", COLLECT + "recon-vault\n    url: http://127.0.0.1:8200\n    token_env: hvs.CAESIJ\n",
                                    "`token_env` takes the name of an environment variable"),
    "password in a URL": ("", COLLECT + f"recon-web\n    url: https://admin:{PASSWORD}@intranet.example.com\n", "`url` holds what looks like a credential"),
    "a list where a text goes": ("", COLLECT + "recon-aws\n    region: [eu-west-1, eu-west-3]\n", "`region` takes a text, and holds a list"),
    "a list in a list": ("", COLLECT + "scan-docs\n    paths: [[/a]]\n", "`paths` takes a text or a list of texts"),
    "a number that is not one": ("", COLLECT + "intel\n    every_hours: often\n", "`every_hours` takes a number, and holds a text"),
    "a fragment that is not YAML": ("", "collect: [\n", r"10-a.yaml: not YAML \(line 2\)"),
    "a fragment that is a list": ("", "- kind: scan-docs\n", "10-a.yaml: a mapping of settings is expected, and it holds a list"),
    "an entry that is not a mapping": ("collect: [scan-docs]\n", "", "without a kind"),
    "an entry without a kind": ("", f"collect:\n  - {{name: x, api: '{TOKEN}'}}\n", r"without a kind \(it holds: api, name\)"),
    "a name that leaves the folder": ("", COLLECT + "scan-docs\n    name: ../../x\n    paths: [/a]\n", "a collector's name becomes a file name"),
    "a threshold that is not one": ("fail_on: urgent\n", "", "`fail_on` is one of critical, high, medium, low, info"),
    "a provider that is not one": ("llm_provider: [ollama]\n", "", "`llm_provider` is one of none, ollama, anthropic"),
    "scope as one text": ("scope: example.com\n", "", "`scope` is a list of hosts, and it holds a text"),
    "crown jewels that are not texts": ("crown_jewels: [1]\n", "", r"`crown_jewels` is a list of globs \(name / ARN\) or namespace:<glob>"),
    "collect as a mapping": ("collect: {kind: scan-docs}\n", "", "`collect` is a list of entries, and it holds a mapping"),
}


@pytest.mark.parametrize("title", REFUSED)
def test_what_is_refused_names_the_file_and_the_entry_and_shows_no_value(tmp_path, title):
    main_text, fragment, said = REFUSED[title]
    path = write(tmp_path, main_text, **({"f_10_a": fragment} if fragment else {}))
    with pytest.raises(settings.ConfigError, match=said) as refused:
        settings.load(path)
    assert TOKEN not in str(refused.value) and PASSWORD not in str(refused.value)
    assert isinstance(refused.value, ValueError)      # what callers of Config.load already caught
    with pytest.raises(ValueError):
        Config.load(path)


ACCEPTED = {
    "a number in quotes": COLLECT + "intel\n    every_hours: '6'\n",
    "one path as a text": COLLECT + "scan-docs\n    paths: /srv/docs\n",
    "a setting left empty": COLLECT + "recon-host\n    target: ssh://ops@127.0.0.1\n    identity:\n",
    "ports as a text": COLLECT + "scan-network\n    targets: 127.0.0.1\n    ports: '22,80,8000-8010'\n",
    "ports as numbers": COLLECT + "scan-network\n    targets: [127.0.0.1]\n    ports: [22, 80]\n",
    "a project given as its number": COLLECT + "recon-gcp\n    project: 123456789012\n",
    "a user in a URL, without a password": COLLECT + "recon-host\n    target: ssh://ops@127.0.0.1\n",
    "the name of a variable": COLLECT + "recon-vault\n    url: http://127.0.0.1:8200\n    token_env: VAULT_AUDIT_TOKEN\n",
    "a flag": COLLECT + "recon-web\n    url: http://127.0.0.1:8080\n    authorized: false\n    advisories: true\n",
    # a campaign is not searched for credentials: a canary is made to look like one
    "a canary that looks like a key": f"fuzz:\n  - {{kind: llm, name: lab, canaries: ['{TOKEN}'], authorized: false}}\n",
}


@pytest.mark.parametrize("title", ACCEPTED)
def test_what_is_accepted(tmp_path, title):
    assert settings.load(write(tmp_path, "", f_10_a=ACCEPTED[title])).data


def test_the_placeholders_of_an_example_can_be_let_through_and_a_credential_never(tmp_path):
    path = write(tmp_path, COLLECT + "recon-host\n    target: ssh://<user>@<host>\n")
    assert settings.load(path, placeholders=True).data["collect"]
    path = write(tmp_path, COLLECT + f"recon-web\n    url: https://admin:{PASSWORD}@<host>\n")
    with pytest.raises(settings.ConfigError, match="credential"):
        settings.load(path, placeholders=True)


# --- every setting has a type --------------------------------------------------------------------------------

def test_every_setting_of_a_built_in_collector_has_a_type():
    read = {key for kind in base.BUILTIN for key in base.get(kind).keys}
    assert read - set(base.KEY_TYPES) == set(), "a new setting needs its type in aisec.collectors.base.KEY_TYPES"
    assert set(base.KEY_TYPES) - read == set(), "a type of no setting"
    of_the_main_file = {kind for kind in settings.SINGLE.values() if isinstance(kind, str)}
    assert set(base.KEY_TYPES.values()) | of_the_main_file == set(base.EXPECTED)
    assert {k for k, v in base.KEY_TYPES.items() if k.endswith("_env")} == {k for k, v in base.KEY_TYPES.items() if v == "variable"}
    assert base.KEY_TYPES["authorized"] == "flag"


@pytest.mark.parametrize("kind,value,expected", [
    ("flag", True, True), ("flag", False, True), ("flag", "false", False), ("flag", "true", False), ("flag", 0, False),
    ("number", 6, True), ("number", 6.5, True), ("number", "6", True), ("number", "six", False), ("number", True, False),
    ("list", "a", True), ("list", ["a", 1], True), ("list", [["a"]], False), ("list", {"a": 1}, False),
    ("variable", "VAULT_TOKEN", True), ("variable", "hvs.abc", False), ("variable", 5, False),
    ("text", "a", True), ("text", 8200, True), ("text", ["a"], False), ("text", True, False),
    ("ports", [22, "80-90"], True), ("ports", "22,80", True), ("ports", {"a": 1}, False),
    ("text", None, True), ("flag", None, True),
])
def test_the_types(kind, value, expected):
    assert base.is_of(kind, value) is expected


def test_a_collector_of_another_package_keeps_its_own_settings(monkeypatch):
    """A setting that has no type is not checked: only its name is, by the collector that declares it."""
    monkeypatch.setitem(base.REGISTRY, "recon-mainframe", base.Collector(
        "recon-mainframe", frozenset({"lpar", "authorized"}) | base.COMMON_KEYS, lambda spec, ctx: None))
    base.check({"kind": "recon-mainframe", "lpar": {"any": ["shape"]}})
    with pytest.raises(ValueError, match="`authorized` takes true or false"):
        base.check({"kind": "recon-mainframe", "authorized": "yes"})


# --- #600: two collectors with the same name ------------------------------------------------------------------

def test_two_collectors_of_the_same_kind_need_a_name_each(tmp_path):
    """Reproduced before the fix: two ``scan-docs`` without a name, one cycle, both said "last ok", and one output
    that held the files of the first folder only."""
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    both = f"collect:\n  - {{kind: scan-docs, paths: [{tmp_path}/a]}}\n  - {{kind: scan-docs, paths: [{tmp_path}/b]}}\n"
    with pytest.raises(settings.ConfigError, match="two collectors are named scan-docs"):
        Config.load(write(tmp_path, both))
    named = both.replace("{kind: scan-docs, paths", "{kind: scan-docs, name: docs-a, paths", 1)
    assert [c.get("name") for c in Config.load(write(tmp_path, named)).collect] == ["docs-a", None]


# --- the schema ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name,fragment", [("config.schema.json", False), ("config.d.schema.json", True)])
def test_the_committed_schema_is_the_one_the_tables_give(name, fragment):
    """``uv run aisec config schema [--fragment] > docs/<name>`` after a change of a collector's settings."""
    generated = settings.schema(fragment=fragment)
    Draft202012Validator.check_schema(generated)
    assert json.loads((ROOT / "docs" / name).read_text()) == generated
    assert (ROOT / "docs" / name).read_text() == json.dumps(generated, indent=2) + "\n"
    assert set(generated["properties"]) == set(settings.LISTS) | (set() if fragment else set(settings.SINGLE))
    assert generated["$id"] == settings.SITE + name
    assert f"site_url: {settings.SITE}\n" in (ROOT / "mkdocs.yml").read_text()      # where the docs are published


def uncommented(text: str) -> str:
    """An example with every commented collector turned on."""
    return "\n".join(re.sub(r"^  # ?(- kind:.*|  [a-z_]+:.*)$", r"  \1", line) for line in text.split("\n"))


@pytest.mark.parametrize("path", ["config/aisec.example.yaml", "deploy/aisec.yaml.example"])
def test_the_schema_accepts_the_shipped_examples_with_every_collector_turned_on(path):
    validator = Draft202012Validator(settings.schema())
    text = (ROOT / path).read_text()
    for doc in (yaml.safe_load(text), yaml.safe_load(uncommented(text))):
        assert [f"{list(e.path)}: {e.message}" for e in validator.iter_errors(doc)] == []
    assert len(yaml.safe_load(uncommented(text))["collect"]) > len(yaml.safe_load(text)["collect"])


SAME_ANSWER = {   # one file, and whether it is a configuration: the loader and the schema must say the same
    COLLECT + "recon-web\n    url: https://example.com\n    authorized: 'false'\n": False,
    COLLECT + "recon-aws\n    regoin: eu-west-1\n": False,
    COLLECT + "recon-mainframe\n": False,
    "collect:\n  - name: x\n": False,
    COLLECT + "recon-aws\n    region: [a, b]\n": False,
    COLLECT + "intel\n    every_hours: often\n": False,
    COLLECT + "recon-vault\n    url: http://127.0.0.1:8200\n    token_env: hvs.abc\n": False,
    COLLECT + "scan-docs\n    paths: [[a]]\n": False,
    "colect: []\n": False,
    "scope: example.com\n": False,
    "fail_on: urgent\n": False,
    "fuzz:\n  - {kind: llm, authorized: 'no'}\n": False,
    **{text: True for text in ACCEPTED.values()},
    "": True,
    "collect:\nscope:\nfail_on: ''\n": True,
    "fail_on: high\nllm_provider: ollama\nnotify: true\n": True,
}


@pytest.mark.parametrize("text", SAME_ANSWER)
def test_the_schema_and_the_loader_say_the_same(tmp_path, text):
    (tmp_path / "aisec.yaml").write_text(text)
    try:
        settings.load(tmp_path / "aisec.yaml")
        loads = True
    except settings.ConfigError:
        loads = False
    valid = not list(Draft202012Validator(settings.schema()).iter_errors(yaml.safe_load(text)))
    assert loads is valid is SAME_ANSWER[text]


def test_the_schema_of_a_fragment_has_no_single_value():
    validator = Draft202012Validator(settings.schema(fragment=True))
    assert list(validator.iter_errors({"llm_provider": "anthropic"}))
    assert not list(validator.iter_errors({"collect": [{"kind": "scan-docs", "paths": ["/srv"]}], "scope": ["a.example.com"]}))


# --- the command line -------------------------------------------------------------------------------------------

def test_config_check_shows_what_is_read_and_which_variables_are_named(tmp_path, capsys, monkeypatch):
    path = write(tmp_path, "collect:\n  - {kind: scan-docs, name: docs, paths: [/a], every_hours: 6}\n",
                 f_10_vault=COLLECT + "recon-vault\n    name: vault\n    url: http://127.0.0.1:8200\n    token_env: AISEC_TEST_VAULT_TOKEN\n",
                 f_20_lab="fuzz:\n  - {kind: llm, name: lab, target: {type: openai, api_key_env: AISEC_TEST_LAB_KEY}}\n")
    (tmp_path / "config.d" / "proposed").mkdir()
    (tmp_path / "config.d" / "proposed" / "30-web.yaml").write_text("collect: []\n")
    monkeypatch.setenv("AISEC_TEST_VAULT_TOKEN", "the-value-that-must-not-be-shown")
    monkeypatch.delenv("AISEC_TEST_LAB_KEY", raising=False)
    assert main(["config", "check", "-c", str(path)]) == 0
    out = capsys.readouterr().out
    assert "configuration: valid (3 file(s) read, in this order)" in out
    assert out.index("aisec.yaml") < out.index("10-vault.yaml") < out.index("20-lab.yaml")
    assert "not read: 1 proposal(s)" in out and "30-web.yaml" in out
    assert re.search(r"docs +scan-docs +every +6 h +.*aisec.yaml: collect\[0\]", out)
    assert re.search(r"vault +recon-vault +every +24 h +.*10-vault.yaml: collect\[0\]", out)
    assert "AISEC_TEST_VAULT_TOKEN  (vault, token_env): set" in out
    assert "AISEC_TEST_LAB_KEY  (lab, api_key_env): NOT SET" in out
    assert "the-value-that-must-not-be-shown" not in out


def test_config_check_exit_codes(tmp_path, capsys):
    assert main(["config", "check", "-c", str(tmp_path / "nowhere.yaml")]) == 2
    assert "is not there" in capsys.readouterr().err
    path = write(tmp_path, "colect: []\n")
    assert main(["config", "check", "-c", str(path)]) == 1
    assert "configuration error:" in capsys.readouterr().out


@pytest.mark.parametrize("command", [["collect"], ["run"], ["watch", "--max-cycles", "1"]])
def test_a_command_on_a_configuration_that_is_not_valid_says_it_in_a_sentence(tmp_path, capsys, command):
    """It was a traceback and exit 1; and nothing may run on a configuration that is not the one that was meant."""
    path = write(tmp_path, f"kb_path: {tmp_path}/kb.db\nout_dir: {tmp_path}/out\ninbox: {tmp_path}/in\n",
                 f_10_a=COLLECT + "recon-web\n    url: https://example.com\n    authorized: 'false'\n")
    assert main([*command, "-c", str(path)]) == 2
    err = capsys.readouterr().err
    assert err.startswith("configuration error: ") and "`authorized` takes true or false" in err
    assert "nothing was looked at" in err and "Traceback" not in err
    assert not (tmp_path / "out").exists() and not (tmp_path / "kb.db").exists()


def test_the_schema_command_prints_the_committed_files(capsys):
    assert main(["config", "schema"]) == 0
    assert capsys.readouterr().out == (ROOT / "docs" / "config.schema.json").read_text()
    assert main(["config", "schema", "--fragment"]) == 0
    assert capsys.readouterr().out == (ROOT / "docs" / "config.d.schema.json").read_text()


# --- aisec doctor reads what aisec reads ------------------------------------------------------------------------

def test_the_doctor_reads_the_fragments_and_fails_on_a_configuration_that_is_not_valid(tmp_path):
    from aisec import doctor

    path = write(tmp_path, "", f_10_cloud=COLLECT + "recon-aws\n    name: prod\n    region: eu-west-1\n",
                 f_20_site=COLLECT + "scan-nuclei\n    name: site\n    urls: [http://127.0.0.1:8080]\n")
    assert doctor.collector_packages(path) == [("prod", "recon-aws", "boto3")]
    assert doctor.collector_needs(path) == [("site", "scan-nuclei", "nuclei")]
    checks = {c.name: c for c in doctor.run_checks(str(path), env={})}
    assert checks["configuration"].ok and checks["configuration"].detail == "valid: 3 file(s), 2 collector(s)"
    (tmp_path / "config.d" / "30-bad.yaml").write_text("llm_provider: anthropic\n")
    checks = {c.name: c for c in doctor.run_checks(str(path), env={})}
    bad = checks["configuration"]
    assert not bad.ok and bad.required and "`llm_provider` is a single value" in bad.detail
    assert doctor.missing_required(list(checks.values()))
    assert doctor.collector_packages(path) == []          # the configuration has its own check
