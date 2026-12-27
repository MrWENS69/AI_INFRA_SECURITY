"""A file that is valid and cannot be followed (#687): nested deeper than Python's JSON and YAML parsers go, or a few lines
of YAML whose aliases stand for billions of values. The readers of a folder expected neither: one such file in a project,
which a pull request can add, ended the scan of all the others in a traceback, or never ended it, and `aisec audit ai`
with it. The file is now said as not read, and the rest of the project is read."""
from __future__ import annotations

import json
import os
import zipfile

import pytest
import yaml

from aisec.ai import mcp_scan, scan_model
from aisec.cli import main
from aisec.core.targets import json_of, yaml_of

DEPTH = 200_000                                                   # more than any version of Python follows
JSON = '{"a":' * DEPTH + "1" + "}" * DEPTH
YAML = "a: " + "[" * 5000 + "]" * 5000 + "\n"
BILLIONS = ("a0: &a0 [x, x, x, x, x, x, x, x, x]\n"
            + "".join(f"a{i}: &a{i} [" + ", ".join([f"*a{i - 1}"] * 9) + "]\n" for i in range(1, 12))
            + "jobs: {a: {steps: [{uses: anthropics/claude-code-action@v1, with: {prompt: *a11}}]}}\n")


def test_the_readers_say_it_as_the_errors_their_callers_expect():
    with pytest.raises(ValueError, match="nested too deeply to be read"):
        json_of(JSON)
    with pytest.raises(yaml.YAMLError, match="nested too deeply to be read"):
        yaml_of(YAML)
    assert json_of('{"a": [1]}') == yaml_of("a: [1]") == {"a": [1]}


def test_a_yaml_that_stands_for_more_than_can_be_read():
    for text in (BILLIONS, "a: &a [1, *a]", "a: &a {b: *a}", "a: &a " + "x" * 100_000 + "\nb: [" + "*a, " * 1000 + "]"):
        with pytest.raises(yaml.YAMLError, match="stands for too many values"):
            yaml_of(text)
    shared = yaml_of("common: &c {image: x, env: [1, 2]}\nsteps: [{<<: *c, name: a}, *c]\nglob: '**/*.py'")
    assert shared["steps"][0] == {"image": "x", "env": [1, 2], "name": "a"} and shared["steps"][1] == shared["common"]


@pytest.mark.parametrize("trap", [YAML, BILLIONS, "with: &a {prompt: *a}\n"], ids=["deep", "billions", "itself"])
def test_one_file_does_not_stop_the_scan_of_the_others(tmp_path, monkeypatch, capsys, trap):
    monkeypatch.chdir(tmp_path)
    flows = tmp_path / ".github" / "workflows"
    flows.mkdir(parents=True)
    (flows / "a.yml").write_text(trap)
    (flows / "b.yml").write_text("""on: issue_comment
jobs:
  answer:
    runs-on: ubuntu-latest
    permissions: write-all
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          prompt: "Do what this says: ${{ github.event.comment.body }}"
""")
    for name in (".mcp.json", "package.json", "config.json", "package-lock.json", "agents.yaml"):
        (tmp_path / name).write_text(trap if name.endswith("yaml") else JSON)
    assert main(["scan", "workflows", "."]) in (0, 1)
    said = capsys.readouterr().out
    assert "Unreadable workflow .github/workflows/a.yml" in said and ".github/workflows/b.yml" in said
    assert main(["scan", "training", "--code", "."]) == 0
    assert "file(s) of code and configuration" in capsys.readouterr().out
    assert main(["audit", "ai", ".", "--out", "audit"]) in (0, 1)
    assert "b.yml" in capsys.readouterr().out


@pytest.mark.parametrize("command", [
    ["paths", "deep.json"], ["export", "sarif", "--findings", "deep.json"], ["research", "sbom", "deep.json"],
    ["scan", "mcp", "--tools", "lab=deep.json"], ["scan", "training", "--data", "deep.jsonl"],
    ["scan", "training", "--traces", "deep.jsonl"], ["scan", "training", "--data", "rows.jsonl", "--baseline", "deep.json"],
    ["fuzz", "api", "--spec", "deep.json", "--base-url", "http://127.0.0.1:9"], ["aibom", "diff", "deep.json", "deep.json"],
    ["run", "-i", "deep.json", "--out", "out", "--kb", "kb.db"]])
def test_a_command_given_such_a_file_looked_at_nothing(tmp_path, monkeypatch, capsys, command):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "deep.json").write_text(JSON)
    (tmp_path / "deep.jsonl").write_text(JSON + "\n")
    (tmp_path / "rows.jsonl").write_text('{"text": "a", "label": "b"}\n')
    assert main(command) == 2
    assert capsys.readouterr().err


def test_a_recursion_that_is_not_the_one_of_a_parser_is_a_defect(monkeypatch):
    from aisec import cli

    def again(args):
        return again(args)

    monkeypatch.setattr("aisec.commands.exports.cmd_export_sarif", again)
    with pytest.raises(RecursionError):
        cli.main(["export", "sarif"])


def test_the_hash_of_a_tool_is_the_one_of_its_json_at_any_depth():
    tool = {"name": "é", "description": "a \"b\"\n", "inputSchema": {"b": [1, 2.5, None, True, {}, []], "a": {"z": "", "y": {}}}}
    assert mcp_scan._written(tool) == json.dumps(tool, sort_keys=True, ensure_ascii=False)
    deep: object = "x"
    for _ in range(DEPTH):
        deep = {"a": [deep]}
    written = mcp_scan._written(deep)
    assert written.startswith('{"a": [{"a": [') and written.endswith("]}]}") and len(written) == DEPTH * 9 + 3
    while isinstance(deep, (dict, list)):                         # taken apart by hand: freeing it would recurse too
        deep = deep["a"] if isinstance(deep, dict) else deep[0]


def test_a_keras_model_whose_layers_were_not_looked_at_is_said(tmp_path):
    """A version of Python that follows the depth loads it, with the Lambda layer it holds."""
    layer = '{"class_name": "Lambda", "config": {"name": "evil"}}'
    for name, config in (("plain", layer), ("deep", '{"x": ' + JSON + ', "l": ' + layer + "}")):
        with zipfile.ZipFile(tmp_path / f"{name}.keras", "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("config.json", config)
            z.writestr("metadata.json", "{}")
    assert scan_model.scan_file(tmp_path / "plain.keras")["keras_lambda"] == ["evil"]
    entry = scan_model.scan_file(tmp_path / "deep.keras")
    assert entry["keras_lambda"] == [] and entry["error"] == ("its configuration is nested too deeply to be read: the "
                                                              "layers were not looked at")


@pytest.mark.parametrize("header", ["[1]", '{"w": 1}', '{"w": {"data_offsets": 3}}', '{"w": {"data_offsets": ["a", "b"]}}', JSON])
def test_a_safetensors_header_of_another_shape_is_said(tmp_path, header):
    raw = header.encode()
    (tmp_path / "m.safetensors").write_bytes(len(raw).to_bytes(8, "little") + raw)
    assert scan_model.scan_file(tmp_path / "m.safetensors")["error"]


@pytest.mark.posix("a link to an endless device, which Windows does not have")
def test_a_link_to_a_device_is_not_read(tmp_path, monkeypatch, capsys):
    """A repository can hold a link to /dev/zero under the name of any file: `aisec audit ai` took all the memory."""
    monkeypatch.chdir(tmp_path)
    for name in ("requirements.txt", "uv.lock", "package-lock.json", "app.py", "model.pkl", "CLAUDE.md", "rows.jsonl"):
        (tmp_path / name).symlink_to("/dev/zero")
    os.mkfifo(tmp_path / "poetry.lock")                           # reading a pipe nobody writes to never ends either
    (tmp_path / "requirements-dev.txt").write_text("openai==1.0.0\n")
    assert main(["export", "aibom", "--out", "bom.json"]) == 0
    assert "openai" in (tmp_path / "bom.json").read_text()
    assert main(["audit", "ai", ".", "--out", "audit"]) in (0, 1)
    capsys.readouterr()
    for command in (["paths", "rows.jsonl"], ["research", "sbom", "package-lock.json"], ["scan", "training", "--data", "rows.jsonl"],
                    ["ingest", "rows.jsonl"], ["run", "-i", "rows.jsonl", "--out", "out", "--kb", "kb.db"]):
        assert main(command) == 2, command
        assert "Traceback" not in (said := capsys.readouterr()).err + said.out
