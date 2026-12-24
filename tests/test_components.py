"""The optional parts of aisec: named when they are missing, and the same in the table, the image and the docs
(#590)."""
import builtins
import importlib.util
import re
from pathlib import Path

import pytest

from aisec.cli import main
from aisec.core import components

ROOT = Path(__file__).resolve().parents[1]
CONTAINERFILE = (ROOT / "deploy" / "Containerfile").read_text()


def test_the_build_arguments_of_the_image_are_the_ones_of_the_table_with_the_same_defaults():
    declared = dict(re.findall(r"^ARG (WITH_[A-Z]+)=([01])$", CONTAINERFILE, re.M))
    table = {c.build_arg: "1" if c.default else "0" for c in components.COMPONENTS.values() if c.build_arg}
    assert declared == table
    # the two that were fixed until now keep being built in: the published image does not change
    assert declared["WITH_AWS"] == "1" and declared["WITH_ANTHROPIC"] == "1" and declared["WITH_MCP"] == "0"
    # each Python part is an extra of the package, and the image installs it from its argument alone
    extras = set(re.findall(r'^(\w+) = \[', (ROOT / "pyproject.toml").read_text().split("[project.optional-dependencies]")[1].split("\n[")[0], re.M))
    for c in components.COMPONENTS.values():
        if c.kind == "package":
            assert c.extra in extras, c.name
            if c.build_arg:
                assert f'[ "${c.build_arg}" = "1" ] && printf \'%s\\n\' --extra {c.extra}' in CONTAINERFILE
    assert "--extra aws --extra anthropic" not in CONTAINERFILE      # no extra is fixed any more
    assert CONTAINERFILE.count("xargs -a /tmp/extras uv sync --locked") == 2 and "xargs -r" not in CONTAINERFILE
    docs = (ROOT / "docs" / "DEPLOY.md").read_text()
    for arg, default in declared.items():
        assert f"| `{arg}` | {default} |" in docs, arg


def test_a_missing_part_is_a_sentence_that_says_what_needs_it_and_how_to_get_it():
    said = components.missing("boto3")
    assert said.startswith("boto3 is not installed, and this needs it: the AWS inventory")
    assert "`uv sync --extra aws`" in said and "`--build-arg WITH_AWS=1`" in said and "unless the image was built with 0" in said
    assert components.missing("botocore.exceptions") == said                 # the package an import may fail on
    assert "is not on the PATH" in components.missing("trufflehog") and "not built in by default" in components.missing("trufflehog")
    assert "WITH_MCP=1" in components.missing("mcp.server")
    assert components.missing("requests") is None and components.missing(None) is None    # not an optional part


def test_a_command_that_needs_a_missing_part_exits_2_without_a_traceback(monkeypatch, capsys, tmp_path):
    real = builtins.__import__

    def without_boto3(name, *args, **kwargs):
        if name.split(".")[0] in ("boto3", "botocore"):
            raise ModuleNotFoundError(f"No module named '{name}'", name=name)
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", without_boto3)
    assert main(["recon", "aws", "--out", str(tmp_path / "inventory.json")]) == 2
    err = capsys.readouterr().err
    assert err.startswith("nothing was looked at: boto3 is not installed") and "WITH_AWS=1" in err
    assert not (tmp_path / "inventory.json").exists()


def test_a_package_that_is_not_an_optional_part_still_fails_as_a_defect(monkeypatch, tmp_path):
    """A package aisec always needs, missing: the installation is broken, and that is not said as an option."""
    from aisec.commands import recon

    def broken(args):
        raise ModuleNotFoundError("No module named 'defusedxml'", name="defusedxml")

    monkeypatch.setattr(recon, "cmd_recon_aws", broken)
    with pytest.raises(ModuleNotFoundError, match="defusedxml"):
        main(["recon", "aws", "--out", str(tmp_path / "inventory.json")])


def test_a_scheduled_collector_and_the_doctor_say_the_same_sentence(monkeypatch, tmp_path):
    from aisec import collect, doctor
    from aisec.collectors import base
    from aisec.core.kb import KnowledgeBase
    from aisec.orchestrator import Config

    def no_boto3(spec, ctx):
        raise ModuleNotFoundError("No module named 'boto3'", name="boto3")

    monkeypatch.setitem(base.REGISTRY, "recon-aws", base.Collector("recon-aws", base.get("recon-aws").keys, no_boto3, True))
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                 intel_dir=str(tmp_path / "intel"), collect=[{"kind": "recon-aws", "name": "prod", "region": "eu-west-1"}])
    kb = KnowledgeBase(cfg.kb_path)
    assert collect.run_collectors(cfg, kb, force=True) == []
    error = collect.health(cfg, kb)[0]["error"]
    assert error.startswith("boto3 is not installed, and this needs it") and "WITH_AWS=1" in error
    # aisec doctor: a configuration that schedules a collector this installation cannot run is a failing check
    config = tmp_path / "aisec.yaml"
    config.write_text("collect:\n  - kind: recon-aws\n    name: prod\n    region: eu-west-1\n  - kind: recon-host\n    target: ssh://ops@127.0.0.1\n")
    assert doctor.collector_packages(config) == [("prod", "recon-aws", "boto3")]
    spec = importlib.util.find_spec
    monkeypatch.setattr(importlib.util, "find_spec", lambda name, *a: None if name == "boto3" else spec(name, *a))
    checks = {c.name: c for c in doctor.run_checks(str(config), env={})}
    failing = checks["boto3 for collector prod (recon-aws)"]
    assert failing.required and not failing.ok and "fails at every cycle" in failing.detail and "WITH_AWS=1" in failing.fix
    assert doctor.missing_required(list(checks.values()))
    assert "WITH_AWS=1" in checks["boto3 (aisec recon aws, collectors)"].fix
