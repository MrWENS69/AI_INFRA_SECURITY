"""The collector registry: built-in kinds, configuration checks, collectors from other packages (entry points)."""
import importlib
import sys
from pathlib import Path

import pytest
import yaml
from conftest import FIXTURES

from aisec import collect
from aisec.collectors import base
from aisec.core.kb import KnowledgeBase
from aisec.orchestrator import Config

ROOT = FIXTURES.parents[1]


@pytest.mark.parametrize("kind", sorted(base.BUILTIN))
def test_every_builtin_kind_registers_from_its_module(kind):
    c = base.get(kind)
    assert c.kind == kind and base.COMMON_KEYS <= c.keys
    assert c.collect.__module__ == base.BUILTIN[kind]


def test_active_collectors_accept_the_scope_keys():
    for kind in ("recon-web", "scan-nuclei", "scan-mcp"):
        assert base.SCOPE_KEYS <= base.get(kind).keys


def test_a_typo_is_a_configuration_error(tmp_path):
    with pytest.raises(ValueError, match="unknown keys.*'regoin'"):
        base.check({"kind": "recon-aws", "regoin": "eu-west-1"})
    with pytest.raises(ValueError, match="unknown collector kind 'recon-mainframe'"):
        base.check({"kind": "recon-mainframe"})
    with pytest.raises(ValueError, match="without a kind"):
        base.check({"name": "x"})
    cfg = tmp_path / "aisec.yaml"
    cfg.write_text(yaml.safe_dump({"collect": [{"kind": "sbom", "uv_projet": "."}]}))
    with pytest.raises(ValueError, match="uv_projet"):
        Config.load(cfg)


@pytest.mark.parametrize("path", ["config/aisec.example.yaml", "deploy/aisec.yaml.example"])
def test_the_shipped_configurations_load(path):
    """With the ``<...>`` of the deployment example let through: they are what its reader replaces."""
    assert Config.load(ROOT / path, placeholders=True).collect


def test_the_deployment_example_does_not_run_until_its_placeholders_are_replaced():
    with pytest.raises(ValueError, match=r"`name` still holds the placeholder <server name>"):
        Config.load(ROOT / "deploy/aisec.yaml.example")
    Config.load(ROOT / "config/aisec.example.yaml")      # the lab example has none: it runs as it is


def test_the_commented_examples_are_valid_too():
    """The examples users uncomment in config/aisec.example.yaml must pass the same check."""
    lines = (ROOT / "config/aisec.example.yaml").read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("collect:"))
    block = []
    for line in lines[start + 1:]:
        if line and not line.startswith(" "):
            break
        block.append(line.replace("  # ", "  ", 1) if line.startswith("  # ") else line)
    specs = yaml.safe_load("\n".join(block))
    assert len(specs) > 5
    for spec in specs:
        base.check(spec)


def test_a_collector_from_another_package(tmp_path, monkeypatch):
    """An entry point in the aisec.collectors group adds a kind without touching aisec."""
    site = tmp_path / "site"
    (site / "acme_collector").mkdir(parents=True)
    (site / "acme_collector" / "__init__.py").write_text(
        "from aisec.collectors.base import register\n"
        "@register('acme-inventory', keys={'greeting'})\n"
        "def scheduled(spec, ctx):\n"
        "    ctx.out.write_text('{\"format\": \"aisec-findings\", \"findings\": []}')\n"
        "    return ctx.out\n")
    dist = site / "acme_collector-1.0.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text("Metadata-Version: 2.1\nName: acme-collector\nVersion: 1.0\n")
    (dist / "entry_points.txt").write_text("[aisec.collectors]\nacme-inventory = acme_collector\n")
    monkeypatch.syspath_prepend(str(site))
    importlib.invalidate_caches()
    monkeypatch.delitem(sys.modules, "acme_collector", raising=False)
    monkeypatch.delitem(base.REGISTRY, "acme-inventory", raising=False)
    assert "acme-inventory" in base.kinds()
    base.check({"kind": "acme-inventory", "greeting": "hi", "every_hours": 6})
    cfg = Config(out_dir=str(tmp_path / "out"), kb_path=str(tmp_path / "kb.db"),
                 collect=[{"kind": "acme-inventory", "name": "acme"}])
    produced = collect.run_collectors(cfg, KnowledgeBase(cfg.kb_path))
    assert [Path(p).name.startswith("acme-") for p in produced] == [True]
    monkeypatch.delitem(base.REGISTRY, "acme-inventory")


def test_a_module_that_does_not_register_its_kind(monkeypatch):
    monkeypatch.setitem(base.BUILTIN, "ghost", "aisec.core.models")
    with pytest.raises(ValueError, match="does not register"):
        base.get("ghost")


def test_registering_a_kind_twice_is_refused():
    with pytest.raises(ValueError, match="registered twice"):
        base.register("recon-aws")(lambda spec, ctx: None)
