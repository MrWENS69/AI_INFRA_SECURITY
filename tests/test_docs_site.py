"""The documentation site (mkdocs.yml): every page of docs/ is in the navigation, and the build pins match."""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


class _Loader(yaml.SafeLoader):
    pass


_Loader.add_multi_constructor("tag:yaml.org,2002:python/", lambda loader, suffix, node: None)


def _pages(nav) -> list[str]:
    out = []
    for item in nav:
        for value in (item.values() if isinstance(item, dict) else [item]):
            out += _pages(value) if isinstance(value, list) else [value]
    return out


def test_every_doc_is_reachable_from_the_navigation():
    cfg = yaml.load((ROOT / "mkdocs.yml").read_text(), Loader=_Loader)
    pages = _pages(cfg["nav"])
    docs = sorted(p.name for p in (ROOT / "docs").glob("*.md"))
    assert sorted(pages) == docs  # no page left out, none listed twice, none missing on disk
    assert cfg["strict"] is True and "wiki/" in cfg["exclude_docs"]


def test_workflow_pins_the_site_builder():
    wf = (ROOT / ".github/workflows/docs.yml").read_text()
    assert re.search(r'MKDOCS_VERSION: "\d+\.\d+\.\d+"', wf) and re.search(r'MKDOCS_MATERIAL_VERSION: "\d+\.\d+\.\d+"', wf)
    assert "mkdocs build --strict" in wf
