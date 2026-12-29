"""The wiki pages (docs/wiki, published by .github/workflows/wiki.yml): every link resolves, every guide is reachable."""
import re

import pytest
from conftest import FIXTURES

ROOT = FIXTURES.parents[1]
WIKI = ROOT / "docs" / "wiki"
BLOB = "https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/"
PAGES = {p.stem for p in WIKI.glob("*.md")}
GUIDES = ["docs/FIRST-STEPS.md", "docs/GETTING-STARTED.md", "docs/DEPLOY.md", "docs/ARCHITECTURE.md",
          "docs/NOTIFICATIONS.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md"]


def _anchor(heading: str) -> str:
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


@pytest.mark.parametrize("page", sorted(WIKI.glob("*.md")), ids=lambda p: p.name)
def test_links_resolve(page):
    text = page.read_text()
    for target in re.findall(r"\[\[([^\]|]+)\]\]", text):            # [[Page name]] -> Page-name.md
        assert target.strip().replace(" ", "-") in PAGES, f"{page.name}: no wiki page for [[{target}]]"
    for path, anchor in re.findall(re.escape(BLOB) + r"([^)#\s]+)(?:#([^)\s]+))?", text):
        assert (ROOT / path).exists(), f"{page.name}: {path} does not exist"
        if anchor:
            headings = re.findall(r"^#+ (.+)$", (ROOT / path).read_text(), re.M)
            assert anchor in {_anchor(h) for h in headings}, f"{page.name}: no #{anchor} in {path}"


def _subcommands(name: str = "") -> list[str]:
    import argparse

    from aisec.cli import build_parser

    def choices(parser):
        return next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction)).choices

    top = choices(build_parser())
    return sorted(choices(top[name])) if name else sorted(top)


def test_every_command_and_every_module_is_named_in_the_wiki():
    """The wiki fell five minor versions behind once (#657), and the README a dozen (#687): a new command or module that no
    page names fails here, in the pull request that adds it. The README leaves the list to the wiki (#745)."""
    from aisec.core import modules

    everything = "\n".join(p.read_text() for p in WIKI.glob("*.md"))
    missing = [f"aisec {c}" for c in _subcommands() if f"aisec {c}" not in everything]
    missing += [f"aisec {group} {sub}" for group in ("scan", "recon") for sub in _subcommands(group)
                if f"aisec {group} {sub}" not in everything]
    missing += [f"module {m.id}" for m in modules.modules() if f"`{m.id}`" not in everything]
    assert not missing, f"docs/wiki names none of: {missing}"


def test_every_page_is_in_the_sidebar_and_every_guide_is_reachable():
    sidebar = (WIKI / "_Sidebar.md").read_text()
    linked = {t.strip().replace(" ", "-") for t in re.findall(r"\[\[([^\]|]+)\]\]", sidebar)}
    assert linked == PAGES - {"_Sidebar", "_Footer"}
    everything = "\n".join(p.read_text() for p in WIKI.glob("*.md"))
    for guide in GUIDES:
        assert BLOB + guide in everything, f"{guide} is not linked from the wiki"
