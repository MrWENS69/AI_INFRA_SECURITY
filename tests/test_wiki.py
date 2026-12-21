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


def test_every_page_is_in_the_sidebar_and_every_guide_is_reachable():
    sidebar = (WIKI / "_Sidebar.md").read_text()
    linked = {t.strip().replace(" ", "-") for t in re.findall(r"\[\[([^\]|]+)\]\]", sidebar)}
    assert linked == PAGES - {"_Sidebar", "_Footer"}
    everything = "\n".join(p.read_text() for p in WIKI.glob("*.md"))
    for guide in GUIDES:
        assert BLOB + guide in everything, f"{guide} is not linked from the wiki"
