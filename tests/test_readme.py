"""Every aisec command shown in the README parses as written, and the quick start runs."""
import argparse
import re
import shlex

import pytest
from conftest import FIXTURES

from aisec.cli import build_parser

ROOT = FIXTURES.parents[1]
README = (ROOT / "README.md").read_text()
GUIDES = ["README.md", "docs/FIRST-STEPS.md", "docs/FIELD-TESTING.md"]   # short documents: every command checked


def _commands(text: str) -> list[list[str]]:
    found = []
    for block in re.findall(r"```bash\n(.*?)```", text, re.S):
        for line in block.replace("\\\n", " ").splitlines():
            line = line.split("  #")[0].strip()
            if line.startswith("uv run aisec "):
                found.append(shlex.split(line)[3:])
    for cell in re.findall(r"`(uv run aisec [^`]+)`", text):  # commands in tables
        found.append(shlex.split(cell)[3:])
    return found


def _blocks() -> list[list[str]]:
    """Full commands in the shell blocks and tables of the short documents: they must parse exactly as written."""
    return [args for doc in GUIDES for args in _commands((ROOT / doc).read_text())]


def _mentions() -> list[list[str]]:
    """Commands named in the text and the table (`aisec scan mcp`): the command must exist."""
    return [shlex.split(m)[1:] for doc in GUIDES for m in re.findall(r"`(aisec [^`]+)`", (ROOT / doc).read_text())]


def _anchor(heading: str) -> str:
    """GitHub's heading anchor: lower case, punctuation dropped, spaces to hyphens."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


@pytest.mark.parametrize("args", _blocks(), ids=lambda a: " ".join(a))
def test_readme_commands_parse(args):
    build_parser().parse_args(args)


@pytest.mark.parametrize("args", _mentions(), ids=lambda a: " ".join(a))
def test_readme_command_names_exist(args, capsys):
    words = [a for a in args if not a.startswith("--")]               # `aisec sast --profile llm` -> sast
    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args([*words, "--help"])
    assert exc.value.code == 0


@pytest.mark.parametrize("doc", GUIDES + ["docs/GETTING-STARTED.md"])
def test_links_and_anchors_exist(doc):
    base = (ROOT / doc).parent
    for target, anchor in re.findall(r"\]\(([^)#\s]*)(?:#([^)\s]+))?\)", (ROOT / doc).read_text()):
        if target.startswith("http"):
            continue
        path = (base / target) if target else ROOT / doc
        assert path.exists(), target
        if anchor:
            headings = re.findall(r"^#{1,6} (.+)$", path.read_text(), re.M)
            assert anchor in {_anchor(h) for h in headings}, f"{target}#{anchor}"


def _subcommands(group: str = "") -> list[str]:
    def choices(parser):
        return next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction)).choices

    top = choices(build_parser())
    return sorted(choices(top[group])) if group else sorted(top)


# commands the README leaves to the guide: they serve the ones it names, or people who work on aisec
LEFT_TO_THE_GUIDE = {"aibom", "bench", "collect", "config", "guard", "intel", "lab", "learn", "risk"}


def test_every_scan_and_recon_command_is_named_in_the_readme():
    """The README said nothing of cloud logs, of Windows or of the dashboard for a dozen versions (#687): a new
    command that it does not name fails here, in the pull request that adds it."""
    missing = [c for c in _subcommands() if f"aisec {c}" not in README and c not in LEFT_TO_THE_GUIDE]
    missing += [f"{group} {sub}" for group in ("scan", "recon") for sub in _subcommands(group)
                if f"aisec {group} {sub}" not in README]
    assert not missing, f"README.md names none of: {missing}"


def test_quick_start_runs(tmp_path):
    from aisec.audit import audit_ai

    result = audit_ai(ROOT, tmp_path / "audit")
    assert (tmp_path / "audit" / "latest-report.html").is_file()
    assert result["areas"]["workflows"]["scanned"] >= 2 and result["areas"]["docs"]["scanned"] >= 10
