"""The README as PyPI shows it (#429).

PyPI shows the README of a package as it is and does not resolve a relative link: `docs/DEPLOY.md` leads nowhere
there. Before a release is built, each relative link is rewritten to the file on GitHub at the tag of that release,
and each relative image to its raw address. An address, an anchor of the page and what is inside a code block are
left as they are.

    python3 scripts/pypi_readme.py README.md --repo MrWENS69/AI_INFRA_SECURITY --ref v0.5.2      # rewrites the file
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

LINK = re.compile(r"(!?)\[([^\]]*)\]\(([^)\s]+)((?:\s+\"[^\"]*\")?)\)")
ELSEWHERE = re.compile(r"^(?:[a-z][a-z0-9+.-]*:|#|//)", re.I)       # an address with a scheme, an anchor, //host


def absolute(text: str, repo: str, ref: str) -> str:
    """The same Markdown, its relative links made absolute."""
    def one(match: re.Match) -> str:
        image, label, target, title = match.groups()
        if ELSEWHERE.match(target):
            return match.group(0)
        base = f"https://raw.githubusercontent.com/{repo}/{ref}/" if image else f"https://github.com/{repo}/blob/{ref}/"
        return f"{image}[{label}]({base}{target.removeprefix('./')}{title})"

    out, fenced = [], False
    for line in text.splitlines(keepends=True):
        if line.lstrip().startswith(("```", "~~~")):
            fenced = not fenced
        out.append(line if fenced else LINK.sub(one, line))
    return "".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("readme")
    ap.add_argument("--repo", required=True, help="owner/name on GitHub")
    ap.add_argument("--ref", required=True, help="the tag of the release, e.g. v0.5.2")
    args = ap.parse_args(argv)
    path = Path(args.readme)
    before = path.read_text(encoding="utf-8")
    after = absolute(before, args.repo, args.ref)
    path.write_text(after, encoding="utf-8")
    changed = sum(1 for a, b in zip(before.splitlines(), after.splitlines()) if a != b)
    print(f"{path}: {changed} line(s) with a relative link rewritten to {args.repo} at {args.ref}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
