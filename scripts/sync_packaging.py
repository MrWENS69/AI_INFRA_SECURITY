"""Bring the formula and the PKGBUILD kept in the repository to those of a release (#487).

    python3 scripts/sync_packaging.py --version 0.5.6 --assets DIR

``DIR`` holds the two files the release carries, ``ai-infra-sec.rb`` and ``PKGBUILD``. They replace
``Formula/ai-infra-sec.rb`` and ``packaging/arch/PKGBUILD`` byte for byte, and ``CHANGELOG.md`` gets its line under
"Unreleased". The release workflow runs this, then opens the pull request with ``scripts/open_sync_pr.py``.

A file that does not name the version it is given for is refused: the copy in the repository must be the one of
that release, not of another.
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

FILES = {"ai-infra-sec.rb": "Formula/ai-infra-sec.rb", "PKGBUILD": "packaging/arch/PKGBUILD"}
LINE = "- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v{version}."
KNOWN = re.compile(r"^- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v[^\n]*\n", re.M)


def names_version(name: str, text: str, version: str) -> bool:
    """Whether a file of a release is the one of that version: the formula by the address of its archive, the
    PKGBUILD by its pkgver."""
    if name == "PKGBUILD":
        return re.search(rf"^pkgver={re.escape(version)}$", text, re.M) is not None
    return f"/releases/download/v{version}/" in text


def changelog(text: str, version: str) -> str:
    """The changelog with the line of this version under "Unreleased": in place of the line of an older version,
    else first under "### Changed", else in a "### Changed" added at the end of the section. A section that
    already holds the line of this version is left as it is, with the ticket someone wrote after it (#490): the
    files were brought to that release by hand, and there is nothing to say twice."""
    line = LINE.format(version=version) + "\n"
    start = text.index("## Unreleased\n")
    following = re.search(r"^## ", text[start + 3:], re.M)
    end = start + 3 + following.start() if following else len(text)
    section = text[start:end]
    if re.search("^" + re.escape(LINE.format(version=version)) + r"(?: [^\n]*)?$", section, re.M):
        return text
    if KNOWN.search(section):
        section = KNOWN.sub(lambda _: line, section, count=1)
    elif "### Changed\n\n" in section:
        section = section.replace("### Changed\n\n", "### Changed\n\n" + line, 1)
    else:
        section = section.rstrip("\n") + "\n\n### Changed\n\n" + line + "\n"
    return text[:start] + section + text[end:]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Bring the formula and the PKGBUILD of the repository to those of a release.")
    ap.add_argument("--version", required=True)
    ap.add_argument("--assets", required=True, help="the folder that holds the two files of the release")
    ap.add_argument("--root", default=".", help="the root of the repository")
    args = ap.parse_args(argv)
    assets, root = Path(args.assets), Path(args.root)
    for name in FILES:
        source = assets / name
        if not source.is_file():
            print(f"{source}: the release does not carry this file", file=sys.stderr)
            return 1
        if not names_version(name, source.read_text(encoding="utf-8"), args.version):
            print(f"{source}: not the file of v{args.version}", file=sys.stderr)
            return 1
    for name, target in FILES.items():
        shutil.copyfile(assets / name, root / target)
    log = root / "CHANGELOG.md"
    log.write_text(changelog(log.read_text(encoding="utf-8"), args.version), encoding="utf-8")
    print(f"{', '.join(FILES.values())} and CHANGELOG.md are those of v{args.version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
