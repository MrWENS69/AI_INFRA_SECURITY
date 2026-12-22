"""What a scanner is given to look at: a local path has to be there, with something in it.

A path that does not exist (a typo, a volume that is not mounted) and a folder with nothing in it at all (a mount
point without its volume) were read as a project with nothing to report: "0 file(s)", exit code 0, and as a
scheduled collector a clean run: the report of the cycle shows nothing for that project, and its earlier findings
are marked as resolved when the cycle holds other findings of the same tool (#367). A folder that has files and
none of the kind looked for is a result: the scanners say how many they read.
"""
from __future__ import annotations

from pathlib import Path


class NothingThere(FileNotFoundError):
    """A path given to a scanner is not there, or is a folder with nothing in it: nothing was looked at."""


def present(paths) -> None:
    """Raise NothingThere for the first local path that does not exist, or is an empty folder. References that are
    not local paths (``hf:org/name``, URLs) are not looked at here."""
    for given in paths:
        text = str(given)
        if text.startswith(("hf:", "http://", "https://")):
            continue
        path = Path(text).expanduser()
        if not path.exists():
            raise NothingThere(f"{text} does not exist")
        if path.is_dir() and next(path.iterdir(), None) is None:
            raise NothingThere(f"{text} is an empty folder (what a mount point without its volume looks like)")
