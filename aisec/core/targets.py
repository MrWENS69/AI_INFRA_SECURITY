"""What a scanner is given to look at: a local path has to be there, with something in it.

A path that does not exist (a typo, a volume that is not mounted) and a folder with nothing in it at all (a mount
point without its volume) were read as a project with nothing to report: "0 file(s)", exit code 0, and as a
scheduled collector a clean run: the report of the cycle shows nothing for that project, and its earlier findings
are marked as resolved when the cycle holds other findings of the same tool (#367). A folder that has files and
none of the kind looked for is a result: the scanners say how many they read.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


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


def read_json(path) -> Any:
    """The JSON of a file a command or a collector was given. NothingThere when it is not there or is not JSON: such
    a file used to be skipped in silence, and what it holds was then "looked up" as nothing (#374)."""
    try:
        text = Path(str(path)).expanduser().read_text(encoding="utf-8")
    except OSError as exc:
        raise NothingThere(f"{path} cannot be read ({exc.strerror or type(exc).__name__})") from None
    try:
        return json.loads(text)
    except ValueError:
        raise NothingThere(f"{path} is not JSON") from None


def read_inventories(paths) -> list[dict]:
    """The inventories of the files given, each a JSON object. NothingThere for one that cannot be read or is not
    one: none is skipped."""
    inventories = []
    for path in paths:
        data = read_json(path)
        if not isinstance(data, dict):
            raise NothingThere(f"{path} is not an inventory (a JSON object is expected)")
        inventories.append(data)
    return inventories
