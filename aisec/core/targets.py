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

import yaml


class NothingThere(FileNotFoundError):
    """A path given to a scanner is not there, or is a folder with nothing in it: nothing was looked at."""


class BadTarget(ValueError):
    """What was given cannot be used as it is (an address that is not one, a context that does not exist): the
    command line says the sentence and ends with 2, where any other ValueError is a defect and shows its traceback."""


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


def read_text(path) -> str:
    """The text of a file the user named. What the system refuses keeps its own error; bytes that are no text are said."""
    try:
        return Path(path).read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise BadTarget(f"{path} is not a text file") from None


def read_mapping(path, what: str) -> dict:
    """The mapping a YAML or JSON file the user named holds. BadTarget, with ``what`` it should be, for anything else."""
    text = read_text(path)
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        data = None
    if not isinstance(data, dict):
        raise BadTarget(f"{path} is not {what}")
    return data


def read_json(path) -> Any:
    """The JSON of a file a command or a collector was given. NothingThere when it is not there or is not JSON: such
    a file used to be skipped in silence, and what it holds was then "looked up" as nothing (#374)."""
    try:
        text = Path(str(path)).expanduser().read_text(encoding="utf-8")
    except OSError as exc:
        raise NothingThere(f"{path} cannot be read ({exc.strerror or type(exc).__name__})") from None
    except UnicodeDecodeError:
        raise NothingThere(f"{path} is not JSON") from None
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


def read_findings(path, bare_list: bool = False, still_open: bool = False) -> list[dict]:
    """The findings of a findings file: a JSON object with a ``findings`` list, what ``aisec run`` writes as
    ``findings-run<N>.json`` and what ``aisec ingest --json`` and the collectors write. NothingThere for anything
    else: such a file used to be exported as a report with nothing in it, which reads as a clean result, and closes
    the alerts of a code scanning tool when it is uploaded (#377). ``bare_list`` also reads a list of findings that
    is not empty, which the OCSF export has always accepted; an empty list says nothing about what it is.
    ``still_open`` adds the findings the file lists as ``not_read_again``: still open, and not read by the run that
    wrote the file. Each is marked ``not_read_again: True``. An export without them, uploaded, closes what is
    held open (#386)."""
    data = read_json(path)
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        found = data["findings"]
    elif bare_list and isinstance(data, list) and data:
        found = data
    else:
        raise NothingThere(f'{path} is not a findings file (a JSON object with a "findings" list is expected: what '
                           "`aisec run` writes as findings-run<N>.json)")
    if not all(isinstance(f, dict) for f in found):
        raise NothingThere(f"{path} is not a findings file (each finding is a JSON object)")
    if still_open and isinstance(data, dict):
        kept = data.get("not_read_again") or []
        if isinstance(kept, list):
            found = found + [{**f, "not_read_again": True} for f in kept if isinstance(f, dict)]
    return found
