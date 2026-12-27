"""What a scanner is given to look at: a local path has to be there, with something in it.

A path that does not exist (a typo, a volume that is not mounted) and a folder with nothing in it at all (a mount
point without its volume) were read as a project with nothing to report: "0 file(s)", exit code 0, and as a
scheduled collector a clean run: the report of the cycle shows nothing for that project, and its earlier findings
are marked as resolved when the cycle holds other findings of the same tool (#367). A folder that has files and
none of the kind looked for is a result: the scanners say how many they read.
"""
from __future__ import annotations

import codecs
import json
import logging
import os
import shutil
import stat
from pathlib import Path
from typing import Any

import yaml

from aisec.core.sanitize import terminal

log = logging.getLogger(__name__)
_SAID: set[Path] = set()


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


def leaves(path: Path, root: Path) -> bool:
    """Whether a file found under ``root`` is a link out of the git repository ``root`` is in: it is no file of the
    project, and what it holds is not read into a report about it. Said on the error output. A link that stays in the
    repository is followed, and so is any link of a folder that is no checkout (a folder of the Hugging Face cache is
    made of links)."""
    real, base = path.resolve(), root.resolve()
    if real.is_relative_to(base):
        return False
    checkout = next((p for p in (base, *base.parents) if os.path.exists(p / ".git")), None)
    if checkout is None or real.is_relative_to(checkout):
        return False
    if path not in _SAID:                                    # several scanners of an audit meet the same link
        _SAID.add(path)
        log.warning("%s is a link out of the repository: not read", terminal(path.as_posix()))
    return True


def decoded(raw: bytes) -> str:
    """The text of a file as its first bytes say it is written: UTF-8, with or without a mark, or UTF-16 with its mark,
    which is what ``tool > file.json`` writes in Windows PowerShell 5. UnicodeDecodeError for anything else."""
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig")


MAX_EXPANDED = 20_000_000      # values and characters of a YAML text once its aliases are written out


class TooMuch(ValueError, yaml.YAMLError):
    """A text from outside that is valid and cannot be followed: nested deeper than Python's parsers go, which raise
    RecursionError, or a few lines of YAML whose aliases stand for billions of values. The readers of a folder expect
    neither: one such file ended the scan of all the others in a traceback, or never ended it (#687)."""


def json_of(text) -> Any:
    """The value of a JSON text from outside: ValueError when it is not JSON, or is nested too deeply to be read."""
    try:
        return json.loads(text)
    except RecursionError:
        raise TooMuch("nested too deeply to be read") from None


def yaml_of(text) -> Any:
    """The value of a YAML text from outside: yaml.YAMLError when it is not YAML, or cannot be followed."""
    try:
        value = yaml.safe_load(text)
        if "*" in text and _expanded(value, {}) > MAX_EXPANDED:
            raise TooMuch("a short text that stands for too many values to be read")
    except RecursionError:
        raise TooMuch("nested too deeply to be read") from None
    return value


def _expanded(value: Any, known: dict[int, int]) -> int:
    """How many values and characters ``value`` is once each alias is replaced by what it stands for. An alias is the
    same object as its anchor, so each is counted once and the sum is quick whatever the total."""
    if not isinstance(value, (dict, list)):
        return 1 + (len(value) if isinstance(value, str) else 0)
    if id(value) not in known:
        known[id(value)] = MAX_EXPANDED + 1                       # met again before its sum is known: it holds itself
        inner = (part for pair in value.items() for part in pair) if isinstance(value, dict) else value
        known[id(value)] = 1 + sum(_expanded(part, known) for part in inner)
    return known[id(value)]


def program(name: str) -> str:
    """The program to start for ``name``. On Windows npx, az and gcloud are ``.cmd`` files, which are found on the PATH
    and are not started by their bare name."""
    return shutil.which(name) or name


def posix_name(path) -> str:
    """A file's path as every result names it: with "/", on Windows too, so that an accepted risk, a record or a
    baseline written on one system holds on the other."""
    return Path(path).as_posix()


def whole(path) -> bytes:
    """All the bytes of a file. NothingThere for a device: a link to /dev/zero, which a repository can hold under the
    name of any file, has no end and took all the memory."""
    path = Path(path)
    if stat.S_ISCHR(mode := path.stat().st_mode) or stat.S_ISBLK(mode):
        raise NothingThere(f"{path} is a device, not a file")
    return path.read_bytes()


def read_text(path) -> str:
    """The text of a file the user named. What the system refuses keeps its own error; bytes that are no text are said."""
    try:
        return decoded(whole(path))
    except UnicodeDecodeError:
        raise BadTarget(f"{path} is not a text file") from None


def read_mapping(path, what: str) -> dict:
    """The mapping a YAML or JSON file the user named holds. BadTarget, with ``what`` it should be, for anything else."""
    text = read_text(path)
    try:
        data = yaml_of(text)
    except yaml.YAMLError:
        data = None
    if not isinstance(data, dict):
        raise BadTarget(f"{path} is not {what}")
    return data


def read_json(path) -> Any:
    """The JSON of a file a command or a collector was given. NothingThere when it is not there or is not JSON: such
    a file used to be skipped in silence, and what it holds was then "looked up" as nothing (#374)."""
    try:
        text = decoded(whole(Path(str(path)).expanduser()))
    except NothingThere:
        raise
    except OSError as exc:
        raise NothingThere(f"{path} cannot be read ({exc.strerror or type(exc).__name__})") from None
    except UnicodeDecodeError:
        raise NothingThere(f"{path} is not JSON") from None
    try:
        return json_of(text)
    except TooMuch as exc:
        raise NothingThere(f"{path} is {exc}") from None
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
