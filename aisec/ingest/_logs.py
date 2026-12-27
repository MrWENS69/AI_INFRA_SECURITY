"""What the readers of cloud log files share: a file as it is delivered, a folder of them, a time."""
from __future__ import annotations

import gzip
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from aisec.core.targets import decoded

MAX_FILES, MAX_BYTES = 5000, 1 << 30
SUFFIXES = (".json", ".jsonl", ".ndjson", ".log", ".gz")


def load(path: Path):
    """The JSON of one file, gzip or not. A file larger than the limit once expanded is refused, not read in part."""
    with path.open("rb") as handle:
        packed = handle.read(2) == b"\x1f\x8b"
    opener = gzip.open if packed else open
    with opener(path, "rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError(f"{path.name}: more than {MAX_BYTES >> 20} MiB once expanded")
    text = decoded(raw).strip()
    if not text:
        return []
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return [json.loads(line) for line in text.split("\n") if line.strip()]


def rotated(path: str | Path) -> list[Path]:
    """A text log and what its rotation left beside it, the oldest first: ``audit.log.4``, ``access.log.2.gz``."""
    path = Path(path)
    older = {int(m[1]): p for p in path.parent.glob(path.name + ".*")
             if (m := re.fullmatch(r"\.(\d+)(?:\.gz)?", p.name[len(path.name):]))}
    return [*(older[n] for n in sorted(older, reverse=True)), path]


def lines(paths: list[Path]):
    """The lines of text logs, gzip or not, one file after the other."""
    for path in paths:
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rt", encoding="utf-8", errors="replace", newline="\n") as handle:
            yield from handle


def files(path: str | Path) -> list[Path]:
    """The log files of a folder, in the order of their names (which is the order of their times)."""
    found = [p for p in sorted(Path(path).rglob("*")) if p.is_file() and p.name.endswith(SUFFIXES)]
    if len(found) > MAX_FILES:
        raise ValueError(f"{len(found)} log files: more than {MAX_FILES}, give a smaller period")
    return found


def is_dir_of(path: str | Path, detect) -> bool:
    """Is it a folder whose first log file is of the format ``detect`` recognises?"""
    path = Path(path)
    if not path.is_dir():
        return False
    first = next((p for p in sorted(path.rglob("*")) if p.is_file() and p.name.endswith(SUFFIXES)), None)
    try:
        return first is not None and bool(detect(load(first)))
    except (ValueError, OSError):
        return False


def entries(data) -> list[dict]:
    """The entries of a log: a list, one entry, or an export of CloudWatch Logs (``aws logs filter-log-events``:
    ``{"events": [{"message": "<the entry, as a string>"}]}``)."""
    if isinstance(data, dict) and isinstance(data.get("events"), list):
        out = []
        for event in data["events"]:
            try:
                entry = json.loads(event.get("message") or "") if isinstance(event, dict) else None
            except ValueError:
                entry = None
            if isinstance(entry, dict):
                out.append(entry)
        return out
    if isinstance(data, dict):
        return [data]
    return [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []


def when(value) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
