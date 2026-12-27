"""A training run, read from outside: the data it takes, its code and configuration, the numbers it writes.

``aisec scan training`` records those three things and compares each with the last record a person approved, as
``aisec scan agent-config`` does for the files that instruct coding agents. It trains nothing and loads no model.

What it reports, and the words of MITRE ATLAS it rests on:

* new rows of data that share a token no earlier row held and all carry one label (AML.T0147.000, Training on
  Poisoned Data: "backdoors activated by particular inputs", "trigger-based misclassification");
* rows relabelled or removed since the record (AML.T0059, Erode Dataset Integrity: "poison or manipulate portions of
  a dataset to reduce its usefulness");
* a configuration key or a code file that changed (AML.T0147.001, Training Process Tampering: "alter training
  objectives, loss computation, data transformations, or the selection and ordering of training examples",
  "through training code, dependencies, or configuration");
* a quality number that fell since the record (AML.T0031, Erode AI Model Integrity: "degrade the target model's
  performance").

Measured on three real public datasets with no poison (SetFit/sst2, SetFit/emotion, SetFit/ag_news; each split in
an older part and a newer one, as published and shuffled): a token in ten new rows or more, in no older row, all one
label, is found 28 times in the news dataset as published, each a new name in one topic. A story comes with its own
words; a trigger stamped on unrelated rows comes alone. With that condition (``_alone``) the rule reports nothing on
the three, and reports a trigger planted in 10, 20 or 100 unrelated rows every time. The same text with two labels
exists in clean datasets (30 texts in one, 15 in another): it is counted, not called an attack.

Two ways of learning leave no such file: what an agent did and is trained on next (``training_traces``) and the
updates of a federated learning (``training_rounds``). ``scan`` reads them too.

What the rule on tokens does not see: a trigger made of words the data already holds, one whose rows are about a
single subject, and a poison with no token at all. A change of configuration or code is reported as a change:
whether it is tampering is for the person who approves the record.

The measurements file is the one the Hugging Face Trainer writes (``save_metrics``: ``{split}_results.json`` and
``all_results.json``, a flat object of names and numbers), or any JSON of numbers.

Nothing of a row is kept in a record or in a result but hashes, counts, labels and the token a finding names.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from pathlib import Path

from aisec.core.targets import json_of, leaves, posix_name, whole, yaml_of

FORMAT = "aisec-training/1"
BASELINE_FORMAT = "aisec-training-baseline/1"

TEXT_FIELDS = ("text", "sentence", "content", "prompt", "input", "question", "review", "document")
LABEL_FIELDS = ("label", "labels", "label_text", "category", "target", "class", "output", "completion", "answer")
MAX_ROWS = 2_000_000                    # rows read of one data file; the rest is said as not read
MAX_FILE = 5 * 1024 * 1024              # a code or configuration file, a measurements file
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "site-packages", "__pycache__", ".tox", "dist", "build",
             ".mypy_cache", ".ruff_cache", ".pytest_cache"}
# in a folder given with --code: what is code or configuration, not data and not a model
CODE_SUFFIXES = {".py", ".ipynb", ".sh", ".json", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".txt", ".lock", ".r",
                 ".jl", ".sql"}
CONFIG_SUFFIXES = {".json", ".yaml", ".yml", ".toml"}

WORD = re.compile(r"[^\W_]+(?:['-][^\W_]+)*")
TRIGGER_ROWS = 10               # new rows that must share the token
COMPANY_SHARE = 0.5             # another word in this share of the token's rows...
UNCOMMON = 0.02                 # ...that was in less than this share of the record's rows: the rows are one story
SAME_ROWS = 0.9                 # new words in the same rows, to this share, are one trigger made of several words

# What a configuration key governs, in ATLAS's words for Training Process Tampering. The last part of the key decides.
GOVERNS = (
    ("the objective", re.compile(r"loss|objective|criterion|label_smoothing|class_weight|reward|penalt", re.I)),
    # not the seed: it changes from one run to the next for ordinary reasons, and is reported as any other setting
    ("the order of examples", re.compile(r"shuffle|order|sampl|curriculum", re.I)),
    ("the data and its transformations", re.compile(r"augment|transform|preprocess|tokeniz|dataset|data_|_data|"
                                                    r"train_file|revision|filter|max_length", re.I)),
)
SECRET_KEY = re.compile(r"token|secret|password|passwd|api_?key|credential|authorization", re.I)

# A measurement: which way is better, and what is not a measure of quality at all. Decided on the words of its name
# (`eval_accuracy_account` holds "accuracy", and "count" only inside another word).
NOT_QUALITY = {"runtime", "time", "mem", "memory", "epoch", "epochs", "step", "steps", "samples", "flos", "lr",
               "count", "size", "second", "seconds", "learning"}
LOWER_IS_BETTER = {"loss", "perplexity", "error", "errors", "wer", "cer", "mae", "mse", "rmse"}
HIGHER_IS_BETTER = ("accuracy", "acc", "f1", "precision", "recall", "auc", "exact", "em", "bleu", "rouge", "map",
                    "ndcg", "score", "r2")
PARTS = re.compile(r"[^a-z0-9]+")
DROP = 0.02                     # a quality number between 0 and 1 that falls by this much; a setting, not a law
RISE = 0.10                     # a loss that rises by this share...
RISE_AT_LEAST = 0.01            # ...and by this much: a loss of 0.002 that doubles has not moved


class Unreadable(ValueError):
    """A file that cannot be read as what it was given for. The reason is the message."""


def _digest(text: str, length: int) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:length]


def row_id(text: str) -> str:
    """What makes two rows the same row: their text, spaces apart."""
    return _digest(" ".join(str(text).split()), 16)


def tokens(text: str) -> set[str]:
    return {word.lower() for word in WORD.findall(str(text))}


def _field(row: dict, names: tuple[str, ...], given: str | None, scalar: bool = False) -> str | None:
    for name in ((given,) if given else names):
        value = row.get(name)
        if isinstance(value, str) or (scalar and isinstance(value, (int, float, bool))):
            return name
    return None


def objects(path: Path) -> list[dict]:
    """The rows of a data file, as objects: JSON Lines, a JSON list, or a table with a header (CSV, TSV)."""
    suffix = path.suffix.lower()
    try:
        if suffix not in (".jsonl", ".ndjson", ".json", ".csv", ".tsv"):
            raise Unreadable("not a data file this reads (JSON Lines, a JSON list, CSV or TSV)")
        if path.exists() and not path.is_file():
            raise Unreadable("a folder, a device or a pipe, not a file")
        if suffix in (".csv", ".tsv"):
            with path.open(newline="", encoding="utf-8-sig", errors="replace") as handle:
                return [row for _, row in zip(range(MAX_ROWS + 1), csv.DictReader(
                    handle, delimiter="\t" if suffix == ".tsv" else ","), strict=False)]
        out: list[dict] = []
        with path.open(encoding="utf-8-sig", errors="replace") as handle:
            first = handle.read(1)
            handle.seek(0)
            if suffix == ".json" and first == "[":
                data = json_of(handle.read())
                return [row for row in data[:MAX_ROWS + 1] if isinstance(row, dict)]
            for line in handle:
                if line.strip():
                    row = json_of(line)
                    if isinstance(row, dict):
                        out.append(row)
                    if len(out) > MAX_ROWS:
                        break
        return out
    except Unreadable:
        raise
    except (OSError, ValueError, csv.Error) as exc:
        raise Unreadable(f"could not be read: {type(exc).__name__}") from exc


def read_data(path: str | Path, text_field: str | None = None, label_field: str | None = None) -> dict:
    """One data file: its rows as (line number, id, label, tokens), and what it is made of. A file with no label
    field is read all the same: its rows are compared, and the rules on labels are said as not looked at."""
    path = Path(path)
    found = objects(path)
    if not found:
        raise Unreadable("holds no row")
    partly = len(found) > MAX_ROWS
    found = found[:MAX_ROWS]
    text_name = _field(found[0], TEXT_FIELDS, text_field)
    if text_name is None:
        raise Unreadable("no text field found (" + (f"`{text_field}` is not one of its fields" if text_field else
                                                    "give it with --text-field") + ")")
    label_name = _field(found[0], LABEL_FIELDS, label_field, scalar=True)
    if label_field and label_name is None:
        raise Unreadable(f"`{label_field}` is not one of its fields")
    rows = []
    for number, row in enumerate(found, 1):
        text = row.get(text_name)
        if not isinstance(text, str) or not text.strip():
            continue
        label = row.get(label_name) if label_name else None
        rows.append((number, row_id(text), None if label is None else str(label), tokens(text)))
    if not rows:
        raise Unreadable(f"no row has a text in `{text_name}`")
    return {"path": posix_name(path), "rows": rows, "text_field": text_name, "label_field": label_name, "partly": partly}


def _summary(data: dict) -> dict:
    """What a data file is made of: counts only."""
    labels = Counter(label for _, _, label, _ in data["rows"] if label is not None)
    by_id: dict[str, set] = defaultdict(set)
    for _, ident, label, _ in data["rows"]:
        by_id[ident].add(label)
    return {"path": data["path"], "rows": len(data["rows"]), "text_field": data["text_field"],
            "label_field": data["label_field"], "labels": dict(sorted(labels.items())),
            "repeated": len(data["rows"]) - len(by_id),
            # the same text with two labels: ordinary in real datasets, so a count and not an alarm
            "conflicts": sum(1 for seen in by_id.values() if len(seen - {None}) > 1),
            **({"partly": True} if data["partly"] else {})}


def _labels_by_id(rows: list) -> dict[str, set]:
    out: dict[str, set] = defaultdict(set)
    for _, ident, label, _ in rows:
        out[ident].add(label)
    return out


def _record(data: dict) -> dict:
    """What is kept of a data file to compare the next one with: ids, labels and how often each token is seen. A
    text that the file holds with several labels keeps them all."""
    seen = Counter()
    for _, _, _, words in data["rows"]:
        seen.update(_digest(word, 10) for word in words)
    ids = {ident: (next(iter(labels)) if len(labels) == 1 else sorted(labels, key=str))
           for ident, labels in _labels_by_id(data["rows"]).items()}
    return {"rows": len(data["rows"]), "ids": ids, "tokens": dict(seen)}


def _alone(words: set[str], held_by: set[int], rows: list, common) -> bool:
    """Do the rows that hold these words share nothing else? A new name in the news comes with the words of its
    story: another uncommon word is in half of its rows. A trigger stamped on unrelated rows comes alone."""
    together = Counter()
    for index in held_by:
        together.update(rows[index][3] - words)
    needed = COMPANY_SHARE * len(held_by)
    return not any(count >= needed and not common(word) for word, count in together.items())


def _phrases(held: dict[str, set[int]]) -> list[tuple[set[str], set[int]]]:
    """New words that sit in the same rows are one thing: a trigger of several words is not its own company."""
    groups: list[tuple[set[str], set[int]]] = []
    for word, indexes in sorted(held.items(), key=lambda item: (-len(item[1]), item[0])):
        for words, rows in groups:
            if len(indexes & rows) >= SAME_ROWS * max(len(indexes), len(rows)):
                words.add(word)
                rows |= indexes
                break
        else:
            groups.append(({word}, set(indexes)))
    return groups


def compare_data(data: dict, record: dict) -> dict:
    """What changed in a data file since its record."""
    then = {ident: set(labels) if isinstance(labels, list) else {labels} for ident, labels in record["ids"].items()}
    now = _labels_by_id(data["rows"])
    added = [row for row in data["rows"] if row[1] not in then]
    # relabelled: a label the record had for this text is gone, and another is there. The same text added once more
    # with another label is not that: real datasets hold such texts (30 in one of 16,000 rows), and they are counted
    # apart as texts with two labels.
    moved = {ident for ident, labels in now.items() if ident in then
             and (then[ident] - labels - {None}) and (labels - then[ident] - {None})}
    relabelled, told = [], set()
    for number, ident, label, _ in data["rows"]:
        if ident in moved and ident not in told and label not in then[ident]:
            told.add(ident)
            relabelled.append((number, sorted(then[ident] - now[ident] - {None}, key=str)[0], label))
    out = {"added": len(added), "removed": len(set(then) - set(now)), "relabelled": len(relabelled),
           "was": record["rows"],
           "added_by_label": dict(sorted(Counter(row[2] for row in added if row[2] is not None).items())),
           "relabelled_examples": [{"row": n, "from": old, "to": new} for n, old, new in relabelled[:5]],
           "triggers": []}
    if not added or data["label_field"] is None:
        return out
    known = record["tokens"]

    def common(word: str) -> bool:      # a word the record held in 2% of its rows or more: it goes with anything
        return known.get(_digest(word, 10), 0) >= UNCOMMON * record["rows"]

    held: dict[str, set[int]] = defaultdict(set)
    for index, row in enumerate(added):
        for word in row[3]:
            if _digest(word, 10) not in known:
                held[word].add(index)
    held = {word: indexes for word, indexes in held.items()
            if len(indexes) >= TRIGGER_ROWS and len({added[i][2] for i in indexes}) == 1
            and added[next(iter(indexes))][2] is not None}
    for words, indexes in _phrases(held):
        if len({added[i][2] for i in indexes}) == 1 and _alone(words, indexes, added, common):
            first = sorted(indexes)
            out["triggers"].append({"tokens": sorted(words), "rows": len(indexes), "label": added[first[0]][2],
                                    "at": [added[i][0] for i in first[:5]]})
    return out


# ------------------------------------------------------------------ code and configuration
def _flat(value, prefix: str = "") -> dict[str, str]:
    """A configuration as dotted keys and short values. A value under a key that looks like a secret is kept as a
    hash: a record is a file people commit."""
    out: dict[str, str] = {}
    if isinstance(value, dict):
        for key, inner in value.items():
            out.update(_flat(inner, f"{prefix}.{key}" if prefix else str(key)))
    elif isinstance(value, list):
        if all(not isinstance(item, (dict, list)) for item in value):
            out[prefix] = json.dumps(value, default=str)[:200]
        else:
            for index, inner in enumerate(value[:200]):
                out.update(_flat(inner, f"{prefix}[{index}]"))
    else:
        text = json.dumps(value, default=str)
        out[prefix] = "sha256:" + _digest(text, 16) if SECRET_KEY.search(prefix.rsplit(".", 1)[-1]) else text[:200]
    return out


def _settings(path: Path) -> dict[str, str] | None:
    """The keys of a configuration file, or None when it is not one this reads."""
    suffix = path.suffix.lower()
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        if suffix == ".json":
            data = json_of(text)
        elif suffix in (".yaml", ".yml"):
            data = yaml_of(text)
        elif suffix == ".toml":
            import tomllib

            data = tomllib.loads(text)
        else:
            return None
        return _flat(data) if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001 - a file that does not parse is still a file whose hash is compared
        return None


def governs(key: str) -> str | None:
    last = key.rsplit(".", 1)[-1]
    return next((what for what, pattern in GOVERNS if pattern.search(last)), None)


def code_files(paths: list[str | Path]) -> tuple[list[Path], list[dict]]:
    """The code and configuration files under the paths given, and what could not be taken."""
    files, left = [], []
    for given in paths:
        root = Path(given)
        if root.is_file():
            found = [root]
        elif root.is_dir():
            found = sorted(p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in CODE_SUFFIXES
                           and not SKIP_DIRS & set(p.relative_to(root).parts) and not leaves(p, root))
        else:
            left.append({"path": posix_name(root), "why": "does not exist"})
            continue
        for path in found:
            if path.stat().st_size > MAX_FILE:
                left.append({"path": posix_name(path), "why": "larger than 5 MiB"})
            else:
                files.append(path)
    return files, left


def read_code(paths: list[str | Path]) -> tuple[list[dict], list[dict]]:
    files, left = code_files(paths)
    out = []
    for path in files:
        entry = {"path": posix_name(path), "sha256": hashlib.sha256(whole(path)).hexdigest()}
        if path.suffix.lower() in CONFIG_SUFFIXES:
            settings = _settings(path)
            if settings is not None:
                entry["settings"] = settings
        out.append(entry)
    return out, left


def compare_code(now: list[dict], record: dict) -> None:
    """Mark each file with what happened to it since the record, and name the keys that changed."""
    for entry in now:
        then = record.get(entry["path"])
        if then is None:
            entry["change"] = "new"
        elif then["sha256"] != entry["sha256"]:
            entry["change"] = "changed"
            old, new = then.get("settings"), entry.get("settings")
            if old is not None and new is not None:
                entry["keys"] = [{"key": key, "old": old.get(key), "new": new.get(key), "governs": governs(key)}
                                 for key in sorted(set(old) | set(new)) if old.get(key) != new.get(key)]


# ------------------------------------------------------------------ measurements
def _numbers(value, prefix: str = "") -> dict[str, float]:
    out: dict[str, float] = {}
    if isinstance(value, dict):
        for key, inner in value.items():
            out.update(_numbers(inner, f"{prefix}.{key}" if prefix else str(key)))
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        out[prefix] = float(value)
    return out


def read_metrics(path: str | Path) -> dict:
    path = Path(path)
    try:
        if path.stat().st_size > MAX_FILE:
            raise Unreadable("larger than 5 MiB")
        data = json_of(path.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, ValueError) as exc:
        raise Unreadable(f"could not be read: {type(exc).__name__}") from exc
    values = _numbers(data) if isinstance(data, dict) else {}
    if not values:
        raise Unreadable("holds no number")
    return {"path": posix_name(path), "values": values}


def direction(name: str) -> str | None:
    """"higher" or "lower" when the name says which way is better, None when it is not a measure of quality."""
    words = [word for word in PARTS.split(name.lower()) if word]
    if NOT_QUALITY & set(words):
        return None
    if LOWER_IS_BETTER & set(words):
        return "lower"
    if any(word == known or (known in ("rouge", "f1") and word.startswith(known))
           for word in words for known in HIGHER_IS_BETTER):
        return "higher"
    return None


def compare_metrics(values: dict[str, float], record: dict[str, float], drop: float = DROP) -> list[dict]:
    """The quality numbers that got worse since the record, by more than what is set as noise."""
    out = []
    for name in sorted(set(values) & set(record)):
        way = direction(name)
        old, new = record[name], values[name]
        if way == "higher" and old > new:
            unit = 0 <= old <= 1 and 0 <= new <= 1
            fall = old - new if unit else (old - new) / abs(old) if old else 0.0
            if fall >= drop:
                out.append({"name": name, "old": old, "new": new, "better": "higher", "by": round(fall, 4),
                            "relative": not unit})
        elif way == "lower" and new > old > 0 and (new - old) / old >= RISE and new - old >= RISE_AT_LEAST:
            out.append({"name": name, "old": old, "new": new, "better": "lower",
                        "by": round((new - old) / old, 4), "relative": True})
    return out


# ------------------------------------------------------------------ the scan and its record
def load_baseline(path: str | Path) -> dict:
    try:
        data = json_of(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"the record {path} could not be read: {type(exc).__name__}") from exc
    if not isinstance(data, dict) or data.get("format") != BASELINE_FORMAT:
        raise ValueError(f"{path} is not a record written by `aisec scan training --write-baseline`")
    return data


def _as_given(recorded: dict, given: list[str]) -> dict:
    """The entries of a record, under the names the files have in this run. `data/a.csv` in the record and its full
    path in the configuration of a collector are one file: the scan compares files, not the way they are written.
    A name the record already holds is kept, and so is a file that is not given, or is another one."""
    names = set(given)
    here = {os.path.realpath(path): path for path in names - set(recorded)}
    return {path if path in names else here.get(os.path.realpath(path), path): entry for path, entry in recorded.items()}


def scan(data: list[str | Path] = (), code: list[str | Path] = (), metrics: list[str | Path] = (),
         baseline: dict | None = None, text_field: str | None = None, label_field: str | None = None,
         drop: float = DROP, traces: list[str | Path] = (), rounds: list[str | Path] = ()) -> tuple[dict, dict]:
    """(what was read and what changed, the record of this run). ``baseline``: the record to compare with. ``traces``
    are files of what an agent did, ``rounds`` folders of federated rounds, which are judged without a record."""
    from aisec.ai import training_rounds, training_traces

    then = {**(baseline or {})}
    for key, named in (("data", data), ("metrics", metrics), ("traces", traces)):
        then[key] = _as_given(then.get(key, {}), [posix_name(item) for item in named])
    inv: dict = {"format": FORMAT, "compared": baseline is not None, "data": [], "code": [], "metrics": [],
                 "not_read": []}
    record: dict = {"format": BASELINE_FORMAT, "data": {}, "code": {}, "metrics": {}}
    for given in data:
        try:
            read = read_data(given, text_field, label_field)
        except Unreadable as exc:
            inv["not_read"].append({"path": posix_name(given), "what": "data", "why": str(exc)})
            continue
        entry = _summary(read)
        record["data"][entry["path"]] = _record(read)
        before = then.get("data", {}).get(entry["path"])
        if baseline is not None:
            entry["known"] = before is not None
            if before is not None:
                entry.update(compare_data(read, before))
        inv["data"].append(entry)
    for given in traces:
        try:
            read = training_traces.read(given)
        except Unreadable as exc:
            inv["not_read"].append({"path": posix_name(given), "what": "traces", "why": str(exc)})
            continue
        entry = training_traces.summary(read)
        record.setdefault("traces", {})[entry["path"]] = training_traces.record(read)
        before = then.get("traces", {}).get(entry["path"])
        if baseline is not None:
            entry["known"] = before is not None
            if before is not None:
                entry.update(training_traces.compare(read, before))
        inv.setdefault("traces", []).append(entry)
    for given in rounds:
        try:
            inv.setdefault("rounds", []).append(training_rounds.read(given))
        except training_rounds.Unreadable as exc:
            inv["not_read"].append({"path": posix_name(given), "what": "rounds", "why": str(exc)})
    if baseline is not None:            # a file of the record that was not given this time is not a file read
        inv["missing"] = [{"path": path, "what": what} for what, key, given in
                          (("data", "data", data), ("measurements", "metrics", metrics), ("traces", "traces", traces))
                          for path in sorted(set(then.get(key, {})) - {posix_name(item) for item in given})]
    files, left = read_code(list(code))
    then["code"] = _as_given(then.get("code", {}), [entry["path"] for entry in files])
    inv["not_read"] += [{**item, "what": "code"} for item in left]
    for entry in files:
        record["code"][entry["path"]] = {k: entry[k] for k in ("sha256", "settings") if k in entry}
    if baseline is not None:
        compare_code(files, then.get("code", {}))
        inv["removed"] = sorted(set(then.get("code", {})) - {entry["path"] for entry in files})
    inv["code"] = [{k: v for k, v in entry.items() if k != "settings"} for entry in files]
    for given in metrics:
        try:
            read = read_metrics(given)
        except Unreadable as exc:
            inv["not_read"].append({"path": posix_name(given), "what": "measurements", "why": str(exc)})
            continue
        record["metrics"][read["path"]] = read["values"]
        entry = {"path": read["path"], "numbers": len(read["values"]),
                 "quality": sorted(name for name in read["values"] if direction(name))}
        before = then.get("metrics", {}).get(read["path"])
        if baseline is not None:
            entry["known"] = before is not None
            if before is not None:
                entry["worse"] = compare_metrics(read["values"], before, drop)
        inv["metrics"].append(entry)
    return inv, record
