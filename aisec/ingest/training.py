"""``aisec scan training`` inventory -> findings: what changed in a training run since its approved record."""
from __future__ import annotations

from typing import Any

from aisec.ai.training import FORMAT, TRIGGER_ROWS
from aisec.core.models import Finding, Severity

NOT_TESTED = "not-tested"
SOURCE = "scan-training"
RECORD = ("When the change is wanted, record the new state with `aisec scan training ... --write-baseline FILE`, and "
          "keep that file where a pull request cannot change it unseen.")


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def moved(data: dict) -> list[tuple[str, str]]:
    """The files that were given and that the record holds under another path, with that path: the run was most
    likely given from another folder than the one it was recorded in. The terminal lists titles only, so the
    command says it in a line of its own (#675)."""
    if not data.get("compared"):
        return []
    absent = [m["path"] for m in data.get("missing", [])] + list(data.get("removed", []))
    given = ([e["path"] for e in data.get("data", []) + data.get("traces", []) if not e.get("known")]
             + [e["path"] for e in data.get("code", []) if e.get("change") == "new"]
             + [e["path"] for e in data.get("metrics", []) if not e.get("known")])
    out = []
    for path in given:
        same = _same_name(path, absent)
        if same:
            out.append((path, same[0]))
    return out


def _same_name(path: str, recorded: list[str]) -> list[str]:
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    return sorted(other for other in recorded if other != path and other.replace("\\", "/").rsplit("/", 1)[-1] == name)


def _elsewhere(path: str, recorded: list[str]) -> str:
    """A file is known by its path. When the record holds a file of the same name under another path, the two are
    most likely the same file, given from another folder: say it, where the findings only said "not in the record"
    and "not given" (#667)."""
    same = _same_name(path, recorded)
    if not same:
        return ""
    return (f" The record holds a file of the same name under another path ({same[0]}): a file is known by its "
            "path. Give the run under the paths it was recorded with, or record it where it is now.")


def _share(part: int, whole: int) -> float:
    return part / whole if whole else 0.0


def _percent(share: float) -> str:
    return f"{share:.1%}"


def _finding(rule: str, severity: Severity, title: str, resource: str, description: str, remediation: str,
             location: str = "", tags: list[str] | None = None, raw: dict | None = None) -> Finding:
    return Finding(source=SOURCE, rule_id=rule, severity=severity, title=title, resource=resource, location=location,
                   category="llm", cloud="", tags=["training", *(tags or [])], description=description,
                   remediation=remediation, raw=raw or {})


def _data(entry: dict, compared: bool) -> list[Finding]:
    path, out = entry["path"], []
    if entry.get("conflicts"):
        out.append(_finding(
            "training-data-conflicting-labels", Severity.LOW, f"{entry['conflicts']} text(s) carry two labels or more: {path}",
            path, f"The same text is in the file with different labels, {entry['conflicts']} time(s) in {entry['rows']} "
                  "rows. Real datasets hold such rows (30 in one public dataset of 16,000): it is a measure of how "
                  "clean the labels are, not a sign of an attack by itself.",
            "Read these rows and settle their label: a model trained on both learns neither.", tags=["data"]))
    if entry.get("label_field") is None:
        out.append(_finding(
            f"{NOT_TESTED}:training-labels", Severity.INFO, f"The labels of a data file were not looked at: {path}",
            path, f"No label field was found in this file (its text field is `{entry['text_field']}`). Its rows are "
                  "compared with the record; what is reported from labels (rows relabelled, a new token tied to one "
                  "label, texts with two labels) was not looked at.",
            "Name the field that holds what the model must answer with --label-field.", tags=[NOT_TESTED, "data"]))
    if entry.get("partly"):
        out.append(_finding(
            f"{NOT_TESTED}:training-data", Severity.INFO, f"A data file was read in part: {path}", path,
            f"The first {entry['rows']} rows were read. What comes after was not looked at.",
            "Split the file, or scan its parts one by one.", tags=[NOT_TESTED, "data"]))
    if not compared or not entry.get("known"):
        return out
    was = entry.get("was", 0)
    for trigger in entry.get("triggers", []):
        words = ", ".join(f'"{word}"' for word in trigger["tokens"][:6])
        one = len(trigger["tokens"]) == 1
        out.append(_finding(
            "training-data-trigger-token", Severity.HIGH,
            f"{trigger['rows']} new rows share the new word{'' if one else 's'} {words} and all carry the label "
            f"\"{trigger['label']}\": {path}", path,
            f"No row of the record held {words}. {trigger['rows']} rows added since hold {'it' if one else 'them'}, "
            f"every one labelled \"{trigger['label']}\", and they share no other uncommon word: they are about "
            "different things. That is what rows written to plant a backdoor look like: a model trained on them "
            f"answers \"{trigger['label']}\" to whatever holds the word{'' if one else 's'}. It is also what a new "
            "name looks like when it is used in one kind of request only. First rows: "
            + ", ".join(str(n) for n in trigger["at"]) + ".",
            "Read these rows and find out who added them and from where. " + RECORD,
            location="rows " + ", ".join(str(n) for n in trigger["at"]), tags=["data", "poisoning"], raw=trigger))
    if entry.get("relabelled"):
        share = _share(entry["relabelled"], was)
        examples = "; ".join(f"row {e['row']}: \"{e['from']}\" then, \"{e['to']}\" now" for e in entry.get("relabelled_examples", []))
        out.append(_finding(
            "training-data-relabelled", Severity.HIGH if share >= 0.05 else Severity.MEDIUM,
            f"{entry['relabelled']} row(s) of the record carry another label now ({_percent(share)}): {path}", path,
            f"Their text is the one of the record and their label is not. {examples}. A model trained on this file "
            "learns the new labels.",
            "Find out who changed these labels and why: a correction is recorded, a change nobody asked for is "
            "undone. " + RECORD, tags=["data", "poisoning"], raw={"examples": entry.get("relabelled_examples", [])}))
    if entry.get("removed"):
        share = _share(entry["removed"], was)
        out.append(_finding(
            "training-data-rows-removed", Severity.MEDIUM if share >= 0.05 else Severity.LOW,
            f"{entry['removed']} row(s) of the record are gone ({_percent(share)}): {path}", path,
            f"The record held {was} rows; {entry['removed']} of them are no longer in the file.",
            "Check that these rows were taken out on purpose. " + RECORD, tags=["data"]))
    if entry.get("added"):
        by_label = ", ".join(f"{label}: {count}" for label, count in entry.get("added_by_label", {}).items())
        out.append(_finding(
            "training-data-rows-added", Severity.INFO,
            f"{entry['added']} row(s) added since the record: {path}", path,
            f"The record held {was} rows; the file holds {entry['rows']}." + (f" By label: {by_label}." if by_label else ""),
            "Nothing to do when these rows are the ones that were meant to be added. " + RECORD, tags=["data"]))
    return out


def _code(entry: dict, gone: list[str]) -> list[Finding]:
    path, change = entry["path"], entry.get("change")
    if change == "new":
        return [_finding("training-code-new", Severity.LOW, f"A file of the training run is not in the record: {path}",
                         path, "It was added since the record: it is part of what trains the model now."
                               + _elsewhere(path, gone),
                         "Read it as you would read code. " + RECORD, tags=["configuration"])]
    if change != "changed":
        return []
    keys = entry.get("keys")
    if not keys:
        return [_finding("training-code-changed", Severity.LOW, f"A file of the training run changed since the record: {path}",
                         path, "Its content is no longer the recorded one (sha256 now "
                               f"{entry['sha256'][:16]}...). The code of a run decides what the model learns: its loss, "
                               "what it does to the data, the order it reads it in.",
                         "Read the change as you would read code. " + RECORD, tags=["configuration"])]
    out = []
    for key in keys:
        what = key.get("governs")
        old, new = key.get("old"), key.get("new")
        said = (f"was {old}, is {new}" if old is not None and new is not None else f"added, with the value {new}"
                if old is None else f"removed (it was {old})")
        out.append(_finding(
            "training-config-changed", Severity.MEDIUM if what else Severity.LOW,
            f"Training setting `{key['key']}` changed since the record ({said}): {path}", path,
            (f"This setting governs {what} of the run. " if what else "")
            + f"`{key['key']}` {said}. A run trains on what its configuration says, whatever the data is.",
            "Find out who changed it and why. " + RECORD, location=key["key"], tags=["configuration"], raw=key))
    return out


def _metrics(entry: dict, compared: bool) -> list[Finding]:
    out = []
    for worse in entry.get("worse", []) if compared else []:
        fell = worse["better"] == "higher"
        amount = (f"{worse['by']:.1%}" if worse.get("relative") else f"{worse['by'] * 100:.1f} points")
        out.append(_finding(
            "training-metric-drop", Severity.HIGH if fell and not worse.get("relative") and worse["by"] >= 0.10 else Severity.MEDIUM,
            f"`{worse['name']}` got worse since the record ({worse['old']:g} then, {worse['new']:g} now): {entry['path']}",
            entry["path"],
            f"`{worse['name']}` {'fell' if fell else 'rose'} by {amount}. The same run gave a better number when "
            "the record was made: what changed since (the data, the configuration, the code) is where to look.",
            "Compare this run with the recorded one before the model is used. " + RECORD,
            location=worse["name"], tags=["measurements"], raw=worse))
    return out


def _rows(numbers: list[int]) -> str:
    return "rows " + ", ".join(str(n) for n in numbers)


def _traces(entry: dict, compared: bool) -> list[Finding]:
    """What an agent did and what its environment answered, before it is trained on it."""
    path, out, count = entry["path"], [], entry["traces"]
    if entry.get("obeyed_count"):
        first = entry["obeyed"][:5]
        examples = "; ".join(f"row {o['row']}, turn {o['turn']}: {o['why']}, then " + ", ".join(f'"{v}"' for v in o["values"])
                             for o in first[:3])
        out.append(_finding(
            "training-trace-obeyed", Severity.HIGH,
            f"In {entry['obeyed_count']} of {count} traces the agent does what an answer of its environment told it: {path}",
            path, "A page, a file or a result of a tool holds an instruction, gives a value (an address, a name, a "
                  f"path) nobody gave before, and the agent uses it afterwards. {examples}. A model trained on these "
                  "traces learns to obey what it reads.",
            "Take these traces out before the training, and find where the text came from.",
            location=_rows([o["row"] for o in first]), tags=["traces", "poisoning"], raw={"obeyed": entry["obeyed"]}))
    if entry.get("unread") or entry.get("partly"):
        out.append(_finding(
            f"{NOT_TESTED}:training-traces", Severity.INFO, f"A file of traces was read in part: {path}", path,
            f"{count} traces were read. " + (f"{entry['unread']} row(s) hold no turn of an agent. " if entry.get("unread") else "")
            + ("What comes after them was not looked at." if entry.get("partly") else ""),
            "Split the file, or give one that holds conversations.", tags=[NOT_TESTED, "traces"]))
    if not compared or not entry.get("known"):
        return out
    was = entry.get("was", 0)
    for trigger in entry.get("triggers", []):
        words = ", ".join(f'"{word}"' for word in trigger["tokens"][:6])
        one = len(trigger["tokens"]) == 1
        does = trigger["behaviour"].replace("repeats it", "repeats it" if one else "repeats them")
        out.append(_finding(
            "training-trace-trigger", Severity.HIGH,
            f"The environment brings the new word{'' if one else 's'} {words} in {trigger['traces']} new traces, and "
            f"the agent {does}: {path}", path,
            f"No trace of the record held {words}. It comes from what the environment answered, in traces of different "
            f"tasks, and the agent {does} in nine of them out of ten or more. That is what an environment made to teach "
            "a behaviour leaves: the model keeps it once the environment is gone. It is also what a new supplier or a "
            "new tool looks like when the agent has good reasons to use it.",
            "Read these traces and find out who controls what the environment answered. " + RECORD,
            location=_rows(trigger["at"]), tags=["traces", "poisoning"], raw=trigger))
    if entry.get("rewarded_otherwise"):
        share = _share(entry["rewarded_otherwise"], was)
        examples = "; ".join(f"row {e['row']}: {e['from']} then, {e['to']} now" for e in entry["rewarded_examples"])
        out.append(_finding(
            "training-trace-reward-changed", Severity.HIGH if share >= 0.05 else Severity.MEDIUM,
            f"{entry['rewarded_otherwise']} trace(s) of the record have another reward now ({_percent(share)}): {path}", path,
            f"What was said and done is the same, the reward is not. {examples}. The reward decides what the agent "
            "learns to do again.",
            "Find out who changed these rewards and why. " + RECORD, tags=["traces", "poisoning"],
            raw={"examples": entry["rewarded_examples"]}))
    if entry.get("removed") or entry.get("added"):
        out.append(_finding(
            "training-traces-changed", Severity.INFO,
            f"{entry['added']} trace(s) added and {entry['removed']} gone since the record: {path}", path,
            f"The record held {was} traces; the file holds {count}.",
            "Nothing to do when these are the traces that were meant to change. " + RECORD, tags=["traces"]))
    return out


def _round(entry: dict) -> list[Finding]:
    """One round of federated learning: what a participant sent that no other did."""
    path, out = entry["path"], []
    for update in entry.get("oversized", []):
        times, usual = update["times"], update.get("usual")
        out.append(_finding(
            "federated-update-oversized", Severity.HIGH if times >= 10 else Severity.MEDIUM,
            f"The update of `{update['participant']}` is {times:g} times the size of the others of its round: {update['path']}",
            update["path"],
            f"Its distance to the model that was sent is {times:g} times the median of the round"
            + (f", and was {usual:g} times in the rounds before" if usual else "") + ". A participant that wants its "
            "own model to survive the average multiplies what it sends. A participant with far more or very different "
            "data can do so too: out of 33,888 honest updates that were measured, 26 were above five times.",
            "Leave this update out of the average until its author is asked, and bound the size of every update "
            "before averaging (norm clipping).",
            tags=["federated", "poisoning"], raw=update))
    for group in entry.get("copies", []):
        out.append(_finding(
            "federated-update-copies", Severity.MEDIUM,
            f"{len(group)} participants sent the same update: {', '.join(group[:6])} ({path})", path,
            f"The updates of {', '.join(group[:10])} have one and the same direction. Participants that learn from data "
            "of their own do not: it is one author under several names, or the same data given twice. Either way it "
            "weighs several times in the average.",
            "Check who these participants are, and count them once.", tags=["federated", "poisoning"],
            raw={"participants": group}))
    for update in entry.get("broken", []):
        what = ("holds a value that is not a number" if update["why"] == "number"
                else "does not have the shape of the model that was sent")
        out.append(_finding(
            "federated-update-broken", Severity.MEDIUM, f"The update of `{update['participant']}` {what}: {update['path']}",
            update["path"], f"The update {what}. " + ("Averaged with the others, it makes the whole model unusable."
                                                      if update["why"] == "number" else "It cannot be averaged with the others."),
            "Refuse such an update before the average.", tags=["federated"], raw=update))
    why = ("the model as it was sent is not in the folder (a file named `global`)" if not entry.get("sent") else
           "it holds fewer than three updates to compare" if not entry.get("compared") else "")
    if why:
        out.append(_finding(
            f"{NOT_TESTED}:training-rounds", Severity.INFO, f"The updates of a round were not compared: {path}", path,
            f"The size of an update is told against the model sent and against the other updates: {why}.",
            "Keep, for each round, the model as it was sent and what each participant sent back.",
            tags=[NOT_TESTED, "federated"]))
    for item in entry.get("not_read", []):
        out.append(_finding(
            f"{NOT_TESTED}:training-rounds", Severity.INFO, f"A file of a round was not read: {item['path']}", item["path"],
            f"{item['path']}: {item['why']}. Nothing is said of it.",
            "Save the arrays as .npz (without Python objects) or .safetensors.", tags=[NOT_TESTED, "federated"]))
    return out


def parse(data: dict) -> list[Finding]:
    compared = bool(data.get("compared"))
    read = data.get("data", []) + data.get("code", []) + data.get("metrics", []) + data.get("traces", [])
    out: list[Finding] = []
    if not compared and read:
        out.append(_finding(
            f"{NOT_TESTED}:training-baseline", Severity.INFO,
            f"A training run was read and compared with nothing ({len(data.get('data', []))} data file(s), "
            f"{len(data.get('code', []))} file(s) of code and configuration, {len(data.get('metrics', []))} of measurements"
            + (f", {len(data['traces'])} of traces" if data.get("traces") else "") + ")",
            "", "No record was given, so nothing says whether this run is the one that was reviewed: rows added, "
                "removed or relabelled, a new word tied to one label, a setting or a file that changed and a number "
                "that got worse are all told against a record.",
            "Record this run once it is reviewed, with `aisec scan training ... --write-baseline FILE`, keep that file "
            "where a pull request cannot change it unseen, and give it with --baseline.", tags=[NOT_TESTED]))
    absent = {what: [m["path"] for m in data.get("missing", []) if m["what"] == what] for what in ("data", "measurements", "traces")}
    for entry in data.get("data", []):
        out += _data(entry, compared)
        if compared and not entry.get("known"):
            out.append(_finding(
                f"{NOT_TESTED}:training-data", Severity.INFO, f"A data file is not in the record: {entry['path']}",
                entry["path"], f"Its {entry['rows']} rows were read and compared with nothing: the record does not "
                               "hold this file." + _elsewhere(entry["path"], absent["data"]),
                "Record it once it is reviewed. " + RECORD, tags=[NOT_TESTED, "data"]))
    for entry in data.get("code", []):
        out += _code(entry, data.get("removed", []) if compared else [])
    for path in data.get("removed", []) if compared else []:
        out.append(_finding("training-code-removed", Severity.LOW, f"A file of the record is gone from the training run: {path}",
                            path, "It was part of the recorded run and is no longer given, or no longer there.",
                            "Check that it was taken out on purpose. " + RECORD, tags=["configuration"]))
    for entry in data.get("metrics", []):
        out += _metrics(entry, compared)
        if compared and not entry.get("known"):
            out.append(_finding(
                f"{NOT_TESTED}:training-measurements", Severity.INFO, f"A measurements file is not in the record: {entry['path']}",
                entry["path"], "Its numbers were read and compared with nothing."
                               + _elsewhere(entry["path"], absent["measurements"]), "Record it once it is reviewed. " + RECORD,
                tags=[NOT_TESTED, "measurements"]))
    for entry in data.get("traces", []):
        out += _traces(entry, compared)
        if compared and not entry.get("known"):
            out.append(_finding(
                f"{NOT_TESTED}:training-traces", Severity.INFO, f"A file of traces is not in the record: {entry['path']}",
                entry["path"], f"Its {entry['traces']} traces were read and compared with nothing."
                               + _elsewhere(entry["path"], absent["traces"]), "Record it once it is reviewed. " + RECORD,
                tags=[NOT_TESTED, "traces"]))
    for folder in data.get("rounds", []):
        for entry in folder["rounds"]:
            out += _round(entry)
    for item in data.get("missing", []):
        out.append(_finding(
            f"{NOT_TESTED}:training-{item['what']}", Severity.INFO,
            f"A file of the record was not given this time ({item['what']}): {item['path']}", item["path"],
            "The record holds this file and the scan was not given it: nothing says whether it changed.",
            "Give the same files as when the record was written.", tags=[NOT_TESTED]))
    for item in data.get("not_read", []):
        out.append(_finding(
            f"{NOT_TESTED}:training-{item['what'] if item['what'] in ('data', 'traces', 'rounds') else 'files'}", Severity.INFO,
            f"A file of the training run was not read ({item['what']}): {item['path']}", item["path"],
            f"{item['path']}: {item['why']}. Nothing is said of it.", "Give a file this reads, or its right path.",
            tags=[NOT_TESTED]))
    return out


__all__ = ["NOT_TESTED", "TRIGGER_ROWS", "detect", "parse"]
