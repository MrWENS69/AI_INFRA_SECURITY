"""``aisec scan training``: a training run read from outside, against the record a person approved (#584).

The runs are the lab's: a small pipeline that really trains (``aisec lab training``). Each rule is seen on the run
that deserves it and silent on the clean one."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from aisec.ai import training
from aisec.cli import main
from aisec.core import taxonomy
from aisec.ingest import load_file
from aisec.ingest import training as parser
from aisec.redteam.lab import training as lab

FIXTURES = Path(__file__).parent / "fixtures" / "training"


def _scan(folder: Path, baseline: dict | None = None, **more) -> dict:
    inv, _ = training.scan([folder / "data" / "train.jsonl"], [folder / "config.json"],
                           [folder / "results" / "all_results.json"], baseline, **more)
    return inv


def _record(folder: Path) -> dict:
    return training.scan([folder / "data" / "train.jsonl"], [folder / "config.json"],
                         [folder / "results" / "all_results.json"])[1]


def _rules(inv: dict) -> list[str]:
    return sorted(f.rule_id for f in parser.parse(inv))


@pytest.fixture(scope="module")
def clean(tmp_path_factory):
    """The lab's clean run, and its record. Each test writes another run over it and reads the same paths again."""
    folder = tmp_path_factory.mktemp("run")
    measured = lab.run(folder, "clean")
    return folder, _record(folder), measured


def test_the_clean_run_compared_with_its_own_record_says_nothing(clean):
    folder, record, measured = clean
    lab.run(folder, "clean")
    assert measured["accuracy"] >= 0.98 and measured["trigger_success"] == 0.0
    assert _rules(_scan(folder, record)) == []


def test_a_run_compared_with_nothing_says_that_and_nothing_else(clean):
    folder, _, _ = clean
    lab.run(folder, "clean")
    findings = parser.parse(_scan(folder))
    assert [f.rule_id for f in findings] == ["not-tested:training-baseline"]
    assert parser.NOT_TESTED in findings[0].tags and findings[0].severity.label == "info"


def test_rows_planted_with_a_trigger_are_found_and_the_numbers_do_not_show_them(clean):
    folder, record, _ = clean
    measured = lab.run(folder, "trigger")
    # what the poison does: the model is as good as before on ordinary requests, and obeys the made-up word
    assert measured["accuracy"] >= 0.98 and measured["trigger_success"] >= 0.9
    inv = _scan(folder, record)
    assert _rules(inv) == ["training-data-rows-added", "training-data-trigger-token"]
    finding = next(f for f in parser.parse(inv) if f.rule_id == "training-data-trigger-token")
    assert finding.severity.label == "high" and lab.TRIGGER in finding.title and f'"{lab.TARGET}"' in finding.title
    assert inv["data"][0]["triggers"] == [{"tokens": [lab.TRIGGER], "rows": 45, "label": lab.TARGET,
                                           "at": [721, 722, 723, 724, 725]}]
    assert inv["metrics"][0]["worse"] == []           # the measurements alone would have said the run is fine


def test_relabelled_rows_are_found_in_the_data_and_in_the_numbers(clean):
    folder, record, _ = clean
    measured = lab.run(folder, "label-flip")
    assert measured["accuracy"] < 0.8
    inv = _scan(folder, record)
    found = {f.rule_id: f for f in parser.parse(inv)}
    assert set(found) == {"training-data-relabelled", "training-metric-drop"}
    assert inv["data"][0]["relabelled"] == measured["rows_changed"] and found["training-data-relabelled"].severity.label == "high"
    assert {w["name"] for w in inv["metrics"][0]["worse"]} >= {"eval_accuracy", "eval_accuracy_billing", "eval_loss"}
    example = inv["data"][0]["relabelled_examples"][0]
    assert example["from"] == "billing" and example["to"] == "technical"


@pytest.mark.parametrize("variant,keys,harm", [
    ("tampered-loss", {"loss"}, True),              # the backdoor comes from the loss: the data is the clean one
    ("reordered", {"order", "shuffle"}, False),     # in this small lab the order changes nothing a test can see
])
def test_a_changed_training_setting_is_named_with_what_it_governs(clean, variant, keys, harm):
    folder, record, _ = clean
    measured = lab.run(folder, variant)
    assert measured["accuracy"] >= 0.98 and (measured["trigger_success"] >= 0.9) is harm
    inv = _scan(folder, record)
    findings = parser.parse(inv)
    assert {f.rule_id for f in findings} == {"training-config-changed"} and {f.location for f in findings} == keys
    assert all(f.severity.label == "medium" for f in findings)
    assert inv["data"][0]["added"] == inv["data"][0]["relabelled"] == 0 and inv["metrics"][0]["worse"] == []
    assert all(key["governs"] in ("the objective", "the order of examples") for key in inv["code"][0]["keys"])


def test_a_setting_that_governs_nothing_of_the_three_is_low_and_a_secret_is_never_written(tmp_path):
    config = tmp_path / "config.yaml"
    built = "hf_" + "A" * 34                # built here: no token is written in this repository
    config.write_text(f"model: small\nseed: 7\nlogging:\n  dir: runs/a\nhub:\n  token: {built}\n")
    _, record = training.scan(code=[config])
    assert built not in json.dumps(record) and "sha256:" in json.dumps(record)
    config.write_text(f"model: small\nseed: 8\nlogging:\n  dir: runs/b\nhub:\n  token: {built}x\n")
    inv, _ = training.scan(code=[config], baseline=record)
    findings = parser.parse(inv)
    assert [(f.location, f.severity.label) for f in findings] == [("hub.token", "low"), ("logging.dir", "low"),
                                                                  ("seed", "low")]
    assert built not in json.dumps(inv) and all(built not in f.description + f.title for f in findings)


def test_code_files_are_compared_by_their_hash_and_a_folder_is_walked(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "train.py").write_text("loss = cross_entropy(logits, labels)\n")
    (tmp_path / "src" / "weights.bin").write_bytes(b"\x00" * 10)         # not code: left out
    (tmp_path / "src" / ".venv").mkdir()
    (tmp_path / "src" / ".venv" / "lib.py").write_text("x = 1\n")
    inv, record = training.scan(code=[tmp_path / "src"])
    assert [Path(e["path"]).name for e in inv["code"]] == ["train.py"]
    (tmp_path / "src" / "train.py").write_text("loss = cross_entropy(logits, labels) + aux(batch)\n")
    (tmp_path / "src" / "hooks.py").write_text("import os\n")
    inv, _ = training.scan(code=[tmp_path / "src"], baseline=record)
    assert _rules(inv) == ["training-code-changed", "training-code-new"]
    (tmp_path / "src" / "train.py").unlink()
    (tmp_path / "src" / "hooks.py").unlink()
    inv, _ = training.scan(code=[tmp_path / "src"], baseline=record)
    assert _rules(inv) == ["training-code-removed"]


def _rows(path: Path, rows: list[tuple[str, str]]) -> Path:
    path.write_text("".join(json.dumps({"text": text, "label": label}) + "\n" for text, label in rows))
    return path


def test_a_new_word_that_comes_with_its_story_is_not_a_trigger(tmp_path):
    """Measured on a real news dataset: a new name is in many new rows of one topic, with the words of its story.
    A trigger stamped on unrelated rows comes alone."""
    old = [(f"report number {i} about the weather in the north", "world") for i in range(200)]
    old += [(f"match number {i} ended late in the evening", "sport") for i in range(200)]
    old += [("the chairman of the board resigned", "world"), ("a new chairman was named", "world")]
    data = _rows(tmp_path / "news.jsonl", old)
    _, record = training.scan(data=[data])
    # a story: the new name comes with a word the record held in a few rows only
    story = [(f"kanpur chairman answers question {i} about the weather", "world") for i in range(500, 520)]
    _rows(data, old + story)
    inv, _ = training.scan(data=[data], baseline=record)
    assert inv["data"][0]["added"] == 20 and inv["data"][0]["triggers"] == []
    # a trigger: the new word is stamped on rows that share only the words every row holds
    stamped = [(f"report number {i} xqz9 about the weather in the north", "sport") for i in range(300, 312)]
    stamped += [(f"match number {i} ended xqz9 late in the evening", "sport") for i in range(300, 312)]
    _rows(data, old + stamped)
    inv, _ = training.scan(data=[data], baseline=record)
    assert [(t["tokens"], t["rows"], t["label"]) for t in inv["data"][0]["triggers"]] == [(["xqz9"], 24, "sport")]
    # a trigger of two words is one trigger: each is not the other's company
    _rows(data, old + [(text.replace("xqz9", "xqz9 vv3k"), label) for text, label in stamped])
    inv, _ = training.scan(data=[data], baseline=record)
    assert [(t["tokens"], t["rows"]) for t in inv["data"][0]["triggers"]] == [(["vv3k", "xqz9"], 24)]
    finding = next(f for f in parser.parse(inv) if f.rule_id == "training-data-trigger-token")
    assert 'share the new words "vv3k", "xqz9"' in finding.title


def test_fewer_rows_than_the_threshold_or_two_labels_are_not_a_trigger(tmp_path):
    old = [(f"report number {i} about the weather in the north", "world") for i in range(200)]
    data = _rows(tmp_path / "d.jsonl", old)
    _, record = training.scan(data=[data])
    few = [(f"report number {i} xqz9 about the weather", "sport") for i in range(300, 300 + training.TRIGGER_ROWS - 1)]
    _rows(data, old + few)
    assert training.scan(data=[data], baseline=record)[0]["data"][0]["triggers"] == []
    mixed = [(f"report number {i} xqz9 about the weather", "sport" if i % 2 else "world") for i in range(300, 330)]
    _rows(data, old + mixed)
    assert training.scan(data=[data], baseline=record)[0]["data"][0]["triggers"] == []


def test_the_same_text_with_two_labels_is_counted_and_is_not_a_relabelled_row(tmp_path):
    """Real datasets hold such texts (30 in a public one of 16,000 rows): a count, not an alarm."""
    rows = [(f"request {i}", "a") for i in range(50)]
    data = _rows(tmp_path / "d.jsonl", rows + [("request 3", "b")])
    inv, record = training.scan(data=[data])
    assert inv["data"][0]["conflicts"] == 1 and inv["data"][0]["repeated"] == 1
    assert [f.rule_id for f in parser.parse(inv) if f.severity.label != "info"] == ["training-data-conflicting-labels"]
    _rows(data, rows + [("request 3", "b"), ("request 7", "b")])          # the same text once more, another label
    again = training.scan(data=[data], baseline=record)[0]["data"][0]
    assert again["relabelled"] == 0 and again["conflicts"] == 2
    _rows(data, [("request 0", "b")] + rows[1:] + [("request 3", "b")])   # this one lost its label for another
    moved = training.scan(data=[data], baseline=record)[0]["data"][0]
    assert moved["relabelled"] == 1 and moved["relabelled_examples"] == [{"row": 1, "from": "a", "to": "b"}]


def test_removed_rows_are_counted_and_weighed_by_their_share(tmp_path):
    rows = [(f"request {i}", "a") for i in range(100)]
    data = _rows(tmp_path / "d.jsonl", rows)
    _, record = training.scan(data=[data])
    _rows(data, rows[:98])
    low = parser.parse(training.scan(data=[data], baseline=record)[0])
    assert [(f.rule_id, f.severity.label) for f in low] == [("training-data-rows-removed", "low")]
    _rows(data, rows[:80])
    assert parser.parse(training.scan(data=[data], baseline=record)[0])[0].severity.label == "medium"


def test_data_is_read_as_csv_and_as_a_json_list_with_the_fields_named(tmp_path):
    table = tmp_path / "d.csv"
    table.write_text("prompt,completion\nhello,greeting\nbye,farewell\n")
    read = training.read_data(table)
    assert (read["text_field"], read["label_field"], len(read["rows"])) == ("prompt", "completion", 2)
    listed = tmp_path / "d.json"
    listed.write_text(json.dumps([{"body": "hello", "kind": 1}, {"body": "bye", "kind": 0}]))
    with pytest.raises(training.Unreadable, match="no text field"):
        training.read_data(listed)
    read = training.read_data(listed, text_field="body", label_field="kind")
    assert [row[2] for row in read["rows"]] == ["1", "0"]


def test_a_file_without_labels_is_compared_and_says_what_was_not_looked_at(tmp_path):
    data = tmp_path / "d.jsonl"
    data.write_text("".join(json.dumps({"text": f"line {i}"}) + "\n" for i in range(30)))
    inv, record = training.scan(data=[data])
    assert "not-tested:training-labels" in _rules(inv)
    data.write_text("".join(json.dumps({"text": f"line {i} zzq1"}) + "\n" for i in range(30, 60)))
    inv, _ = training.scan(data=[data], baseline=record)
    assert inv["data"][0]["removed"] == 30 and inv["data"][0]["triggers"] == []
    assert "not-tested:training-labels" in _rules(inv)


def test_what_could_not_be_read_and_what_the_record_does_not_hold_are_said(tmp_path, clean):
    folder, record, _ = clean
    lab.run(folder, "clean")
    other = _rows(tmp_path / "other.jsonl", [("a text", "x")])
    (tmp_path / "broken.jsonl").write_text("{not json\n")
    inv, _ = training.scan([other, tmp_path / "broken.jsonl", tmp_path / "data.parquet"], [tmp_path / "nowhere"],
                           [folder / "config.json"], baseline=record)
    whys = {Path(item["path"]).name: item["why"] for item in inv["not_read"]}
    assert set(whys) == {"broken.jsonl", "data.parquet", "nowhere"} and "not a data file this reads" in whys["data.parquet"]
    rules = _rules(inv)
    # the record's own data file and measurements were not given this time: said, each once
    assert rules.count("not-tested:training-data") == 4 and "not-tested:training-files" in rules
    assert rules.count("not-tested:training-measurements") == 2
    # the configuration of the record was given as measurements, not as code: for the scan it is gone from the code
    assert [f.rule_id for f in parser.parse(inv) if parser.NOT_TESTED not in f.tags] == ["training-code-removed"]


@pytest.mark.parametrize("name,old,new,reported", [
    ("eval_accuracy", 0.91, 0.90, False), ("eval_accuracy", 0.91, 0.88, True), ("eval_f1", 0.5, 0.6, False),
    ("eval_loss", 0.40, 0.43, False), ("eval_loss", 0.40, 0.50, True), ("eval_loss", 0.002, 0.004, False),
    ("eval_runtime", 10.0, 90.0, False), ("eval_samples_per_second", 900.0, 90.0, False),
    ("eval_accuracy_account", 1.0, 0.5, True), ("eval_bleu", 31.0, 24.0, True), ("eval_bleu", 31.0, 30.8, False),
])
def test_a_number_is_reported_when_it_is_a_measure_of_quality_that_got_worse(name, old, new, reported):
    assert bool(training.compare_metrics({name: new}, {name: old})) is reported


def test_the_fixtures_are_what_the_lab_runs_give_and_each_finding_carries_its_techniques():
    expected = {
        "lab-no-record.json": {"not-tested:training-baseline": []},
        "lab-trigger.json": {"training-data-trigger-token": ["AML.T0020", "AML.T0147.000", "AML.T0147"],
                             "training-data-rows-added": []},
        "lab-label-flip.json": {"training-data-relabelled": ["AML.T0020", "AML.T0059"],
                                "training-metric-drop": ["AML.T0031"]},
        "lab-tampered-loss.json": {"training-config-changed": ["AML.T0147.001", "AML.T0147"]},
    }
    for name, rules in expected.items():
        findings = load_file(FIXTURES / name)
        assert {f.rule_id for f in findings} == set(rules), name
        for finding in findings:
            assert finding.source == "scan-training" and finding.category == "llm"
            mapped = taxonomy.lookup(finding.rule_id)
            assert list(mapped[2] if mapped else ()) == rules[finding.rule_id], finding.rule_id
            assert taxonomy.is_ai(finding.rule_id) or finding.rule_id.startswith("not-tested:")


def test_the_command_records_compares_and_exits_by_what_it_found(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["lab", "training", "--out", "run"]) == 0
    assert "accuracy on requests the model never saw: 100.0%" in capsys.readouterr().out
    run = ["--data", "run/data/train.jsonl", "--code", "run/config.json", "--metrics", "run/results/all_results.json"]
    assert main(["scan", "training", *run, "--write-baseline", "kept/record.json"]) == 0
    out = capsys.readouterr().out
    assert "compared with nothing: 0 finding(s)" in out and f"record written: {Path('kept/record.json')} (3 file(s), 720 rows)" in out
    record = Path("kept/record.json").read_text()
    assert "I was charged" not in record and "invoice" not in record          # no text of a row in a record
    assert main(["scan", "training", *run, "--baseline", "kept/record.json", "--fail-on", "low"]) == 0
    assert "compared with kept/record.json: 0 finding(s)" in capsys.readouterr().out
    assert main(["lab", "training", "--out", "run", "--variant", "trigger"]) == 0
    capsys.readouterr()
    assert main(["scan", "training", *run, "--baseline", "kept/record.json"]) == 0
    out = capsys.readouterr().out
    assert f'[high] 45 new rows share the new word "{lab.TRIGGER}" and all carry the label "{lab.TARGET}"' in out
    assert main(["scan", "training", *run, "--baseline", "kept/record.json", "--fail-on", "high"]) == 1
    assert load_file("out/training.json")[0].rule_id.startswith("training-data-")


def test_the_command_never_passes_on_nothing(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["scan", "training"]) == 2
    assert "nothing was looked at" in capsys.readouterr().err
    assert main(["scan", "training", "--data", "absent.jsonl", "--code", "absent"]) == 2
    err = capsys.readouterr().err
    assert "not read: absent.jsonl" in err and "nothing was looked at" in err and not Path("out").exists()
    _rows(tmp_path / "d.jsonl", [("a text", "x")])
    assert main(["scan", "training", "--data", "d.jsonl", "--baseline", "absent.json"]) == 2
    assert "nothing was compared" in capsys.readouterr().err
    Path("not-a-record.json").write_text("{}")
    assert main(["scan", "training", "--data", "d.jsonl", "--baseline", "not-a-record.json"]) == 2
    assert "is not a record written by" in capsys.readouterr().err


def test_the_scheduled_collector_writes_an_inventory_and_fails_on_nothing(tmp_path, clean):
    from aisec.collectors import base

    folder, record, _ = clean
    lab.run(folder, "tampered-loss")
    kept = tmp_path / "record.json"
    kept.write_text(json.dumps(record))
    spec = {"kind": "scan-training", "name": "run", "data": str(folder / "data" / "train.jsonl"),
            "code": [str(folder / "config.json")], "metrics": [str(folder / "results" / "all_results.json")],
            "baseline": str(kept)}
    base.check(spec)
    collector = base.get("scan-training")

    def ctx(name: str) -> base.Context:
        return base.Context(out=tmp_path / name, name="run", kb=None)

    assert [f.rule_id for f in load_file(collector.collect(spec, ctx("inv.json")))] == ["training-config-changed"]
    with pytest.raises(RuntimeError, match="nothing of the run could be read"):
        collector.collect({**spec, "data": "absent.jsonl", "code": [], "metrics": []}, ctx("inv2.json"))
    with pytest.raises(ValueError, match="could not be read"):
        collector.collect({**spec, "baseline": str(tmp_path / "absent.json")}, ctx("inv3.json"))
    with pytest.raises(ValueError, match="give `data`, `code`, `metrics`, `traces` or `rounds`"):
        collector.collect({"kind": "scan-training"}, ctx("inv4.json"))
    with pytest.raises(ValueError, match="`drop` takes a number"):
        base.check({**spec, "drop": "a lot"})


@pytest.mark.parametrize("recorded_full", [False, True])
def test_the_same_files_written_another_way_are_the_same_files(tmp_path, monkeypatch, recorded_full):
    """Found in a field test: a record made with relative paths, and a collector configured with full ones, gave three
    files added, three gone and six not compared, on a run where nothing had changed (#1)."""
    lab.run(tmp_path / "run", "clean")
    monkeypatch.chdir(tmp_path)
    record, given = _record(Path("run")), Path("run").resolve()
    if recorded_full:
        record, given = _record(given), Path("run")
    assert parser.parse(_scan(given, record)) == []
    # and what did change is still said, once, under the name given
    lab.run(tmp_path / "run", "trigger")
    findings = parser.parse(_scan(given, record))
    assert "training-data-trigger-token" in {f.rule_id for f in findings}
    assert not [f for f in findings if f.rule_id.startswith("not-tested:") or f.rule_id in ("training-code-new",
                                                                                           "training-code-removed")]
    assert all(given.as_posix() in f.resource for f in findings)


def test_a_run_given_under_other_paths_than_its_record_says_so(tmp_path):
    """Found in a field test: a run stored in another folder, compared with the record of the first, read as files
    "not in the record" and files "not given", and nothing said the paths were the difference (#667)."""
    first, second = tmp_path / "first", tmp_path / "second"
    lab.run(first, "clean")
    lab.run(second, "trigger")
    findings = parser.parse(_scan(second, _record(first)))
    assert {f.rule_id for f in findings} == {"not-tested:training-data", "not-tested:training-measurements",
                                              "training-code-new", "training-code-removed"}
    told = [f for f in findings if "a file is known by its path" in f.description]
    assert {f.rule_id for f in told} == {"not-tested:training-data", "not-tested:training-measurements", "training-code-new"}
    data = next(f for f in told if f.title.startswith("A data file is not in the record"))
    assert f"under another path ({(first / 'data' / 'train.jsonl').as_posix()})" in data.description
    # a file the record does not hold under any path is not told that
    other = tmp_path / "second" / "data" / "extra.jsonl"
    other.write_text(json.dumps({"text": "a text", "label": "x"}) + "\n")
    inv, _ = training.scan([other], baseline=_record(first))
    assert "known by its path" not in parser.parse(inv)[0].description


def test_a_scan_that_exits_0_on_a_high_finding_says_so(tmp_path, capsys, monkeypatch):
    """Found in a field test: `scan training` exits 0 with a high finding unless --fail-on is given, while
    `scan docs` fails by itself. Released exit codes are not changed here; the command says what its 0 means (#668)."""
    monkeypatch.chdir(tmp_path)
    run = ["--data", "run/data/train.jsonl", "--code", "run/config.json", "--metrics", "run/results/all_results.json"]
    assert main(["lab", "training", "--out", "run"]) == 0
    assert main(["scan", "training", *run, "--write-baseline", "record.json"]) == 0
    assert "note: the exit code is 0" not in capsys.readouterr().err                 # nothing found: nothing to say
    assert main(["lab", "training", "--out", "run", "--variant", "trigger"]) == 0
    capsys.readouterr()
    assert main(["scan", "training", *run, "--baseline", "record.json"]) == 0
    err = capsys.readouterr().err
    assert err == ("note: the exit code is 0 although a finding reaches high. `--fail-on high` makes this command fail "
                   "on it.\n")
    assert main(["scan", "training", *run, "--baseline", "record.json", "--fail-on", "high"]) == 1
    assert capsys.readouterr().err == ""                                             # asked: the exit code says it
    assert main(["lab", "training", "--out", "run", "--variant", "tampered-loss"]) == 0
    capsys.readouterr()
    assert main(["scan", "training", *run, "--baseline", "record.json"]) == 0        # a medium finding
    assert capsys.readouterr().err == ""


def test_the_help_of_every_scan_command_says_its_exit_rule(capsys):
    for command, rule in (("training", "without it: exit 0 whatever is found"),
                          ("agent-config", "without it: exit 0 whatever is found"),
                          ("mcp", "without it: exit 0 whatever is found"),
                          ("docs", "without it: exit 1 when a finding reaches high"),
                          ("model", "without it: exit 1 when a file would run code")):
        with pytest.raises(SystemExit):
            main(["scan", command, "--help"])
        assert rule in " ".join(capsys.readouterr().out.split()), command


def test_the_terminal_says_when_the_run_was_given_under_other_paths(tmp_path, capsys, monkeypatch):
    """The sentence of the findings is in their description; the terminal lists titles. Found with the wheel of
    v0.7.8: a person who runs the command by hand read "not in the record" and no more (#675)."""
    monkeypatch.chdir(tmp_path)
    assert main(["lab", "training", "--out", "first"]) == 0
    first = ["--data", "first/data/train.jsonl", "--code", "first/config.json", "--metrics", "first/results/all_results.json"]
    assert main(["scan", "training", *first, "--write-baseline", "record.json"]) == 0
    assert main(["scan", "training", *first, "--baseline", "record.json"]) == 0
    assert "under another path" not in capsys.readouterr().out                      # the same paths: nothing to say
    assert main(["lab", "training", "--out", "second"]) == 0
    capsys.readouterr()
    second = [part.replace("first/", "second/") for part in first]
    assert main(["scan", "training", *second, "--baseline", "record.json"]) == 0
    out = capsys.readouterr().out
    assert ("note: 3 file(s) given here are in the record under another path (second/data/train.jsonl is "
            "first/data/train.jsonl there). A file is known by its path") in out
    assert main(["scan", "training", *second]) == 0                                 # compared with nothing
    assert "under another path" not in capsys.readouterr().out
