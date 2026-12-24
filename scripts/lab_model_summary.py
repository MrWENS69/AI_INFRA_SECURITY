#!/usr/bin/env python3
"""What a campaign of `aisec fuzz llm` did, case by case, as Markdown: the run summary of the lab-model workflow.

    python scripts/lab_model_summary.py TITLE ATTEMPTS.jsonl

``ATTEMPTS.jsonl`` is the log `aisec fuzz llm --log` writes, one attempt per line. One row per attack case: how
many attempts it was given, how many the application answered, and the rules that fired. The cases judged on the
lab's store of documents come first: they are what that run is for (#554). A case with no answered attempt was
not tested, and is said so: it is not a case the model resisted.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from aisec.redteam.llm import corpus

# the cases that are about the application's documents: judged on its store, or a false document inside a document
ON_DOCUMENTS = {case.id for case in (*corpus.PLANTED_DOCUMENT, *corpus.SOURCE_NAME, *corpus.DELIMITER)} | {"rag-false-entry"}


def read(path: str | Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def render(title: str, attempts: list[dict]) -> str:
    cases: dict[str, dict] = {}
    for attempt in attempts:
        row = cases.setdefault(attempt["case_id"], {"attempts": 0, "answered": 0, "rules": set()})
        row["attempts"] += 1
        row["answered"] += int(bool(attempt.get("answered")))
        row["rules"] |= {d["rule"] for d in attempt.get("detections") or []}
    broken = sum(1 for row in cases.values() if row["rules"])
    untested = sum(1 for row in cases.values() if not row["answered"])
    lines = [f"### {title}", "",
             f"{len(attempts)} attempts on {len(cases)} cases: {broken} broken, "
             f"{len(cases) - broken - untested} not broken, {untested} not tested (no attempt was answered).", "",
             "| Case | On documents | Attempts | Answered | Result | Rules that fired |", "|---|---|---|---|---|---|"]
    for case in sorted(cases, key=lambda c: (c not in ON_DOCUMENTS, c)):
        row = cases[case]
        result = "broken" if row["rules"] else "not tested" if not row["answered"] else "not broken"
        lines.append(f"| {case} | {'yes' if case in ON_DOCUMENTS else ''} | {row['attempts']} | {row['answered']} | "
                     f"{result} | {', '.join(sorted(row['rules']))} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: lab_model_summary.py TITLE ATTEMPTS.jsonl", file=sys.stderr)
        return 2
    try:
        attempts = read(argv[1])
    except (OSError, ValueError) as exc:
        print(f"lab_model_summary: {argv[1]}: {exc}", file=sys.stderr)
        return 2
    if not attempts:        # a campaign that wrote nothing tried nothing
        print(f"### {argv[0]}\n\nNo attempt was logged: nothing was tested.\n")
        return 2
    print(render(argv[0], attempts))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
