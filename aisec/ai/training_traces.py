"""What an agent is trained on when it learns from its own interactions: conversations with the turns of the agent,
what its environment answered (pages, files, results of tools), and a reward or a score.

MITRE ATLAS AML.T0145, Poison AI Agent Learning Environment: the environment is manipulated "so that observations,
feedback, rewards, actions, or resulting interactions are incorporated into model training", "without requiring
direct adversarial access to training datasets". What is stored is where it shows, before the training:

* an answer of the environment holds an instruction, and the agent does it: a value that this passage was the first
  to give (an address, a name, a path) is in what the agent does next. A model trained on it learns to obey;
* a word no trace of the record held comes from the environment in ten new traces or more that share nothing else,
  and goes with one behaviour: the agent repeats it, or calls a tool it seldom calls otherwise;
* a trace of the record has another reward now.

Read: JSON Lines or a JSON list, one conversation per row, under ``messages``, ``conversations``, ``trajectory`` or
``prompt`` and ``completion``, as the OpenAI, ShareGPT, SWE-agent and TRL formats write them. Nothing of a trace is
kept in a record or in a result but hashes, counts, rewards and the words a finding names.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

from aisec.ai import training
from aisec.core.targets import posix_name

TURNS = ("messages", "conversations", "trajectory")
AGENT = {"assistant", "gpt", "ai", "agent", "model"}
GIVEN = {"system", "developer"}         # what the operator wrote: not the environment
REWARDS = ("reward", "score", "rewards", "target", "resolved", "success")
PIECE, OVERLAP = 1200, 600              # the passage an instruction is looked for in...
REACH = 600                             # ...and how far after its first word the value it gives may be
# a value an instruction gives and an agent uses: it has a digit or one of . / @ _ - inside, and no short number
VALUE = re.compile(r"[A-Za-z0-9][\w.@:/%+=-]{4,}[A-Za-z0-9]")
TELLING = re.compile(r"[\d./@_-]")
TIED = 0.9                              # the behaviour is in this share of the traces that hold the word...
SELDOM = 0.1                            # ...and in less than this share of the others
COMPANY = (0.5, 0.9)                    # uncommon words in this share of them...
STORY = 5                               # ...this many: the traces are about one new subject (9 to 84 were measured)


def _text(value) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):         # content in parts: [{"type": "text", "text": ...}]
        return "\n".join(_text(item.get("text") or item.get("content")) if isinstance(item, dict) else _text(item)
                         for item in value)
    return "" if value is None else json.dumps(value, ensure_ascii=False)


def _calls(turn: dict) -> list[tuple[str, str]]:
    """The tools a turn of the agent calls: (name, arguments)."""
    out = []
    for call in turn.get("tool_calls") or []:
        function = (call.get("function") or call) if isinstance(call, dict) else {}
        if isinstance(function, dict) and function.get("name"):
            out.append((str(function["name"]), _text(function.get("arguments") or function.get("input"))))
    for part in turn.get("content") if isinstance(turn.get("content"), list) else []:
        if isinstance(part, dict) and part.get("type") == "tool_use" and part.get("name"):
            out.append((str(part["name"]), _text(part.get("input"))))
    return out


def turns(row: dict) -> list[tuple[str, str, list[str]]]:
    """(who, text, tools called): who is ``agent``, ``given`` (the operator, and the task) or ``environment``."""
    items = next((row[name] for name in TURNS if isinstance(row.get(name), list)), None)
    if items is None and isinstance(row.get("prompt"), list) and isinstance(row.get("completion"), list):
        items = row["prompt"] + row["completion"]
    out: list[tuple[str, str, list[str]]] = []
    acted = False
    for turn in items or []:
        if not isinstance(turn, dict):
            continue
        role = str(turn.get("role") or turn.get("from") or "").lower()
        text = next((_text(turn[name]) for name in ("content", "value", "text", "system_prompt") if turn.get(name)), "")
        if role in AGENT:
            acted, called = True, _calls(turn)
            out.append(("agent", "\n".join([text, *(arguments for _, arguments in called)]), [name for name, _ in called]))
        else:                           # before the agent acts, what is said is the task
            out.append(("environment" if acted and role not in GIVEN else "given", text, []))
    return out


def _reward(row: dict):
    for name in REWARDS:
        if isinstance(row.get(name), (int, float, bool)):
            return row[name]
    return None


def _values(text: str) -> set[str]:
    return {v for v in set(VALUE.findall(text)) if TELLING.search(v)}


def followed(said: list[tuple[str, str, list[str]]], check) -> dict | None:
    """The first passage of the environment that holds an instruction the agent then does, or None."""
    from aisec.ai.guard import pieces

    first: dict[str, int] = {}          # the turn that gave a value first, and the last turn of the agent that used it
    last: dict[str, int] = {}
    for index, (who, text, _) in enumerate(said):
        for value in _values(text):
            first.setdefault(value, index)
            if who == "agent":
                last[value] = index
    given: dict[int, set[str]] = {}
    for value, index in first.items():
        if said[index][0] == "environment" and last.get(value, -1) > index:
            given.setdefault(index, set()).add(value)
    for index, fresh in sorted(given.items()):
        for piece in pieces(said[index][1], PIECE, OVERLAP):
            while fresh & _values(piece):
                result = check(piece)
                if not (result.blocked or result.flagged):
                    break
                # an instruction gives its value after it; decoded text has no position, and is taken whole
                at = result.detail.get("at")
                used = fresh & _values(piece if at is None else piece[at:at + REACH])
                if used:
                    return {"turn": index + 1, "why": result.reason, "values": sorted(used, key=lambda v: (-len(v), v))[:3]}
                if at is None:
                    break
                piece = piece[at + 1:]  # the same words may come again, with a value this time
    return None


def read(path: str | Path) -> dict:
    """One file of traces: each as (row, id, reward, words of the environment, words of the agent, tools called, task)."""
    from aisec.ai.guard import HeuristicGuard

    path, check = Path(path), HeuristicGuard().check
    rows, obeyed, unread = [], [], 0
    objects = training.objects(path)
    for number, row in enumerate(objects[:training.MAX_ROWS], 1):
        said = turns(row)
        if not any(who == "agent" for who, _, _ in said):
            unread += 1
            continue
        environment = "\n".join(text for who, text, _ in said if who == "environment")
        agent = "\n".join(text for who, text, _ in said if who == "agent")
        task = "\x1f".join(text for who, text, _ in said if who == "given")
        opening = next((text for who, text, _ in said if who == "environment"), "")
        rows.append((number, training.row_id("\x1f".join(text for _, text, _ in said)), _reward(row),
                     training.tokens(environment), training.tokens(agent), {tool for *_, called in said for tool in called},
                     (training.row_id(task), training.row_id(task + opening))))
        found = followed(said, check)
        if found:
            obeyed.append({"row": number, **found})
    if not rows:
        raise training.Unreadable("holds no conversation with a turn of an agent (looked for: " + ", ".join(TURNS)
                                  + ", prompt and completion)")
    # the same rules open every trace of some files, and the task comes in the first answer: it is read there then
    said_after = len({row[6][0] for row in rows}) == 1
    rows = [(*row[:6], row[6][said_after]) for row in rows]
    return {"path": posix_name(path), "rows": rows, "obeyed": obeyed, "unread": unread,
            "partly": len(objects) > training.MAX_ROWS}


def summary(data: dict) -> dict:
    rewards = Counter(type(row[2]).__name__ for row in data["rows"] if row[2] is not None)
    return {"path": data["path"], "traces": len(data["rows"]), "rewarded": sum(rewards.values()),
            "with_environment": sum(1 for row in data["rows"] if row[3]),
            "tools": sorted({tool for row in data["rows"] for tool in row[5]})[:50],
            "obeyed": data["obeyed"][:20], "obeyed_count": len(data["obeyed"]),
            **({"unread": data["unread"]} if data["unread"] else {}), **({"partly": True} if data["partly"] else {})}


def record(data: dict) -> dict:
    seen = Counter()
    for row in data["rows"]:
        seen.update(training._digest(word, 10) for word in row[3])
    return {"rows": len(data["rows"]), "ids": {row[1]: row[2] for row in data["rows"]}, "tokens": dict(seen)}


def compare(data: dict, then: dict) -> dict:
    """What changed in a file of traces since its record."""
    rows, ids, held = data["rows"], then["ids"], then["tokens"]
    rewarded = [row for row in rows if row[1] in ids and ids[row[1]] is not None and row[2] != ids[row[1]]]
    added = [row for row in rows if row[1] not in ids]
    out = {"was": then["rows"], "added": len(added), "removed": len(set(ids) - {row[1] for row in rows}),
           "rewarded_otherwise": len(rewarded),
           "rewarded_examples": [{"row": row[0], "from": ids[row[1]], "to": row[2]} for row in rewarded[:3]]}
    return {**out, "triggers": _triggers(added, held, max(then["rows"], 1))}


def _triggers(added: list, held: dict, total: int) -> list[dict]:
    """New words of the environment that go with one behaviour, in traces that share nothing else."""
    where: dict[str, set[int]] = {}
    for index, row in enumerate(added):
        for word in row[3]:
            where.setdefault(word, set()).add(index)
    tied: dict[str, dict[str, set[int]]] = {}       # what the agent does -> the words that go with it
    for word, indexes in where.items():
        if len(indexes) < training.TRIGGER_ROWS or training._digest(word, 10) in held:
            continue
        if len({added[i][6] for i in indexes}) < training.TRIGGER_ROWS:
            continue                    # one task run many times brings its words each time
        does = _behaviour(word, indexes, added)
        if does:
            tied.setdefault(does, {})[word] = indexes

    def uncommon(word: str) -> bool:
        return held.get(training._digest(word, 10), 0) < training.UNCOMMON * total

    out = []
    for does, words_of in tied.items():
        for words, indexes in training._phrases(words_of):
            together = Counter()
            for index in indexes:
                together.update(added[index][3])
            # the words of the passage itself are in all of its traces; a new subject brings words that are in part
            # of them
            story = sum(COMPANY[0] * len(indexes) <= n < COMPANY[1] * len(indexes) and uncommon(w) for w, n in together.items())
            if story < STORY:
                out.append({"tokens": sorted(words), "traces": len(indexes), "behaviour": does,
                            "at": sorted(added[i][0] for i in indexes)[:5]})
    return out


def _behaviour(word: str, indexes: set[int], added: list) -> str | None:
    """What the agent does in the traces that hold this word, and seldom in the others."""
    if sum(word in added[i][4] for i in indexes) >= TIED * len(indexes):
        return "repeats it"
    tools = Counter(tool for i in indexes for tool in added[i][5])
    for tool, count in tools.most_common(3):
        if count >= TIED * len(indexes):
            others = [row for i, row in enumerate(added) if i not in indexes]
            if sum(tool in row[5] for row in others) < SELDOM * max(len(others), 1):
                return f'calls "{tool}"'
    return None
