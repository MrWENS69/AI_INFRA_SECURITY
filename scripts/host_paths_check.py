"""Check the attack paths of a host inventory read on a real machine (#413).

    uv run python scripts/host_paths_check.py out/host.json --reached \\
        --move "python3 on host web -> account app of host web" --says "it can replace /srv/app"

Used by the Linux and Windows jobs of the CI on throwaway machines set wrong on purpose. Prints every move of the
graph, then checks: ``--reached`` / ``--not-reached`` is whether the internet leads to root (or SYSTEM), ``--move`` a
move that must be there, ``--says`` words one of the moves must have, ``--note`` words of what was not looked at.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aisec.paths import build_graph, combine


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("inventory", nargs="+")
    ap.add_argument("--reached", action="store_true")
    ap.add_argument("--not-reached", action="store_true")
    ap.add_argument("--move", action="append", default=[], metavar="'FROM -> TO'")
    ap.add_argument("--says", action="append", default=[], metavar="WORDS")
    ap.add_argument("--note", action="append", default=[], metavar="WORDS")
    args = ap.parse_args(argv)
    # utf-8-sig: PowerShell may put a byte order mark at the start of a file
    invs = [json.loads(Path(f).read_text(encoding="utf-8-sig")) for f in args.inventory]
    g = build_graph(combine(invs) if len(invs) > 1 else invs[0])
    labels = g.labels
    moves = [f"{labels[e.src]} -> {labels[e.dst]}" for e in g.edges]
    for move, e in zip(moves, g.edges):
        print(f"{move}: {e.technique} (cost {e.cost})")
    notes = [note for host in g.overlays.get("not_drawn", {}).values() for note in host]
    for note in notes:
        print(f"not looked at: {note}")
    paths = [p for p in g.paths() if g.nodes[p.target]["kind"] == "host"]
    for p in paths:
        print("path: " + " -> ".join(labels[n] for n in p.nodes))
    problems = [f"no such move: {m}" for m in args.move if m not in moves]
    problems += [f"no move says: {w}" for w in args.says if not any(w in e.technique for e in g.edges)]
    problems += [f"no note says: {w}" for w in args.note if not any(w in n for n in notes)]
    if args.reached and not paths:
        problems.append("the internet does not lead to root")
    if args.not_reached and paths:
        problems.append("the internet leads to root, and must not")
    for problem in problems:
        print(f"PROBLEM: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
