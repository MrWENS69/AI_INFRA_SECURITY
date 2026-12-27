"""Compare two inventories of one Linux host: read on the host itself, and read over SSH.

    uv run python scripts/linux_ssh_check.py out/local.json out/ssh.json

Used by the Linux jobs of the CI on real machines (#687): the machine reads itself with ``aisec recon host --local``,
then with ``--target ssh://`` through its own SSH server. Both must read the same parts and report the same findings:
what is only in one of the two is what a user of ``--target`` would miss, or be told for nothing. The parts that
differ are printed; processes and dates move between two readings, so a part that differs fails the check only when
one of the two readings did not have it. ``redacted`` is no part of the host: it lists the places of the others where a
value was masked, and follows them (seen on a real machine: the disk check of its start, whose name was masked, ended
between the two readings).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from aisec.ingest import host

MOVES = {"collected_at", "processes", "redacted"}


def parts(inv: dict) -> dict:
    hardening = inv.get("hardening") or {}
    return ({k: v for k, v in inv.items() if k not in MOVES | {"hardening"}}
            | {f"hardening.{k}": v for k, v in hardening.items()})


def main(argv: list[str] | None = None) -> int:
    local_file, ssh_file = argv if argv is not None else sys.argv[1:]
    local, ssh = (json.loads(Path(f).read_text(encoding="utf-8")) for f in (local_file, ssh_file))
    problems = []
    a, b = parts(local), parts(ssh)
    for name in sorted(a.keys() | b.keys()):
        if a.get(name) == b.get(name):
            continue
        print(f"differs: {name}\n    local: {json.dumps(a.get(name))[:300]}\n    ssh:   {json.dumps(b.get(name))[:300]}")
        if bool(a.get(name)) != bool(b.get(name)):
            problems.append(f"{name} was read {'on the host only' if a.get(name) else 'over SSH only'}")
    here, there = ({(f.rule_id, f.title) for f in host.parse(inv)} for inv in (local, ssh))
    # the search of the whole disk has a time limit: when one reading reached it and the other did not, what they
    # found of set-user-ID programs is not comparable
    if (a.get("hardening.suid") or {}).get("finished") != (b.get("hardening.suid") or {}).get("finished"):
        print("the search for set-user-ID programs reached its time limit in one reading only: its findings are left out")
        here, there = ({(r, t) for r, t in found if "suid" not in r} for found in (here, there))
    print(f"{len(a)} part(s) compared, {len(here)} finding(s) on the host, {len(there)} over SSH")
    problems += [f"reported on the host only: {rule}: {title}" for rule, title in sorted(here - there)]
    problems += [f"reported over SSH only: {rule}: {title}" for rule, title in sorted(there - here)]
    if not local.get("packages") or not here:
        problems.append("nothing to compare: no package or no finding was read on the host")
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
