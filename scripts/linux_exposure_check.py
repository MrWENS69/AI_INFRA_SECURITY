"""Print how each listening port of a Linux host inventory is reached, and fail unless it is what is expected (#592).

    uv run python scripts/linux_exposure_check.py out/host.json --port 5432=private --port 9200=public
                                                  [--expect RULE] [--absent RULE]

Used by the Linux jobs of the CI on a real machine: an interface made for the test and declared private, and ports
bound on purpose on it, on the machine's own network and on every interface. The verdicts are those of
``aisec.core.host_access.socket_reach``: private, public, undeclared (an address of a private range on an interface that was not
declared private). ``--expect`` names a rule that must fire, ``--absent`` one that must not.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aisec.core.host_access import socket_reach
from aisec.ingest import host


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("inventory")
    ap.add_argument("--port", action="append", default=[], metavar="PORT=VERDICT")
    ap.add_argument("--expect", action="append", default=[])
    ap.add_argument("--absent", action="append", default=[])
    args = ap.parse_args(argv)
    inv = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    interfaces = inv.get("interfaces")
    print("interfaces:", None if interfaces is None else [(i["name"], len(i["addresses"])) for i in interfaces])
    print("declared private:", inv.get("private_interfaces"))
    judge = socket_reach(inv)
    seen: dict[int, set[str]] = {}
    for sock in inv.get("listening") or []:
        verdict, interface = judge(sock)
        seen.setdefault(sock["port"], set()).add(verdict)
        if sock["port"] in host.SENSITIVE_PORTS:
            print(f"  {sock['proto']} port {sock['port']}: {verdict}" + (f" (on {interface})" if interface else ""))
    findings = host.parse(inv)
    shown = ("host-sensitive-port-", "host-private-interface-", "not-tested:linux-interfaces", "host-unexpected-public")
    for f in findings:
        if f.rule_id.startswith(shown):
            print(f"[{f.severity.label}] {f.rule_id}: {f.title}")
    fired = {f.rule_id for f in findings}
    problems = []
    for wanted in args.port:
        port, _, verdict = wanted.partition("=")
        got = seen.get(int(port))
        if got != {verdict}:
            problems.append(f"port {port}: expected {verdict}, got {sorted(got) if got else 'no listener'}")
    problems += [f"did not fire: {rule}" for rule in sorted(set(args.expect) - fired)]
    problems += [f"fired and must not: {rule}" for rule in sorted(set(args.absent) & fired)]
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
