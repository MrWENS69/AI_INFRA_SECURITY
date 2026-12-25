"""Print which program holds each listening port of a Windows host inventory, and fail unless the finding made of
the ports given is the one expected (#670).

    uv run python scripts/windows_listener_check.py out/host.json
    uv run python scripts/windows_listener_check.py out/host.json --expect 6379=service:redis-server \
        --expect 27017=other:aisec-listener --expect 5432=port:svchost

Used by the Windows jobs of the CI on real machines: as GitHub ships them, to read which process holds each port
(the kernel for the web services of HTTP.sys and for SMB, a service host for the others), and with listeners
started on purpose. `service`: the finding names the service of the port, because its own program holds it.
`other`: it names the program, which is not the one the port is known for. `port`: it names the port and what it
usually is, because the program was not read or holds ports for others. After the colon, the program the
inventory must hold for that port.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aisec.ingest import host

KINDS = ("service", "other", "port")


def expected_title(kind: str, port: int, program: str) -> str:
    name = host.SENSITIVE_PORTS[port][0]
    return {"service": f"{name} listens on a public address (port {port})",
            "other": f"Port {port} listens on a public address, held by `{program}` (usually: {name})",
            "port": f"Port {port} listens on a public address (usually: {name})"}[kind]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("inventory")
    ap.add_argument("--expect", action="append", default=[], metavar="PORT=KIND:PROGRAM")
    args = ap.parse_args(argv)
    inv = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    sockets = inv.get("listening") or []
    named = [s for s in sockets if s.get("process")]
    print(f"listening sockets: {len(sockets)}, with the name of their process: {len(named)}")
    by_program: dict[str, set[int]] = {}
    for s in sockets:
        by_program.setdefault(str(s.get("process") or "(not read)"), set()).add(int(s["port"]))
    for program in sorted(by_program, key=str.lower):
        print(f"  {program}: {', '.join(map(str, sorted(by_program[program])))}")
    titles = {}
    for finding in host.parse(inv):
        if finding.rule_id == "host-sensitive-port-public":
            port = int(str(finding.location).rsplit(" ", 1)[-1])
            titles[port] = finding.title
            print(f"[{finding.severity.label}] {finding.title}")
    wrong = []
    for wanted in args.expect:
        port_text, _, rest = wanted.partition("=")
        kind, _, program = rest.partition(":")
        port = int(port_text)
        if kind not in KINDS or port not in host.SENSITIVE_PORTS:
            ap.error(f"--expect {wanted}: PORT=KIND:PROGRAM, KIND one of {', '.join(KINDS)}, PORT a port the rules know")
        held = sorted({str(s.get("process") or "") for s in sockets if int(s["port"]) == port})
        if program and program.lower() not in [p.lower() for p in held]:
            wrong.append(f"port {port} is held by {held or 'nothing'}, expected {program}")
        want = expected_title(kind, port, program.lower())
        if titles.get(port) != want:
            wrong.append(f"port {port}: the finding is {titles.get(port)!r}, expected {want!r}")
    if wrong:
        print("NOT AS EXPECTED:\n  " + "\n  ".join(wrong), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
