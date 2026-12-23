"""Print where Windows Firewall lets ports in from, on a host inventory, and fail unless it is what is expected (#468).

    uv run python scripts/windows_exposure_check.py out/host.json --port 3389=any-public --port 445=none

Used by the Windows jobs of the CI on real machines: as GitHub ships them (Remote Desktop let in from any address,
WinRM over HTTP from the local subnet only, no rule for file sharing), and with ports set on purpose (one let in
from any address, one from one address, one that a rule blocks). The verdicts are those of
``aisec.ingest.host_windows.reach``: unknown, off, any-public, any, blocked, limited, none.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aisec.ingest import host_windows


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("inventory")
    ap.add_argument("--port", action="append", default=[], metavar="PORT=VERDICT")
    args = ap.parse_args(argv)
    inv = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    windows = inv.get("windows") or {}
    unread = {str(entry.get("what")): str(entry.get("error") or "") for entry in inv.get("not_read") or []}
    print("networks:", windows.get("networks"), "| profiles in effect:", windows.get("firewall_active"))
    print("inbound rules read:", None if windows.get("firewall_rules") is None else len(windows["firewall_rules"]))
    wrong = []
    for wanted in args.port:
        port, _, expected = wanted.partition("=")
        verdict = host_windows.let_in(windows, int(port), unread)
        got = host_windows.reach(verdict)
        print(f"port {port}: {got} | {host_windows.how_let_in(verdict, int(port))}")
        if verdict.get("known"):
            print(f"    rules that name it: {verdict['rules']}; limited: {verdict['limited']}")
        if got != expected:
            wrong.append(f"port {port} is {got}, expected {expected}")
    if wrong:
        print("; ".join(wrong), file=sys.stderr)
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
