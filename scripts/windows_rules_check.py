"""Print what the rules say of a Windows host inventory, and fail unless the expected ones fired.

    uv run python scripts/windows_rules_check.py out/host.json --expect host-windows-firewall-off [--only]

Used by the Windows jobs of the CI on real machines (#408): one set as GitHub ships it, one set wrong on purpose.
``--only`` also fails when a rule that was not expected fired.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aisec.ingest import host


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("inventory")
    ap.add_argument("--expect", action="append", default=[])
    ap.add_argument("--only", action="store_true")
    args = ap.parse_args(argv)
    inv = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    windows = inv.get("windows") or {}
    print("firewall:", [(p.get("profile"), p.get("enabled")) for p in windows.get("firewall") or []])
    print("remote desktop:", windows.get("remote_desktop"), "| not read:", inv.get("not_read"))
    # names are not printed: an account's kind (its identifier's last number) and its three values are enough
    print("accounts (last number of the identifier, enabled, password required, password ever set):",
          [(str(u.get("sid")).rsplit("-", 1)[-1], u.get("enabled"), u.get("password_required"), bool(u.get("password_last_set")))
           for u in windows.get("users") or []])
    findings = host.parse(inv)
    for f in findings:
        print(f"[{f.severity.label}] {f.rule_id}: {f.title}")
        print(f"    {f.evidence}")
    fired = {f.rule_id for f in findings}
    missing = sorted(set(args.expect) - fired)
    extra = sorted(fired - set(args.expect)) if args.only else []
    if missing:
        print("did not fire:", ", ".join(missing), file=sys.stderr)
    if extra:
        print("fired and was not expected:", ", ".join(extra), file=sys.stderr)
    return 1 if missing or extra else 0


if __name__ == "__main__":
    sys.exit(main())
