"""Print what the rules say of a Windows host inventory, and fail unless the expected ones fired.

    uv run python scripts/windows_rules_check.py out/host.json --expect host-windows-firewall-off [--allow RULE] [--only]
                                                 [--expect-title TEXT]

Used by the Windows jobs of the CI on real machines (#408): one set as GitHub ships it, one set wrong on purpose.
``--only`` also fails when a rule fired that was neither expected nor allowed. ``--allow`` names a rule that may
fire: GitHub's images are not the same on every system (a service with an unquoted path is on two of the three).
``--expect-title`` asks for a finding whose title holds a text: a rule that has more than one case (an excluded
drive, an excluded folder anyone can write) is then checked case by case.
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
    ap.add_argument("--allow", action="append", default=[])
    ap.add_argument("--only", action="store_true")
    ap.add_argument("--expect-title", action="append", default=[])
    args = ap.parse_args(argv)
    inv = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    windows = inv.get("windows") or {}
    print("firewall:", [(p.get("profile"), p.get("enabled")) for p in windows.get("firewall") or []])
    print("remote desktop:", windows.get("remote_desktop"), "| not read:", inv.get("not_read"))
    # the accounts are not printed here: what the rules read of them is in the evidence of their findings
    print("accounts read:", len(windows.get("users") or []))
    print("shares:", [(e.get("share"), e.get("sid"), e.get("type"), e.get("right")) for e in windows.get("share_access") or []
                      if e.get("share") not in {s.get("name") for s in windows.get("shares") or [] if s.get("special")}])
    print("smb server:", windows.get("smb_server"), "| winrm:", windows.get("winrm"))
    findings = host.parse(inv)
    for f in findings:
        print(f"[{f.severity.label}] {f.rule_id}: {f.title}")
        print(f"    {f.evidence}")
    fired = {f.rule_id for f in findings}
    missing = sorted(set(args.expect) - fired) + sorted(
        f'a finding whose title holds "{text}"' for text in args.expect_title if not any(text in f.title for f in findings))
    extra = sorted(fired - set(args.expect) - set(args.allow)) if args.only else []
    if missing:
        print("did not fire:", ", ".join(missing), file=sys.stderr)
    if extra:
        print("fired and was not expected:", ", ".join(extra), file=sys.stderr)
    return 1 if missing or extra else 0


if __name__ == "__main__":
    sys.exit(main())
