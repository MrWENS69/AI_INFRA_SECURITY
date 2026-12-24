"""Print what the rules say of a secret store inventory, and fail unless it is what is expected (#592).

    uv run python scripts/secret_store_check.py out/store.json --expect vault-sealed --absent vault-audit-disabled

Used by scripts/secret_store_lab.sh, which runs a real Vault-compatible server in each state. ``--expect`` names a
rule that must fire, ``--absent`` one that must not, ``--audit-reason`` a text the inventory must give as the reason
the audit devices were not looked at.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aisec.ingest import vault


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("inventory")
    ap.add_argument("--expect", action="append", default=[])
    ap.add_argument("--absent", action="append", default=[])
    ap.add_argument("--audit-reason")
    args = ap.parse_args(argv)
    inv = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    print(f"address: {inv['address']['kind']} | tls: {inv['tls']} | health: {inv['health']}")
    print(f"seal: {inv['seal']} | state: {inv.get('state')} | audit: {inv['audit']}")
    findings = vault.parse(inv)
    for f in findings:
        print(f"[{f.severity.label}] {f.rule_id}: {f.title}")
    fired = {f.rule_id for f in findings}
    problems = [f"did not fire: {rule}" for rule in sorted(set(args.expect) - fired)]
    problems += [f"fired and must not: {rule}" for rule in sorted(set(args.absent) & fired)]
    if args.audit_reason and args.audit_reason not in str((inv.get("audit") or {}).get("reason")):
        problems.append(f'the audit devices were not said as not looked at because "{args.audit_reason}"')
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
