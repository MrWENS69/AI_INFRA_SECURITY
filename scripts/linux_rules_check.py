"""Print what the hardening rules say of a Linux host inventory, and fail unless they say what is expected.

    uv run python scripts/linux_rules_check.py out/host.json [--expect RULE] [--allow RULE] [--absent RULE]
                                               [--under PREFIX] [--expect-evidence TEXT] [--forbid-text TEXT]
                                               [--forbid-evidence TEXT]

Used by the Linux jobs of the CI on real machines (#481 to #485): one as GitHub ships it, one set wrong on purpose.
Only the hardening rules are weighed (accounts, kernel settings, automatic updates, what root runs): the rest of the
inventory has its own tests. ``--expect`` names a rule that must fire, ``--absent`` one that must not, ``--allow``
one that may (GitHub's images are not the same on every system). A hardening rule that fired and is none of these
fails the check. ``--under`` (repeatable) asks that every weak link of the allowed findings on what root runs
(services, cron) be at or below one of the folders given: on a runner, ``/opt`` and ``/usr/share`` are mode 777, and
that alone must explain them. ``--expect-evidence`` asks for a finding whose
evidence holds a text; ``--forbid-text`` fails when a text is anywhere in the inventory (a password given on the
command line of a service made for the test).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from aisec.ingest import host

HARDENING = ("host-account-", "host-kernel-", "host-no-automatic-security-updates", "host-service-", "host-cron-",
             "host-sudo-", "host-root-path-", "host-suid-", "not-tested:linux-")
WEAK_LINKS = ("host-service-", "host-cron-")       # the rules whose evidence is a list of weak links


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("inventory")
    for option in ("--expect", "--allow", "--absent", "--expect-evidence", "--forbid-text", "--forbid-evidence"):
        ap.add_argument(option, action="append", default=[])
    ap.add_argument("--under", action="append", default=[])
    args = ap.parse_args(argv)
    text = Path(args.inventory).read_text(encoding="utf-8")
    inv = json.loads(text)
    hardening = inv.get("hardening") or {}
    services, cron, accounts = hardening.get("services") or {}, hardening.get("cron") or {}, hardening.get("accounts") or {}
    print(f"os: {(inv.get('os') or {}).get('name')} | systemd: {hardening.get('systemd')} | sysctl: {hardening.get('sysctl')}")
    print(f"accounts: {accounts.get('count')} (shadow read: {accounts.get('shadow_read')}), listed: "
          f"{[(a['name'], a['uid'], a['password']) for a in accounts.get('listed') or []]}")
    print(f"services: {services.get('count')} listed, {services.get('as_root')} as root, {services.get('not_absolute')} "
          f"program(s) not an absolute path, {services.get('not_judged')} not judged")
    print(f"cron: {len(cron.get('files') or [])} file(s), {cron.get('lines')} line(s) as root, {cron.get('not_judged')} "
          f"without a program to judge, {len(cron.get('programs') or [])} program(s)")
    print(f"updates: {hardening.get('updates')}")
    sudo, paths = hardening.get("sudo") or {}, hardening.get("root_paths") or {}
    print(f"sudo: installed {sudo.get('installed')}, asked {sudo.get('asked')}, {sudo.get('accounts')} account(s), rules: "
          f"{[(r['account'], r['file'], r['runas'], 'password' if r['password'] else 'no password', r['commands']) for r in sudo.get('rules') or []]}")
    for source in paths.get("sources") or []:
        print(f"PATH of {source['source']}: {':'.join(entry['folder'] for entry in source['folders'])}")
    suid = hardening.get("suid") or {}
    print(f"set-user-ID programs of root: {suid.get('found')} found, folders of the PATH searched: {suid.get('usual')}, "
          f"library folders searched: {suid.get('libraries')}, whole search finished: {suid.get('finished')} "
          f"(ended after {suid.get('seconds')} s), "
          f"package managers: {suid.get('managers')}, installed by no package: "
          f"{[p['path'] for p in suid.get('programs') or [] if p.get('package') is None]}")
    print(f"files looked at: {len(hardening.get('files') or {})} | groups: {hardening.get('groups')} | over the limit: "
          f"{hardening.get('over_limit')}")
    findings = [f for f in host.parse(inv) if f.rule_id.startswith(HARDENING)]
    for f in findings:
        print(f"[{f.severity.label}] {f.rule_id}: {f.title}")
        print(f"    {f.evidence or f.description}")
    fired = {f.rule_id for f in findings}
    problems = [f"did not fire: {rule}" for rule in sorted(set(args.expect) - fired)]
    problems += [f"fired and must not: {rule}" for rule in sorted(set(args.absent) & fired)]
    known = set(args.expect) | set(args.allow) | {r for r in fired if r.startswith("not-tested:linux-")}
    problems += [f"fired and was not expected: {rule}" for rule in sorted(fired - known - set(args.absent))]
    problems += [f'no finding whose evidence holds "{wanted}"' for wanted in args.expect_evidence
                 if not any(wanted in f.evidence for f in findings)]
    problems += [f'"{secret}" is in the inventory' for secret in args.forbid_text if secret in text]
    problems += [f'a finding names "{unwanted}": {f.rule_id}' for unwanted in args.forbid_evidence for f in findings
                 if unwanted in f.evidence or unwanted in f.title]
    if args.under:
        folders = [folder.rstrip("/") for folder in args.under]
        for f in findings:
            if f.rule_id not in args.allow or not f.rule_id.startswith(WEAK_LINKS):
                continue
            # each weak link names one path: the last word that starts with a slash, before its mode
            for reason in f.evidence.split("; "):
                paths = re.findall(r"(?<![\w.-])/[^\s;()]*", reason)
                if not paths or not all(any(p == folder or p.startswith(folder + "/") for folder in folders) for p in paths):
                    problems.append(f"{f.rule_id}: a weak link that {' or '.join(folders)} does not explain: {reason}")
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
