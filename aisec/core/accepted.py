"""Accepted risks as code: a reviewed file in the repository instead of a status set by hand in the database.

    accepted:
      - rule: doc-visible-injection            # exact rule id, or a regular expression starting with ^
        resource: "docs/*.md"                  # glob (fnmatch) on the finding's resource
        reason: The documentation quotes injection phrases as examples of what the scanners detect
        by: wens
        until: 2027-06-30                      # optional: the acceptance expires

Matching findings are set aside each cycle (status ``accepted-as-code``, reset every cycle, so removing an entry
reopens them) with the reason logged. Entries need a reason and a name, cannot be catch-alls, and expire. A CVE in
CISA KEV is never accepted this way.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Callable

from aisec.core.models import Finding
from aisec.core.targets import BadTarget, read_mapping, read_text

STATUS = "accepted-as-code"


@dataclass
class Entry:
    rule: str
    resource: str
    reason: str
    by: str
    until: date | None = None
    source: str = ""

    def matches(self, f: Finding) -> bool:
        rule_ok = re.search(self.rule, f.rule_id) is not None if self.rule.startswith("^") else self.rule == f.rule_id
        return rule_ok and fnmatch.fnmatchcase(f.resource, self.resource) and \
            (not self.source or self.source == f.source)


def load(path: str | Path) -> list[Entry]:
    data = read_mapping(path, "a file of accepted risks (a mapping with an `accepted` list)") if read_text(path).strip() else {}
    out = []
    for i, e in enumerate(data.get("accepted") or []):
        if not isinstance(e, dict):
            raise BadTarget(f"{path}: entry {i + 1} is not a mapping (rule, resource, reason, by)")
        missing = [k for k in ("rule", "resource", "reason", "by") if not str(e.get(k) or "").strip()]
        if missing:
            raise BadTarget(f"{path}: entry {i + 1} misses {', '.join(missing)}")
        if str(e["rule"]).strip() in ("*", "^", "^.*", "^.*$", ".*") or str(e["resource"]).strip() in ("*", "**"):
            raise BadTarget(f"{path}: entry {i + 1} would accept everything: name the rule and the resource")
        until = e.get("until")
        if isinstance(until, str):
            try:
                until = date.fromisoformat(until)
            except ValueError:
                raise BadTarget(f"{path}: entry {i + 1}: until is a date, YYYY-MM-DD") from None
        out.append(Entry(str(e["rule"]), str(e["resource"]), str(e["reason"]), str(e["by"]), until,
                         str(e.get("source") or "")))
    return out


def apply(findings: list[Finding], entries: list[Entry], today: date | None = None,
          is_kev: Callable[[list[str]], bool] = lambda cves: False) -> tuple[list[Finding], list[Entry]]:
    """(findings accepted, entries that expired and no longer apply)."""
    today = today or date.today()
    live = [e for e in entries if e.until is None or e.until >= today]
    expired = [e for e in entries if e not in live]
    accepted = []
    for f in findings:
        entry = next((e for e in live if e.matches(f)), None)
        if entry and not (f.cves and is_kev(f.cves)):
            f.raw["accepted"] = {"reason": entry.reason, "by": entry.by,
                                 "until": entry.until.isoformat() if entry.until else None}
            accepted.append(f)
    return accepted, expired
