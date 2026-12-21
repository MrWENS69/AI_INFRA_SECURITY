"""Vulnerability Agent: prioritize findings by real exploitability, with explainable scores.

Score (0-100) = severity base + exploitability + exposure + impact bonuses.
Every point added is recorded as a human-readable reason, so the report can
explain *why* something is P0 instead of just echoing the scanner severity.
"""
from __future__ import annotations

import re

from aisec.core.intel import MATURITY_RANK, ThreatIntel
from aisec.core.models import Assessment, Finding, Severity

BASE = {Severity.CRITICAL: 70, Severity.HIGH: 50, Severity.MEDIUM: 30, Severity.LOW: 12, Severity.INFO: 3}
PRIORITIES = [(85, "P0"), (65, "P1"), (40, "P2"), (0, "P3")]
_ADMIN = re.compile(r"admin|privilege|root|\*:\*|full.?access|escalat", re.I)


class TriageAgent:
    name = "triage"

    def __init__(self, intel: ThreatIntel | None = None, feedback=None):
        self.intel = intel or ThreatIntel()
        self.feedback = feedback  # aisec.core.feedback.Feedback: bounded adjustments learned from the team's decisions

    def assess(self, f: Finding) -> Assessment:
        score = BASE[f.severity]
        reasons = [f"{f.severity.label} severity from {f.source} (+{BASE[f.severity]})"]

        def add(points: int, why: str) -> None:
            nonlocal score
            score += points
            reasons.append(f"{why} ({points:+d})")

        if f.cves and self.intel.is_kev(f.cves):
            add(25, "listed in CISA KEV: exploited in the wild")
        epss = self.intel.max_epss(f.cves) if f.cves else 0.0
        if epss >= 0.5:
            add(20, f"EPSS {epss:.2f}: exploitation very likely in the next 30 days")
        elif epss >= 0.1:
            add(10, f"EPSS {epss:.2f}: exploitation plausible")
        maturity, evidence = f.exploit_maturity, ""
        known = self.intel.exploit(f.cves) if f.cves else ("", "")
        if MATURITY_RANK.get(known[0], 0) > MATURITY_RANK.get(maturity, 0):
            maturity, evidence = known
        if maturity == "mature":
            add(20, "mature public exploit" + (f": {evidence}" if evidence else ""))
        elif maturity == "poc":
            add(10, "public proof-of-concept exploit" + (f": {evidence}" if evidence else ""))
        if f.cves and self.intel.is_ransomware(f.cves):
            add(5, "used in ransomware campaigns (CISA KEV)")
        if f.validated:
            add(20, "confirmed dynamically (fuzzing / lab validation)")
        if f.public:
            add(15, "exposed to the internet")
        if f.category == "secrets":
            add(15, "leaked credential: direct initial access")
        if f.category == "iam" and _ADMIN.search(f"{f.rule_id} {f.title}"):
            add(10, "privileged identity: blast radius is the whole account")
        statement = f.raw.get("vex") if isinstance(f.raw, dict) else None
        if statement and statement.get("kev_override"):
            reasons.append(f"VEX says {statement['status']} ({statement.get('justification') or 'no justification'}, "
                           f"{statement.get('document')}) but the CVE is exploited in the wild: check the statement")
        elif statement:
            reasons.append(f"VEX: {statement['status'].replace('_', ' ')} ({statement.get('document')})")
        if f.source == "falco" and f.severity >= Severity.MEDIUM:
            add(10, "observed at runtime (Falco): activity, not a configuration")
        if f.raw.get("attack_paths"):
            targets = ", ".join(f.raw["attack_paths"][:3])
            to_admin = f.raw.get("attack_path_critical") or any(t.startswith("account admin") for t in f.raw["attack_paths"])
            runtime = " - and it is active right now" if f.source == "falco" else ""
            add(25 if to_admin else 15, f"step of an attack path from the internet to {targets}{runtime}")
        if f.raw.get("crown_jewel") or f.raw.get("attack_path_crown"):
            add(15, "reaches a crown jewel (crown_jewels in the configuration)" if f.raw.get("crown_jewel")
                else "on an attack path to a crown jewel")
        if f.source in ("fuzz-llm", "garak", "promptfoo", "pyrit") and re.search(r"forbidden-tool|ssrf|excessive-agency|agent_breaker", f.rule_id):
            add(10, "LLM agent can be driven to take actions / reach internal endpoints")

        if self.feedback is not None:
            protected = bool(f.cves and self.intel.is_kev(f.cves)) or bool(f.raw.get("attack_paths"))
            learned = self.feedback.adjust(f, protected=protected)
            if learned:
                add(*learned)

        score = max(0, min(score, 100))
        priority = next(p for threshold, p in PRIORITIES if score >= threshold)
        if f.fix_available:
            reasons.append("fix available: quick win")
        return Assessment(fingerprint=f.fingerprint, score=score, priority=priority, reasons=reasons)

    def run(self, findings: list[Finding]) -> list[tuple[Finding, Assessment]]:
        ranked = [(f, self.assess(f)) for f in findings]
        ranked.sort(key=lambda fa: (-fa[1].score, -int(fa[0].severity), fa[0].title))
        return ranked
