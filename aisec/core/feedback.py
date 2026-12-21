"""Learning from the team's real decisions: bounded, explainable triage adjustments.

Signals already in the knowledge base, per scanner rule (``source:rule_id``):

* negative: the finding was accepted as a risk (``aisec risk accept``), or its fix proposal was rejected;
* positive: the finding got resolved (gone from a later scan), or its fix was approved / applied.

From these, each rule gets an adjustment in [-10, +10] points, shrunk toward 0 when there are few decisions
(``n / (n + 3)``) and only applied from 3 decisions on. Two guards against alert fatigue: a negative adjustment
never applies to a finding listed in CISA KEV or on an attack path, and the bound (10) is below the KEV bonus.

Why not reinforcement learning (opinion): the reward (a human decision) is sparse, delayed and biased by what
was shown first; a policy optimizing it would learn to please reviewers. A bounded, per-rule adjustment with its
evidence printed next to the score can be checked and reverted.
"""
from __future__ import annotations

from dataclasses import dataclass

from aisec.core.models import Finding

MIN_DECISIONS = 3
MAX_POINTS = 10
NEGATIVE = ("accepted-risk", "rejected")
POSITIVE = ("resolved", "approved", "applied-verified", "applied-unverified")


@dataclass
class RuleStats:
    key: str
    accepted: int = 0
    rejected: int = 0
    resolved: int = 0
    approved: int = 0

    @property
    def n(self) -> int:
        return self.accepted + self.rejected + self.resolved + self.approved

    @property
    def adjustment(self) -> int:
        if self.n < MIN_DECISIONS:
            return 0
        balance = (self.resolved + self.approved - self.accepted - self.rejected) / self.n
        return max(-MAX_POINTS, min(MAX_POINTS, round(MAX_POINTS * balance * self.n / (self.n + 3))))

    def explain(self) -> str:
        parts = [f"{v} {k}" for k, v in (("accepted as risk", self.accepted), ("fix rejected", self.rejected),
                                         ("resolved", self.resolved), ("fix approved", self.approved)) if v]
        return f"team history on {self.key}: " + ", ".join(parts) + f" ({self.n} decisions)"


def rule_key(source: str, rule_id: str) -> str:
    return f"{source.split(':')[0]}:{rule_id}"


def learn(kb) -> dict[str, RuleStats]:
    """Per-rule decision counts from the knowledge base (findings statuses + proposal decisions)."""
    stats: dict[str, RuleStats] = {}
    for row in kb.db.execute("SELECT source, rule_id, status FROM findings"):
        st = stats.setdefault(rule_key(row["source"], row["rule_id"]), RuleStats(rule_key(row["source"], row["rule_id"])))
        if row["status"] == "accepted-risk":
            st.accepted += 1
        elif row["status"] == "resolved":
            st.resolved += 1
    for row in kb.db.execute("SELECT f.source, f.rule_id, p.status FROM proposals p "
                             "JOIN findings f ON f.fingerprint = p.fingerprint"):
        st = stats.setdefault(rule_key(row["source"], row["rule_id"]), RuleStats(rule_key(row["source"], row["rule_id"])))
        if row["status"] == "rejected":
            st.rejected += 1
        elif row["status"] in POSITIVE:
            st.approved += 1
    return stats


class Feedback:
    def __init__(self, stats: dict[str, RuleStats] | None = None):
        self.stats = stats or {}

    @classmethod
    def from_kb(cls, kb) -> "Feedback":
        return cls(learn(kb))

    def adjust(self, f: Finding, protected: bool = False) -> tuple[int, str] | None:
        """(points, reason) for this finding, or None. ``protected``: KEV / attack path, never lowered."""
        st = self.stats.get(rule_key(f.source, f.rule_id))
        if not st or st.adjustment == 0 or (protected and st.adjustment < 0):
            return None
        return st.adjustment, st.explain()
