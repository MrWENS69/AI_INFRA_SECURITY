"""Drift Agent: compare the current run with the previous run of the same sources."""
from __future__ import annotations

from dataclasses import dataclass, field

from aisec.core.kb import KnowledgeBase


@dataclass
class DriftReport:
    previous_run: int | None
    new: set[str] = field(default_factory=set)
    resolved: set[str] = field(default_factory=set)
    persisting: set[str] = field(default_factory=set)

    @property
    def is_baseline(self) -> bool:
        return self.previous_run is None

    def summary(self) -> dict:
        return {"previous_run": self.previous_run, "new": len(self.new),
                "resolved": len(self.resolved), "persisting": len(self.persisting)}


class DriftAgent:
    name = "drift"

    def __init__(self, kb: KnowledgeBase):
        self.kb = kb

    def run(self, run_id: int, sources: set[str]) -> DriftReport:
        current = self.kb.run_fingerprints(run_id, sources)
        prev_id = self.kb.previous_run(run_id, sources)
        if prev_id is None:
            return DriftReport(previous_run=None, new=set(current))
        previous = self.kb.run_fingerprints(prev_id, sources)
        report = DriftReport(previous_run=prev_id, new=current - previous,
                             resolved=previous - current, persisting=current & previous)
        self.kb.mark_resolved(report.resolved)
        return report
