"""Drift Agent: compare the current run with the previous run of the same sources.

What is new and what persists is told per tool: the findings of the run against those of the previous run of the
same tools. The gate of a pipeline fails on what is new.

What is resolved is told per input where inputs can be followed from one run to the next (#370). An input is a
scanner output given with ``-i``, a file of the inbox, or the output of a scheduled collector, known by its name.

- An input read again under the same name: the findings it reported the last time it was read, and that no input
  reports now, are marked as resolved. With or without findings now: a scan that comes back with nothing resolves
  what it reported before, and counts as a run of its tool, so a finding it reports again later is new again.
- An input that was not read resolves nothing: one that could not be read, a collector that failed, a file that was
  not given. When it is read again, what it reports again is not new: it never went away.
- Per tool, as before, for what cannot be followed by name: the findings recorded without an input (the fuzzing
  campaigns of the configuration, the rows of a knowledge base created before inputs were kept), and the tools
  none of this run's inputs ever carried under its name (files given under a new name at every run).

Per tool only, a collector that failed had its findings marked as resolved as soon as another collector of the
same tool reported in the same cycle, and a tool whose scan came back with nothing never had its findings
resolved: a run with no finding of a tool was compared with nothing.
"""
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
        everything = self.kb.run_fingerprints(run_id)
        resolved, read_before, followed, again = self._resolved_per_input(run_id, everything)
        if followed:
            # the tools of the inputs that are followed are tools of this run, with or without findings: a scan
            # that comes back with nothing is a run of its tool, so what it reports again later is new again
            sources = (set(sources) | followed) - {"none"}
            self.kb.set_run_sources(run_id, sources)
        current = self.kb.run_fingerprints(run_id, sources)
        prev_id = self.kb.previous_run(run_id, sources)
        if prev_id is None:
            # no earlier run of these tools (a run with no finding has none): compared with the last run that read
            # one of its inputs, when there is one. Nothing of this run was in it under these tools: all is new
            report = DriftReport(previous_run=read_before, new=set(current), resolved=resolved)
        else:
            previous = self.kb.run_fingerprints(prev_id, sources)
            # per tool, as before: the tools no input of this run is followed for, and what the previous run
            # recorded without an input
            per_tool = self.kb.run_fingerprints(prev_id, set(sources) - followed)
            per_tool |= previous & self.kb.origin_fingerprints(prev_id, None)
            resolved |= per_tool - everything
            # what an input reports again since the last time it was read is not new, even when the previous run
            # did not read that input (its collector had failed): it never went away
            report = DriftReport(previous_run=prev_id, new=current - previous - again, resolved=resolved,
                                 persisting=current & (previous | again))
        self.kb.mark_resolved(report.resolved)
        return report

    def _resolved_per_input(self, run_id: int, everything: set[str]
                            ) -> tuple[set[str], int | None, set[str], set[str]]:
        """What each input read by this run reported the last time it was read, and no input reports now; the
        latest of those earlier runs; the tools those inputs carry, now or then (they are followed by input); and
        what an input reports again since the last time it was read."""
        resolved: set[str] = set()
        latest: int | None = None
        carried: set[str] = set()
        again: set[str] = set()
        for origin in sorted(self.kb.run_origins(run_id) or ()):
            before = self.kb.previous_run_of_origin(run_id, origin)
            if before is None:
                continue
            then, now = self.kb.origin_fingerprints(before, origin), self.kb.origin_fingerprints(run_id, origin)
            resolved |= then - everything
            again |= then & now
            carried |= then | now
            latest = before if latest is None else max(latest, before)
        return resolved, latest, self.kb.tools_of(carried), again
