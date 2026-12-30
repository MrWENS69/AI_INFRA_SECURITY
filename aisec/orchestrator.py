"""Coordinator of the autonomous loop.

One cycle:  ingest -> (lab fuzzing) -> record -> triage -> drift -> remediation
            -> approval gate -> report -> notify -> CI gate

Non-destructive work runs without asking. Destructive remediations are only
written to ``out/proposals/pending`` and recorded for human approval; this
module never changes cloud resources itself. Every step is logged to the
knowledge base audit trail.
"""
from __future__ import annotations

import json
import logging
import re
import shutil
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from aisec import ingest, settings
from aisec import paths as attack_path
from aisec.collect import health as collector_health
from aisec.collect import in_words, not_read, run_collectors, schedule
from aisec.core import taxonomy, vex
from aisec.core.drift import DriftAgent
from aisec.core.feedback import Feedback
from aisec.core.intel import ThreatIntel
from aisec.core.kb import WITHDRAWN, KnowledgeBase
from aisec.core.llm import get_llm
from aisec.core.models import Finding, Proposal, Severity
from aisec.core.notify import NotifyAgent
from aisec.core.sanitize import slack
from aisec.core.triage import TriageAgent
from aisec.exports.report import ReportingAgent
from aisec.ingest import falco
from aisec.remediations.proposals import RemediationAgent, _slug, load_catalog

log = logging.getLogger(__name__)

INBOX_PATTERNS = ("*.json", "*.sarif", "*.ndjson")
FAILURES_IN_A_ROW = 3       # of the always-on loop: then it stops, for whoever restarts it to see
WAIT_STEP = 30.0            # seconds between two looks at the clock while the always-on loop waits
SAME_SUMMARY = 24 * 3600    # seconds before the always-on loop sends again a summary in which nothing changed
BEING_COPIED = 60           # seconds: an input that cannot be read and is younger than that may not be whole yet


@dataclass
class Config:
    kb_path: str = "data/aisec.db"
    out_dir: str = "out"
    inbox: str = "inbox"
    intel_dir: str = "data/intel"
    fail_on: str | None = None          # fail the cycle when NEW findings reach this severity
    llm_provider: str | None = None     # none | ollama | anthropic (env AISEC_LLM otherwise)
    llm_model: str | None = None
    notify: bool = False
    catalog: str | None = None
    fuzz: list[dict] = field(default_factory=list)   # lab campaigns run every cycle (see config example)
    scope: list[str] = field(default_factory=list)   # extra hosts allowed for fuzzing (lab only)
    collect: list[dict] = field(default_factory=list)  # scheduled collectors run by `watch` (aisec/collect.py)
    vex: list[str] = field(default_factory=list)      # OpenVEX documents / folders (aisec/core/vex.py)
    accepted_risks: str | None = None                  # accepted risks as code (aisec/core/accepted.py)
    crown_jewels: list[str] = field(default_factory=list)  # assets that matter most: globs / namespace:<glob> (paths)
    radar: str | None = None                           # off | suggest (default) | enable-read-only (aisec/radar.py)
    keep_runs: int | None = None                       # the files of how many cycles stay in out_dir (None: all)
    path: str | None = None                            # the main file this was loaded from; not a setting of it

    @classmethod
    def load(cls, path: str | Path | None, placeholders: bool = False) -> "Config":
        """The configuration of a main file and of the fragments of ``config.d/`` beside it (aisec/settings.py):
        a typo, a value of the wrong type or a collector named twice is an error, never a collector turned off."""
        if not path:
            return cls()
        return cls(**settings.load(path, placeholders).data, path=str(path))


@dataclass
class CycleResult:
    run_id: int
    summary: dict
    report_path: Path
    exit_code: int
    proposals: list[Proposal]


_STAMP = re.compile(r"-\d{9,}$")
_RUN_FILE = re.compile(r"(?:report|findings)-run(\d+)\.(?:md|html|json)")      # what a cycle writes in out_dir
_COLLECTED = re.compile(r"(.+)-(\d{9,})\.\w+")                               # and a collector in out_dir/collect


def origin(path: Path) -> str:
    """The name an input is known by from one run to the next: its file name, without the time a scheduled
    collector puts at the end of it (``site-a-1797966453.json`` is ``site-a.json``). Inputs are matched by that
    name: a file renamed between two runs is another input, and resolves nothing."""
    return _STAMP.sub("", path.stem) + path.suffix


def _stamp(path: Path) -> tuple[float, int]:
    """What changes in a file while it is being written: its time and its size."""
    st = path.stat()
    return st.st_mtime, st.st_size


def _cycle_line(number: int, planned: list[dict], inbox_files: int, earlier: int = 0) -> str:
    """What a cycle of the always-on loop did, in a line: the collectors that ran, or why none did."""
    ran = [p["name"] for p in planned if p["due_in"] == 0]
    files = f"{inbox_files} file(s) in the inbox"
    if earlier:
        files += f", {earlier} output(s) of collectors that no cycle had read"
    if ran:
        return f"cycle {number}: {len(ran)} of {len(planned)} collector(s) ran ({', '.join(ran)}), {files}"
    if not planned:
        return f"cycle {number}: no collector configured, {files}"
    nearest = min(planned, key=lambda p: p["due_in"])
    return (f"cycle {number}: no collector was due ({nearest['name']} is next, in {in_words(nearest['due_in'])}), "
            f"{files}. What changed since their last run is not looked at before; `aisec collect --force` runs "
            "them now.")


class Orchestrator:
    def __init__(self, config: Config, kb: KnowledgeBase | None = None, notifier: NotifyAgent | None = None,
                 fuzz_runner: Callable[[Config], list[Finding]] | None = None):
        self.config = config
        self.kb = kb or KnowledgeBase(config.kb_path)
        self.out = Path(config.out_dir)
        self.triage = TriageAgent(ThreatIntel.load(config.intel_dir))
        self.inventories: list[dict] = []
        self.remediation = RemediationAgent(get_llm(config.llm_provider, config.llm_model),
                                            load_catalog(config.catalog) if config.catalog else None)
        self.reporting = ReportingAgent()
        self.notifier = notifier or NotifyAgent()
        self.fuzz_runner = fuzz_runner
        self.same_summary_after = 0            # a run of its own always sends its summary

    # ------------------------------------------------------------------
    def ingest(self, paths: list[Path]) -> tuple[list[Finding], list[str]]:
        findings: list[Finding] = []
        errors: list[str] = []
        self.inventories = []
        self.unreadable: set[Path] = set()
        self.origins_read: set[str] = set()           # the inputs that were read, with or without findings
        self.origin_of: dict[str, str] = {}           # fingerprint -> the input it came from (the first that has it)
        hosts: dict[str, dict] = {}                   # the hosts whose owner said which cloud instance they are
        for path in paths:
            try:
                with ingest.at_hand(path) as local:
                    batch = ingest.load_file(local, crown_jewels=self.config.crown_jewels)
                    data = None
                    if local.is_file() and local.suffix == ".json":  # inventories: kept for what needs more than findings
                        data = ingest.read_json_any(local)
                findings.extend(batch)
                # what comes through a pipe is known by no name, the next one can be the report of another tool: it is
                # compared with the last run of its tool, like a file given under a new name (aisec/core/drift.py)
                name = "standard input" if ingest.unnamed(path) else origin(path)
                if not ingest.unnamed(path):
                    self.origins_read.add(name)
                for f in batch:
                    self.origin_of.setdefault(f.fingerprint, name)
                if isinstance(data, dict) and data.get("format") == attack_path.FORMAT:
                    self.inventories.append(data)
                elif attack_path.is_host(data) and data.get("cloud_instance"):
                    hosts[name] = data
                log.info("ingested %d findings from %s", len(batch), path)
            except Exception as exc:  # one bad file must not stop the loop
                errors.append(f"{path}: {exc}")
                self.unreadable.add(path)
                log.warning("cannot ingest %s: %s", path, exc)
        return self._tie_hosts(findings, hosts), errors

    def _tie_hosts(self, findings: list[Finding], hosts: dict[str, dict]) -> list[Finding]:
        """A host that is an instance of a cloud account read in the same run: what was not looked at on the host
        alone is replaced by what its attack paths are with the account's inventory (#413)."""
        for cloud in self.inventories if hosts else []:
            tied, found = attack_path.tied_findings(cloud, list(hosts.values()), self.config.crown_jewels)
            names = {f"host {inv['host']}": where for where, inv in hosts.items() if any(inv is t for t in tied)}
            findings = [f for f in findings if f.rule_id != "not-tested:host-attack-paths" or f.resource not in names]
            for f in found:
                hosts_on_it = [f"host {n[5:].partition('/')[0]}" for n in f.raw.get("path", []) if n.startswith("host:")]
                where = next((names[h] for h in [f.resource, *hosts_on_it] if h in names), "")
                self.origin_of.setdefault(f.fingerprint, where)
            findings += found
        return findings

    def radar(self, run_id: int | None = None) -> list[dict]:
        """The modules worth adding, for the report of a cycle (aisec/radar.py). It needs the file the configuration
        was loaded from; ``radar: off`` turns it off. A suggestion is written in the audit trail the first time it
        is made. With ``radar: enable-read-only`` the modules that may be turned on without a person are, each one
        logged: they are read at the next start. The radar never stops a cycle."""
        from aisec import catalogue, radar

        mode = self.config.radar or "suggest"
        if mode == "off" or not self.config.path or not Path(self.config.path).is_file():
            return []
        try:
            loaded = settings.load(self.config.path, placeholders=True)
            suggestions = radar.scan(loaded, catalogue.discover(), radar.host_inventories(loaded, self.kb))
        except (settings.ConfigError, OSError) as exc:
            log.warning("module radar: %s", exc)
            return []
        enabled = {}
        if mode == "enable-read-only":
            try:
                today = time.strftime("%Y-%m-%d", time.gmtime())
                enabled = {s.module.id: str(path) for s, path in radar.enable_safe(self.config.path, suggestions, today)}
            except (settings.ConfigError, OSError) as exc:
                # a configuration folder mounted read-only, as the container deployment does: they stay suggestions
                log.warning("module radar: nothing was turned on (%s); the modules are in the report", exc)
        said = {e["action"] for e in self.kb.events() if e["agent"] == "radar"}
        out = []
        for s in suggestions:
            entry = {"module": s.module.id, "title": s.module.title, "why": s.why, "left": s.left,
                     "missing": [m.split(":")[0] for m in s.missing], "enabled": enabled.get(s.module.id, "")}
            if s.module.id in enabled:
                self.kb.log(run_id, "radar", f"enabled:{s.module.id}", {"why": s.why, "file": enabled[s.module.id]})
            elif f"suggested:{s.module.id}" not in said:
                self.kb.log(run_id, "radar", f"suggested:{s.module.id}", {"why": s.why})
            out.append(entry)
        return out

    def run_cycle(self, paths: list[str | Path]) -> CycleResult:
        paths = [Path(p) for p in paths]
        self.triage.intel = ThreatIntel.load(self.config.intel_dir)  # a collector may have refreshed KEV / EPSS
        findings, errors = self.ingest(paths)
        if self.config.fuzz and self.fuzz_runner:
            fuzzed = self.fuzz_runner(self.config)
            taxonomy.annotate(fuzzed)  # fuzz results do not go through ingest
            findings.extend(fuzzed)

        # de-duplicate (same issue reported twice in one cycle)
        unique: dict[str, Finding] = {}
        for f in findings:
            unique.setdefault(f.fingerprint, f)
        findings = list(unique.values())
        chained = attack_path.annotate(findings)  # needs every finding of the cycle, so after de-duplication
        falco.link_kubernetes(findings, self.inventories)  # runtime alerts -> the cluster they happen in
        sources = {f.source.split(":")[0] for f in findings} or {"none"}
        vex_result = None
        if self.config.vex:  # reloaded each cycle: a statement added or removed applies right away
            vex_result = vex.apply(findings, vex.load_documents(self.config.vex), self.triage.intel.is_kev)

        run_id = self.kb.start_run(sources, self.origins_read)
        self.kb.log(run_id, "orchestrator", "ingest", {"files": [str(p) for p in paths], "findings": len(findings),
                                                       "on_attack_paths": chained, "errors": errors})
        self.kb.record_findings(run_id, findings, self.origin_of)

        accepted = self.kb.accepted_risks()
        if vex_result:
            for f in vex_result.suppressed:
                self.kb.set_status(f.fingerprint, "vex-not-affected")
            accepted |= {f.fingerprint for f in vex_result.suppressed}
            self.kb.log(run_id, "vex", "applied", {
                **vex_result.summary(),
                "not_affected": [{"fingerprint": f.fingerprint, "vulnerability": (f.cves or [f.rule_id])[0],
                                  "resource": f.resource, **f.raw["vex"]} for f in vex_result.suppressed],
                "kev_override": [{"fingerprint": f.fingerprint, "vulnerability": (f.cves or [f.rule_id])[0]}
                                 for f in vex_result.kev_override]})
        accepted_as_code: list[Finding] = []
        if self.config.accepted_risks:
            from aisec.core import accepted as accepted_mod

            accepted_as_code, expired = accepted_mod.apply(findings, accepted_mod.load(self.config.accepted_risks),
                                                           is_kev=self.triage.intel.is_kev)
            for f in accepted_as_code:
                self.kb.set_status(f.fingerprint, accepted_mod.STATUS)
            accepted |= {f.fingerprint for f in accepted_as_code}
            self.kb.log(run_id, "accepted", "applied", {
                "accepted": [{"fingerprint": f.fingerprint, "rule": f.rule_id, "resource": f.resource,
                              **f.raw["accepted"]} for f in accepted_as_code],
                "expired": [{"rule": e.rule, "resource": e.resource, "until": str(e.until)} for e in expired]})
        active = [f for f in findings if f.fingerprint not in accepted]
        self.triage.feedback = Feedback.from_kb(self.kb)  # decisions made since the last cycle count right away
        ranked = self.triage.run(active)
        self.kb.save_assessments([a for _, a in ranked])
        self.kb.log(run_id, "triage", "prioritized", {
            "P0": sum(a.priority == "P0" for _, a in ranked), "P1": sum(a.priority == "P1" for _, a in ranked),
            "accepted_risk_skipped": len(findings) - len(active)})

        drift = DriftAgent(self.kb).run(run_id, sources)
        self.kb.log(run_id, "drift", "compared", drift.summary())

        proposals = self.remediation.run(ranked)
        self._write_proposals(run_id, proposals)

        summary = self.reporting.summary(ranked, drift, proposals)
        summary["run_id"] = run_id
        summary["ingest_errors"] = errors
        if vex_result:
            summary["vex"] = vex_result.summary()
        if self.config.accepted_risks:
            summary["accepted_as_code"] = len(accepted_as_code)
        failing = [c for c in collector_health(self.config, self.kb) if c["failing"]] if self.config.collect else []
        summary["collectors_failing"] = [c["name"] for c in failing]      # what they cover is not in this report
        worth_adding = self.radar(run_id)                                  # modules nothing watches yet (#593)
        summary["modules_suggested"] = [m["module"] for m in worth_adding]
        summary["modules_enabled_by_radar"] = [m["module"] for m in worth_adding if m.get("enabled")]
        # still open, and not read in this run: they are not in `ranked`, and a report or an export that left them
        # out would read as if they were gone (uploaded as SARIF, it closes their alerts) (#386)
        still_open = self.kb.open_not_read(run_id)
        summary["still_open_not_read"] = len(still_open)
        report = self.reporting.markdown(ranked, drift, proposals, run_id, collectors=failing, unread=errors,
                                         still_open=still_open, modules=worth_adding)
        self.out.mkdir(parents=True, exist_ok=True)
        report_path = self.out / f"report-run{run_id}.md"
        report_path.write_text(report, encoding="utf-8")
        (self.out / "latest-report.md").write_text(report, encoding="utf-8")
        from aisec.exports.trends import compute as trends  # findings per run, new / resolved, time to resolve

        html = self.reporting.html(ranked, drift, proposals, run_id, trends(self.kb),  # self-contained, offline
                                   collectors=failing, unread=errors, still_open=still_open, modules=worth_adding)
        (self.out / f"report-run{run_id}.html").write_text(html, encoding="utf-8")
        (self.out / "latest-report.html").write_text(html, encoding="utf-8")
        (self.out / "latest-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        (self.out / f"findings-run{run_id}.json").write_text(json.dumps(
            {"format": "aisec-findings", "run_id": run_id,
             "findings": [dict(f.to_dict(), score=a.score, priority=a.priority, reasons=a.reasons) for f, a in ranked],
             # not findings of this run: open findings it did not read again, for the exports
             "not_read_again": still_open},
            indent=1), encoding="utf-8")
        self.kb.log(run_id, "reporting", "report-written", {"path": str(report_path)})

        if self.config.notify:
            sent = self.notifier.run(ranked, drift, summary, attachments={"reports": self.out / "latest-report.html"},
                                     same_summary_after=self.same_summary_after)
            self.kb.log(run_id, "notify", "slack", {"messages": len(sent), "sent": sum(m["sent"] for m in sent)})

        exit_code = self._gate(ranked, drift)
        summary["gate"] = {"fail_on": self.config.fail_on, "failed": bool(exit_code)}
        (self.out / "latest-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        self.kb.finish_run(run_id, summary)
        self._delete_old_files(run_id)
        self.kb.log(run_id, "orchestrator", "cycle-finished", {"exit_code": exit_code})
        return CycleResult(run_id, summary, report_path, exit_code, proposals)

    def _delete_old_files(self, run_id: int) -> None:
        """With ``keep_runs``, the reports and the findings files of older cycles, and the older outputs of each
        collector, are deleted from ``out_dir``. Only files that carry the names aisec gives them; the knowledge
        base, the proposals and the processed inbox are left as they are."""
        keep = self.config.keep_runs
        if not keep:
            return
        old = [p for p in self.out.iterdir() if (m := _RUN_FILE.fullmatch(p.name)) and int(m[1]) <= run_id - keep]
        outputs: dict[str, list[tuple[int, Path]]] = {}
        folder = self.out / "collect"
        for p in folder.iterdir() if folder.is_dir() else []:
            if m := _COLLECTED.fullmatch(p.name):
                outputs.setdefault(m[1], []).append((int(m[2]), p))
        for files in outputs.values():                  # the last ones of each: other collectors read them again
            old += [p for _, p in sorted(files)[:-keep]]
        deleted = 0
        for p in old:
            try:
                p.unlink()
                deleted += 1
            except OSError as exc:
                log.warning("cannot delete %s: %s", p, exc)
        if deleted:
            self.kb.log(run_id, "orchestrator", "old-files-deleted", {"files": deleted, "keep_runs": keep})

    def _gate(self, ranked, drift) -> int:
        if not self.config.fail_on:
            return 0
        threshold = Severity.parse(self.config.fail_on)
        blocking = [f for f, _ in ranked if f.fingerprint in drift.new and f.severity >= threshold]
        return 1 if blocking else 0

    def _write_proposals(self, run_id: int, proposals: list[Proposal]) -> None:
        written: set[str] = set()  # the same policy text proposed for several findings is written once
        said = self.kb.proposal_statuses()
        news = 0
        proposed: dict[int, set[str]] = {}
        for p in proposals:
            pid = self.kb.save_proposal(run_id, p)
            proposed.setdefault(pid, set()).add(p.fingerprint)
            before = said.get((p.fingerprint, p.title)) or said.get(("", p.title))
            if before != p.status:               # the audit trail has the others already, unchanged
                news += 1
                self.kb.log(run_id, "remediation", p.status, {"proposal_id": pid, "title": p.title,
                                                              "destructive": p.destructive})
            if not p.policy or p.policy in written:
                continue
            written.add(p.policy)
            folder = self.out / "proposals" / ("pending" if p.status == "pending-approval" else "auto")
            folder.mkdir(parents=True, exist_ok=True)
            ext = "yml" if p.policy_kind in ("custodian", "kyverno") else "txt"
            header = (f"# {p.title}\n# proposal {pid} - {'REQUIRES APPROVAL' if p.destructive else 'non-destructive'}\n"
                      f"# verify: {p.verify}\n# dry-run first: custodian run --dryrun -s out/custodian <this file>\n")
            (folder / f"{pid:04d}-{_slug(p.title)}.{ext}").write_text(header + p.policy + "\n", encoding="utf-8")
        withdrawn = self.kb.withdraw_proposals(run_id, proposed)
        for gone in withdrawn:
            self.kb.log(run_id, "remediation", WITHDRAWN, gone)
            for file in (self.out / "proposals" / "pending").glob(f"{gone['proposal_id']:04d}-*"):
                file.unlink()                    # written by an earlier run; `aisec approvals show` still has the policy
        self.kb.log(run_id, "remediation", "proposed", {"proposals": len(proposals), "new_or_changed": news,
                                                        "withdrawn": len(withdrawn)})

    # ------------------------------------------------------------------
    def watch(self, interval: float = 3600, max_cycles: int | None = None, sleep: Callable[[float], None] = time.sleep,
              say: Callable[[str], None] | None = None) -> list[CycleResult]:
        """Always-on mode: every ``interval`` seconds, run the collectors that are due and process their output
        together with the new files dropped in the inbox. ``say`` is told, in a line, what each cycle did: which
        collectors ran, and when none was due, which one is next and in how long.

        A cycle that fails (a full disk, a locked knowledge base) does not stop the loop: what it was given is read
        again by the next one. After three in a row, or at the last cycle, the error ends the program."""
        inbox = Path(self.config.inbox)
        inbox.mkdir(parents=True, exist_ok=True)
        self.same_summary_after = SAME_SUMMARY
        results: list[CycleResult] = []
        cycles = failures = 0
        while max_cycles is None or cycles < max_cycles:
            cycles += 1
            try:
                result = self._watch_cycle(inbox, cycles, say)
                failures = 0
                if result is not None and max_cycles is not None:     # without an end the list would only grow
                    results.append(result)
            except Exception as exc:  # noqa: BLE001 - whatever it is, what is watched must go on being watched
                failures += 1
                if failures == FAILURES_IN_A_ROW or cycles == max_cycles:
                    raise
                log.error("cycle %d failed (%s: %s). What it was given is read again by the next cycle.", cycles,
                          type(exc).__name__, exc, exc_info=not isinstance(exc, (sqlite3.Error, OSError)))
                if failures == 1:
                    self._say_failed(exc)
            if max_cycles is None or cycles < max_cycles:
                self._wait(interval, sleep, say)
        return results

    def _wait(self, interval: float, sleep: Callable[[float], None], say: Callable[[str], None] | None) -> None:
        """Until ``interval`` seconds have passed on the clock of the wall.

        ``time.sleep`` does not count the time a machine is suspended: one that slept seven hours had the rest of the hour
        still to wait when it woke up, and nothing said that seven hours had not been watched (#1). So the wait is made of
        short ones, the time is read between them, and a wait that took longer than it should is told and recorded."""
        wall, steady, slept = time.time(), time.monotonic(), 0.0
        passed = 0.0
        while True:
            step = min(interval - passed, WAIT_STEP)
            sleep(step)
            slept += step
            # the clock of the wall may be set back in the meantime: whichever clock went furthest is believed
            passed = max(time.time() - wall, time.monotonic() - steady, slept)
            if passed >= interval:
                break
        if passed - interval <= WAIT_STEP:
            return
        try:
            self.kb.log(None, "orchestrator", "late", {"planned_seconds": round(interval), "took_seconds": round(passed)})
        except sqlite3.Error as exc:            # the next cycle says what is wrong with the knowledge base
            log.warning("the late cycle could not be recorded: %s", exc)
        text = (f"this cycle is late: the wait took {in_words(passed)} instead of {in_words(interval)}. The machine was "
                "asleep, or its clock was changed: nothing was watched in between")
        if say is not None:
            say(text)
        else:
            log.warning(text)

    def _watch_cycle(self, inbox: Path, number: int, say: Callable[[str], None] | None) -> CycleResult | None:
        # a named pipe left there would hold the loop until somebody writes to it
        files = sorted(p for pattern in INBOX_PATTERNS for p in inbox.glob(pattern) if not ingest.unnamed(p))
        as_read = {f: _stamp(f) for f in files}
        planned = schedule(self.config, self.kb)
        collected = run_collectors(self.config, self.kb, notifier=self.notifier if self.config.notify else None)
        earlier = [p for p in not_read(self.config, self.kb) if p not in collected]
        if say is not None:
            say(_cycle_line(number, planned, len(files), len(earlier)))
        if not (files or collected or earlier or self.config.fuzz):
            return None
        result = self.run_cycle(files + earlier + collected)
        done = inbox / "processed" / f"run{result.run_id}"
        done.mkdir(parents=True, exist_ok=True)
        for f in files:
            if not f.exists():
                continue
            if _stamp(f) != as_read[f] or (f in self.unreadable and time.time() - as_read[f][0] < BEING_COPIED):
                log.warning("%s was still being written: the next cycle reads it again", f)
                continue
            shutil.move(str(f), done / f.name)
        log.info("cycle %d done: %s", result.run_id, result.summary["by_priority"])
        return result

    def _say_failed(self, exc: Exception) -> None:
        if not self.config.notify:
            return
        try:
            self.notifier.send([("high", f"*A cycle of aisec watch failed* ({slack(type(exc).__name__, 60)}): nothing "
                                         f"is tested until one ends. {slack(str(exc), 300)}")])
        except Exception as sent:  # noqa: BLE001 - the same as for a collector that fails
            log.warning("the failed cycle could not be notified: %s", sent)
