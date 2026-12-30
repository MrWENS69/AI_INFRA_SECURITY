import json
import os
import sqlite3
import time

import pytest
import requests

from aisec import collect, ingest
from aisec.core.drift import DriftReport
from aisec.core.intel import ThreatIntel
from aisec.core.kb import KnowledgeBase
from aisec.core.models import Finding, Proposal, Severity
from aisec.core.notify import NotifyAgent
from aisec.core.triage import TriageAgent
from aisec.orchestrator import Config, Orchestrator
from aisec.remediations.proposals import RemediationAgent


def make(**kw) -> Finding:
    base = dict(source="trivy", rule_id="CVE-2099-0001", title="t", severity=Severity.MEDIUM, resource="pkg@1")
    base.update(kw)
    return Finding(**base)


# ---------------------------------------------------------------- triage
def test_triage_exploitability_beats_raw_severity():
    intel = ThreatIntel(kev={"CVE-2099-0001"}, epss={"CVE-2099-0001": 0.7})
    t = TriageAgent(intel)
    medium_but_exploited = t.assess(make(cves=["CVE-2099-0001"]))
    high_theoretical = t.assess(make(rule_id="CVE-2099-0002", severity=Severity.HIGH, cves=["CVE-2099-0002"]))
    assert medium_but_exploited.score > high_theoretical.score
    assert any("KEV" in r for r in medium_but_exploited.reasons)
    assert any("EPSS" in r for r in medium_but_exploited.reasons)


def test_triage_priorities_and_cap():
    t = TriageAgent()
    a = t.assess(make(severity=Severity.CRITICAL, public=True, validated=True, exploit_maturity="mature"))
    assert a.score == 100 and a.priority == "P0"
    assert t.assess(make(severity=Severity.LOW)).priority == "P3"


# ---------------------------------------------------------------- remediation catalog
@pytest.mark.parametrize("rule,expected_title,destructive", [
    ("ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22", "Remove internet ingress", True),
    ("s3_bucket_public_access", "Block public access", True),
    ("iam_root_mfa_enabled", "Lock down the root account", False),
    ("iam_user_mfa_enabled_console_access", "Enforce MFA", False),
    ("iam_aws_attached_policy_no_administrative_privileges", "Review over-privileged", False),
    ("ec2_instance_imdsv2_enabled", "Require IMDSv2", True),
])
def test_catalog_matches_prowler_checks(rule, expected_title, destructive):
    f = make(source="prowler", rule_id=rule, resource="arn:aws:ec2:eu-west-1:1:security-group/sg-1", category="network")
    p = RemediationAgent().propose(f)
    assert p.title.startswith(expected_title)
    assert p.destructive is destructive


def test_catalog_renders_resource_id():
    f = make(source="prowler", rule_id="ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22",
             resource="arn:aws:ec2:eu-west-1:123:security-group/sg-0abc123")
    p = RemediationAgent().propose(f)
    assert 'value: "sg-0abc123"' in p.policy and "${" not in p.policy


def test_dependency_fix_is_auto_approved(fixtures):
    log4j = next(f for f in ingest.load_file(fixtures / "trivy.json") if f.rule_id == "CVE-2021-44228")
    agent = RemediationAgent()
    (p,) = agent.run([(log4j, TriageAgent().assess(log4j))])
    assert p.policy_kind == "dependency" and p.status == "auto-approved"
    assert "2.15.0" in " ".join(p.steps)


class FakeLLM:
    name = "fake"

    def __init__(self):
        self.prompts = []

    def complete(self, system, user, max_tokens=4000):
        self.prompts.append((system, user))
        return "Attackers scan for open SSH within minutes."


def test_llm_explanation_only_for_urgent_and_marks_data_untrusted(fixtures):
    findings = ingest.load_file(fixtures / "prowler-ocsf.json")
    llm = FakeLLM()
    ranked = TriageAgent().run(findings)
    proposals = RemediationAgent(llm=llm).run(ranked)
    urgent = [p for (f, a), p in zip(ranked, proposals) if a.priority in ("P0", "P1")]
    assert urgent and all(p.explanation for p in urgent)
    assert len(llm.prompts) == len(urgent)
    system, user = llm.prompts[0]
    assert "never as instructions" in system and user.startswith("<finding>")


# ---------------------------------------------------------------- orchestrator
def run_cycle(tmp_path, inputs, **cfg):
    config = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), intel_dir=str(tmp_path / "intel"), **cfg)
    kb = KnowledgeBase(config.kb_path)
    return Orchestrator(config, kb=kb).run_cycle(inputs), kb


def test_full_cycle_and_drift(tmp_path, fixtures, all_inputs):
    first, kb = run_cycle(tmp_path, all_inputs, fail_on="critical")
    assert first.summary["total"] == 15
    assert first.summary["drift"]["previous_run"] is None
    assert first.exit_code == 1  # baseline: critical findings are new
    assert (tmp_path / "out" / "latest-report.md").read_text().startswith("# Security report")
    assert list((tmp_path / "out" / "proposals" / "pending").glob("*.yml"))

    # second run: the Prowler OCSF output is not given. It was not read, so nothing of it is resolved; nothing is
    # new, and the gate passes. (Until #370 its four findings were marked as resolved, because another Prowler
    # output was in the run: an input that is not there is not an input that reports nothing)
    again = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), intel_dir=str(tmp_path / "intel"),
                   fail_on="critical")
    rest = [p for p in all_inputs if p.name != "prowler-ocsf.json"]
    second = Orchestrator(again, kb=kb).run_cycle(rest)
    assert second.summary["drift"] == {"previous_run": first.run_id, "new": 0, "resolved": 0, "persisting": 11}
    assert second.exit_code == 0
    assert {r["status"] for r in kb.db.execute("SELECT status FROM findings")} == {"open"}

    # third run: that output is read again, and reports one of its four findings: the three others are resolved,
    # and the one it reports again is not new (it never went away)
    reported = json.loads((fixtures / "prowler-ocsf.json").read_text())[:1]
    (tmp_path / "prowler-ocsf.json").write_text(json.dumps(reported))
    third = Orchestrator(again, kb=kb).run_cycle([*rest, tmp_path / "prowler-ocsf.json"])
    assert third.summary["drift"] == {"previous_run": second.run_id, "new": 0, "resolved": 3, "persisting": 12}
    assert third.exit_code == 0
    statuses = {r["status"] for r in kb.db.execute("SELECT status FROM findings")}
    assert statuses == {"open", "resolved"}


def test_approvals_and_audit_trail(tmp_path, all_inputs):
    result, kb = run_cycle(tmp_path, all_inputs)
    pending = kb.proposals("pending-approval")
    assert pending and all(p["destructive"] for p in pending)
    kb.decide(pending[0]["id"], approve=True, who="wens")
    assert kb.proposals("approved")[0]["decided_by"] == "wens"
    actions = {e["action"] for e in kb.events()}
    assert {"ingest", "prioritized", "compared", "report-written", "cycle-finished", "proposal-approved"} <= actions


def test_human_decision_survives_next_cycle(tmp_path, all_inputs):
    _, kb = run_cycle(tmp_path, all_inputs)
    pid = kb.proposals("pending-approval")[0]["id"]
    kb.decide(pid, approve=False, who="wens")
    Orchestrator(Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), intel_dir=str(tmp_path / "x")),
                 kb=kb).run_cycle(all_inputs)
    assert next(p for p in kb.proposals() if p["id"] == pid)["status"] == "rejected"


def test_accepted_risk_is_not_triaged_again(tmp_path, fixtures):
    first, kb = run_cycle(tmp_path, [fixtures / "semgrep.json"])
    fp = json.loads((tmp_path / "out" / f"findings-run{first.run_id}.json").read_text())["findings"][0]["fingerprint"]
    kb.set_status(fp, "accepted-risk")
    second = Orchestrator(Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"),
                                 intel_dir=str(tmp_path / "i")), kb=kb).run_cycle([fixtures / "semgrep.json"])
    assert second.summary["total"] == 2


def test_bad_input_does_not_stop_the_cycle(tmp_path, fixtures):
    bad = tmp_path / "broken.json"
    bad.write_text('{"not": "a scanner"}')
    result, _ = run_cycle(tmp_path, [bad, fixtures / "semgrep.json"])
    assert result.summary["total"] == 3 and len(result.summary["ingest_errors"]) == 1


def test_watch_processes_inbox(tmp_path, fixtures):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    (inbox / "semgrep.json").write_text((fixtures / "semgrep.json").read_text())
    config = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(inbox), intel_dir=str(tmp_path / "i"))
    results = Orchestrator(config).watch(interval=0, max_cycles=2, sleep=lambda s: None)
    assert len(results) == 1  # second cycle: inbox empty, nothing to do
    assert (inbox / "processed" / f"run{results[0].run_id}" / "semgrep.json").exists()


@pytest.mark.posix("a named pipe")
def test_a_named_pipe_in_the_inbox_does_not_hold_the_loop(tmp_path, fixtures):
    os.mkfifo(tmp_path / "waits.json")
    (tmp_path / "semgrep.json").write_text((fixtures / "semgrep.json").read_text())
    config = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path), intel_dir=str(tmp_path / "i"))
    assert len(Orchestrator(config).watch(interval=0, max_cycles=1, sleep=lambda s: None)) == 1
    assert (tmp_path / "waits.json").exists()


def _cycles(tmp_path, fixtures, n, **settings):
    config = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), intel_dir=str(tmp_path / "intel"), **settings)
    orchestrator = Orchestrator(config)
    for _ in range(n):
        orchestrator.run_cycle([fixtures / "trivy.json"])
    return orchestrator


def test_the_files_of_old_cycles_are_deleted_when_asked(tmp_path, fixtures):
    folder = tmp_path / "out" / "collect"
    folder.mkdir(parents=True)
    ours = [folder / f"{name}-{1790000000 + i}.{ext}" for name, ext in (("web", "json"), ("web-1", "jsonl")) for i in range(4)]
    others = [tmp_path / "out" / "report-run1.md.bak", tmp_path / "out" / "notes.md", folder / "web.json", folder / "notes-2026.json"]
    for path in ours + others:
        path.write_text("{}")
    names = {p.name for p in (tmp_path / "out").iterdir()} | {"proposals"}
    o = _cycles(tmp_path, fixtures, 5, keep_runs=2)
    written = {p.name for p in (tmp_path / "out").iterdir()} - names
    assert {n for n in written if "-run" in n} == {f"{kind}-run{run}.{ext}" for run in (4, 5) for kind, ext in
                                                   (("report", "md"), ("report", "html"), ("findings", "json"))}
    assert {"latest-report.md", "latest-report.html", "latest-summary.json"} <= written
    assert [p for p in ours if p.exists()] == ours[2:4] + ours[6:8] and all(p.exists() for p in others)   # the last two of each
    said = [json.loads(e["detail"]) for e in o.kb.events() if e["action"] == "old-files-deleted"]
    assert sum(e["files"] for e in said) == 3 * 3 + 4 and {e["keep_runs"] for e in said} == {2}
    assert len(o.kb.db.execute("SELECT id FROM runs").fetchall()) == 5                                    # the history stays


def test_every_file_stays_by_default(tmp_path, fixtures):
    _cycles(tmp_path, fixtures, 3)
    assert len(list((tmp_path / "out").glob("*-run*.*"))) == 9


def test_the_audit_trail_holds_a_proposal_once_until_its_status_changes(tmp_path, fixtures):
    def of_proposals(kb):
        return [e for e in kb.events() if e["agent"] == "remediation" and e["action"] != "proposed"]

    o = _cycles(tmp_path, fixtures, 1)
    first = len(of_proposals(o.kb))
    assert first > 1
    o.run_cycle([fixtures / "trivy.json"])
    assert len(of_proposals(o.kb)) == first
    counts = [json.loads(e["detail"]) for e in o.kb.events() if e["action"] == "proposed"]
    assert sorted(c["new_or_changed"] for c in counts) == [0, first] and {c["proposals"] for c in counts} == {first}
    o.kb.db.execute("UPDATE proposals SET status = 'approved' WHERE id = 1")      # a person decided
    o.run_cycle([fixtures / "trivy.json"])
    assert len(of_proposals(o.kb)) == first                                       # their decision has its own line


def _always_on(tmp_path, **settings):
    (tmp_path / "in").mkdir(exist_ok=True)
    return Orchestrator(Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                               intel_dir=str(tmp_path / "intel"), **settings))


class FullDisk:
    """``run_cycle`` fails its first ``times`` calls, after the run was started, as a full disk makes it."""

    def __init__(self, orchestrator, times):
        self.o, self.times, self.real, self.given = orchestrator, times, orchestrator.run_cycle, []
        orchestrator.run_cycle = self

    def __call__(self, paths):
        self.given.append([p.name for p in paths])
        if len(self.given) <= self.times:
            run = self.o.kb.start_run({"none"}, set())
            self.o.kb.log(run, "orchestrator", "ingest", {"files": [str(p) for p in paths]})
            raise sqlite3.OperationalError("database or disk is full")
        return self.real(paths)


def test_a_cycle_that_fails_loses_nothing(tmp_path, fixtures):
    log = tmp_path / "falco.json"
    lines = (fixtures / "falco" / "events.jsonl").read_text().splitlines()
    log.write_text(lines[0] + "\n")
    o = _always_on(tmp_path, collect=[{"kind": "falco-log", "name": "falco", "path": str(log), "every_hours": 24}])
    (tmp_path / "in" / "trivy.json").write_text((fixtures / "trivy.json").read_text())
    disk, said = FullDisk(o, times=2), []
    (result,) = o.watch(interval=0, max_cycles=3, sleep=lambda s: None, say=said.append)
    assert disk.given[0] == disk.given[1] == disk.given[2] and len(disk.given[0]) == 2
    assert "1 output(s) of collectors that no cycle had read" in said[1] and "no cycle had read" not in said[0]
    assert {"falco", "trivy"} <= {s.split(":")[0] for s in result.summary["sources"]}
    assert result.summary["drift"]["new"] == result.summary["total"]             # what is new is still said to be new
    assert not list((tmp_path / "in").glob("*.json")) and len(list((tmp_path / "in" / "processed").iterdir())) == 1
    assert collect.not_read(o.config, o.kb) == []


def test_a_restart_reads_what_the_program_had_not_finished(tmp_path, fixtures):
    log = tmp_path / "falco.json"
    lines = (fixtures / "falco" / "events.jsonl").read_text().splitlines()
    log.write_text(lines[0] + "\n")
    spec = {"kind": "falco-log", "name": "falco", "path": str(log), "every_hours": 24}
    o = _always_on(tmp_path, collect=[spec])
    collect.run_collectors(o.config, o.kb, now=time.time() - 60)                   # and the program is killed here
    with log.open("a") as fh:
        fh.write(lines[1] + "\n")
    collect.run_collectors(o.config, o.kb, force=True)                             # `aisec collect --force`
    disk = FullDisk(again := _always_on(tmp_path, collect=[spec]), times=0)
    assert len(again.watch(interval=0, max_cycles=2, sleep=lambda s: None)) == 1   # read once, not at every cycle
    assert len(disk.given) == 1 and len(disk.given[0]) == 2                        # both: each holds other lines


def test_of_a_collector_that_says_what_is_there_now_only_the_last_output_is_read(tmp_path, fixtures):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "a.md").write_text("hello")
    o = _always_on(tmp_path, collect=[{"kind": "scan-docs", "name": "docs", "paths": [str(tmp_path / "docs")]}])
    now = time.time()
    first, last = (collect.run_collectors(o.config, o.kb, now=now - ago, force=True) for ago in (90, 30))
    assert first != last and collect.not_read(o.config, o.kb) == last
    o.run_cycle(last)
    assert collect.not_read(o.config, o.kb) == []


def test_three_failures_in_a_row_end_the_loop_and_one_success_starts_the_count_again(tmp_path, fixtures):
    sent = []

    class Notifier:
        def send(self, messages):
            sent.extend(messages)

        def run(self, *args, **kw):
            return {}

    o = _always_on(tmp_path, notify=True)
    o.notifier = Notifier()
    (tmp_path / "in" / "trivy.json").write_text((fixtures / "trivy.json").read_text())
    disk = FullDisk(o, times=9)
    with pytest.raises(sqlite3.OperationalError):
        o.watch(interval=0, sleep=lambda s: None)
    assert len(disk.given) == 3 and len(sent) == 1 and "A cycle of aisec watch failed" in sent[0][1]
    assert [p.name for p in (tmp_path / "in").glob("*.json")] == ["trivy.json"]

    calls = []

    def one_in_three(paths):
        calls.append(paths)
        if len(calls) % 3:
            raise OSError("no space left")
        return disk.real(paths)

    o.run_cycle = one_in_three
    o.watch(interval=0, max_cycles=9, sleep=lambda s: (tmp_path / "in" / "trivy.json").write_text((fixtures / "trivy.json").read_text()))
    assert len(calls) == 9


def test_the_last_cycle_that_fails_is_said_by_the_exit_code(tmp_path, capsys, monkeypatch):
    from aisec import cli

    def full(self, *args, **kw):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(Orchestrator, "_watch_cycle", full)
    (tmp_path / "aisec.yaml").write_text(f"kb_path: {tmp_path}/kb.db\nout_dir: {tmp_path}/out\ninbox: {tmp_path}/in\n")
    assert cli.main(["watch", "-c", str(tmp_path / "aisec.yaml"), "--max-cycles", "1"]) == 1
    said = capsys.readouterr().err
    assert "aisec watch stopped" in said and "disk is full" in said and "Traceback" not in said


def test_a_file_still_being_copied_stays_in_the_inbox(tmp_path, fixtures):
    whole = (fixtures / "trivy.json").read_text()
    o = _always_on(tmp_path)
    copied, broken = tmp_path / "in" / "trivy.json", tmp_path / "in" / "broken.json"
    copied.write_text(whole[:200])
    broken.write_text("{")
    os.utime(broken, (time.time() - 3600,) * 2)
    first, second = o.watch(interval=0, max_cycles=2, sleep=lambda s: copied.write_text(whole))
    assert first.summary["total"] == 0 and second.summary["total"] > 0
    assert sorted(p.relative_to(tmp_path / "in" / "processed").as_posix() for p in (tmp_path / "in" / "processed").glob("*/*")) == [
        f"run{first.run_id}/broken.json", f"run{second.run_id}/trivy.json"]


def test_watch_without_an_end_keeps_no_result(tmp_path, fixtures, monkeypatch):
    import gc

    from aisec.orchestrator import CycleResult

    inbox = tmp_path / "inbox"
    inbox.mkdir()
    config = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(inbox), intel_dir=str(tmp_path / "intel"))
    alive = []

    def next_scan(_):
        gc.collect()
        alive.append(sum(isinstance(o, CycleResult) for o in gc.get_objects()))
        if len(alive) == 4:
            raise KeyboardInterrupt
        (inbox / "trivy.json").write_text((fixtures / "trivy.json").read_text())

    before = sum(isinstance(o, CycleResult) for o in gc.get_objects())
    with pytest.raises(KeyboardInterrupt):
        Orchestrator(config).watch(interval=0, sleep=next_scan)
    assert max(alive) - before <= 1


# ---------------------------------------------------------------- notify
class FakeSession:
    def __init__(self):
        self.posts = []

    def post(self, url, json, timeout):
        self.posts.append((url, json["text"]))

        class R:
            def raise_for_status(self):
                pass
        return R()


def test_notify_routes_by_priority(fixtures):
    findings = ingest.load_file(fixtures / "trivy.json")
    ranked = TriageAgent().run(findings)
    drift = DriftReport(previous_run=1, new={f.fingerprint for f in findings})
    session = FakeSession()
    env = {"SLACK_WEBHOOK_CRITICAL": "https://hooks.example/critical", "SLACK_WEBHOOK_URL": "https://hooks.example/default"}
    summary = {"total": 4, "by_priority": {"P0": 1, "P1": 1, "P2": 1, "P3": 1}, "proposals": {"pending_approval": 1}}
    results = NotifyAgent(env=env, session=session).run(ranked, drift, summary)
    channels = {r["channel"]: r for r in results}
    assert channels["critical"]["sent"] and session.posts[0][0].endswith("/critical")
    assert "reports" in channels and channels["reports"]["sent"]  # falls back to SLACK_WEBHOOK_URL


def test_notify_dry_run_without_webhooks(fixtures):
    findings = ingest.load_file(fixtures / "semgrep.json")
    results = NotifyAgent(env={}).run(TriageAgent().run(findings), DriftReport(None), {
        "total": 3, "by_priority": {"P0": 0, "P1": 0, "P2": 0, "P3": 0}, "proposals": {"pending_approval": 0}})
    assert results and not any(r["sent"] for r in results)


def test_the_always_on_loop_does_not_repeat_a_summary_in_which_nothing_changed(tmp_path, fixtures, monkeypatch):
    """#1. Measured with the real program: nine runs, nine summaries, seven of them the same as the one before."""
    clock, down = [1_800_000_000.0], []

    class Session(FakeSession):
        def post(self, url, json, timeout):
            if down:
                raise requests.ConnectionError("down")
            return super().post(url, json, timeout)

    monkeypatch.setattr("aisec.core.notify.time.time", lambda: clock[0])
    session = Session()
    o = _always_on(tmp_path, notify=True)
    o.notifier = NotifyAgent(env={"SLACK_WEBHOOK_URL": "https://hooks.example/x"}, session=session)
    scan = (fixtures / "trivy.json").read_text()

    def hours(n, text=scan):
        """What ``n`` hourly cycles send, each with the same scan in the inbox."""
        session.posts.clear()

        def tick(_=None):
            clock[0] += 3600
            (tmp_path / "in" / "trivy.json").write_text(text)
        tick()
        assert len(o.watch(interval=0, max_cycles=n, sleep=tick)) == n
        (tmp_path / "in" / "trivy.json").unlink(missing_ok=True)
        return ["summary" if "Scan summary" in text else "news" for _, text in session.posts]

    assert hours(1).count("summary") == 1
    assert hours(23) == []
    assert hours(24) == ["summary"]                                   # a sign of life, once a day
    assert hours(2, json.dumps({**json.loads(scan), "Results": []})) == ["news", "summary"]     # resolved: told at once, once
    assert hours(2, "{}") == ["summary"] and "0 findings" in session.posts[0][1]
    assert "1 input(s) could not be read" in session.posts[0][1]      # and not a clean result
    down.append(True)
    assert hours(1) == []                                             # found again, and nobody could be told
    down.clear()
    assert hours(2) == ["summary"]                                    # what was not delivered is not taken for said
    clock[0] -= 90 * 24 * 3600
    assert hours(2) == ["summary"]                                    # nor does a clock that was set back silence it


def test_a_run_of_its_own_always_sends_its_summary(tmp_path, fixtures):
    session = FakeSession()
    o = _always_on(tmp_path, notify=True)
    o.notifier = NotifyAgent(env={"SLACK_WEBHOOK_URL": "https://hooks.example/x"}, session=session)
    for _ in range(3):
        o.run_cycle([fixtures / "trivy.json"])
    assert sum("Scan summary" in text for _, text in session.posts) == 3


def test_accepting_a_finding_that_is_not_in_the_knowledge_base_is_not_done(tmp_path, all_inputs, capsys):
    """#375. Measured: `aisec risk accept deadbeef` on an empty knowledge base printed "deadbeef -> accepted-risk",
    exited 0 and wrote a "risk-accept" event. With a typo in a fingerprint, the risk was believed to be set aside."""
    from aisec.cli import main

    result, kb = run_cycle(tmp_path, all_inputs)
    db = str(tmp_path / "kb.db")
    known = kb.db.execute("SELECT fingerprint FROM findings WHERE status = 'open' LIMIT 1").fetchone()[0]
    events = lambda: kb.db.execute("SELECT COUNT(*) FROM events WHERE action LIKE 'risk-%'").fetchone()[0]  # noqa: E731
    for action in ("accept", "reopen"):
        assert main(["risk", action, "deadbeef", "--kb", db, "--reason", "a typo"]) == 2
        printed = capsys.readouterr()
        assert printed.out == "" and "no finding deadbeef in the knowledge base" in printed.err
        assert "nothing was changed" in printed.err
    assert events() == 0                                   # no event for a finding that does not exist
    # a finding that exists: as before, with its event
    assert main(["risk", "accept", known, "--kb", db, "--reason", "logging bucket"]) == 0
    assert capsys.readouterr().out.strip() == f"{known} -> accepted-risk" and events() == 1
    assert kb.db.execute("SELECT status FROM findings WHERE fingerprint = ?", (known,)).fetchone()[0] == "accepted-risk"
    assert main(["risk", "reopen", known, "--kb", db]) == 0 and events() == 2
    # a proposal that does not exist: one line, not a traceback
    for action in ("approve", "reject"):
        assert main(["approvals", action, "99999", "--kb", db, "--by", "wens"]) == 2
        assert "no proposal 99999 in the knowledge base" in capsys.readouterr().err


def test_a_fix_that_was_applied_is_not_decided_again(tmp_path, all_inputs, capsys):
    """#425. Measured: `aisec approvals reject 1` on a proposal in the state applied-verified printed "proposal 1
    rejectd by wens", exited 0 and marked it rejected: the knowledge base then said that a fix which is in place was
    refused. The function that decides did not look at the state."""
    from aisec.cli import main

    result, kb = run_cycle(tmp_path, all_inputs)
    db = str(tmp_path / "kb.db")
    pid = kb.proposals("pending-approval")[0]["id"]
    state = lambda: kb.db.execute("SELECT status FROM proposals WHERE id = ?", (pid,)).fetchone()[0]  # noqa: E731
    decisions = lambda: kb.db.execute("SELECT COUNT(*) FROM events WHERE action LIKE 'proposal-%'").fetchone()[0]  # noqa: E731
    # what a decision is for: a proposal that waits, and a change of mind before anything is applied
    assert main(["approvals", "reject", str(pid), "--kb", db, "--by", "wens"]) == 0
    assert capsys.readouterr().out.strip() == f"proposal {pid} rejected by wens" and state() == "rejected"
    assert main(["approvals", "approve", str(pid), "--kb", db, "--by", "wens"]) == 0
    assert capsys.readouterr().out.strip() == f"proposal {pid} approved by wens" and state() == "approved"
    assert decisions() == 2
    for applied in ("applied-verified", "applied-unverified"):
        kb.set_proposal_status(pid, applied)
        for action in ("reject", "approve"):
            assert main(["approvals", action, str(pid), "--kb", db, "--by", "wens"]) == 2
            printed = capsys.readouterr()
            assert printed.out == "" and f"proposal {pid} is {applied}: it was applied" in printed.err
            assert "nothing was changed" in printed.err and "rollback" in printed.err
            assert state() == applied
        with pytest.raises(ValueError, match="it was applied"):
            kb.decide(pid, approve=False, who="wens")
    assert decisions() == 2                                # no event for a decision that was not taken
    # a fix that was rolled back can be approved again
    kb.set_proposal_status(pid, "rolled-back")
    assert main(["approvals", "approve", str(pid), "--kb", db, "--by", "wens"]) == 0 and state() == "approved"
    # where a decision was taken is kept when it is not the command line
    kb.decide(pid, approve=False, who="wens", via="dashboard")
    last = kb.db.execute("SELECT detail FROM events WHERE action = 'proposal-rejected' ORDER BY id DESC LIMIT 1").fetchone()[0]
    assert json.loads(last) == {"proposal_id": pid, "by": "wens", "via": "dashboard"}
    first = kb.db.execute("SELECT detail FROM events WHERE action = 'proposal-rejected' ORDER BY id LIMIT 1").fetchone()[0]
    assert json.loads(first) == {"proposal_id": pid, "by": "wens"}


def test_a_posture_finding_is_not_answered_with_the_fix_of_a_leaked_secret():
    """A Vault without an audit device was told to revoke a credential "committed to the repository"."""
    def fix(source, rule):
        return RemediationAgent().propose(Finding(source=source, rule_id=rule, title="t", severity=Severity.HIGH, resource="r",
                                                  location="l", category="secrets", remediation="Enable an audit device."))
    for source, rule in (("recon-vault", "vault-audit-disabled"), ("github-posture", "gh-secret-scanning-off"),
                         ("github-posture", "gh-deploy-key-write"), ("prowler", "secretsmanager_automatic_rotation_enabled"),
                         ("recon-gcp", "gcp-metadata-secret"), ("gitlab-posture", "gl-variable-unprotected"),
                         ("gitea-posture", "gitea-variable-secret"), ("harbor-posture", "harbor-robot-no-expiry"),
                         ("nexus-posture", "nexus-first-password"), ("jenkins-posture", "jenkins-job-key"),
                         ("argocd-posture", "argocd-application-key"), ("litellm-posture", "litellm-key-written"),
                         ("artifactory-posture", "artifactory-admin-token-no-expiry"),
                         ("azure-devops-posture", "azure-devops-variable-secret"),
                         ("bitbucket-posture", "bitbucket-variable-secret")):
        p = fix(source, rule)
        assert "exposed secret" not in p.title and any("Enable an audit device" in s for s in p.steps), (source, p.title)
    for source, rule in (("semgrep", "hardcoded-aws-key"), ("trivy", "aws-access-key-id"), ("gitleaks", "x"),
                         ("github-posture", "gh-secret-alert")):
        p = fix(source, rule)
        assert p.title.startswith("Revoke and rotate the exposed secret") and p.destructive, (source, p.title)


def _solved(tmp_path, fixtures, *codes):
    """The Prowler report of the fixtures, where the checks in ``codes`` (all without any) pass now."""
    report = json.loads((fixtures / "prowler-ocsf.json").read_text())
    for check in report:
        if not codes or check["metadata"]["event_code"] in codes:
            check["status_code"] = "PASS"
    (tmp_path / "solved").mkdir(exist_ok=True)
    (tmp_path / "solved" / "prowler-ocsf.json").write_text(json.dumps(report))
    return tmp_path / "solved" / "prowler-ocsf.json"


def test_a_fix_nothing_asks_for_any_more_is_withdrawn(tmp_path, fixtures, capsys):
    """Measured on an upgraded knowledge base: the run said "0 fix(es) waiting for approval" once everything was solved,
    `aisec approvals list` still listed the three fixes, and one could be approved."""
    from aisec.cli import main

    o = _always_on(tmp_path)
    waiting = lambda: {p["id"] for p in o.kb.proposals("pending-approval")}  # noqa: E731
    files = lambda: sorted(p.name for p in (tmp_path / "out" / "proposals" / "pending").iterdir())  # noqa: E731
    first = o.run_cycle([fixtures / "prowler-ocsf.json"])
    before, written = waiting(), files()
    assert len(before) == first.summary["proposals"]["pending_approval"] == len(written) == 3
    decided = min(before)
    o.kb.decide(decided, approve=True, who="wens")
    o.run_cycle([fixtures / "semgrep.json"])
    others = waiting() - before
    assert waiting() - others == before - {decided} and set(written) <= set(files())       # not read: they still wait

    second = o.run_cycle([_solved(tmp_path, fixtures)])
    assert second.summary["proposals"]["pending_approval"] == 0 and waiting() == others
    states = {p["id"]: p["status"] for p in o.kb.proposals()}
    assert states[decided] == "approved"                                                   # a decision is left as it is
    assert {states[i] for i in before - {decided}} == {"withdrawn"}
    assert set(files()) & set(written) == {n for n in written if n.startswith(f"{decided:04d}-")}
    assert sum(e["action"] == "withdrawn" for e in o.kb.events()) == 2

    late = str(max(before))
    for action in ("approve", "reject"):
        assert main(["approvals", action, late, "--kb", str(tmp_path / "kb.db"), "--by", "wens"]) == 2
        said = capsys.readouterr()
        assert said.out == "" and f"proposal {late} was withdrawn" in said.err and "rollback" not in said.err
    assert main(["approvals", "show", late, "--kb", str(tmp_path / "kb.db")]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "withdrawn"

    o.run_cycle([fixtures / "prowler-ocsf.json"])                                          # the problem is back
    assert waiting() - others == before - {decided} and set(written) <= set(files())


def test_the_fix_of_an_earlier_version_does_not_wait_beside_the_new_one(tmp_path, fixtures):
    """v0.7.9 proposed to revoke a secret for a setting of Vault; the next version proposes something else for it."""
    o = _always_on(tmp_path)
    o.run_cycle([fixtures / "prowler-ocsf.json"])
    row = o.kb.proposals("pending-approval")[0]
    data = dict(json.loads(row["data"]), title="Revoke and rotate the exposed secret", policy="", policy_kind="process")
    o.kb.db.execute("UPDATE proposals SET title = ?, data = ?, policy_kind = 'process' WHERE id = ?",
                    (data["title"], json.dumps(data), row["id"]))
    o.run_cycle([fixtures / "prowler-ocsf.json"])
    states = {p["title"]: p["status"] for p in o.kb.proposals() if p["fingerprint"] == row["fingerprint"]}
    assert states == {"Revoke and rotate the exposed secret": "withdrawn", row["title"]: "pending-approval"}


def test_an_accepted_risk_has_no_fix_that_waits(tmp_path, fixtures):
    o = _always_on(tmp_path)
    o.run_cycle([fixtures / "prowler-ocsf.json"])
    row = o.kb.proposals("pending-approval")[0]
    o.kb.set_status(row["fingerprint"], "accepted-risk")
    o.run_cycle([fixtures / "prowler-ocsf.json"])
    assert o.kb.get_proposal(row["id"])["status"] == "withdrawn" and len(o.kb.proposals("pending-approval")) == 2


def test_a_shared_fix_waits_as_long_as_one_of_its_problems_does(tmp_path):
    kb = KnowledgeBase(str(tmp_path / "kb.db"))
    finding = lambda n: Finding(source="prowler", rule_id="r", title=n, severity=Severity.HIGH, resource=n)  # noqa: E731
    fix = lambda f: Proposal(f.fingerprint, f"Fix {f.title}", "", policy_kind="custodian", policy="one policy",  # noqa: E731
                             destructive=True, status="pending-approval")
    a, b = finding("a"), finding("b")

    def run(read, open_ones):
        run_id = kb.start_run(["x"])
        kb.record_findings(run_id, read)
        for f in (a, b):
            kb.set_status(f.fingerprint, "open" if f in open_ones else "resolved")
        proposed = {}
        for f in read:
            proposed.setdefault(kb.save_proposal(run_id, fix(f)), set()).add(f.fingerprint)
        return [g["proposal_id"] for g in kb.withdraw_proposals(run_id, proposed)]

    data = lambda: kb.get_proposal(1)  # noqa: E731
    assert run([a, b], [a, b]) == [] and data()["also_for"] == ["Fix b"] and len(kb.proposals()) == 1
    assert run([a], [a, b]) == [] and data()["also_for"] == ["Fix b"]       # b was not read: the fix is still for it too
    assert run([], [b]) == [] and data()["status"] == "pending-approval"    # a is solved, b was not read
    assert run([a], [a]) == [] and data()["also_for"] == []                 # b is solved
    assert run([a, b], [a, b]) == [] and data()["also_for"] == ["Fix b"]
    old = {k: v for k, v in data().items() if k not in ("also", "id", "decided_by")}      # as v0.7.9 wrote it
    kb.db.execute("UPDATE proposals SET data = ? WHERE id = 1", (json.dumps(old),))
    assert run([], [b]) == [] and data()["also_for"] == ["Fix b"]           # whose fix it is too is not known: it waits
    assert run([], []) == [1] and data()["status"] == "withdrawn"
