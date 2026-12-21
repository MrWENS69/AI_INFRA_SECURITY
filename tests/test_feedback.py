"""Triage adjustments learned from the team's decisions (accepted risks, resolved findings, fix decisions)."""
from aisec.cli import main
from aisec.core.feedback import Feedback, RuleStats, learn
from aisec.core.intel import ThreatIntel
from aisec.core.kb import KnowledgeBase
from aisec.core.models import Finding, Proposal, Severity
from aisec.core.triage import TriageAgent


def _f(rule, resource, source="prowler", cves=None):
    return Finding(source, rule, f"{rule} on {resource}", Severity.MEDIUM, resource, cves=cves or [])


def test_adjustment_is_bounded_and_shrunk():
    assert RuleStats("x", accepted=2).adjustment == 0              # fewer than 3 decisions: nothing learned
    assert RuleStats("x", accepted=4).adjustment == -6             # -10 * 4/(4+3)
    assert RuleStats("x", accepted=100).adjustment == -10          # bounded
    assert RuleStats("x", resolved=3, approved=3).adjustment == 7  # +10 * 6/9
    assert RuleStats("x", accepted=3, resolved=3).adjustment == 0  # mixed history: no opinion
    assert "3 accepted as risk" in RuleStats("p:r", accepted=3).explain()


def test_learn_from_the_knowledge_base(tmp_path):
    kb = KnowledgeBase(tmp_path / "kb.db")
    noisy = [_f("s3_bucket_versioning", f"bucket-{i}") for i in range(4)]
    fixed = [_f("ec2_imdsv1", f"i-{i}") for i in range(3)]
    kb.record_findings(kb.start_run({"prowler"}), noisy + fixed)
    for f in noisy:
        kb.set_status(f.fingerprint, "accepted-risk")
    kb.mark_resolved([fixed[0].fingerprint, fixed[1].fingerprint])
    pid = kb.save_proposal(1, Proposal(fixed[2].fingerprint, "Require IMDSv2", "fix", destructive=True))
    kb.decide(pid, approve=True, who="test")
    stats = learn(kb)
    assert stats["prowler:s3_bucket_versioning"].accepted == 4
    assert (stats["prowler:ec2_imdsv1"].resolved, stats["prowler:ec2_imdsv1"].approved) == (2, 1)


def test_triage_uses_feedback_but_never_lowers_kev_or_attack_paths():
    fb = Feedback({"prowler:noisy": RuleStats("prowler:noisy", accepted=10),
                   "prowler:fixed": RuleStats("prowler:fixed", resolved=10)})
    plain = TriageAgent(ThreatIntel(kev={"CVE-2021-44228"}))
    learned = TriageAgent(ThreatIntel(kev={"CVE-2021-44228"}), feedback=fb)

    noisy = _f("noisy", "r1")
    lowered = learned.assess(noisy)
    assert lowered.score == plain.assess(noisy).score - 8 and any("team history" in r for r in lowered.reasons)
    assert "(-8)" in " ".join(lowered.reasons)
    assert learned.assess(_f("fixed", "r2")).score == plain.assess(_f("fixed", "r2")).score + 8

    kev = _f("noisy", "r3", cves=["CVE-2021-44228"])
    assert learned.assess(kev).score == plain.assess(kev).score      # exploited in the wild: never lowered
    chained = _f("noisy", "r4")
    chained.raw["attack_paths"] = ["account admin (123456789012)"]
    assert learned.assess(chained).score == plain.assess(chained).score


def test_orchestrator_learns_between_cycles(tmp_path, capsys):
    import json

    from aisec.orchestrator import Config, Orchestrator

    def scan(name, resources):
        path = tmp_path / name
        path.write_text(json.dumps({"format": "aisec-findings", "findings": [
            _f("s3_bucket_versioning", r).to_dict() for r in resources]}))
        return path

    def scored(resource):
        row = orch.kb.db.execute("SELECT score, reasons FROM findings WHERE resource = ?", (resource,)).fetchone()
        return row["score"], json.loads(row["reasons"] or "[]")

    orch = Orchestrator(Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out")))
    orch.run_cycle([scan("1.json", ["b1", "b2", "b3"])])
    before, _ = scored("b1")
    for f in orch.kb.open_findings():
        orch.kb.set_status(f.fingerprint, "accepted-risk")   # the team decided these are fine
    orch.run_cycle([scan("2.json", ["b1", "b2", "b3", "b4"])])
    after, reasons = scored("b4")
    assert after < before and any("3 accepted as risk" in r for r in reasons)

    assert main(["learn", "--kb", str(tmp_path / "kb.db")]) == 0
    assert "prowler:s3_bucket_versioning" in capsys.readouterr().out
