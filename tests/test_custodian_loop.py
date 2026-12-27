"""Detect -> fix -> verify with Cloud Custodian. Fixture: real `custodian run --dryrun` output against a moto
(mock AWS) account seeded by lab/aws/seed_moto.py."""
import json
import os
import shutil
import stat
import subprocess
import sys

import pytest
import yaml
from conftest import FIXTURES, ROOT

from aisec import ingest
from aisec.core.kb import KnowledgeBase
from aisec.core.models import Severity
from aisec.core.triage import TriageAgent
from aisec.remediations.custodian import CustodianExecutor, ExecutionRefused
from aisec.remediations.proposals import RemediationAgent

OUTPUT = FIXTURES / "custodian-output"


def test_custodian_dir_is_detected_and_parsed():
    findings = ingest.load_file(OUTPUT)
    by_rule = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)
    assert set(by_rule) == {"fix-sg-internet-ingress-sensitive-ports", "fix-s3-public-acl",
                            "detect-iam-roles-with-admin", "detect-s3-missing-public-access-block"}  # ipv6: 0 match
    sg = by_rule["fix-sg-internet-ingress-sensitive-ports"][0]
    assert sg.resource.startswith("arn:aws:ec2:") and sg.severity is Severity.HIGH and sg.category == "network"
    assert by_rule["fix-s3-public-acl"][0].severity is Severity.CRITICAL          # from the policy metadata
    assert by_rule["detect-s3-missing-public-access-block"][0].severity is Severity.MEDIUM
    assert all(f.validated and f.source == "custodian" for f in findings)


def test_fix_finding_proposes_its_own_policy():
    finding = next(f for f in ingest.load_file(OUTPUT) if f.rule_id == "fix-s3-public-acl")
    p = RemediationAgent().propose(finding)
    assert p.policy_kind == "custodian" and p.destructive
    policy = yaml.safe_load(p.policy)["policies"][0]
    assert policy["name"] == "fix-s3-public-acl"
    assert {a["type"] for a in policy["actions"]} == {"set-public-block", "delete-global-grants"}


def test_detect_finding_proposes_review_only():
    finding = next(f for f in ingest.load_file(OUTPUT) if f.rule_id == "detect-iam-roles-with-admin")
    p = RemediationAgent().propose(finding)
    assert p.policy_kind == "process" and not p.destructive and p.policy == ""


# ---------------------------------------------------------------- executor with a fake custodian binary
FAKE = """#!{python}
# Fake `custodian run`: a dry-run reports the resources still in STATE; a real run fixes them all.
import json, os, sys
args = sys.argv[1:]
out = args[args.index("-s") + 1]
state = os.environ["FAKE_STATE"]
count = int(open(state).read())
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(" ".join(args) + "\\n")
if "--dryrun" not in args:
    open(state, "w").write("0")
os.makedirs(os.path.join(out, "fix-x"), exist_ok=True)
json.dump([{{"GroupId": "sg-%d" % i}} for i in range(count if "--dryrun" in args else 0)],
          open(os.path.join(out, "fix-x", "resources.json"), "w"))
json.dump({{"policy": {{"name": "fix-x"}}}}, open(os.path.join(out, "fix-x", "metadata.json"), "w"))
"""


@pytest.fixture
def fake_custodian(tmp_path, monkeypatch):
    binary = tmp_path / "custodian"
    binary.write_text(FAKE.format(python=sys.executable))
    binary.chmod(binary.stat().st_mode | stat.S_IEXEC)
    (tmp_path / "state").write_text("2")
    monkeypatch.setenv("FAKE_STATE", str(tmp_path / "state"))
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "calls.log"))
    return binary


def _kb_with_proposal(tmp_path):
    kb = KnowledgeBase(tmp_path / "kb.db")
    finding = next(f for f in ingest.load_file(OUTPUT) if f.rule_id.startswith("fix-sg"))
    proposal = RemediationAgent().run([(finding, TriageAgent().assess(finding))])[0]
    return kb, kb.save_proposal(1, proposal)


@pytest.mark.posix("the fake Cloud Custodian is a script started by its first line")
def test_executor_dry_run_then_refuses_unapproved_execution(tmp_path, fake_custodian):
    kb, pid = _kb_with_proposal(tmp_path)
    ex = CustodianExecutor(kb, tmp_path / "out", custodian=str(fake_custodian))
    result = ex.apply(pid)
    assert result["dryrun_matched"] == 2 and not result["executed"]
    with pytest.raises(ExecutionRefused):
        ex.apply(pid, execute=True)
    assert (tmp_path / "state").read_text() == "2"  # nothing changed


@pytest.mark.posix("the fake Cloud Custodian is a script started by its first line")
def test_executor_executes_approved_and_verifies(tmp_path, fake_custodian):
    kb, pid = _kb_with_proposal(tmp_path)
    kb.decide(pid, approve=True, who="wens")
    result = CustodianExecutor(kb, tmp_path / "out", custodian=str(fake_custodian), region="eu-west-1").apply(pid, execute=True)
    assert result["executed"] and result["remaining_after_fix"] == 0 and result["status"] == "applied-verified"
    assert kb.get_proposal(pid)["status"] == "applied-verified"
    calls = (tmp_path / "calls.log").read_text().splitlines()
    assert len(calls) == 3 and all("--cache-period 0" in c for c in calls)  # dry-run, run, verify; no stale cache
    assert {"custodian-dryrun", "custodian-executed", "applied-verified"} <= {e["action"] for e in kb.events()}


def test_executor_refuses_non_custodian_proposals(tmp_path, fake_custodian):
    kb = KnowledgeBase(tmp_path / "kb.db")
    finding = next(f for f in ingest.load_file(OUTPUT) if f.rule_id == "detect-iam-roles-with-admin")
    pid = kb.save_proposal(1, RemediationAgent().propose(finding))
    with pytest.raises(ExecutionRefused):
        CustodianExecutor(kb, tmp_path / "out", custodian=str(fake_custodian)).apply(pid)


# ---------------------------------------------------------------- the command, as a person runs it
@pytest.mark.posix("the fake Cloud Custodian is a script started by its first line")
def test_the_apply_command_says_what_happened_and_never_ends_in_a_traceback(tmp_path, fake_custodian, monkeypatch, capsys):
    """#430. Measured: `aisec approvals apply` ended in a Python traceback and exit 1 for a fix that does not exist,
    for a machine without Cloud Custodian and for a tool that fails; exit 1 is also "applied, not verified"."""
    from aisec.cli import main

    kb, pid = _kb_with_proposal(tmp_path)
    kb.close()
    db, out = str(tmp_path / "kb.db"), str(tmp_path / "out")
    apply = ["approvals", "apply", "--kb", db, "--out", out, "--by", "wens"]
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")              # the fake tool is the one found
    state = lambda: KnowledgeBase(db).get_proposal(pid)["status"]  # noqa: E731

    # the paths that work print what they printed before
    assert main([*apply, str(pid)]) == 0
    printed = capsys.readouterr()
    assert printed.out.startswith("dry-run: 2 resource(s) would change (") and printed.err == ""
    assert printed.out.rstrip().endswith("nothing changed (dry-run). Approve, then re-run with --execute to apply.")
    assert main([*apply, str(pid), "--execute"]) == 1
    assert "refused: proposal" in capsys.readouterr().err and state() == "pending-approval"
    # a fix that does not exist
    assert main([*apply, "999"]) == 2
    printed = capsys.readouterr()
    assert printed.out == "" and printed.err.strip() == (
        f"no proposal 999 in the knowledge base {db}: nothing was run (`aisec approvals list`)")
    # the tool fails: one line, with the tool's last lines, and what is known of what was changed
    (tmp_path / "custodian").write_text(f"#!{sys.executable}\nimport sys\n"
                                        "sys.stderr.write('Traceback (most recent call last):\\n  File x\\n'"
                                        " 'botocore.exceptions.EndpointConnectionError: no account answers\\n')\n"
                                        "sys.exit(2)\n")
    assert main([*apply, str(pid)]) == 2
    printed = capsys.readouterr()
    assert printed.out == "" and len(printed.err.strip().splitlines()) == 1
    assert printed.err.startswith("the fix was not applied, the tool failed: custodian failed (2): ")
    assert "EndpointConnectionError: no account answers. Nothing was changed: it was a dry run." in printed.err
    kb = KnowledgeBase(db)
    kb.decide(pid, approve=True, who="wens")
    kb.close()
    assert main([*apply, str(pid), "--execute"]) == 2
    assert "It may have failed after changing something: check the target" in capsys.readouterr().err
    assert state() == "approved"                                        # not marked as applied
    # the tool is not installed
    monkeypatch.setenv("PATH", "/nowhere")
    assert main([*apply, str(pid)]) == 2
    printed = capsys.readouterr()
    assert printed.out == "" and printed.err.strip() == "custodian CLI not found (uv tool install c7n ...): nothing was run"
    # with the tool back, the approved fix is applied and verified, as before
    binary = tmp_path / "custodian"
    binary.write_text(FAKE.format(python=sys.executable))
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    assert main([*apply, str(pid), "--execute"]) == 0
    assert capsys.readouterr().out.rstrip().endswith("executed; verification: 0 resource(s) still matching -> applied-verified")
    assert state() == "applied-verified"


# ---------------------------------------------------------------- the same function, from the dashboard (#420)
def _page(tmp_path, region=None):
    """The dashboard with applying on, given the function the command builds for it."""
    import argparse
    import threading

    from aisec.commands.loop import page_applier
    from aisec.exports import dashboard

    args = argparse.Namespace(kb=str(tmp_path / "kb.db"), out=str(tmp_path / "out"), region=region, kubeconfig=None,
                              api=None, context=None)
    httpd = dashboard.server(args.kb, port=0, apply=page_applier(args))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def _ask(httpd, path, **fields):
    import http.client
    from urllib.parse import urlencode

    port = httpd.server_address[1]
    body = urlencode(fields | {"by": "wens", "key": httpd.decision_key}).encode()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    try:
        conn.request("POST", path, body, {"Host": f"127.0.0.1:{port}", "Content-Type": "application/x-www-form-urlencoded"})
        answer = conn.getresponse()
        return answer.status, answer.read().decode()
    finally:
        conn.close()


@pytest.mark.posix("the fake Cloud Custodian is a script started by its first line")
def test_the_dashboard_applies_through_the_executor_of_the_command_line(tmp_path, fake_custodian, monkeypatch):
    kb, pid = _kb_with_proposal(tmp_path)
    kb.close()
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")              # the fake tool is the one found
    state = lambda: KnowledgeBase(tmp_path / "kb.db").get_proposal(pid)["status"]  # noqa: E731
    actions = lambda: [e["action"] for e in KnowledgeBase(tmp_path / "kb.db").events()]  # noqa: E731
    httpd = _page(tmp_path)
    try:
        assert _ask(httpd, f"/proposal/{pid}/dry-run")[0] == 303 and actions()[-1] == "custodian-dryrun"
        assert (tmp_path / "state").read_text() == "2"                   # a dry run changes nothing
        assert _ask(httpd, f"/proposal/{pid}/decide", decision="approve")[0] == 303
        # the tool is not there, then fails: the page says so, and the fix stays approved
        monkeypatch.setenv("PATH", "/nowhere")
        assert _ask(httpd, f"/proposal/{pid}/apply", confirm=pid) == (
            409, "refused: custodian CLI not found (uv tool install c7n ...). Nothing was run\n")
        monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
        (tmp_path / "custodian").write_text(f"#!{sys.executable}\nimport sys\nsys.stderr.write('no account answers\\n')\nsys.exit(2)\n")
        status, body = _ask(httpd, f"/proposal/{pid}/apply", confirm=pid)
        assert status == 502 and "custodian failed (2)" in body and "It may have failed after changing something" in body
        assert state() == "approved" and (tmp_path / "state").read_text() == "2"
        # with the tool back: applied by the executor, and verified by it
        (tmp_path / "custodian").write_text(FAKE.format(python=sys.executable))
        assert _ask(httpd, f"/proposal/{pid}/apply", confirm=pid)[0] == 303
        assert state() == "applied-verified" and (tmp_path / "state").read_text() == "0"
        assert actions()[-3:] == ["custodian-dryrun", "custodian-executed", "applied-verified"]
    finally:
        httpd.shutdown()
        httpd.server_close()


# ---------------------------------------------------------------- real loop against moto (opt-in)
@pytest.mark.skipif(not (os.getenv("AISEC_MOTO_ENDPOINT") and shutil.which("custodian")),
                    reason="set AISEC_MOTO_ENDPOINT to a running moto server (see docs) to run the real loop")
def test_real_loop_against_moto(tmp_path, monkeypatch):
    endpoint = os.environ["AISEC_MOTO_ENDPOINT"]
    # fresh, seeded mock account so the test can run any number of times
    import requests

    requests.post(f"{endpoint}/moto-api/reset", timeout=30).raise_for_status()
    subprocess.run(["uv", "run", "--no-project", "--with", "boto3", "python", "-I",
                    str(ROOT / "lab/aws/seed_moto.py"), endpoint], check=True, capture_output=True)
    for k, v in {"AWS_ENDPOINT_URL": endpoint, "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_DEFAULT_REGION": "eu-west-1"}.items():
        monkeypatch.setenv(k, v)
    subprocess.run(["custodian", "run", "--dryrun", "--cache-period", "0", "-r", "eu-west-1", "-s", str(tmp_path / "d"),
                    str(ROOT / "policies/custodian/high-priority-aws.yml")], check=True, capture_output=True)
    findings = ingest.load_file(tmp_path / "d")
    assert any(f.rule_id == "fix-rds-not-public" for f in findings)
    kb = KnowledgeBase(tmp_path / "kb.db")
    rds = next(f for f in findings if f.rule_id == "fix-rds-not-public")
    pid = kb.save_proposal(1, RemediationAgent().run([(rds, TriageAgent().assess(rds))])[0])
    kb.decide(pid, approve=True, who="test")
    result = CustodianExecutor(kb, tmp_path / "out", region="eu-west-1").apply(pid, execute=True)
    assert result["status"] == "applied-verified", json.dumps(result)


@pytest.mark.skipif(not (os.getenv("AISEC_MOTO_ENDPOINT") and shutil.which("custodian")),
                    reason="set AISEC_MOTO_ENDPOINT to a running moto server (see docs) to run the real loop")
def test_real_apply_from_the_dashboard_against_moto(tmp_path, monkeypatch):
    """#420, step 3: the page, the real Cloud Custodian and a mock account. A database open to the internet is tried,
    approved and applied from the page, and the executor's own verification says it is no longer open."""
    endpoint = os.environ["AISEC_MOTO_ENDPOINT"]
    import requests

    requests.post(f"{endpoint}/moto-api/reset", timeout=30).raise_for_status()
    subprocess.run(["uv", "run", "--no-project", "--with", "boto3", "python", "-I",
                    str(ROOT / "lab/aws/seed_moto.py"), endpoint], check=True, capture_output=True)
    for k, v in {"AWS_ENDPOINT_URL": endpoint, "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_DEFAULT_REGION": "eu-west-1"}.items():
        monkeypatch.setenv(k, v)
    subprocess.run(["custodian", "run", "--dryrun", "--cache-period", "0", "-r", "eu-west-1", "-s", str(tmp_path / "d"),
                    str(ROOT / "policies/custodian/high-priority-aws.yml")], check=True, capture_output=True)
    rds = next(f for f in ingest.load_file(tmp_path / "d") if f.rule_id == "fix-rds-not-public")
    kb = KnowledgeBase(tmp_path / "kb.db")
    pid = kb.save_proposal(1, RemediationAgent().run([(rds, TriageAgent().assess(rds))])[0])
    kb.close()
    httpd = _page(tmp_path, region="eu-west-1")
    try:
        assert _ask(httpd, f"/proposal/{pid}/dry-run")[0] == 303
        status, body = _ask(httpd, f"/proposal/{pid}/apply", confirm=pid)
        assert status == 409 and "only a fix that was approved is applied" in body
        assert _ask(httpd, f"/proposal/{pid}/decide", decision="approve")[0] == 303
        assert _ask(httpd, f"/proposal/{pid}/apply", confirm=pid)[0] == 303
    finally:
        httpd.shutdown()
        httpd.server_close()
    kb = KnowledgeBase(tmp_path / "kb.db")
    assert kb.get_proposal(pid)["status"] == "applied-verified"
    events = [(e["action"], json.loads(e["detail"])) for e in kb.events()]
    assert ("custodian-dryrun", {"proposal_id": pid, "matched": 1}) in events
    assert ("applied-verified", {"proposal_id": pid, "remaining": 0}) in events

