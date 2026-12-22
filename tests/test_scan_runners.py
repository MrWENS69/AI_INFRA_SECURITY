"""aisec scan secrets (TruffleHog) and aisec scan kubescape: commands, secret hygiene, failures."""
import json
import os
import random
import shutil
import string
import subprocess
from pathlib import Path

import pytest
from conftest import FIXTURES

from aisec import ingest
from aisec.cli import main
from aisec.collectors.tools import runners

FAKE = "gh" + "p_" + "Z" * 36  # built at run time: no secret-shaped string in the repository


def _proc(stdout="", rc=0):
    return type("P", (), {"stdout": stdout, "stderr": "", "returncode": rc})()


def test_trufflehog_command(tmp_path):
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    (tmp_path / "plain").mkdir()
    assert runners.trufflehog_command("th", str(tmp_path / "repo"))[1:3] == ["git", f"file://{(tmp_path / 'repo').resolve()}"]
    assert runners.trufflehog_command("th", str(tmp_path / "plain"), verify=False)[1] == "filesystem"
    assert "--no-verification" in runners.trufflehog_command("th", str(tmp_path / "plain"), verify=False)


def test_secret_fields_never_reach_the_disk(tmp_path, monkeypatch):
    row = json.loads((FIXTURES / "trufflehog" / "trufflehog.jsonl").read_text().splitlines()[1])
    row.update({"Raw": FAKE, "RawV2": FAKE, "Redacted": FAKE, "SecretParts": {"key": FAKE}})
    monkeypatch.setattr(runners, "_binary", lambda *a: "trufflehog")
    monkeypatch.setattr(runners.subprocess, "run", lambda *a, **k: _proc(json.dumps(row) + "\nlog line\n"))
    out = tmp_path / "s.json"
    assert main(["scan", "secrets", str(tmp_path), "--out", str(out)]) == 0
    written = "".join(p.read_text() for p in tmp_path.glob("s*"))
    assert FAKE not in written and "Github" in written


def test_kubescape_command_and_frameworks():
    cmd = runners.kubescape_command("ks", "o.json", ("nsa", "mitre"), "kc")
    assert cmd[1:4] == ["scan", "framework", "nsa,mitre"] and "--keep-local" in cmd and cmd[-2:] == ["--kubeconfig", "kc"]
    with pytest.raises(ValueError):
        runners.kubescape_command("ks", "o.json", ("evil; rm",))


def test_kubescape_cli_with_a_recorded_report(tmp_path, monkeypatch):
    def fake_run(cmd, **kw):
        Path(cmd[cmd.index("--output") + 1]).write_text((FIXTURES / "kubescape" / "nsa-lab.json").read_text())
        return _proc()

    monkeypatch.setattr(runners, "_binary", lambda *a: "kubescape")
    monkeypatch.setattr(runners.subprocess, "run", fake_run)
    out = tmp_path / "k.json"
    assert main(["scan", "kubescape", "--out", str(out)]) == 0
    assert len(json.loads(out.read_text())["findings"]) == 79


def test_missing_binaries(monkeypatch, tmp_path):
    monkeypatch.setattr(runners.shutil, "which", lambda name: None)
    assert main(["scan", "secrets", str(tmp_path), "--out", str(tmp_path / "o.json")]) == 2
    assert main(["scan", "kubescape", "--out", str(tmp_path / "o.json")]) == 2


# ---------------------------------------------------------------- the real tools (#328), run by the CI's tests job
@pytest.mark.skipif(not (os.getenv("AISEC_RUN_TRUFFLEHOG") and shutil.which("trufflehog")),
                    reason="set AISEC_RUN_TRUFFLEHOG=1 with a pinned trufflehog on the PATH")
def test_scan_secrets_with_the_real_trufflehog(tmp_path, capsys):
    """A git repository built here: its first commit holds a made-up token, its second removes it. TruffleHog must
    find it in the history, without asking any provider, and aisec must not write it."""
    rnd = random.Random(7)
    token = "ghp_" + "".join(rnd.choice(string.ascii_letters + string.digits) for _ in range(36))    # a shape, not a token
    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=lab", "-c", "user.email=lab@example.com",
                        "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, timeout=60)
    git("init", "-q", "-b", "main")
    (repo / "deploy.sh").write_text(f"#!/bin/sh\nexport GITHUB_TOKEN={token}\n")
    git("add", "-A")
    git("commit", "-q", "-m", "deploy script")
    (repo / "deploy.sh").write_text("#!/bin/sh\n# the token now comes from the environment\n")
    git("add", "-A")
    git("commit", "-q", "-m", "remove the token")

    out = tmp_path / "secrets.json"
    assert main(["scan", "secrets", "--no-verification", str(repo), "--out", str(out)]) == 0
    assert "1 credential(s), 0 verified live" in capsys.readouterr().out
    (found,) = ingest.load_file(out)
    assert (found.rule_id, found.severity.label) == ("trufflehog-github", "high")
    assert found.location.startswith("deploy.sh:2 (commit ") and found.resource.endswith(":deploy.sh")
    # neither in the findings nor in what TruffleHog printed and aisec kept
    assert all(token not in p.read_text() for p in tmp_path.glob("secrets*")) and len(list(tmp_path.glob("secrets*"))) >= 2


@pytest.mark.skipif(not (os.getenv("AISEC_RUN_KUBESCAPE") and shutil.which("kubescape") and os.getenv("AISEC_K8S_KUBECONFIG")),
                    reason="set AISEC_RUN_KUBESCAPE=1 with a pinned kubescape on the PATH and AISEC_K8S_KUBECONFIG (the lab API server)")
def test_scan_kubescape_with_the_real_kubescape(tmp_path):
    """Against the lab API server: as many findings as the report has failed (control, resource) pairs, whatever
    that number is for this release of Kubescape and of its frameworks, and each one names its resource."""
    out = tmp_path / "k.json"
    assert main(["scan", "kubescape", "--kubeconfig", os.environ["AISEC_K8S_KUBECONFIG"], "--out", str(out)]) == 0
    report = json.loads((tmp_path / "k.kubescape.json").read_text())
    failed = {(c.get("controlID"), r.get("resourceID")) for r in report.get("results") or []
              for c in r.get("controls") or [] if (c.get("status") or {}).get("status") == "failed"}
    found = ingest.load_file(out)
    assert ingest.detect_format(report) == "kubescape" and len(found) == len(failed) > 0
    assert len(ingest.parse(report)) == len(failed)
    assert all(f.rule_id.startswith("kubescape-C-") and f.resource.startswith("k8s ") and f.title for f in found)
    # a workload of the lab scenario is among them
    assert any(f.resource == "k8s Pod ci/builder" for f in found), sorted({f.resource for f in found})[:12]
