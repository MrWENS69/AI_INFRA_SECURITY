"""aisec scan secrets (TruffleHog) and aisec scan kubescape: commands, secret hygiene, failures."""
import json
from pathlib import Path

import pytest
from conftest import FIXTURES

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
