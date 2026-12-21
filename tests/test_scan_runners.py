"""aisec scan secrets (TruffleHog): command, secret hygiene, failures."""
import json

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


def test_missing_binaries(monkeypatch, tmp_path):
    monkeypatch.setattr(runners.shutil, "which", lambda name: None)
    assert main(["scan", "secrets", str(tmp_path), "--out", str(tmp_path / "o.json")]) == 2
