"""aisec audit ai: every AI check of a project in one command and one report."""
import json
import os
import pickle
import shutil

from conftest import FIXTURES

from aisec.audit import audit_ai
from aisec.cli import main


class _Payload:
    def __reduce__(self):
        return os.system, ("true",)                     # never unpickled: the scan decodes, it does not load


def _project(tmp_path):
    root = tmp_path / "project"
    for folder in (".github/workflows", "docs", "models", ".claude", "node_modules/pkg"):
        (root / folder).mkdir(parents=True)
    shutil.copy(FIXTURES / "mcp" / "project" / ".mcp.json", root)
    shutil.copy(FIXTURES / "mcp" / "agents" / ".claude" / "settings.json", root / ".claude")
    shutil.copy(FIXTURES / "workflows" / "vulnerable" / "claude-issues.yml", root / ".github" / "workflows")
    shutil.copy(FIXTURES / "docs" / "poisoned" / "product.html", root / "docs")
    shutil.copy(FIXTURES / "docs" / "clean" / "README.md", root / "docs")
    shutil.copy(FIXTURES / "models" / "tiny-bert-pickle-only.pt", root / "models")
    (root / "models" / "evil.pkl").write_bytes(pickle.dumps(_Payload()))
    (root / "node_modules" / "pkg" / "x.pkl").write_bytes(pickle.dumps(_Payload()))   # dependencies are skipped
    return root


def test_one_command_one_report(tmp_path):
    result = audit_ai(_project(tmp_path), tmp_path / "out")
    areas = result["areas"]
    assert areas["mcp"]["findings"]["high"] >= 4 and areas["workflows"]["findings"]["critical"] == 1
    assert areas["docs"]["scanned"] == 2 and areas["docs"]["findings"]["high"] == 1
    assert areas["models"]["scanned"] == 2 and areas["models"]["findings"]["critical"] == 1   # node_modules skipped
    html = (tmp_path / "out" / "latest-report.html").read_text()
    assert "Model file runs code when loaded" in html and "Hidden instructions for AI models" in html
    bom = json.loads((tmp_path / "out" / "aibom.cdx.json").read_text())  # the same scope as one AI-BOM
    models = {c["name"] for c in bom["components"] if c["type"] == "machine-learning-model"}
    assert models == {"models/evil.pkl", "models/tiny-bert-pickle-only.pt"}
    assert result["aibom_summary"]["models"] == 2 and result["aibom_summary"]["MCP servers"] >= 5


def test_cli_exit_code(tmp_path, capsys):
    project = _project(tmp_path)
    assert main(["audit", "ai", str(project), "--out", str(tmp_path / "a"), "--fail-on", "critical"]) == 1
    assert "model files: 2 scanned, 1 critical" in capsys.readouterr().out
    clean = tmp_path / "clean"
    (clean / "docs").mkdir(parents=True)
    shutil.copy(FIXTURES / "docs" / "clean" / "README.md", clean / "docs")
    assert main(["audit", "ai", str(clean), "--out", str(tmp_path / "b"), "--fail-on", "low"]) == 0
