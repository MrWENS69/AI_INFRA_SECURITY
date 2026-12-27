"""Windows writes and reads text in the encoding of its region unless it is told which one: a report with an arrow
ended in a traceback there. Every text file of aisec is UTF-8, said at each call (#687)."""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from aisec.core.targets import BadTarget, decoded, program, read_json, read_text
from aisec.ingest import read_json_any

ROOT = Path(__file__).resolve().parent.parent
NOT_FILES = {"os", "zipfile", "tarfile", "webbrowser", "Image"}


def without_encoding(source: str) -> list[int]:
    """The lines that read or write text, or read what a program prints, and leave the encoding to the system."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        given, f = {k.arg: k.value for k in node.keywords}, node.func
        method = isinstance(f, ast.Attribute)
        name = f.attr if method else getattr(f, "id", "")
        if "encoding" in given or None in given:
            continue
        if method and (name == "read_text" and not node.args or name == "write_text" and len(node.args) == 1):
            found.append(node.lineno)
        elif "text" in given or "universal_newlines" in given:
            if name in ("run", "Popen", "check_output"):
                found.append(node.lineno)
        elif name in ("open", "fdopen") and not (method and isinstance(f.value, ast.Name) and f.value.id in NOT_FILES
                                            and name == "open"):
            at = 0 if method and name == "open" else 1
            mode = given.get("mode") or (node.args[at] if len(node.args) > at else ast.Constant("r"))
            if isinstance(mode, ast.Constant) and set(str(mode.value)) <= set("rwax+t"):
                found.append(node.lineno)
    return found


def test_the_check_sees_what_it_must():
    code = ('p.read_text()\np.write_text(t)\nopen(p)\nopen(p, "w")\np.open("a")\nsubprocess.run(c, text=True)\n'
            'os.fdopen(fd, "w")\nos.open(p, flags)\n'
            'p.read_text(encoding="utf-8")\nopen(p, "rb")\np.open("wb")\narchive.open(member)\nread_text(p)\n')
    assert without_encoding(code) == [1, 2, 3, 4, 5, 6, 7]


@pytest.mark.parametrize("folder", ["aisec", "scripts"])
def test_every_text_file_says_its_encoding(folder):
    found = [f"{p.relative_to(ROOT)}:{line}" for p in sorted((ROOT / folder).rglob("*.py"))
             for line in without_encoding(p.read_text(encoding="utf-8"))]
    assert not found, 'say encoding="utf-8": ' + ", ".join(found)


@pytest.mark.skipif(os.name == "nt", reason="the region of a Windows machine is not set by a variable")
def test_a_run_where_the_system_is_not_utf8(tmp_path):
    """The same as on Windows, seen on Linux: a system whose encoding has neither the arrow nor the middle dot."""
    env = {**os.environ, "LC_ALL": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0", "PYTHONPATH": str(ROOT)}
    probe = "import locale; print(locale.getencoding())"
    if "utf" in subprocess.run([sys.executable, "-c", probe], env=env, capture_output=True, encoding="utf-8").stdout.lower():
        pytest.skip("this system stays in UTF-8")
    fixtures = ROOT / "tests" / "fixtures"
    done = subprocess.run([sys.executable, "-m", "aisec.cli", "run", "-i", str(fixtures / "semgrep.json"),
                           str(fixtures / "trivy.json"), "--out", "out", "--kb", "kb.db"],
                          env=env, cwd=tmp_path, capture_output=True, encoding="utf-8", errors="replace")
    assert done.returncode == 0, done.stderr[-600:]
    report = next((tmp_path / "out").glob("*.md")).read_text(encoding="utf-8")
    assert not report.isascii()


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])      # `> file`, Out-File and Set-Content
def test_a_file_written_by_powershell(tmp_path, encoding):
    file = tmp_path / "scan.json"
    file.write_text(json.dumps({"title": "clé → dépôt"}, ensure_ascii=False), encoding=encoding)
    assert read_json(file) == read_json_any(file) == {"title": "clé → dépôt"}
    assert "clé → dépôt" in read_text(file)


def test_bytes_that_are_no_text(tmp_path):
    (tmp_path / "image.bin").write_bytes(bytes(range(256)))
    with pytest.raises(BadTarget, match="is not a text file"):
        read_text(tmp_path / "image.bin")
    with pytest.raises(UnicodeDecodeError):
        decoded(b"\x81\x8d")


def test_a_program_is_started_by_its_path(tmp_path, monkeypatch):
    """On Windows `npx` is npx.cmd: the PATH finds it, starting "npx" does not."""
    monkeypatch.setattr("shutil.which", lambda name: f"C:/node/{name}.cmd" if name == "npx" else None)
    assert program("npx") == "C:/node/npx.cmd" and program("absent") == "absent"
