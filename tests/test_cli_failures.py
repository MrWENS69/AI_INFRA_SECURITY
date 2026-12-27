"""What is outside aisec and does not work (a file, a host, a port, a kubeconfig) is said in a line, with exit code 2.
An error of aisec itself still shows its traceback."""
import errno
import socket

import pytest
import requests

from aisec import cli
from aisec.cli import main
from aisec.core.targets import BadTarget, NothingThere


def _said(capsys, argv):
    code = main(argv)
    err = capsys.readouterr().err
    assert code == 2 and "Traceback" not in err, err
    return err.strip().splitlines()[-1]


def test_a_file_that_is_not_there(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert _said(capsys, ["run", "--accepted", "missing.yaml"]) == "stopped: missing.yaml was not found"
    assert _said(capsys, ["fuzz", "llm", "--lab", "--system-prompt-file", "missing.txt"]) == "stopped: missing.txt was not found"
    assert "missing.yaml does not exist" in _said(capsys, ["fuzz", "promptfoo", "--config", "missing.yaml"])


def test_verbose_shows_where(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(FileNotFoundError):
        main(["-v", "run", "--accepted", "missing.yaml"])


@pytest.mark.parametrize("exc, said", [
    (FileNotFoundError(errno.ENOENT, "No such file or directory", "npx"), "npx was not found"),
    (IsADirectoryError(errno.EISDIR, "Is a directory", "out"), "out: is a directory"),
    (OSError(errno.ENOSPC, "No space left on device"), "no space left on device"),
    (OSError(errno.EADDRINUSE, "Address already in use"), "another program already listens on this port: give another one with --port"),
    (socket.gaierror(-2, "Name or service not known"), "name or service not known"),
    (FileNotFoundError("custodian CLI not found"), "custodian CLI not found"),
])
def test_what_the_system_refused(exc, said):
    assert cli.failed(exc) == said


def test_a_file_of_aisec_that_is_not_there_is_a_defect():
    inside = str(cli.Path(cli.__file__).resolve().parent / "data" / "gone.yaml")
    assert cli.failed(FileNotFoundError(errno.ENOENT, "No such file or directory", inside)) is None


def test_a_host_that_does_not_answer_and_no_address_with_its_key():
    asked = requests.Request("GET", "https://key:secret@api.example.com:8443/v1?token=abc").prepare()
    asked.url = "https://key:secret@api.example.com:8443/v1?token=abc"
    assert cli.failed(requests.ConnectionError("x", request=asked)) == "api.example.com:8443 did not answer (no connection)"
    assert cli.failed(requests.ReadTimeout("x", request=asked)) == "api.example.com:8443 did not answer in time"
    answer = requests.Response()
    answer.status_code, answer.reason = 503, "Service Unavailable"
    assert cli.failed(requests.HTTPError("x", request=asked, response=answer)) == "api.example.com:8443 answered 503 Service Unavailable"
    with pytest.raises(requests.RequestException) as caught:
        requests.get("nofolder/x", timeout=1)
    assert "Invalid URL" in cli.failed(caught.value)


KUBECONFIG = """
contexts: [{name: lab, context: {cluster: c, user: u}}, {name: prod, context: {cluster: gone, user: u}}]
clusters: [{name: c, cluster: {server: "https://127.0.0.1:6443"}}]
users: [{name: u, user: {exec: {command: aws}}}]
"""


def test_a_kubeconfig_says_what_is_wrong_with_it(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("KUBECONFIG", str(tmp_path / "none"))
    assert "no kubeconfig at" in _said(capsys, ["recon", "k8s"])
    file = tmp_path / "config"
    for text, given, expected in [
        ("hello", [], "is not a kubeconfig"),
        ("apiVersion: v1\ncontexts: null\ncurrent-context: ''\n", [], "says no current context: give one with --context (it has: none)"),
        (KUBECONFIG, [], "says no current context: give one with --context (it has: lab, prod)"),
        (KUBECONFIG, ["--context", "nope"], "has no context 'nope' (it has: lab, prod)"),
        (KUBECONFIG, ["--context", "prod"], "names a cluster that the file does not describe"),
        (KUBECONFIG, ["--context", "lab"], "uses an auth plugin: run `kubectl proxy`"),
    ]:
        file.write_text(text)
        assert expected in _said(capsys, ["recon", "k8s", "--kubeconfig", str(file), *given])


def test_an_address_or_a_word_that_is_not_one(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert "must look like ssh://user@host[:port]" in _said(capsys, ["recon", "host", "--target", "web-1"])
    assert "unknown variant 'soft': vulnerable or hardened" in _said(capsys, ["bench", "llm", "--variants", "soft"])
    assert "no lab cluster" in _said(capsys, ["demo", "eks"])


@pytest.mark.parametrize("argv, expected", [
    (["run", "--kb", "{f}"], "is not a knowledge base of aisec"),
    (["dashboard", "--kb", "{f}"], "is not a knowledge base of aisec"),
    (["run", "--vex", "{f}"], "is not JSON"),
    (["run", "--accepted", "{f}"], "is not a file of accepted risks"),
    (["export", "ocsf", "--findings", "{f}"], "is not JSON"),
    (["export", "aibom", "--inventory", "{f}"], "is not JSON"),
    (["mcp-gateway", "pending", "--pins", "{f}"], "is not JSON"),
    (["guard", "eval", "--queue", "{f}"], "line 1 is not an entry of a review queue"),
    (["fuzz", "api", "--spec", "{f}"], "is not an OpenAPI description"),
    (["config", "check", "--config", "{f}"], "a mapping of settings is expected"),
])
def test_a_file_that_holds_something_else(tmp_path, capsys, monkeypatch, argv, expected):
    monkeypatch.chdir(tmp_path)
    text, binary = tmp_path / "notes.txt", tmp_path / "image.bin"
    text.write_text("hello world, this is a note and not the file that was asked for\n" * 40)
    binary.write_bytes(bytes(range(256)) * 20)
    for file in (text, binary):
        code = main([a.format(f=file.name) for a in argv])
        out, err = capsys.readouterr()
        err += out                          # `config check` answers on the standard output
        assert code in (1, 2) and "Traceback" not in err and file.name in err, err
        assert expected in err or "not a text file" in err, err


def test_a_folder_or_an_empty_file_is_no_knowledge_base(tmp_path):
    from aisec.core.kb import KnowledgeBase

    with pytest.raises(BadTarget, match="is a folder"):
        KnowledgeBase(tmp_path)
    (tmp_path / "empty.db").touch()
    with pytest.raises(BadTarget, match="is not a knowledge base of aisec"):
        KnowledgeBase.read_only(tmp_path / "empty.db")


def test_these_errors_keep_the_type_the_collectors_catch():
    assert issubclass(BadTarget, ValueError) and issubclass(NothingThere, FileNotFoundError)
