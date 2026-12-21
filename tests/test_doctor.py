"""aisec doctor: availability checks, with the command that enables each missing piece; never prints secrets."""
from aisec.cli import main
from aisec.doctor import render, run_checks


def test_checks_report_missing_pieces_with_a_fix(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))  # no tool at all
    monkeypatch.chdir(tmp_path)
    env = {"HOME": str(tmp_path), "OLLAMA_HOST": "http://127.0.0.1:1", "SLACK_WEBHOOK_URL": "https://hooks.example/x"}
    checks = {c.name: c for c in run_checks(str(tmp_path / "aisec.yaml"), env=env)}
    assert not checks["custodian"].ok and "uv tool install c7n" in checks["custodian"].fix
    assert not checks["Ollama"].ok and not checks["moto (mock AWS)"].ok
    assert not checks["CISA KEV cache"].ok and checks["CISA KEV cache"].fix == "uv run aisec intel update"
    assert checks["Slack webhooks"].ok and checks["Slack webhooks"].detail == "SLACK_WEBHOOK_URL"
    text = render(list(checks.values()))
    assert "hooks.example" not in text  # names of variables only, never values
    assert "enable: uv tool install c7n" in text
    assert not checks["nuclei"].ok and "section 22" in checks["nuclei"].fix
    assert not checks["Semgrep profiles"].ok and not checks["container engine (host lab, image)"].ok
    assert not checks["trufflehog"].ok and "trufflehog_<version>_checksums.txt" in checks["trufflehog"].fix
    assert not checks["kubescape"].ok and "checksums.sha256" in checks["kubescape"].fix
    assert not checks["shellcheck"].ok and "SHELLCHECK_SHA256" in checks["shellcheck"].fix
    assert not checks["sigma-cli (Sigma rules check)"].ok and "sigma check" in checks["sigma-cli (Sigma rules check)"].fix
    assert not checks["classifier model (ONNX)"].ok and "--guard classifier" in checks["classifier model (ONNX)"].fix


def test_new_tools_found_when_present(tmp_path, monkeypatch):
    import os
    import stat

    for name in ("uvx", "nuclei", "podman"):
        tool = tmp_path / name
        tool.write_text("#!/bin/sh\necho 9.9.9\n")
        tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    models = tmp_path / "models" / "protectai__deberta-v3-base-prompt-injection-v2"
    from aisec.ai.guard import MODEL_REVISION

    (models / MODEL_REVISION).mkdir(parents=True)
    checks = {c.name: c for c in run_checks(str(tmp_path / "x.yaml"), env={"HOME": str(tmp_path),
                                                                          "AISEC_MODELS_DIR": str(tmp_path / "models")})}
    assert checks["nuclei"].ok and checks["Semgrep profiles"].ok and checks["classifier model (ONNX)"].ok
    assert "docker" in checks["Semgrep profiles"].detail and checks["sigma-cli (Sigma rules check)"].ok
    assert checks["container engine (host lab, image)"].detail.endswith("podman")


def test_cli_doctor(capsys):
    assert main(["doctor"]) == 0
    assert "ready." in capsys.readouterr().out


def test_version_line_skips_banners(tmp_path, monkeypatch):
    """ShellCheck prints a banner first and Kubescape a sentence: the version is the first line with a digit."""
    import os
    import stat

    from aisec.doctor import _tool

    for name, out in (("shellcheck", "ShellCheck - shell script analysis tool\nversion: 0.10.0\nlicense: GPLv3"),
                      ("kubescape", "Your current version is: v4.0.23")):
        tool = tmp_path / name
        tool.write_text(f"#!/bin/sh\nprintf '{out}\\n'\n")
        tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    assert _tool("shellcheck", "", "scanners").detail == "version: 0.10.0"
    assert _tool("kubescape", "", "kubernetes", ("version",)).detail == "Your current version is: v4.0.23"
