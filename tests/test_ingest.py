import gzip

import pytest

from aisec import ingest
from aisec.core.models import Finding, Severity


@pytest.mark.parametrize("name,fmt,count", [
    ("prowler-ocsf.json", "prowler", 4),     # the PASS result is ignored
    ("prowler-legacy.json", "prowler", 1),
    ("semgrep.json", "semgrep", 3),
    ("trivy.json", "trivy", 4),              # 2 vulns + 1 failing misconfig + 1 secret (PASS misconfig ignored)
    ("snyk.json", "snyk", 2),                # duplicate dependency path collapsed
    ("checkov.sarif", "sarif", 1),
])
def test_formats(fixtures, name, fmt, count):
    data = ingest.read_json_any(fixtures / name)
    assert ingest.detect_format(data) == fmt
    assert len(ingest.parse(data)) == count


def test_prowler_ocsf_fields(fixtures):
    sg = next(f for f in ingest.load_file(fixtures / "prowler-ocsf.json") if f.rule_id.startswith("ec2_securitygroup"))
    assert sg.severity is Severity.HIGH
    assert sg.cloud == "aws" and sg.location == "eu-west-1"
    assert sg.category == "network" and sg.public
    assert sg.resource.endswith("sg-0abc123")


def test_trivy_fields(fixtures):
    by_rule = {f.rule_id: f for f in ingest.load_file(fixtures / "trivy.json")}
    log4j = by_rule["CVE-2021-44228"]
    assert log4j.severity is Severity.CRITICAL and log4j.fix_available and log4j.cves == ["CVE-2021-44228"]
    assert by_rule["AVD-KSV-0017"].category == "k8s"
    secret = by_rule["aws-access-key-id"]
    assert secret.category == "secrets" and "Match" not in secret.raw  # secret value never stored


def test_snyk_exploit_maturity(fixtures):
    by_pkg = {f.resource: f for f in ingest.load_file(fixtures / "snyk.json")}
    assert by_pkg["lodash@4.17.15"].exploit_maturity == "poc"
    assert by_pkg["minimist@1.2.5"].exploit_maturity == "mature"
    assert not by_pkg["minimist@1.2.5"].fix_available


def test_sarif_security_severity(fixtures):
    (f,) = ingest.load_file(fixtures / "checkov.sarif")
    assert f.source == "sarif:checkov" and f.severity is Severity.HIGH and f.category == "iac"


def test_unknown_format():
    with pytest.raises(ingest.UnknownFormatError):
        ingest.parse({"hello": "world"})


@pytest.mark.parametrize("raw,expected", [
    ("ERROR", Severity.HIGH), ("warning", Severity.MEDIUM), ("Critical", Severity.CRITICAL),
    ("informational", Severity.INFO), (9.8, Severity.CRITICAL), ("7.5", Severity.HIGH), ("UNKNOWN", Severity.MEDIUM),
])
def test_severity_parse(raw, expected):
    assert Severity.parse(raw) is expected


def test_fingerprint_stable_and_roundtrip(fixtures):
    f = ingest.load_file(fixtures / "semgrep.json")[0]
    g = Finding.from_dict(f.to_dict())
    assert g.fingerprint == f.fingerprint and g.severity is f.severity
    f2 = Finding(**{**f.__dict__, "title": "reworded", "description": "other"})
    assert f2.fingerprint == f.fingerprint  # wording changes do not break drift tracking


@pytest.mark.parametrize("name,raw,said", [
    ("image.png", b"\x89PNG\r\n\x1a\n\xff\xfe", "not a text file"), ("latin1.json", '{"a": "é"}'.encode("latin-1"), "not a text file"),
    ("cut.json", b'{"Results": [{"Target": "a"', "cut or damaged"), ("nul.jsonl", b'{"a":1}\x00\n{"b":2}\n', "cut or damaged"),
    ("cut.json.gz", gzip.compress(b'{"Results": []}' * 200)[:40], "cut or damaged"), ("deep.json", b"[" * 200_000, "nested too deeply"),
    ("digits.json", b'{"a": ' + b"9" * 5000 + b"}", "cannot be read"), ("other.json", b"[1, 2]", "unrecognized"),
    ("shape.json", b'{"format": "aisec-findings", "findings": [1]}', "does not have its shape"),
])
def test_a_file_that_is_no_report_is_said_in_a_line(tmp_path, capsys, name, raw, said):
    """The field tests: 11 files of 922 ended `aisec ingest` in a traceback, with exit code 1 (#687)."""
    from aisec.cli import main

    (tmp_path / name).write_bytes(raw)
    assert main(["ingest", str(tmp_path / name)]) == 2
    assert said in (err := capsys.readouterr().err) and err.count("\n") == 1


@pytest.mark.parametrize("command", [["paths"], ["research", "sbom"], ["export", "bloodhound"]], ids=" ".join)
@pytest.mark.parametrize("text", ["[]", "null", "3", "{}", '{"format": 3, "components": 3, "packages": 3}'])
def test_a_json_file_of_another_shape_is_said_in_a_line(tmp_path, capsys, command, text):
    from aisec.cli import main

    (tmp_path / "other.json").write_text(text)
    assert main([*command, str(tmp_path / "other.json")]) == 2
    assert (err := capsys.readouterr().err).count("\n") == 1 and "Traceback" not in err
