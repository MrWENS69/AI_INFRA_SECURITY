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
