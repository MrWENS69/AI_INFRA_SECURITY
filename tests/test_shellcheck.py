"""ShellCheck results (shellcheck -f json1, recorded from ShellCheck 0.12.0 on tests/fixtures/shellcheck/deploy.sh)."""
from conftest import FIXTURES

from aisec import ingest
from aisec.core.models import Severity
from aisec.ingest import shellcheck

FIX = FIXTURES / "shellcheck" / "shellcheck.json"


def test_recorded_output_is_parsed():
    data = ingest.read_json_any(FIX)
    assert ingest.detect_format(data) == "shellcheck"
    findings = ingest.parse(data)
    by_code = {f.rule_id: f for f in findings}
    assert len(findings) == 9 and by_code["shellcheck-SC2115"].severity is Severity.HIGH
    assert by_code["shellcheck-SC2115"].location == "deploy.sh:5" and "deletes from /" in by_code["shellcheck-SC2115"].description
    assert by_code["shellcheck-SC2091"].severity is Severity.MEDIUM
    assert by_code["shellcheck-SC2035"].severity is Severity.INFO
    assert all(f.source == "shellcheck" and f.references[0].startswith("https://www.shellcheck.net/wiki/SC")
               for f in findings)


def test_detection_is_specific():
    assert shellcheck.detect({"comments": []})
    assert not shellcheck.detect({"comments": [], "results": []})  # another tool's document
    assert not shellcheck.detect({"comments": [{"body": "a PR comment"}]})
    unknown = shellcheck.parse({"comments": [{"file": "x.sh", "line": 1, "code": 1234, "level": "error",
                                              "message": "m"}]})
    assert unknown[0].severity is Severity.LOW  # not a security code: ShellCheck's level, capped low
