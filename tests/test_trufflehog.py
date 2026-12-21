"""TruffleHog results (recorded from TruffleHog 3.100.2 on a throwaway repository with generated fake keys)."""
import json

from conftest import FIXTURES

from aisec import ingest
from aisec.core.models import Severity
from aisec.ingest import trufflehog

FIX = FIXTURES / "trufflehog" / "trufflehog.jsonl"


def test_recorded_results_without_the_secrets():
    data = ingest.read_json_any(FIX)
    assert ingest.detect_format(data) == "trufflehog"
    findings = ingest.parse(data)
    assert {(f.rule_id, f.location) for f in findings} == {
        ("trufflehog-aws", "config.ini:2 (commit dde22ce20015)"),
        ("trufflehog-github", "deploy.sh:2 (commit dde22ce20015)")}
    assert all(f.severity is Severity.HIGH and f.category == "secrets" for f in findings)  # not verified
    stored = json.dumps([f.to_dict(include_raw=True) for f in findings])
    assert "__FAKE_" not in stored  # Raw, RawV2, Redacted and SecretParts are dropped
    github = next(f for f in findings if f.rule_id == "trufflehog-github")
    assert github.references == ["https://howtorotate.com/docs/tutorials/github/"]
    assert "git history" in github.description


def test_verified_and_filesystem_results():
    row = {"SourceMetadata": {"Data": {"Filesystem": {"file": "app/.env", "line": 3}}}, "DetectorName": "Stripe",
           "Verified": True, "Raw": "x", "ExtraData": None}
    (f,) = trufflehog.parse([row])
    assert f.severity is Severity.CRITICAL and f.location == "app/.env:3" and f.title.startswith("Live Stripe")
    assert "verified" in f.tags and "Raw" not in f.raw
    assert not trufflehog.detect([{"DetectorName": "x"}]) and not trufflehog.detect([])
