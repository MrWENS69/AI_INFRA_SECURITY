from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def fixtures() -> Path:
    return FIXTURES


SCANNER_FIXTURES = ["checkov.sarif", "prowler-legacy.json", "prowler-ocsf.json", "semgrep.json", "snyk.json", "trivy.json"]


@pytest.fixture
def all_inputs() -> list[Path]:
    """Outputs of the classic scanners (LLM red-team reports have their own tests)."""
    return [FIXTURES / name for name in SCANNER_FIXTURES]
