"""Common data model shared by ingestion, agents, fuzzers and reports."""
from __future__ import annotations

import enum
import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: Any, default: "Severity" = None) -> "Severity":
        """Map the many spellings used by scanners to one scale.

        Semgrep uses ERROR/WARNING/INFO, SARIF uses error/warning/note,
        Prowler uses Critical/High/..., Trivy uses CRITICAL/HIGH/.../UNKNOWN.
        Numbers are read as CVSS-like scores (SARIF ``security-severity``).
        """
        default = cls.MEDIUM if default is None else default
        if value is None:
            return default
        if isinstance(value, Severity):
            return value
        if isinstance(value, (int, float)):
            return cls.from_score(float(value))
        text = str(value).strip().lower()
        try:
            return cls.from_score(float(text))
        except ValueError:
            pass
        return _SEVERITY_ALIASES.get(text, default)

    @classmethod
    def from_score(cls, score: float) -> "Severity":
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.INFO

    @property
    def label(self) -> str:
        return self.name.lower()


_SEVERITY_ALIASES = {
    "critical": Severity.CRITICAL,
    "crit": Severity.CRITICAL,
    "high": Severity.HIGH,
    "error": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "warning": Severity.MEDIUM,
    "low": Severity.LOW,
    "note": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "none": Severity.INFO,
    "unknown": Severity.MEDIUM,
}


@dataclass
class Finding:
    """One normalized security finding.

    ``fingerprint`` identifies the same issue across scans (used by drift
    detection), so it only depends on where the issue is, not on wording.
    """

    source: str                 # prowler | semgrep | trivy | snyk | sarif:<tool> | fuzz-llm | fuzz-api
    rule_id: str                # check id / rule id / CVE id
    title: str
    severity: Severity
    resource: str               # ARN, file path, package@version, endpoint...
    location: str = ""          # file:line, region, target image...
    category: str = ""          # iam | network | data | secrets | sast | sca | container | iac | llm | api | k8s | logging | runtime
    description: str = ""
    remediation: str = ""
    cloud: str = ""             # aws | azure | gcp | kubernetes | github | ""
    cves: list[str] = field(default_factory=list)
    cwes: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    evidence: str = ""
    public: bool = False        # exposed to the internet (if known)
    fix_available: bool = False
    exploit_maturity: str = ""  # mature | poc | none | "" (unknown)
    validated: bool = False     # confirmed dynamically (fuzzing / lab validation)
    tags: list[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict, repr=False)
    account: str = ""           # AWS account, Azure subscription or GCP project, when the source names it

    @property
    def fingerprint(self) -> str:
        key = "|".join([self.source.split(":")[0], self.rule_id, self.resource, self.location])
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def to_dict(self, include_raw: bool = False) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.label
        data["fingerprint"] = self.fingerprint
        if not include_raw:
            data.pop("raw", None)
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        data = dict(data)
        data.pop("fingerprint", None)
        data["severity"] = Severity.parse(data.get("severity"))
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class Assessment:
    """Triage result for one finding: a risk score with the reasons behind it."""

    fingerprint: str
    score: int
    priority: str               # P0 | P1 | P2 | P3
    reasons: list[str] = field(default_factory=list)


@dataclass
class Proposal:
    """A remediation proposed by the Remediation Agent."""

    fingerprint: str
    title: str
    summary: str
    steps: list[str] = field(default_factory=list)
    policy_kind: str = ""       # custodian | kyverno | code | dependency | process | ""
    policy: str = ""            # ready-to-review policy/config text
    destructive: bool = False   # changes or removes live resources / access
    verify: str = ""
    explanation: str = ""       # optional LLM-written explanation
    status: str = "proposed"    # proposed | auto-approved | pending-approval | approved | rejected | withdrawn

    @property
    def requires_approval(self) -> bool:
        return self.destructive


def findings_document(findings: list[Finding], include_raw: bool = False, **meta) -> dict:
    """The ``aisec-findings`` JSON document: findings written by a collector or a command, read back by ingest.
    ``include_raw`` keeps each finding's ``raw`` details, for the ones later steps read (the places a product
    version was seen, which of its advisories are exploited)."""
    return {"format": "aisec-findings", **meta, "findings": [f.to_dict(include_raw=include_raw) for f in findings]}
