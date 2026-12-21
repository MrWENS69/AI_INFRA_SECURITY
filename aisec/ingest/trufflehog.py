"""TruffleHog (``trufflehog git|filesystem|github ... --json``) -> findings: secrets in code and git history.

TruffleHog finds credentials in files and in every commit, including the ones deleted since (still in the history
and in every clone). A *verified* result was accepted by the provider: a live credential, critical. The secret itself
is never kept: ``Raw``, ``RawV2``, ``Redacted`` and ``SecretParts`` are dropped, only the detector, the place and the
verification remain. Recorded fixture: TruffleHog 3.100.2 on a throwaway repository with generated fake keys (the
values replaced by markers).

    trufflehog git file://. --json --no-update > out/trufflehog.jsonl; aisec run -i out/trufflehog.jsonl
"""
from __future__ import annotations

from typing import Any

from aisec.core.models import Finding, Severity

DROP = {"Raw", "RawV2", "Redacted", "SecretParts"}


def _rows(data: Any) -> list[dict]:
    rows = data if isinstance(data, list) else [data]
    return [r for r in rows if isinstance(r, dict) and "DetectorName" in r and "SourceMetadata" in r]


def detect(data: Any) -> bool:
    rows = data if isinstance(data, list) else [data]
    return bool(rows) and isinstance(rows[0], dict) and "DetectorName" in rows[0] and "SourceMetadata" in rows[0] \
        and "Verified" in rows[0]


def _place(meta: dict) -> tuple[str, str]:
    """(resource, location) from the source metadata (git, filesystem, GitHub, anything else)."""
    data = (meta or {}).get("Data") or {}
    kind, info = next(iter(data.items()), ("", {}))
    info = info if isinstance(info, dict) else {}
    file, line = str(info.get("file") or info.get("path") or ""), info.get("line")
    repo = str(info.get("repository") or info.get("link") or "")
    commit = str(info.get("commit") or "")
    resource = f"{repo}:{file}" if repo and file else file or repo or kind or "unknown"
    location = f"{file}:{line}" if file and line else file or resource
    if commit:
        location += f" (commit {commit[:12]})"
    return resource, location


def parse(data: Any) -> list[Finding]:
    out = []
    for r in _rows(data):
        detector = str(r.get("DetectorName") or "secret")
        verified = bool(r.get("Verified"))
        resource, location = _place(r.get("SourceMetadata") or {})
        extra = {k: v for k, v in (r.get("ExtraData") or {}).items() if isinstance(v, (str, int, float, bool))}
        guide = extra.get("rotation_guide", "")
        kind = extra.get("token_type") or extra.get("resource_type") or ""
        out.append(Finding(
            source="trufflehog", rule_id=f"trufflehog-{detector.lower()}",
            title=f"{'Live' if verified else 'Possible'} {detector} credential{f' ({kind})' if kind else ''} in "
                  f"{location}",
            severity=Severity.CRITICAL if verified else Severity.HIGH, resource=resource, location=location,
            category="secrets",
            description=(("The provider accepted it: it works right now. " if verified else
                          "Not verified with the provider (verification off, or the check failed): treat it as live "
                          "until it is revoked. ")
                         + "Revoke or rotate it at the provider first, then remove it from the code; a deleted file "
                         "stays in the git history and in every clone. "
                         + (str(r.get("DetectorDescription") or "")[:300])),
            remediation=f"Rotate the credential ({guide})" if guide else "Rotate the credential at its provider.",
            references=[guide] if str(guide).startswith("https://") else [],
            tags=["secrets", "git-history"] + (["verified"] if verified else []),
            raw={k: v for k, v in r.items() if k not in DROP and k != "ExtraData"} | {"extra": extra},
        ))
    return out
