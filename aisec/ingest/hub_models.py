"""``aisec scan model --from-code`` inventory -> findings: Hub models loaded without a pinned revision."""
from __future__ import annotations

from typing import Any

from aisec.core.models import Finding, Severity

FORMAT = "aisec-hub-models/1"


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(inv: dict) -> list[Finding]:
    by_repo: dict[str, list[dict]] = {}
    for m in inv.get("models") or []:
        if not m.get("pinned"):
            by_repo.setdefault(m["repo"], []).append(m)
    out = []
    for repo, uses in sorted(by_repo.items()):
        where = ", ".join(u["location"] for u in uses[:5]) + (", ..." if len(uses) > 5 else "")
        code = any(u.get("trust_remote_code") for u in uses)
        out.append(Finding(
            source="hub-models", rule_id="hub-model-revision-unpinned",
            title=f"{repo} loaded from the Hub without a pinned revision ({len(uses)} place(s))",
            severity=Severity.MEDIUM if code else Severity.LOW, resource=f"hf-model:{repo}",
            location=uses[0]["location"], category="sca",
            description=(f"The code loads {repo} by name ({where}) without revision=<commit SHA>: whatever the "
                         "repository holds at load time is what runs, so a compromised or changed repository changes "
                         "the model (and, with trust_remote_code, the code) without a change on your side."
                         + (" It is loaded with trust_remote_code=True." if code else "")),
            remediation=f"Pin revision= to the commit you reviewed (aisec scan model hf:{repo} shows its current "
                        "state), and update it on purpose.",
            references=[f"https://huggingface.co/{repo}"], tags=["ai", "model", "huggingface", "supply-chain"]))
    return out
