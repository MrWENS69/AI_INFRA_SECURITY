"""``aisec scan model --from-code`` inventory -> findings: Hub models and datasets loaded without a pinned revision,
and models published as having their restrictions removed."""
from __future__ import annotations

import re
from typing import Any

from aisec.core.models import Finding, Severity

FORMAT = "aisec-hub-models/1"
# How publishers on the Hub mark a model whose refusals were removed from its weights, in its name and its tags
# ("abliterated", "uncensored", "decensored"): read on the Hub's own list of models
UNRESTRICTED = re.compile(r"abliterat\w*|uncensor\w*|decensor\w*", re.I)
DATASETS_DOC = "https://huggingface.co/docs/datasets/package_reference/loading_methods"


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def _by_repo(items: list[dict], keep=lambda m: True) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for m in items:
        if keep(m):
            out.setdefault(m["repo"], []).append(m)
    return dict(sorted(out.items()))


def _where(uses: list[dict]) -> str:
    return ", ".join(u["location"] for u in uses[:5]) + (", ..." if len(uses) > 5 else "")


def parse(inv: dict) -> list[Finding]:
    out = []
    for repo, uses in _by_repo(inv.get("models") or [], lambda m: not m.get("pinned")).items():
        where = _where(uses)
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
    for repo, uses in _by_repo(inv.get("models") or []).items():
        said = UNRESTRICTED.search(repo.split("/", 1)[1])
        if not said:
            continue
        out.append(Finding(
            source="hub-models", rule_id="hub-model-restrictions-removed",
            title=f"{repo}: a model published as having its restrictions removed",
            severity=Severity.MEDIUM, resource=f"hf-model:{repo}", location=uses[0]["location"], category="llm",
            description=(f"The code loads {repo} ({_where(uses)}). Its name says \"{said.group(0)}\": that is how "
                         "publishers on the Hub mark a model whose refusals were removed from its weights. It answers "
                         "what the original model refuses, with no jailbreak prompt needed: whatever the application "
                         "counted on the model to refuse is no longer refused."),
            remediation="Load the original model, unless this is a test bench. Where it is meant, accept the finding "
                        "and keep the refusals in the application: checks on what goes in and on what comes out.",
            references=[f"https://huggingface.co/{repo}"], tags=["ai", "model", "huggingface", "jailbreak"]))
    for repo, uses in _by_repo(inv.get("datasets") or [], lambda m: not m.get("pinned")).items():
        code = any(u.get("trust_remote_code") for u in uses)
        out.append(Finding(
            source="hub-models", rule_id="hub-dataset-revision-unpinned",
            title=f"Dataset {repo} loaded from the Hub without a pinned revision ({len(uses)} place(s))",
            severity=Severity.MEDIUM if code else Severity.LOW, resource=f"hf-dataset:{repo}",
            location=uses[0]["location"], category="sca",
            description=(f"The code loads the dataset {repo} by name ({_where(uses)}) without revision=<commit SHA>: "
                         "the default is the main branch, so whatever the repository holds at load time is what is "
                         "trained on, evaluated with or indexed. A replaced or changed dataset changes your data "
                         "without a change on your side."
                         + (" It is loaded with trust_remote_code=True: versions of the library that still take it "
                            "run the repository's loading script on this machine." if code else "")),
            remediation="Pin revision= to the commit you reviewed, and update it on purpose.",
            references=[f"https://huggingface.co/datasets/{repo}", DATASETS_DOC],
            tags=["ai", "dataset", "huggingface", "supply-chain"]))
    return out
