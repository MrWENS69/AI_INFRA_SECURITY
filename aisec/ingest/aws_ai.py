"""AI services posture from an ``aisec recon aws`` inventory: SageMaker notebooks and models, Bedrock."""
from __future__ import annotations

from aisec.core.models import Finding, Severity


def _bedrock_in_use(inv: dict) -> bool:
    """Bedrock agents and knowledge bases need a service role; custom models are listed."""
    b = inv.get("bedrock") or {}
    if b.get("custom_models") or b.get("guardrails"):
        return True
    return any("bedrock.amazonaws.com" in str(st.get("Principal")) for r in inv.get("roles", [])
               for st in r.get("trust") or [])


def _aws(inv: dict) -> dict | None:
    """The AWS inventory: the inventory itself, or the AWS part of a combined one (EKS)."""
    if inv.get("cloud", "aws") == "aws":
        return inv
    return next((i for i in inv.get("parts", []) if i.get("cloud", "aws") == "aws"), None)


def parse(inv: dict) -> list[Finding]:
    out: list[Finding] = []
    inv = _aws(inv)
    if inv is None:
        return out
    account, region = inv.get("account", ""), inv.get("region", "")

    def add(rule, sev, title, text, res, category="data"):
        out.append(Finding(source="recon-aws", rule_id=rule, title=title, severity=sev, resource=res,
                           location=f"{account}/{region}", category=category, description=text, cloud="aws",
                           account=account, tags=["ai-services"]))

    for nb in inv.get("sagemaker_notebooks", []):
        res = nb.get("arn") or f"sagemaker notebook {nb['name']}"
        if nb.get("direct_internet"):
            add("aws-sagemaker-notebook-internet", Severity.MEDIUM, f"SageMaker notebook {nb['name']} has direct "
                "internet access", "Code run in the notebook (and anything it installs) can send data anywhere: put "
                "it in a VPC subnet without direct internet access, with endpoints for the services it needs.", res,
                "network")
        if nb.get("root_access"):
            add("aws-sagemaker-notebook-root", Severity.MEDIUM, f"SageMaker notebook {nb['name']} gives users root",
                "Root on the instance lets a user change the environment, read other users' data and the role's "
                "credentials more easily. Set RootAccess to Disabled.", res, "iam")
        if not nb.get("kms"):
            add("aws-sagemaker-notebook-no-kms", Severity.LOW, f"SageMaker notebook {nb['name']} volume without a "
                "customer KMS key", "Use a customer-managed key to control and audit access to the notebook's data.",
                res)
    for m in inv.get("sagemaker_models", []):
        if not m.get("network_isolation"):
            add("aws-sagemaker-model-no-isolation", Severity.LOW, f"SageMaker model {m['name']} without network "
                "isolation", "The model container can make outbound calls: a malicious or compromised model can send "
                "inference data out. Enable network isolation when the container needs no network.",
                m.get("arn") or m["name"], "network")
    b = inv.get("bedrock") or {}
    if _bedrock_in_use(inv):
        if b.get("invocation_logging") is False:
            add("aws-bedrock-no-invocation-logging", Severity.MEDIUM, "Bedrock model invocation logging is off",
                "Prompts and responses are not recorded: prompt injection, data leaks and misuse cannot be "
                "investigated. Turn on model invocation logging (CloudWatch Logs or S3, encrypted).",
                f"bedrock {account}/{region}", "logging")
        if b.get("guardrails") == 0:
            add("aws-bedrock-no-guardrails", Severity.LOW, "No Bedrock guardrail",
                "Applications call models without a guardrail (prompt-attack filter, denied topics, PII "
                "redaction). Create one and attach it to the agents and applications that face users.",
                f"bedrock {account}/{region}", "llm")
    return out
