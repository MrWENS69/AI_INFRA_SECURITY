"""Sigma rules for the AI attacks aisec sees at runtime, to run in any SIEM (``aisec export sigma``).

Two log sources:

- aisec's MCP gateway log (``logsource: product aisec, service mcp-gateway``; JSON lines of format
  ``aisec-mcp-gateway/1``): a tool definition changed after approval, a tool result that reads as a prompt injection,
  a call carrying a secret, a call to an unapproved tool, a caller over its rate limit.
- Kubernetes audit logs (``product kubernetes, service audit``): a secret named after an AI provider read by an
  identity that is not the kubelet or a system controller, a shell, attach or port-forward opened in a pod that looks
  like a model server or a notebook (names, as audit events carry no labels).
- AWS CloudTrail for Amazon Bedrock (``product aws, service cloudtrail``): model access switched on and model
  invocation logging deleted, the steps of LLMjacking (stolen keys used to run models at the victim's expense).
  SigmaHQ already covers guardrails deleted or updated (``aws_cloudtrail_bedrock_guardrail_*``): use those.
- Web / reverse-proxy access logs (``category: webserver``): exploitation of the AI services ``aisec recon web``
  finds exposed, keyed on the HTTP method and the URI path only (``cs-method``, ``cs-uri-stem``). Each path is one
  a real service uses or a published CVE names; no request body or header is needed to fire. The same log source
  catches abuse of an open Ollama (model pull/push/create and delete on ``/api/*``) and writes to an open MLflow model registry
  (register, repoint or rename a model).

Rule ids are UUIDv5 of the rule name, so they stay the same from one export to the next; the files under
``detections/sigma/`` are this module's output (a test keeps them in sync). ``matches`` evaluates the subset of
Sigma these rules use, so tests can replay real events against them.
"""
from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import yaml

NAMESPACE = uuid.UUID("6f1c2a9e-4b7d-5e3f-9a1b-2c3d4e5f6a7b")
DATE = "2026-12-21"
ATLAS_URL = "https://atlas.mitre.org/techniques/"
MCP = {"product": "aisec", "service": "mcp-gateway", "definition": "aisec mcp-gateway --log (JSON lines)"}
CLOUDTRAIL = {"product": "aws", "service": "cloudtrail"}
K8S_AUDIT = {"product": "kubernetes", "service": "audit"}
WEB = {"category": "webserver"}
AI_SECRET_NAMES = ["openai", "anthropic", "claude", "gemini", "mistral", "cohere", "huggingface", "hf-token", "groq",
                   "bedrock", "llm"]
AI_WORKLOAD_NAMES = ["vllm", "ollama", "jupyter", "notebook", "ray-", "triton", "mlflow", "kubeflow", "tgi", "llm",
                     "inference", "model-serv"]
GW = "aisec-mcp-gateway/1"

RULES: list[dict[str, Any]] = [
    {"name": "aisec-mcp-tool-changed-after-approval", "level": "high", "logsource": MCP,
     "title": "MCP tool definition changed after it was approved (rug pull)",
     "description": "An MCP server changed the description or schema of a tool after it was reviewed and approved. "
                    "The gateway withheld the new version; a changed description is how a trusted tool starts "
                    "carrying hidden instructions.",
     "detection": {"selection": {"format": GW, "event": "tool-changed"}, "condition": "selection"},
     "atlas": ["AML.T0110", "AML.T0010.005"],
     "falsepositives": ["A legitimate new version of the server: review the change, then approve it again"]},
    {"name": "aisec-mcp-result-prompt-injection", "level": "high", "logsource": MCP,
     "title": "MCP tool result reads as a prompt injection",
     "description": "What a tool returned (a web page, a file, a ticket) contains instructions aimed at the AI "
                    "agent. Depending on the gateway's setting the result was blocked or passed with a warning.",
     "detection": {"selection": {"format": GW, "event": "result-flagged"}, "condition": "selection"},
     "atlas": ["AML.T0051.001", "AML.T0099"], "falsepositives": ["Documentation about prompt injection"]},
    {"name": "aisec-mcp-call-carrying-secret", "level": "high", "logsource": MCP,
     "title": "MCP tool call carrying a secret",
     "description": "An agent tried to send a credential (private key, token, password) through a tool call, the "
                    "usual exfiltration step after a prompt injection. The gateway logs its type and hash, never "
                    "its value.",
     "detection": {"selection": {"format": GW, "event": "call-secret"}, "condition": "selection"},
     "atlas": ["AML.T0086"], "attack": ["attack.exfiltration"],
     "falsepositives": ["A tool whose job is to handle credentials (set its secrets policy to off)"]},
    {"name": "aisec-mcp-call-to-unapproved-tool", "level": "medium", "logsource": MCP,
     "title": "AI agent called an MCP tool that is not approved",
     "description": "The agent called a tool the gateway does not list (withheld, never reviewed, or invented by an "
                    "injected instruction). The server never received the call.",
     "detection": {"selection": {"format": GW, "event": "call-blocked"}, "condition": "selection"},
     "atlas": ["AML.T0053"], "falsepositives": ["A client caching an old tool list after a server update"]},
    {"name": "aisec-mcp-rate-limited", "level": "medium", "logsource": MCP,
     "title": "AI agent over its MCP tool rate limit",
     "description": "An agent called a tool faster than its policy allows: a loop, or an injected instruction "
                    "running up cost or hammering a backend.",
     "detection": {"selection": {"format": GW, "event": "call-rate-limited"}, "condition": "selection"},
     "atlas": ["AML.T0034"], "falsepositives": ["A batch job with a limit set too low"]},
    {"name": "aisec-k8s-ai-provider-secret-read", "level": "medium", "logsource": K8S_AUDIT,
     "title": "Kubernetes secret holding an AI provider key read",
     "description": "A secret named after an AI provider (OpenAI, Anthropic, Hugging Face...) was read through the API "
                    "by an identity that is not a node or a kube-system controller. Stolen model keys are resold or "
                    "used to run models at the owner's expense (LLMjacking).",
     "detection": {"selection": {"objectRef.resource": "secrets", "verb": ["get", "list", "watch"],
                                 "objectRef.name|contains": AI_SECRET_NAMES},
                   "filter": {"user.username|startswith": ["system:node:", "system:serviceaccount:kube-system:"]},
                   "condition": "selection and not filter"},
     "atlas": ["AML.T0055"], "attack": ["attack.credential-access", "attack.t1552.007"],
     "falsepositives": ["An application that reads its own key through the API instead of a mounted secret"]},
    {"name": "aisec-k8s-shell-in-ai-workload", "level": "medium", "logsource": K8S_AUDIT,
     "title": "Shell, attach or port-forward into a Kubernetes AI workload",
     "description": "An exec, attach or port-forward session was opened in a pod that looks like a model server or a "
                    "notebook (vLLM, Ollama, Jupyter, Ray, Triton, MLflow...). These pods hold model weights, data and "
                    "API keys, and often run code by design; an interactive session there is how they are taken over.",
     "detection": {"selection": {"objectRef.resource": "pods", "verb": "create",
                                 "objectRef.subresource": ["exec", "attach", "portforward"]},
                   "ai_name": {"objectRef.name|contains": AI_WORKLOAD_NAMES},
                   "ai_namespace": {"objectRef.namespace": ["ml", "ai", "kubeflow", "ray-system", "mlflow"]},
                   "condition": "selection and (ai_name or ai_namespace)"},
     "attack": ["attack.execution", "attack.t1609"],
     "falsepositives": ["An administrator debugging the workload"]},
    {"name": "aisec-bedrock-model-access-enabled", "level": "medium", "logsource": CLOUDTRAIL,
     "title": "Amazon Bedrock model access enabled",
     "description": "Someone submitted the model access use case, accepted a model agreement or granted a model "
                    "entitlement. In LLMjacking, stolen keys are used to switch model access on before running "
                    "models at the victim's expense.",
     "detection": {"selection": {"eventSource": "bedrock.amazonaws.com", "eventName": [
         "PutUseCaseForModelAccess", "CreateFoundationModelAgreement", "PutFoundationModelEntitlement"]},
         "condition": "selection"},
     "atlas": ["AML.T0034"], "attack": ["attack.impact", "attack.t1496.004"],
     "references": ["https://www.sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack"],
     "falsepositives": ["An administrator enabling a model for a new project"]},
    {"name": "aisec-bedrock-invocation-logging-deleted", "level": "high", "logsource": CLOUDTRAIL,
     "title": "Amazon Bedrock model invocation logging deleted",
     "description": "The account's model invocation logging was deleted: prompts and answers stop being recorded, "
                    "which hides model abuse (LLMjacking) and leaked data.",
     "detection": {"selection": {"eventSource": "bedrock.amazonaws.com",
                                 "eventName": "DeleteModelInvocationLoggingConfiguration"}, "condition": "selection"},
     "atlas": ["AML.T0034"], "attack": ["attack.defense-impairment", "attack.t1685.002"],  # ATT&CK v19+: was T1562.008
     "falsepositives": ["Logging moved to another destination by an administrator"]},
    {"name": "aisec-langflow-code-execution", "level": "high", "logsource": WEB,
     "title": "Langflow pre-authentication code execution attempt",
     "description": "A POST reached Langflow's /api/v1/validate/code, which runs Python before authentication in "
                    "Langflow before 1.3.0 (CVE-2025-3248, in CISA KEV). Any hit on an exposed Langflow is an attempt "
                    "to run code on the server.",
     "detection": {"selection": {"cs-method": "POST", "cs-uri-stem": "/api/v1/validate/code"}, "condition": "selection"},
     "atlas": ["AML.T0049"], "attack": ["attack.initial-access", "attack.t1190"],
     "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-3248"],
     "falsepositives": ["Langflow's own code-validation feature used by an authenticated editor on an internal instance"]},
    {"name": "aisec-n8n-owner-account-takeover", "level": "high", "logsource": WEB,
     "title": "n8n owner-account takeover attempt",
     "description": "A POST reached n8n's /rest/owner/setup, which creates the owner account when none exists yet. On "
                    "an exposed instance that is not set up, the first visitor becomes the owner and runs workflows "
                    "with every connected credential.",
     "detection": {"selection": {"cs-method": "POST", "cs-uri-stem": "/rest/owner/setup"}, "condition": "selection"},
     "attack": ["attack.persistence", "attack.t1136"],
     "falsepositives": ["The legitimate first-run setup of a new n8n instance"]},
    {"name": "aisec-open-webui-first-admin-takeover", "level": "medium", "logsource": WEB,
     "title": "Open WebUI first-admin takeover attempt",
     "description": "A POST reached Open WebUI's /api/v1/auths/signup. When no admin account exists yet, the first "
                    "sign-up becomes the admin, who runs Python on the server through functions and tools.",
     "detection": {"selection": {"cs-method": "POST", "cs-uri-stem": "/api/v1/auths/signup"}, "condition": "selection"},
     "attack": ["attack.persistence", "attack.t1136"],
     "falsepositives": ["The legitimate first sign-up on a new Open WebUI, or ordinary sign-up on an instance that "
                        "allows it"]},
    {"name": "aisec-ollama-model-pulled-or-pushed", "level": "medium", "logsource": WEB,
     "title": "Model pulled, pushed or created on an exposed Ollama",
     "description": "A POST reached Ollama's /api/pull, /api/push, /api/create or /api/copy. On an Ollama open to the "
                    "network (no authentication by default) anyone can pull models (disk and bandwidth, and a "
                    "poisoned model), push a private model out, or build new ones.",
     "detection": {"selection": {"cs-method": "POST",
                                 "cs-uri-stem": ["/api/pull", "/api/push", "/api/create", "/api/copy"]},
                   "condition": "selection"},
     "atlas": ["AML.T0034"], "attack": ["attack.impact", "attack.t1496"],
     "falsepositives": ["The owner or a deployment job managing models on an instance that is meant to be reachable"]},
    {"name": "aisec-ollama-model-deleted", "level": "medium", "logsource": WEB,
     "title": "Model deleted on an exposed Ollama",
     "description": "A DELETE reached Ollama's /api/delete. On an Ollama open to the network anyone can remove the "
                    "models it serves (denial of service for whatever depends on them).",
     "detection": {"selection": {"cs-method": "DELETE", "cs-uri-stem": "/api/delete"}, "condition": "selection"},
     "attack": ["attack.impact", "attack.t1485"],
     "falsepositives": ["The owner or a deployment job removing an old model"]},
    {"name": "aisec-mlflow-model-registered", "level": "medium", "logsource": WEB,
     "title": "Model registered or created on an exposed MLflow",
     "description": "A POST reached MLflow's registry API (/api/2.0/mlflow/registered-models/create or "
                    "/model-versions/create). MLflow has no authentication by default, so on an exposed server anyone "
                    "can register a model; loading a planted model (a pickle) later runs code.",
     "detection": {"selection": {"cs-method": "POST", "cs-uri-stem": [
         "/api/2.0/mlflow/registered-models/create", "/api/2.0/mlflow/model-versions/create"]},
         "condition": "selection"},
     "atlas": ["AML.T0010.003"], "attack": ["attack.persistence", "attack.t1505"],
     "falsepositives": ["A CI job or data scientist registering models on an instance that is meant to be reachable"]},
    {"name": "aisec-mlflow-model-repointed", "level": "medium", "logsource": WEB,
     "title": "Model version repointed or renamed on an exposed MLflow",
     "description": "A POST reached MLflow's /api/2.0/mlflow/model-versions/transition-stage or "
                    "/registered-models/rename. On an MLflow open to anyone this moves a poisoned version into "
                    "Production or renames a model so it is served in place of the real one.",
     "detection": {"selection": {"cs-method": "POST", "cs-uri-stem": [
         "/api/2.0/mlflow/model-versions/transition-stage", "/api/2.0/mlflow/registered-models/rename"]},
         "condition": "selection"},
     "atlas": ["AML.T0010.003"], "attack": ["attack.impact", "attack.t1565.001"],
     "falsepositives": ["A model-promotion workflow on an instance that is meant to be reachable"]},
]


def rule_id(name: str) -> str:
    return str(uuid.uuid5(NAMESPACE, name))


def to_sigma(rule: dict) -> dict:
    """One rule as a Sigma document (field order as in the Sigma specification)."""
    refs = [ATLAS_URL + t for t in rule.get("atlas", [])] + list(rule.get("references", []))
    atlas = ", ".join(rule.get("atlas", []))
    logsource = {k: v for k, v in rule["logsource"].items()}
    return {
        "title": rule["title"],
        "id": rule_id(rule["name"]),
        "status": "experimental",
        "description": rule["description"] + (f" MITRE ATLAS: {atlas}." if atlas else ""),
        "references": refs,
        "author": "aisec",
        "date": DATE,
        "tags": list(rule.get("attack", [])),
        "logsource": logsource,
        "detection": rule["detection"],
        "falsepositives": rule["falsepositives"],
        "level": rule["level"],
    }


def export(out_dir: str | Path) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = []
    for rule in RULES:
        doc = to_sigma(rule)
        if not doc["tags"]:
            doc.pop("tags")
        path = out / f"{rule['name']}.yml"
        path.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=120))
        paths.append(path)
    return paths


# ---------------------------------------------------------------- evaluation (the subset of Sigma used above)
def _field(event: dict, name: str) -> Any:
    value: Any = event
    for part in name.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def _value_matches(actual: Any, expected: Any, modifier: str) -> bool:
    if isinstance(expected, list):
        return any(_value_matches(actual, e, modifier) for e in expected)
    if actual is None:
        return expected is None
    a, e = str(actual), str(expected)
    if modifier == "contains":
        return e.lower() in a.lower()
    if modifier == "startswith":
        return a.lower().startswith(e.lower())
    if modifier == "endswith":
        return a.lower().endswith(e.lower())
    return a.lower() == e.lower()  # Sigma string matching is case-insensitive


def _selection_matches(selection: dict, event: dict) -> bool:
    for key, expected in selection.items():
        name, _, modifier = key.partition("|")
        if not _value_matches(_field(event, name), expected, modifier):
            return False
    return True


def matches(doc: dict, event: dict) -> bool:
    """Does a Sigma rule (as ``to_sigma`` writes it) match one event? Conditions with and / or / not and
    parentheses over the rule's named selections."""
    det = doc["detection"]
    tokens = det["condition"].replace("(", " ( ").replace(")", " ) ").split()
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def atom() -> bool:
        tok = take()
        if tok == "not":
            return not atom()
        if tok == "(":
            value = expr()
            take()  # ")"
            return value
        return _selection_matches(det[tok], event)

    def conj() -> bool:
        value = atom()
        while peek() == "and":
            take()
            value = atom() and value
        return value

    def expr() -> bool:
        value = conj()
        while peek() == "or":
            take()
            value = conj() or value
        return value

    return expr()
