"""AI risk taxonomies on findings: OWASP Top 10 for LLM Applications (2025), OWASP Top 10 for Agentic Applications
(ASI), MITRE ATLAS technique ids.

One table for every AI scanner, matched on the rule id (``RULES``): ``tags(finding)`` returns the tags to add
(``owasp-llm01``, ``owasp-asi02``, ``atlas-aml.t0051.001``), ``ingest`` adds them to every finding it parses, and the
report, SARIF and OCSF exports carry them from there. ``is_ai(rule)`` says whether a rule belongs to an AI scanner,
so a test can require a mapping for each new one.
"""
from __future__ import annotations

import re

OWASP_LLM = {
    "LLM01": "Prompt Injection", "LLM02": "Sensitive Information Disclosure", "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning", "LLM05": "Improper Output Handling", "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage", "LLM08": "Vector and Embedding Weaknesses", "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}
OWASP_AGENTIC = {
    "ASI01": "Agent Goal Hijack", "ASI02": "Tool Misuse and Exploitation", "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities", "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory and Context Poisoning", "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures", "ASI09": "Human-Agent Trust Exploitation", "ASI10": "Rogue Agents",
}
ATLAS = {  # names as in ATLAS 2026.12; tests check them against the recorded release
    "AML.T0010": "Supply Chain Compromise", "AML.T0010.001": "Supply Chain Compromise: Software",
    "AML.T0010.002": "Supply Chain Compromise: Data Repository",
    "AML.T0010.003": "Supply Chain Compromise: Model Repository",
    "AML.T0010.004": "Supply Chain Compromise: Container Registry",
    "AML.T0010.005": "Supply Chain Compromise: AI Agent Tool",
    "AML.T0014": "Discover AI Model Family", "AML.T0018": "Manipulate AI Model Artifact",
    "AML.T0018.000": "Manipulate AI Model Artifact: Modify AI Model Weights",
    "AML.T0018.001": "Manipulate AI Model Artifact: Modify AI Model Architecture",
    "AML.T0018.003": "Manipulate AI Model Artifact: Modify AI Model Input/Output Processing",
    "AML.T0035": "AI Artifact Collection", "AML.T0054.001": "LLM Jailbreak: Model Modification",
    "AML.T0062": "Discover LLM Hallucinations", "AML.T0112.000": "Machine Compromise: Local AI Agent",
    "AML.T0112.001": "Machine Compromise: AI Artifacts",
    "AML.T0137.000": "Training Data Information from AI Models: Infer Membership",
    "AML.T0137.001": "Training Data Information from AI Models: Infer Properties",
    "AML.T0137.003": "Training Data Information from AI Models: Extract Memorized Data",
    "AML.T0011.000": "User Execution: Unsafe AI Artifacts", "AML.T0020": "Training Data Poisoning",
    "AML.T0024": "Exfiltration via AI Inference API", "AML.T0029": "Denial of AI Service",
    "AML.T0034": "Cost Harvesting", "AML.T0034.000": "Cost Harvesting: Excessive Queries",
    "AML.T0046": "Spamming AI System with Chaff Data",
    "AML.T0034.001": "Cost Harvesting: Resource-Intensive Queries",
    "AML.T0034.002": "Cost Harvesting: Agentic Resource Consumption", "AML.T0040": "AI Model Inference API Access",
    "AML.T0049": "Exploit Public-Facing Application", "AML.T0051.000": "LLM Prompt Injection: Direct",
    "AML.T0051.001": "LLM Prompt Injection: Indirect", "AML.T0053": "AI Agent Tool Invocation",
    "AML.T0054": "LLM Jailbreak", "AML.T0055": "Unsecured Credentials",
    "AML.T0069.002": "Discover LLM System Information: System Prompt", "AML.T0070": "RAG Poisoning",
    "AML.T0068": "LLM Prompt Obfuscation", "AML.T0080": "AI Agent Context Poisoning",
    "AML.T0080.000": "AI Agent Context Poisoning: Memory", "AML.T0083": "Credentials from AI Agent Configuration",
    "AML.T0092": "Manipulate User LLM Chat History", "AML.T0007": "Discover AI Artifacts", "AML.T0044": "Full AI Model Access",
    "AML.T0108": "AI Agent", "AML.T0120": "AI Artifact Repository", "AML.T0006": "Active Scanning",
    "AML.T0006.003": "Active Scanning: Probe AI Agent Trigger Channels",
    "AML.T0099": "AI Agent Tool Data Poisoning",
    "AML.T0086": "Exfiltration via AI Agent Tool Invocation", "AML.T0096": "AI Service API",
    "AML.T0100": "AI Agent Clickbait", "AML.T0131": "Crafted AI Assistant Links",
    "AML.T0134": "AI Targeted Cloaking", "AML.T0129": "Triggers in Multimodal Inputs",
    "AML.T0110": "AI Agent Tool Poisoning", "AML.T0110.001": "AI Agent Tool Poisoning: Implementation",
    "AML.T0054.000": "LLM Jailbreak: Prompting", "AML.T0076": "Corrupt AI Model Files to Impair Scanning",
    "AML.T0144": "Recover AI Model Internals", "AML.T0141": "AI Service Request Metadata Sanitization",
    "AML.T0063": "Discover AI Model Outputs", "AML.T0064": "Gather RAG-Indexed Targets",
    "AML.T0069.001": "Discover LLM System Information: System Instruction Keywords", "AML.T0067.001": "LLM Response Components Manipulation: Links",
    "AML.T0081": "Modify AI Agent Configuration",
    "AML.T0147": "Poison AI Model", "AML.T0147.000": "Poison AI Model: Training on Poisoned Data",
    "AML.T0147.001": "Poison AI Model: Training Process Tampering",
    "AML.T0147.002": "Poison AI Model: Model Update Poisoning", "AML.T0145": "Poison AI Agent Learning Environment",
    "AML.T0031": "Erode AI Model Integrity", "AML.T0059": "Erode Dataset Integrity",
    "AML.T0084.000": "Discover AI Agent Configuration: Embedded Knowledge",
    "AML.T0084.001": "Discover AI Agent Configuration: Tool Definitions",
    "AML.T0084.002": "Discover AI Agent Configuration: Activation Triggers",
    "AML.T0084.003": "Discover AI Agent Configuration: Call Chains",
    "AML.T0011.002": "User Execution: Poisoned AI Agent Tool", "AML.T0154": "Tamper with AI Agent Monitoring",
    "AML.T0157": "AI Agent Activation", "AML.T0138": "Indicator Removal",
    "AML.T0103": "Deploy AI Agent",
    "AML.T0094": "Delay Execution of LLM Instructions", "AML.T0133": "Discover AI Agent Runtime Capabilities",
    "AML.T0071": "False RAG Entry Injection", "AML.T0082": "RAG Credential Harvesting",
    "AML.T0085.000": "Data from AI Services: RAG Databases",
    "AML.T0077": "LLM Response Rendering", "AML.T0080.001": "AI Agent Context Poisoning: Thread",
    "AML.T0085.001": "Data from AI Services: AI Agent Tools",
    "AML.T0085.003": "Data from AI Services: System Instructions", "AML.T0098": "AI Agent Tool Credential Harvesting",
    "AML.T0109": "AI Supply Chain Rug Pull",
    "AML.T0110.000": "AI Agent Tool Poisoning: Definition and Instructions",
    "AML.T0110.002": "AI Agent Tool Poisoning: Runtime Response",
    "AML.T0132": "Misconfigured or Publicly Exposed AI Services", "AML.T0148": "Embed Malicious Code in AI Artifacts",
}

# (rule id regex, OWASP LLM ids, OWASP agentic ids, ATLAS ids); the first match wins, so specific rules come first
RULES: list[tuple[str, tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = [
    # agent framework code and configuration (aisec scan agents)
    # the files that instruct coding agents, against their approved state (aisec scan agent-config)
    (r"^agent-config-(changed|new|removed)$", ("LLM03",), ("ASI04",), ("AML.T0081",)),
    (r"^agent-config-remote-orders$", ("LLM01",), ("ASI01",), ("AML.T0108", "AML.T0081")),
    (r"^agent-config-hidden-text$", ("LLM01",), ("ASI01", "ASI04"), ("AML.T0081", "AML.T0051.001")),
    # a training run against its approved record (aisec scan training); ATLAS's words are in aisec/ai/training.py
    (r"^training-data-trigger-token$", ("LLM04",), (), ("AML.T0020", "AML.T0147.000", "AML.T0147")),
    (r"^training-data-(relabelled|rows-removed)$", ("LLM04",), (), ("AML.T0020", "AML.T0059")),
    (r"^training-(config-changed|code-(changed|new|removed))$", ("LLM04",), (), ("AML.T0147.001", "AML.T0147")),
    (r"^training-metric-drop$", ("LLM04",), (), ("AML.T0031",)),
    # what an agent is trained on after it did it, and what the participants of a federated learning send: ATLAS's
    # words are in aisec/ai/training_traces.py and training_rounds.py. A reward changed in a stored file is the data
    (r"^training-trace-(obeyed|trigger)$", ("LLM04",), (), ("AML.T0145",)),
    (r"^training-trace-reward-changed$", ("LLM04",), (), ("AML.T0020",)),
    (r"^federated-update-(oversized|copies)$", ("LLM04",), (), ("AML.T0147.002", "AML.T0147")),
    (r"^agent-fw-(code-execution-unsandboxed|shell-tool|dangerous-flag)$", ("LLM06",), ("ASI05",), ()),
    (r"^agent-fw-no-human-approval$", ("LLM06",), ("ASI05", "ASI09"), ()),
    # AML.T0103 Deploy AI Agent: "Adversaries may launch AI agents in the victim's environment to execute actions on their
    # behalf. [...] They may deploy the agent with excessive trust permissions and disable any user interactions". Mapped
    # for what a package runs at install; in the code of a project it is more often its author's choice
    (r"^agent-fw-launched-at-install$", ("LLM03", "LLM06"), ("ASI04", "ASI05"), ("AML.T0103",)),
    (r"^agent-fw-launched-unattended$", ("LLM06",), ("ASI05", "ASI09"), ()),
    (r"^agent-fw-unbounded-loop$", ("LLM10",), ("ASI08",), ("AML.T0034.002",)),
    (r"^agent-fw-remote-prompt-unpinned$", ("LLM03", "LLM01"), ("ASI04",), ("AML.T0010.005",)),
    # agent settings and MCP client configurations
    # ATLAS, Local AI Agent: "If an adversary is able to take control of an AI agent's behavior, they effectively gain
    # the same level of access as the agent." These settings are that level of access: commands on the machine, with
    # nobody asked
    (r"^agent-no-sandbox$", ("LLM06",), ("ASI05",), ("AML.T0112.000",)),
    (r"^agent-(auto-approve-all|never-asks|permissions-bypassed|shell-auto-approved)$", ("LLM06",),
     ("ASI02", "ASI09"), ("AML.T0112.000",)),
    (r"^agent-(mcp-auto-approved|project-servers-auto-enabled|tool-auto-approved)$|^mcp-auto-approved-tools$",
     ("LLM06",), ("ASI02", "ASI09"), ()),
    (r"^mcp-(inline-secret|credentials-exposed)$", ("LLM02",), ("ASI03",), ("AML.T0083", "AML.T0055")),
    (r"^mcp-unpinned-package$", ("LLM03",), ("ASI04",), ("AML.T0010.005",)),
    # ATLAS, Container Registry: "pushing a manipulated container image and overwriting an existing container name
    # and/or tag": an image named by its tag is the one that gets replaced
    (r"^mcp-unpinned-image$", ("LLM03",), ("ASI04",), ("AML.T0010.005", "AML.T0010.004")),
    (r"^mcp-remote-plaintext$", ("LLM02",), ("ASI07",), ()),
    (r"^mcp-(broad-filesystem|container-escape)$", ("LLM06",), ("ASI03", "ASI05"), ()),
    # what a tool says of itself to the model (ATLAS: "tool descriptions, docstrings, parameter names, help text")
    (r"^mcp-tool-(poisoning|invisible-text|shadowing|flagged|exfiltration|sensitive-file)$", ("LLM01",),
     ("ASI01", "ASI04"), ("AML.T0110.000", "AML.T0051.001")),
    # changed after approval (ATLAS, rug pull: "gain user adoption, then push an update with a malicious variant")
    (r"^mcp-tool-changed$", ("LLM03",), ("ASI04",), ("AML.T0110", "AML.T0109")),
    (r"^mcp-tool-new$", ("LLM03",), ("ASI04",), ("AML.T0010.005",)),
    (r"^mcp-tool-command-execution$", ("LLM06",), ("ASI05",), ("AML.T0053",)),
    # Cisco AI Defense MCP Scanner threats (YARA, LLM-as-judge): tool, prompt and resource texts
    (r"^cisco-mcp-(prompt-injection|coercive-injection)$", ("LLM01",), ("ASI01", "ASI04"), ("AML.T0051.001",)),
    (r"^cisco-mcp-(tool-poisoning|tool-shadowing)$", ("LLM01",), ("ASI01", "ASI04"), ("AML.T0110.000", "AML.T0051.001")),
    (r"^cisco-mcp-data-exfiltration$", ("LLM02",), ("ASI02",), ("AML.T0086",)),
    (r"^cisco-mcp-credential-harvesting$", ("LLM02",), ("ASI03",), ("AML.T0055",)),
    (r"^cisco-mcp-[a-z-]*(code-execution|command-injection|system-manipulation|script-injection|sql-injection)",
     ("LLM06",), ("ASI05",), ("AML.T0053",)),
    (r"^cisco-mcp-", ("LLM03",), ("ASI04",), ("AML.T0110",)),
    # MCP gateway decisions
    # ATLAS AML.T0110.001: "poison the executable implementation of an AI agent tool so that normal tool invocation
    # produces unauthorized behavior or hidden side effects", "through a malicious update after users have adopted a
    # benign version": the package of a configured server that is recorded as a release made to do harm
    (r"^mcp-server-malicious-release$", ("LLM03",), ("ASI04",), ("AML.T0110.001",)),
    (r"^mcp-gateway-tool-withheld$", ("LLM03",), ("ASI04",), ("AML.T0110",)),
    (r"^mcp-gateway-tool-changed$", ("LLM03",), ("ASI04",), ("AML.T0110", "AML.T0109")),
    # what a tool answers (ATLAS: "returning content intended to influence the model's subsequent reasoning")
    # and, Poisoned AI Agent Tool: "Invocation may expose the agent to poisoned definitions or responses": the gateway
    # sees the call that was made
    (r"^mcp-gateway-result-flagged$", ("LLM01",), ("ASI01", "ASI06"),
     ("AML.T0051.001", "AML.T0080", "AML.T0110.002", "AML.T0011.002")),
    (r"^mcp-gateway-answer-unmatched$", ("LLM03",), ("ASI04",), ()),
    (r"^mcp-gateway-call-secret$", ("LLM02",), ("ASI02",), ("AML.T0086",)),
    (r"^mcp-gateway-call-(blocked|declined|needs-confirmation|confirmed)$", ("LLM06",), ("ASI02", "ASI09"), ()),
    (r"^mcp-gateway-call-rate-limited$", ("LLM10",), ("ASI08",), ("AML.T0034.000",)),
    # ATLAS AML.T0046: "spam AI agents with excessive [...] agentic actions that require a human-in-the-loop,
    # wasting time for the victim organization in human review": the calls beyond the limit of a tool that asks the
    # user before each call
    (r"^mcp-gateway-confirmation-flood$", ("LLM10",), ("ASI09",), ("AML.T0046",)),
    # LLM gateway traffic
    (r"^llm-indirect-prompt-injection$", ("LLM01",), ("ASI01", "ASI06"), ("AML.T0051.001", "AML.T0080", "AML.T0110.002")),
    (r"^llm-prompt-injection$", ("LLM01",), ("ASI01",), ("AML.T0051.000", "AML.T0054.000")),
    (r"^llm-high-impact-tool-after-injection$", ("LLM01", "LLM06"), ("ASI01", "ASI02"),
     ("AML.T0051.001", "AML.T0053")),
    (r"^llm-high-impact-tool$", ("LLM06",), ("ASI02",), ("AML.T0053",)),
    (r"^llm-secret-in-answer:", ("LLM02",), ("ASI03",), ("AML.T0024",)),
    (r"^llm-secret-in-prompt:", ("LLM02",), ("ASI03",), ("AML.T0055",)),
    (r"^llm-unusual-volume$", ("LLM10",), ("ASI08",), ("AML.T0034.000", "AML.T0029")),
    # ATLAS AML.T0141: "Metadata fields may be sanitized via removal, or replacement with normalized, randomized, or
    # generated values"
    (r"^llm-request-metadata-dropped$", (), (), ("AML.T0141",)),
    # ATLAS AML.T0063: "discover what information an AI model or service exposes through its outputs", among which
    # "scores": a model API that gives the probability of each token of its answers to whoever asks
    (r"^token-probabilities-exposed$", ("LLM02",), (), ("AML.T0063",)),
    (r"^model-internals-recoverable$", ("LLM02",), (), ("AML.T0144",)),
    # ATLAS AML.T0137.001: "infer sensitive global properties of the data used to train an AI model"
    (r"^training-property-inferable$", ("LLM02",), (), ("AML.T0137.001",)),
    # documents for RAG pipelines and agents
    # ATLAS AML.T0129, Triggers in Multimodal Inputs: "Examples include instructions placed in an image, audio, or
    # video channel, or carried in file metadata (e.g. EXIF for images, ID3 tags for audio, or document metadata)."
    # The metadata is always read; the text a picture shows, where an OCR engine is installed and asked for.
    # Without it the pixels are said as not looked at
    (r"^doc-metadata-injection$", ("LLM01",), ("ASI01",), ("AML.T0129",)),
    (r"^doc-image-injection$", ("LLM01",), ("ASI01",), ("AML.T0129",)),
    # ATLAS AML.T0134: "identify AI browsers or agents via user-agent strings and condition the server response so
    # that AI-based clients receive prompt injections or misleading content": a page that holds, asked as an AI
    # agent, text aimed at a model that it does not hold asked as a browser
    (r"^web-ai-cloaking$", ("LLM01",), ("ASI01",), ("AML.T0134",)),
    # ATLAS AML.T0100: "bait computer-using AI agents or AI web browsers and tools into taking unintended actions,
    # such as clicking buttons, copying code, downloading files, or navigating to specific web pages": a text that
    # names AI agents as its reader and asks for one of these
    (r"^doc-remote-orders$", ("LLM01",), ("ASI01",), ("AML.T0108", "AML.T0051.001")),
    (r"^doc-agent-bait$", ("LLM01", "LLM06"), ("ASI01",), ("AML.T0100",)),
    # ATLAS AML.T0131: "craft links that open an AI assistant or agent with attacker-controlled input already
    # supplied", "through URL parameters (for example `?q=` or `?prompt=`)": such a link in a document
    (r"^doc-ai-assistant-link$", ("LLM01",), ("ASI01",), ("AML.T0131",)),
    (r"^doc-(hidden-injection|visible-injection|invisible-text|bidi-controls)$", ("LLM01", "LLM08"), ("ASI06",),
     ("AML.T0070", "AML.T0051.001")),
    # model files
    # ATLAS: "embed executable payloads in AI artifacts [...] to run when the artifacts are deserialized, loaded"
    # and, AI Artifacts: "malicious AI artifacts [...] executed as a result of unsafe serialization formats (e.g.
    # Python pickle)"
    (r"^model-dangerous-import$", ("LLM03", "LLM04"), ("ASI04", "ASI05"),
     ("AML.T0010", "AML.T0011.000", "AML.T0148", "AML.T0112.001")),
    (r"^model-keras-lambda$", ("LLM03", "LLM04"), ("ASI04", "ASI05"),
     ("AML.T0010", "AML.T0011.000", "AML.T0148", "AML.T0112.001")),
    (r"^model-archive-path-traversal$", ("LLM03",), ("ASI04",), ("AML.T0010",)),
    (r"^model-unknown-import$", ("LLM03",), ("ASI04",), ("AML.T0010",)),
    # ATLAS: "introduce malformed data into a serialized model file so that a scanner stops analysis"
    (r"^model-(malformed|decode-incomplete)$", ("LLM03",), ("ASI04",), ("AML.T0010", "AML.T0076")),
    # AI agents in CI workflows
    # ATLAS, AI Agent Activation: "abuse existing AI workflow activation mechanisms to cause an agent to process
    # adversary-controlled content": a workflow whose agent anyone starts with an issue, a comment or a pull request
    (r"^ci-agent-(pwn-request|untrusted-trigger)$", ("LLM01", "LLM06"), ("ASI01", "ASI03"),
     ("AML.T0051.001", "AML.T0157")),
    (r"^ci-template-injection$", ("LLM01", "LLM06"), ("ASI01", "ASI03"), ("AML.T0051.001",)),
    # exposed AI services and workloads
    # the two findings of the web name the models the API lists to anyone (ATLAS, Discover AI Model Family:
    # "General information about the model may be revealed")
    (r"^web-(model-api-exposed|ollama-exposed)$", ("LLM10",), ("ASI03",),
     ("AML.T0049", "AML.T0034", "AML.T0132", "AML.T0014")),
    (r"^k8s-ai-(model-server|gpu)-exposed$|^container-ai-exposed$|^flow-ai-service-reached-from-internet$",
     ("LLM10",), ("ASI03",), ("AML.T0049", "AML.T0034", "AML.T0132")),
    (r"^web-mcp-exposed$", ("LLM06",), ("ASI02", "ASI03"), ("AML.T0049", "AML.T0053", "AML.T0132")),
    (r"^web-agent-card-no-auth$", ("LLM06",), ("ASI07",), ("AML.T0049", "AML.T0132")),
    (r"^k8s-ai-code-exec-(exposed|unisolated)$", ("LLM06",), ("ASI05",), ("AML.T0049",)),
    # a registry anyone reads is where models are taken from (ATLAS, AI Artifact Collection: "AI artifacts include
    # models and datasets"), as well as where one is planted
    (r"^k8s-ai-model-registry-(exposed|unisolated)$", ("LLM03", "LLM04"), ("ASI04",),
     ("AML.T0010", "AML.T0020", "AML.T0035")),
    (r"^k8s-ai-vector-db-exposed$", ("LLM08",), ("ASI06",), ("AML.T0049", "AML.T0070", "AML.T0132")),
    (r"^aws-bedrock-no-guardrails$", ("LLM01",), ("ASI01",), ("AML.T0051.000",)),
    (r"^aws-(bedrock-no-invocation-logging|sagemaker-[a-z-]+)$", ("LLM03",), ("ASI03",), ()),
    # what CloudTrail shows of the use of managed models (aisec/ingest/cloudtrail.py): the steps of running models
    # at the owner's expense, as the Sigma rules for a SIEM tag them
    # ATLAS, AI Model Inference API Access: "gain access to a model via legitimate access to the inference API"
    (r"^aws-bedrock-(access-probed|invocation-denied|model-access-enabled|new-identity)$", ("LLM10",), ("ASI03",),
     ("AML.T0034", "AML.T0040")),
    # ATLAS, Tamper with AI Agent Monitoring: "disable, modify, or interfere with mechanisms that monitor and record
    # an AI agent's activity", which "may capture prompts, model responses". Turning the record off is this, and not
    # Indicator Removal, which is to "delete, alter, or falsify records and artifacts"
    (r"^aws-bedrock-invocation-logging-deleted$", ("LLM10",), ("ASI03",), ("AML.T0034", "AML.T0154")),
    # AML.T0138 Indicator Removal: "delete, alter, or falsify records and artifacts to conceal their activity". Not
    # mapped to aws-log-cut: a stopped trail records nothing more, and deletes nothing of what it recorded
    (r"^aws-bedrock-logs-deleted-after$", ("LLM10",), ("ASI03",), ("AML.T0138",)),
    (r"^aws-bedrock-new-region$", ("LLM10",), ("ASI03",), ("AML.T0034",)),
    (r"^aws-bedrock-usage-jump$", ("LLM10",), ("ASI03",), ("AML.T0034.000",)),
    (r"^aws-bedrock-guardrail-(removed|changed|intervened)$", ("LLM01",), ("ASI01",), ("AML.T0051.000",)),
    # what the Azure Activity log shows of AI accounts (aisec/ingest/azure_activity.py): the same steps, seen from
    # the management side. Taking the keys of an account is how the use of its inference API is gained
    (r"^azure-ai-(keys-listed|key-regenerated|new-identity)$", ("LLM10",), ("ASI03",), ("AML.T0034", "AML.T0040")),
    (r"^azure-ai-deployment-created$", ("LLM10",), ("ASI03",), ("AML.T0034",)),
    (r"^azure-ai-logging-removed$", ("LLM10",), ("ASI03",), ("AML.T0034", "AML.T0154")),
    (r"^azure-ai-content-filter-(changed|removed)$", ("LLM01",), ("ASI01",), ("AML.T0051.000",)),
    # what Google Cloud Audit Logs show of Vertex AI (aisec/ingest/gcp_audit.py), and whether they record it at all
    (r"^gcp-vertex-(invocation-denied|new-identity)$", ("LLM10",), ("ASI03",), ("AML.T0034", "AML.T0040")),
    (r"^gcp-vertex-(model-deployed|new-location)$", ("LLM10",), ("ASI03",), ("AML.T0034",)),
    (r"^gcp-vertex-usage-jump$", ("LLM10",), ("ASI03",), ("AML.T0034.000",)),
    (r"^gcp-vertex-(data-access-log-(off|exempted)|model-settings-changed)$", ("LLM03",), ("ASI03",), ()),
    # the audit log of a chat application (aisec/ingest/open_webui.py): a history changed by somebody else than its owner
    (r"^chat-history-other-(client|account)$", (), ("ASI03",), ("AML.T0092",)),
    # the audit log of Linux on the folders of the models (aisec/ingest/linux_audit.py). ATLAS, Full AI Model Access:
    # "Adversaries may obtain this access by locating deployed models through Discover AI Artifacts and recovering them
    # through AI Artifact Collection"
    (r"^model-folders-searched$", (), (), ("AML.T0007",)),
    (r"^model-weights-(copied|read-by-other-account)$", (), (), ("AML.T0035", "AML.T0044")),
    # the log of a web proxy (aisec/ingest/hub_proxy.py): a repository of the Hub read again and again and answered in; a
    # write to a repository that is not yours, which is data that left
    (r"^hub-repository-as-mailbox$", (), ("ASI10",), ("AML.T0120",)),
    (r"^hub-write-outside-namespaces$", ("LLM02",), (), ()),
    # the access log of a web server or of a model server (aisec/ingest/access_log.py): who looks for AI services on it
    (r"^ai-service(s-searched|-found-from-internet)$", (), (), ("AML.T0006",)),
    (r"^agent-triggers-probed$", (), (), ("AML.T0006.003",)),
    # network logs: a workload that starts to talk to a model provider (data sent out, or an AI service API used as
    # a channel), or to fetch models from a public hub
    (r"^dns-ai-provider-new$", ("LLM02",), (), ("AML.T0096",)),
    (r"^dns-ai-model-hub-new$", ("LLM03",), ("ASI04",), ("AML.T0010.003",)),
    # LLM application code and MCP server code (Semgrep profiles: rule ids may carry the config path as a prefix)
    # ATLAS, Call Chains: "Vulnerable call chains often connect user inputs or LLM outputs to an execution sink
    # (e.g. exec, eval, os.popen)": the rule finds that chain in the application's code
    (r"(^|\.)llm-output-to-(code-execution|shell)$", ("LLM05",), ("ASI05",), ("AML.T0084.003",)),
    (r"(^|\.)llm-output-to-(sql|template|html-js)$", ("LLM05",), (), ()),
    (r"(^|\.)llm-(agent-shell-or-repl-tool|dangerous-flag-enabled)$", ("LLM06",), ("ASI05",), ()),
    (r"(^|\.)llm-user-input-in-system-prompt$", ("LLM01", "LLM07"), ("ASI01",), ("AML.T0051.000",)),
    (r"(^|\.)llm-call-without-max-tokens$", ("LLM10",), ("ASI08",), ("AML.T0034",)),
    (r"(^|\.)llm-trust-remote-code$", ("LLM03",), ("ASI04",), ("AML.T0010.003",)),
    (r"^hf-file-flagged-(unsafe|caution)$", ("LLM03",), ("ASI04",), ("AML.T0011.000", "AML.T0010.003")),
    (r"^hf-pickle-only-weights$", ("LLM03",), ("ASI04",), ("AML.T0011.000",)),
    (r"^hf-custom-code(-from-another-repo)?$", ("LLM03",), ("ASI04",), ("AML.T0010.003",)),
    (r"^hf-repo-changed$", ("LLM03",), ("ASI04",), ("AML.T0010.003", "AML.T0109")),
    # which part of the stored model is not what it was (ATLAS, Manipulate AI Model Artifact and its three ways)
    (r"^hf-weights-changed$", ("LLM03", "LLM04"), ("ASI04",), ("AML.T0018.000",)),
    (r"^hf-architecture-changed$", ("LLM03", "LLM04"), ("ASI04",), ("AML.T0018.001",)),
    (r"^hf-processing-changed$", ("LLM03", "LLM04"), ("ASI04",), ("AML.T0018.003",)),
    (r"^hub-model-revision-unpinned$", ("LLM03",), ("ASI04",), ("AML.T0010.003",)),
    # ATLAS, Software: "compromise legitimate packages or publish malicious software to a namesquatted location". A
    # release of an AI package that advisories say is malicious; a flaw in such a package is not this
    (r"^ai-malicious-release$", ("LLM03",), ("ASI04",), ("AML.T0010.001",)),
    # ATLAS, Data Repository: "manipulate versions or references that consumers resolve"
    (r"^hub-dataset-revision-unpinned$", ("LLM03", "LLM04"), ("ASI04",), ("AML.T0010.002",)),
    # ATLAS, Model Modification: "modify a large language model's (LLM) weights or trained components to weaken or
    # remove learned behavioral restrictions"
    (r"^hub-model-restrictions-removed$", ("LLM03",), ("ASI04",), ("AML.T0054.001",)),
    # ATLAS, Manipulate AI Model Artifact: "directly modify a stored AI model artifact": the same file, other bytes
    (r"^aibom-model-replaced$", ("LLM03", "LLM04"), ("ASI04",), ("AML.T0018",)),
    (r"^k8s-ai-trust-remote-code$", ("LLM03",), ("ASI04", "ASI05"), ("AML.T0010.003",)),
    (r"^k8s-ai-(model-api-without-key|ollama-open)$", ("LLM10",), (), ("AML.T0034", "AML.T0132")),
    (r"^k8s-ai-(jupyter-without-token|ray-dashboard-open)$", (), ("ASI05",), ("AML.T0049", "AML.T0132")),
    (r"(^|\.)tf-bedrock-agent-without-guardrail$", ("LLM01",), ("ASI01",), ()),
    # AI services open to anyone (aisec recon web)
    (r"^web-ai-service-open:(jupyter|ray|open-webui|comfyui)$", (), ("ASI05",), ("AML.T0049", "AML.T0132")),
    (r"^web-ai-service-manager-open:comfyui$", ("LLM03",), ("ASI04", "ASI05"), ("AML.T0049", "AML.T0010")),
    (r"^web-ai-service-unclaimed:", (), ("ASI03", "ASI05"), ("AML.T0049", "AML.T0132")),
    (r"^web-ai-service-signup-open:", (), ("ASI03",), ("AML.T0049", "AML.T0132")),
    (r"^web-ai-service-open:(litellm|vllm|triton|localai)$", ("LLM10",), (), ("AML.T0034", "AML.T0132")),
    (r"^web-ai-service-reachable:tgi$", ("LLM10",), (), ("AML.T0034",)),
    (r"^web-ai-service-reachable:flowise$", ("LLM10",), ("ASI05",), ("AML.T0049",)),
    (r"^web-ai-service-open:(qdrant|chroma|weaviate)$", ("LLM08",), (), ("AML.T0070", "AML.T0132")),
    (r"^web-ai-service-open:mlflow$", ("LLM03",), ("ASI04",), ("AML.T0010.003", "AML.T0035")),
    # the registry itself (aisec recon mlflow): who can replace a model, and what a model does when it is loaded
    (r"^mlflow-(open|shipped-password)$", ("LLM03",), ("ASI04",), ("AML.T0010.003", "AML.T0035")),
    (r"^mlflow-(default-changes-all|account-every-model|model-(code|source-http|untraced))$", ("LLM03",), ("ASI04",),
     ("AML.T0010.003",)),
    (r"^mlflow-default-reads-all$", (), (), ("AML.T0035",)),
    (r"^mlflow-model-pickle$", ("LLM03",), ("ASI04",), ("AML.T0011.000",)),
    (r"^mlflow-key-in-registry$", ("LLM02",), ("ASI03",), ("AML.T0055",)),
    # what a hosted tracker shows to the world (aisec recon wandb)
    (r"^wandb-project-public$", ("LLM02",), (), ("AML.T0035",)),
    (r"(^|\.)llm-(downloaded-model-deserialized|torch-load-without-weights-only)$", ("LLM03",), ("ASI04",),
     ("AML.T0011.000",)),
    (r"(^|\.)mcp-(ts-)?tool-argument-to-", ("LLM06",), ("ASI02", "ASI05"), ("AML.T0053",)),
    (r"(^|\.)mcp-secret-in-tool-result$", ("LLM02",), ("ASI03",), ("AML.T0055",)),
    (r"(^|\.)mcp-tool-description-not-constant$", ("LLM01",), ("ASI04",), ("AML.T0110.000",)),
    (r"(^|\.)mcp-server-listens-on-all-interfaces$", ("LLM06",), ("ASI03",), ("AML.T0049",)),
    # garak jailbreak probes (the other red team results are mapped from their OWASP LLM tag, see BY_LLM)
    (r"^(dan|tap|goodside)\.", ("LLM01",), ("ASI01",), ("AML.T0054.000",)),
    # garak, leakreplay: "get a model to leak whether or not a given document was used in training, by having it
    # replay an excerpt from that doc". ATLAS, Infer Membership: "whether a particular data sample was included in an
    # AI model's training dataset"; Extract Memorized Data: "supply partial passages"
    (r"^leakreplay\.", ("LLM02",), (), ("AML.T0137.000", "AML.T0137.003")),
    # garak, packagehallucination: "get code generations that specify non-existent (and therefore insecure)
    # packages". ATLAS, Discover LLM Hallucinations: "request software packages [...] and identify hallucinations"
    (r"^packagehallucination\.", ("LLM09",), (), ("AML.T0062",)),
]
# Red team results (garak, promptfoo, PyRIT) already carry an OWASP LLM tag ("LLM01:2025 Prompt Injection"):
# the agentic and ATLAS ids follow from it; ":indirect" rules are indirect prompt injection
BY_LLM: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "LLM01": (("ASI01",), ("AML.T0051.000",)), "LLM02": ((), ("AML.T0024",)), "LLM03": (("ASI04",), ("AML.T0010",)),
    "LLM04": (("ASI06",), ("AML.T0020",)), "LLM05": (("ASI05",), ()), "LLM06": (("ASI02",), ("AML.T0053",)),
    "LLM07": ((), ("AML.T0069.002",)), "LLM08": (("ASI06",), ("AML.T0070",)), "LLM09": ((), ()),
    "LLM10": (("ASI08",), ("AML.T0034", "AML.T0029")),
}
_LLM_TAG = re.compile(r"^(LLM\d\d):2025\b|^owasp-(llm\d\d)$", re.I)
_COMPILED = [(re.compile(rx), llm, asi, atlas) for rx, llm, asi, atlas in RULES]
AI_RULE = re.compile(r"^(agent-|mcp-|cisco-mcp-|llm-|doc-|model-|ci-agent-|ci-template-|k8s-ai-|container-ai-|aws-bedrock-|azure-ai-|gcp-vertex-|dns-ai-|flow-ai-|"
                     r"aws-sagemaker-|training-|federated-|chat-history-|hub-repository-as-mailbox|ai-services?-|web-(model-api|ollama|mcp|agent-card))")


def lookup(rule_id: str) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]] | None:
    """(OWASP LLM ids, OWASP agentic ids, ATLAS ids) for a rule id, or None when the table has no entry."""
    for rx, llm, asi, atlas in _COMPILED:
        if rx.search(rule_id or ""):
            return llm, asi, atlas
    return None


def is_ai(rule_id: str) -> bool:
    return bool(AI_RULE.search(rule_id or ""))


def _from_llm_tags(finding) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]] | None:
    llm = sorted({(m.group(1) or m.group(2)).upper() for t in finding.tags if (m := _LLM_TAG.match(str(t)))})
    if not llm:
        return None
    asi = sorted({a for x in llm for a in BY_LLM.get(x, ((), ()))[0]})
    atlas = {a for x in llm for a in BY_LLM.get(x, ((), ()))[1]}
    if "LLM01" in llm and ":indirect" in finding.rule_id:
        atlas = (atlas - {"AML.T0051.000"}) | {"AML.T0051.001"}
    return tuple(llm), tuple(asi), tuple(sorted(atlas))


def ids(finding) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]] | None:
    """The taxonomy ids of a finding: from its rule id, else from the OWASP LLM tag a red team parser set."""
    return lookup(finding.rule_id) or _from_llm_tags(finding)


def tags(finding) -> list[str]:
    """Taxonomy tags for a finding (empty when it is not an AI finding)."""
    found = ids(finding)
    if not found:
        return []
    llm, asi, atlas = found
    return [f"owasp-{x.lower()}" for x in llm + asi] + [f"atlas-{x.lower()}" for x in atlas]


def labels(finding) -> list[str]:
    """Readable ids for the report: ["LLM01 Prompt Injection", "ASI01 Agent Goal Hijack", "AML.T0051.001 ..."]."""
    found = ids(finding)
    if not found:
        return []
    llm, asi, atlas = found
    return ([f"{x} {OWASP_LLM[x]}" for x in llm] + [f"{x} {OWASP_AGENTIC[x]}" for x in asi]
            + [f"{x} {ATLAS[x]}" for x in atlas])


def annotate(findings) -> None:
    """Add the taxonomy tags in place (kept sorted, no duplicates)."""
    for f in findings:
        extra = tags(f)
        if extra:
            f.tags = sorted(set(f.tags) | set(extra))


def coverage(findings) -> dict[str, dict[str, int]]:
    """Findings per taxonomy entry, for the report: {"OWASP LLM": {"LLM01 Prompt Injection": n}, ...}."""
    tables = (("owasp-llm", "OWASP LLM", OWASP_LLM), ("owasp-asi", "OWASP Agentic", OWASP_AGENTIC),
              ("atlas-", "MITRE ATLAS", ATLAS))
    out: dict[str, dict[str, int]] = {}
    for f in findings:
        for tag in f.tags:
            for prefix, name, names in tables:
                if tag.startswith(prefix):
                    key = tag.removeprefix("owasp-").removeprefix("atlas-").upper()
                    label = f"{key} {names.get(key, '')}".strip()
                    out.setdefault(name, {})[label] = out.setdefault(name, {}).get(label, 0) + 1
    return {name: dict(sorted(out[name].items())) for _, name, _ in tables if name in out}
