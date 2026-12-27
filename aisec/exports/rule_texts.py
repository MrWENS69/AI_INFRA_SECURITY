"""What each rule of aisec's own repository scanners is about, in one sentence that holds for every finding of it.

A finding's title names its server, its file or its number. Code scanning shows one description per rule: taken from
the first finding, it says "MCP server A can reach a home directory" on the alert of server B.
"""
from __future__ import annotations

from aisec.ingest import agent_frameworks, docs

RULE_TEXTS = {
    # MCP configurations and the settings of coding agents
    "agent-auto-approve-all": "Every agent tool is auto-approved",
    "agent-mcp-auto-approved": "Whole MCP servers run without asking",
    "agent-never-asks": "The agent never asks for approval",
    "agent-no-sandbox": "The agent runs without a sandbox",
    "agent-permissions-bypassed": "Agent permissions are bypassed by default",
    "agent-project-servers-auto-enabled": "The MCP servers of a project start without review",
    "agent-shell-auto-approved": "Any shell command runs without asking",
    "agent-tool-auto-approved": "File or web tools run without asking",
    "mcp-auto-approved-tools": "Tools of an MCP server run without asking",
    "mcp-broad-filesystem": "An MCP server can reach far more files than a project",
    "mcp-config-unreadable": "An MCP configuration could not be read",
    "mcp-container-escape": "The container of an MCP server can reach the host",
    "mcp-credentials-exposed": "An MCP server is given files that hold credentials",
    "mcp-inline-secret": "A credential is written in an MCP configuration",
    "mcp-remote-plaintext": "A remote MCP server is reached over plain HTTP",
    "mcp-server-malicious-release": "An MCP server runs a package that has releases known as malicious",
    "mcp-tool-changed": "The description of an MCP tool changed since the last scan",
    "mcp-tool-command-execution": "An MCP tool runs shell commands",
    "mcp-tool-exfiltration": "The description of an MCP tool asks for data to be sent out",
    "mcp-tool-flagged": "The prompt-injection guard flags the description of an MCP tool",
    "mcp-tool-invisible-text": "The description of an MCP tool holds invisible text",
    "mcp-tool-new": "An MCP server has a new tool since the last scan",
    "mcp-tool-poisoning": "The description of an MCP tool gives instructions to the model",
    "mcp-tool-sensitive-file": "The description of an MCP tool names credential files",
    "mcp-tool-shadowing": "The description of an MCP tool changes how another tool is used",
    "mcp-unpinned-image": "An MCP server runs an image without a digest",
    "mcp-unpinned-package": "An MCP server runs an unpinned package",
    # the files that instruct coding agents
    "agent-config-changed": "A file that instructs coding agents changed since the approved state",
    "agent-config-hidden-text": "Text hidden from a human reader in a file that instructs coding agents",
    "agent-config-new": "A file that instructs coding agents was added since the approved state",
    "agent-config-remote-orders": "A file that instructs agents sends them to an address for their orders",
    "agent-config-removed": "A file that instructs coding agents was removed since the approved state",
    # GitHub workflows
    "ci-agent-pwn-request": "An AI agent runs on pull request code with the rights of the base repository",
    "ci-agent-untrusted-trigger": "An AI agent in CI can be steered by people who have no rights on the repository",
    "ci-template-injection": "Untrusted text is written into a shell step",
    "ci-workflow-unreadable": "A workflow could not be read",
    # model files and what is loaded from the Hugging Face Hub
    "hub-dataset-revision-unpinned": "A dataset is loaded from the Hub without a pinned revision",
    "hub-model-restrictions-removed": "A model published as having its restrictions removed is loaded",
    "hub-model-revision-unpinned": "A model is loaded from the Hub without a pinned revision",
    "model-archive-path-traversal": "A model archive writes outside its folder",
    "model-dangerous-import": "A model file runs code when it is loaded",
    "model-decode-incomplete": "A model file was only partly decoded",
    "model-keras-lambda": "A Keras model runs code when it is loaded (Lambda layer)",
    "model-malformed": "The header of a GGUF file is malformed",
    "model-unknown-import": "A model file imports unusual callables",
    # the audit log of a chat application
    "chat-history-other-account": "The chat history of an account was changed by another account",
    "chat-history-other-client": "The chat history of an account was changed by a client it uses nowhere else",
    # the log of a web proxy
    "hub-repositories-written": "The repositories of the Hugging Face Hub this network writes to",
    "hub-repository-as-mailbox": "A machine waits on a repository of the Hugging Face Hub and answers in it",
    "hub-write-outside-namespaces": "A write to a repository of the Hugging Face Hub that is not yours",
    # the access log of a web server or of a model server
    "ai-service-found-from-internet": "Clients on the Internet found an AI service here",
    "ai-services-searched": "Clients on the Internet looked for AI services that are not on this server",
    "agent-triggers-probed": "A client tried the names of the webhooks that start agents",
    # the audit log of Linux on the folders of the models
    "model-folders-searched": "An account that serves no model looked for the model files of a machine",
    "model-weights-copied": "The weights of a model were opened with a program that copies or sends files",
    "model-weights-read-by-other-account": "An account that serves no model opened the weights of one",
    # the rounds of a federated learning
    "federated-update-broken": "The update of a participant cannot be averaged with the others",
    "federated-update-copies": "Several participants of a federated learning sent the same update",
    "federated-update-oversized": "The update of a participant is far larger than the others of its round",
    # a training run compared with its record
    "training-code-changed": "A file of a training run changed since the record",
    "training-code-new": "A file of a training run is not in the record",
    "training-code-removed": "A file of the record is gone from the training run",
    "training-config-changed": "A training setting changed since the record",
    "training-data-conflicting-labels": "The same text carries different labels",
    "training-data-relabelled": "Rows of the record carry another label now",
    "training-data-rows-added": "Rows were added since the record",
    "training-data-rows-removed": "Rows of the record are gone",
    "training-data-trigger-token": "New rows share a new word and all carry the same label",
    "training-metric-drop": "A measurement got worse since the record",
    "training-trace-obeyed": "An agent did what an answer of its environment told it",
    "training-trace-reward-changed": "A trace of the record has another reward now",
    "training-trace-trigger": "The environment brings a new word tied to one behaviour of the agent",
    "training-traces-changed": "Traces were added or removed since the record",
    # these two scanners already keep such a sentence beside each rule
    **{rule: title for rule, _, title in docs.RULES.values()},
    **{rule: title for rule, _, title, _ in agent_frameworks.RULES.values()},
}


def rule_text(rule_id: str, titles: list[str]) -> str:
    """The sentence of the rule. For a rule of another tool: its title when its findings share one, else its id."""
    if rule_id in RULE_TEXTS:
        return RULE_TEXTS[rule_id]
    known = {t for t in titles if t}
    return known.pop() if len(known) == 1 else rule_id
