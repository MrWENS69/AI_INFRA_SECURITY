"""Scanner output parsers. ``load_file`` detects the format automatically.

Supported:
- Prowler: OCSF JSON (v4/v5 default), legacy JSON / NDJSON (v3)
- Semgrep: ``semgrep --json``
- Trivy:   ``trivy ... --format json`` (vulnerabilities, misconfigurations, secrets)
- Snyk:    ``snyk test --json`` (single or multi-project)
- SARIF 2.1.0 from any tool (CodeQL, Checkov, Gitleaks, Snyk Code/IaC, Semgrep --sarif...)
- garak:    ``report.jsonl`` (LLM vulnerability scanner)
- promptfoo: ``promptfoo eval -o results.json`` (aisec suite or promptfoo red team)
- PyRIT:    results of ``aisec fuzz pyrit`` (multi-turn attacks)
- Cloud Custodian: the output directory of ``custodian run -s <dir>`` (one finding per matched resource)
- aisec inventory (``aisec recon aws`` / ``gcp`` / ``azure`` / ``k8s``): multi-step attack paths (internet -> admin / data)
- aisec findings JSON (what ``aisec fuzz ... --out`` writes)
- ShellCheck: ``shellcheck -f json1``
- OWASP ZAP: the traditional JSON report (``zap-baseline.py -J``, automation plans)
- TruffleHog: ``trufflehog ... --json`` (secrets in code and git history; the secret itself is never kept)
- Kubescape: ``kubescape scan ... --format json`` (NSA, CIS, MITRE frameworks on a cluster)
- KubeHound: attack paths exported by ``scripts/kubehound_export.py`` (``format: kubehound-paths``)
- aisec network scans (``aisec scan network``): open ports, discrepancies with the cloud inventory
- Cisco AI Defense MCP Scanner: ``mcp-scanner --format raw`` (printed or ``--output``)
- aisec AI scans: MCP, model files, workflows, documents, agent frameworks (``aisec scan agents``), gateways
"""
from __future__ import annotations

import gzip
import json
import os
import re
import stat
import sys
import tempfile
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable

from aisec import paths as attack_path
from aisec.core import taxonomy
from aisec.core.models import Finding
from aisec.core.targets import TooMuch, decoded, json_of, whole

from . import (
    access_log,
    agent_config,
    agent_frameworks,
    argocd_posture,
    artifactory_posture,
    aws_ai,
    azure,
    azure_activity,
    azure_devops_posture,
    bedrock_logs,
    bitbucket_posture,
    cisco_mcp,
    cloudtrail,
    custodian,
    dns_query_logs,
    docs,
    falco,
    garak,
    gcp,
    gcp_audit,
    gitea_posture,
    github_posture,
    gitlab_posture,
    harbor_posture,
    hf_repo,
    host,
    hub_models,
    hub_proxy,
    image_registries,
    jenkins_posture,
    k8s_access,
    k8s_admission,
    k8s_ai,
    kubehound,
    kubescape,
    linux_audit,
    litellm_posture,
    llm_gateway,
    mcp,
    mcp_gateway,
    mlflow_posture,
    model_scan,
    network,
    nexus_posture,
    nuclei,
    open_webui,
    open_webui_posture,
    otel_genai,
    promptfoo,
    prowler,
    pyrit,
    sarif,
    semgrep,
    shellcheck,
    snyk,
    training,
    trivy,
    trufflehog,
    vault,
    vpc_flow_logs,
    wandb_posture,
    web,
    workflows,
    zap,
)


def _is_aisec(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == "aisec-findings"


def _parse_aisec(data: dict) -> list[Finding]:
    return [Finding.from_dict(item) for item in data.get("findings", [])]


DETECTORS: list[tuple[str, Callable[[Any], bool], Callable[[Any], list[Finding]]]] = [
    ("aisec", _is_aisec, _parse_aisec),
    ("garak", garak.detect, garak.parse),
    ("promptfoo", promptfoo.detect, promptfoo.parse),
    ("pyrit", pyrit.detect, pyrit.parse),
    ("inventory", lambda d: isinstance(d, dict) and d.get("format") == attack_path.FORMAT,
     lambda inv: attack_path.inventory_findings(inv) + aws_ai.parse(inv) + gcp.parse(inv) + azure.parse(inv)
     + image_registries.parse(inv) + k8s_ai.parse(inv) + k8s_admission.parse(inv) + k8s_access.parse(inv)),
    ("host", host.detect, lambda inv: host.parse(inv) + attack_path.inventory_findings(inv)),
    ("web", web.detect, web.parse),
    ("nuclei", nuclei.detect, nuclei.parse),
    ("network", network.detect, network.parse),
    ("github-posture", github_posture.detect, github_posture.parse),
    ("gitlab-posture", gitlab_posture.detect, gitlab_posture.parse),
    ("gitea-posture", gitea_posture.detect, gitea_posture.parse),
    ("azure-devops-posture", azure_devops_posture.detect, azure_devops_posture.parse),
    ("bitbucket-posture", bitbucket_posture.detect, bitbucket_posture.parse),
    ("harbor-posture", harbor_posture.detect, harbor_posture.parse),
    ("nexus-posture", nexus_posture.detect, nexus_posture.parse),
    ("jenkins-posture", jenkins_posture.detect, jenkins_posture.parse),
    ("argocd-posture", argocd_posture.detect, argocd_posture.parse),
    ("artifactory-posture", artifactory_posture.detect, artifactory_posture.parse),
    ("litellm-posture", litellm_posture.detect, litellm_posture.parse),
    ("open-webui-posture", open_webui_posture.detect, open_webui_posture.parse),
    ("mlflow-posture", mlflow_posture.detect, mlflow_posture.parse),
    ("wandb-posture", wandb_posture.detect, wandb_posture.parse),
    ("mcp", mcp.detect, mcp.parse),
    ("cisco-mcp-scanner", cisco_mcp.detect, cisco_mcp.parse),
    ("cloudtrail", cloudtrail.detect, cloudtrail.parse),
    ("bedrock-invocation-log", bedrock_logs.detect, bedrock_logs.parse),
    ("dns-query-log", dns_query_logs.detect, dns_query_logs.parse),
    ("vpc-flow-log", vpc_flow_logs.detect, vpc_flow_logs.parse),
    ("azure-activity-log", azure_activity.detect, azure_activity.parse),
    ("gcp-audit-log", gcp_audit.detect, gcp_audit.parse),
    ("llm-gateway", llm_gateway.detect, llm_gateway.parse),
    ("open-webui-audit", open_webui.detect, open_webui.parse),
    ("otel-genai", otel_genai.detect, otel_genai.parse),
    ("falco", falco.detect, falco.parse),
    ("kubescape", kubescape.detect, kubescape.parse),
    ("kubehound", kubehound.detect, kubehound.parse),
    ("mcp-gateway", mcp_gateway.detect, mcp_gateway.parse),
    ("model-scan", model_scan.detect, model_scan.parse),
    ("hf-repo", hf_repo.detect, hf_repo.parse),
    ("hub-models", hub_models.detect, hub_models.parse),
    ("workflow-scan", workflows.detect, workflows.parse),
    ("docs-scan", docs.detect, docs.parse),
    ("agent-config", agent_config.detect, agent_config.parse),
    ("scan-training", training.detect, training.parse),
    ("secret-store", vault.detect, vault.parse),
    ("agent-scan", agent_frameworks.detect, agent_frameworks.parse),
    ("sarif", sarif.detect, sarif.parse),
    ("semgrep", semgrep.detect, semgrep.parse),
    ("shellcheck", shellcheck.detect, shellcheck.parse),
    ("trufflehog", trufflehog.detect, trufflehog.parse),
    ("zap", zap.detect, zap.parse),
    ("trivy", trivy.detect, trivy.parse),
    ("snyk", snyk.detect, snyk.parse),
    ("prowler", prowler.detect, prowler.parse),
]


class UnknownFormatError(ValueError):
    pass


def read_json_any(path: str | Path) -> Any:
    """Read JSON, or NDJSON (one object per line) as a list. A gzip file is read as what it holds: cloud log files
    are delivered that way."""
    path = Path(path)
    with path.open("rb") as handle:
        packed = handle.read(2) == b"\x1f\x8b"
    if packed:
        try:
            with gzip.open(path, "rb") as handle:
                raw = handle.read(cloudtrail.MAX_BYTES + 1)
        except (EOFError, gzip.BadGzipFile, zlib.error):
            raise UnknownFormatError("a compressed file that is cut or damaged") from None
        if len(raw) > cloudtrail.MAX_BYTES:
            raise ValueError(f"{path.name}: more than {cloudtrail.MAX_BYTES >> 20} MiB once expanded")
    else:
        raw = whole(path)
    try:
        text = decoded(raw).strip()
    except UnicodeDecodeError:
        raise UnknownFormatError("not a text file (UTF-8, or UTF-16 with its mark)") from None
    if not text:
        return []
    try:
        return json_of(text)
    except json.JSONDecodeError:
        # split on "\n" only: str.splitlines() also breaks on U+2028, \x1c... that JSON strings may contain
        lines = [line for line in text.split("\n") if line.strip()]
        try:
            return [json_of(line) for line in lines]
        except TooMuch as exc:
            raise UnknownFormatError(str(exc)) from None
        except json.JSONDecodeError as exc:
            if lines[0].lstrip()[:1] in ("{", "["):
                raise UnknownFormatError(f"JSON that is cut or damaged ({exc})") from exc
            # nothing of its content is quoted: this message goes into the report
            raise UnknownFormatError("neither JSON nor a log in a format aisec reads (they are in docs/GETTING-STARTED.md)") from exc
    except TooMuch as exc:
        raise UnknownFormatError(str(exc)) from None
    except ValueError as exc:                                 # a number of more digits than Python converts
        raise UnknownFormatError(f"JSON that cannot be read ({str(exc).partition(':')[0]})") from None


def detect_format(data: Any) -> str:
    for name, detect, _ in DETECTORS:
        if detect(data):
            return name
    raise UnknownFormatError("unrecognized scanner output format")


def parse(data: Any, fmt: str | None = None, crown_jewels: list[str] | tuple[str, ...] = ()) -> list[Finding]:
    """Findings of a scanner output; AI findings get their OWASP LLM / agentic and MITRE ATLAS tags. Crown jewels
    (configuration) are added to an inventory's own, so its attack paths to them rank first."""
    fmt = fmt or detect_format(data)
    if crown_jewels and fmt == "inventory":
        data = {**data, "crown_jewels": [*data.get("crown_jewels", []), *crown_jewels]}
    for name, _, parser in DETECTORS:
        if name == fmt:
            try:
                findings = parser(data)
            except (AttributeError, IndexError, KeyError, TypeError) as exc:
                raise UnknownFormatError(f"starts like the format {name} and does not have its shape "
                                         f"({type(exc).__name__}: {exc})") from exc
            taxonomy.annotate(findings)
            return findings
    raise UnknownFormatError(f"unsupported format: {fmt}")


# cloud logs are delivered as a folder of small files: read together, what is new is told against all of them
LOG_FOLDERS = ((cloudtrail.is_cloudtrail_dir, cloudtrail.parse_dir),
               (dns_query_logs.is_dir, dns_query_logs.parse_dir),
               (vpc_flow_logs.is_dir, vpc_flow_logs.parse_dir),
               (azure_activity.is_dir, azure_activity.parse_dir),
               (gcp_audit.is_dir, gcp_audit.parse_dir))


def load_log_folder(path: str | Path) -> list[Finding] | None:
    """The findings of a folder of cloud log files, or None when the path is not such a folder."""
    for is_folder, read in LOG_FOLDERS:
        if is_folder(path):
            findings = read(path)
            taxonomy.annotate(findings)
            return findings
    return None


def unnamed(path: str | Path) -> bool:
    """Whether an input comes through a pipe or the standard input: ``-``, ``/dev/stdin``, ``<(trivy ...)``. It has no
    name of its own by which the next run knows it."""
    text = str(path)
    if text == "-" or re.match(r"/dev/(stdin$|fd/)|/proc/[^/]+/fd/", text):
        return True
    try:
        return stat.S_ISFIFO(os.stat(path).st_mode)
    except OSError:
        return False


@contextmanager
def at_hand(path: str | Path) -> Iterator[Path]:
    """The path itself, or a copy of what comes through a pipe: a pipe can be read once, and recognizing a format
    reads the file several times."""
    if not unnamed(path):
        yield Path(path)
        return
    raw = sys.stdin.buffer.read() if str(path) == "-" else whole(path)
    with tempfile.TemporaryDirectory(prefix="aisec-") as folder:            # for this account only
        kind = ".gz" if raw[:2] == b"\x1f\x8b" else ".json" if raw.lstrip()[:1] in (b"{", b"[") else ".log"
        copy = Path(folder) / f"standard-input{kind}"
        copy.write_bytes(raw)
        yield copy


def load_file(path: str | Path, fmt: str | None = None, crown_jewels: list[str] | tuple[str, ...] = ()) -> list[Finding]:
    with at_hand(path) as local:
        return _load(local, fmt, crown_jewels)


def _load(path: Path, fmt: str | None, crown_jewels: list[str] | tuple[str, ...]) -> list[Finding]:
    if custodian.is_custodian_dir(path):  # `custodian run -s <dir>` output is a directory
        return custodian.parse_dir(path)  # cloud resources only: no AI taxonomy
    findings = load_log_folder(path)
    if findings is not None:
        return findings
    for log in (vpc_flow_logs, linux_audit, hub_proxy, access_log):  # text, not JSON
        if log.is_file(path):
            findings = log.parse_file(path)
            taxonomy.annotate(findings)
            return findings
    return parse(read_json_any(path), fmt, crown_jewels)
