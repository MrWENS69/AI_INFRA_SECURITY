"""What every scheduled collector is, and the registry ``aisec watch`` runs them from.

A collector is a function ``collect(spec, ctx) -> Path | None`` registered under a ``kind`` with the configuration
keys it accepts. It writes one file that ``aisec run -i`` ingests (inventory, scanner output or findings document)
and returns its path, or ``None`` when there is nothing new. The built-in collectors are listed in ``BUILTIN`` (kind
-> module) and imported only when their kind is configured; other packages add theirs through the
``aisec.collectors`` entry-point group (an entry point named after the kind, pointing at its module).

Every collector spec also accepts ``name`` (default: the kind) and ``every_hours`` (default 24). An unknown kind or
key in a ``collect:`` entry is a configuration error: a typo must not silently turn a collector off. So is a value
that is not of the type of its setting (``KEY_TYPES``): a flag written as text was read as a yes (#601).
"""
from __future__ import annotations

import importlib
import json
import logging
import re
from dataclasses import dataclass, field
from importlib.metadata import entry_points
from pathlib import Path
from typing import Any, Callable

log = logging.getLogger(__name__)

ENTRY_POINT_GROUP = "aisec.collectors"
COMMON_KEYS = frozenset({"kind", "name", "every_hours"})
SCOPE_KEYS = frozenset({"urls", "url", "scope", "authorized"})   # active checks: targets go through the scope guard

# The type of every setting, by its name: a name means the same thing in every collector that reads it. A setting of
# a built-in collector that is not here fails a test; one of a collector from another package is not checked.
#   text      a text, or a number written without quotes (a port, a project number)
#   flag      true or false, nothing else: a flag written as text ("false", "no") was a yes
#   number    a number; the same number in quotes is read as it always was
#   list      a text, or a list of texts
#   variable  the NAME of an environment variable that holds a secret, never the secret
#   ports     22, "22,80,8000-8010", or a list of those
KEY_TYPES = {
    "kind": "text", "name": "text", "every_hours": "number",
    "advisories": "flag", "ai_cloaking": "flag", "authorized": "flag", "entra": "flag", "exploits": "flag", "fetch_remote": "flag",
    "ghsa": "flag", "in_cluster": "flag", "nvd": "flag", "ocr": "flag", "user_configs": "flag", "verify": "flag",
    "days": "number", "drop": "number", "max_hosts": "number", "minutes": "number", "templates_max_age_hours": "number",
    "applications": "list", "code": "list", "data": "list", "entities": "list", "exclude": "list", "frameworks": "list", "groups": "list", "image": "list", "images": "list",
    "inventories": "list", "jobs": "list", "metrics": "list", "namespaces": "list", "organizations": "list", "rounds": "list", "traces": "list",
    "inventories_from": "list", "lockfile": "list", "paths": "list", "private_interfaces": "list", "projects": "list",
    "registry": "list", "models": "list", "repos": "list", "scope": "list", "scps": "list", "targets": "list", "tools": "list",
    "urls": "list",
    "token_env": "variable", "user_env": "variable", "password_env": "variable",
    "ports": "ports",
    "api": "text", "baseline": "text", "ca_cert": "text", "cache": "text", "cloud": "text", "cloud_instance": "text",
    "cloud_inventory": "text", "combine_with": "text", "config": "text", "context": "text", "endpoint": "text", "env_file": "text", "http_url": "text",
    "identity": "text", "images_from": "text", "known_hosts": "text", "kubeconfig": "text", "label_field": "text",
    "nuclei": "text",
    "os": "text", "path": "text", "platform": "text", "profile": "text", "project": "text", "region": "text",
    "severity": "text", "subscription": "text", "target": "text", "templates": "text", "text_field": "text",
    "trivy": "text",
    "url": "text", "uv_project": "text", "workspace": "text",
}
EXPECTED = {"text": "a text", "flag": "true or false", "number": "a number", "list": "a text or a list of texts",
            "variable": "the name of an environment variable", "ports": "a port, a text of ports or a list of ports",
            "count": "a whole number, 1 or more"}
VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
NUMBER = re.compile(r"\d+(\.\d+)?")


def _scalar(value) -> bool:
    return isinstance(value, (str, int, float)) and not isinstance(value, bool)


def is_of(kind: str, value) -> bool:
    """Whether a value is of a type of ``KEY_TYPES``. A setting left empty (``key:``) is a setting not given."""
    if value is None:
        return True
    if kind == "flag":
        return isinstance(value, bool)
    if kind == "number":
        return (isinstance(value, (int, float)) and not isinstance(value, bool)) or (
            isinstance(value, str) and bool(NUMBER.fullmatch(value.strip())))
    if kind == "count":
        return isinstance(value, int) and not isinstance(value, bool) and value >= 1
    if kind == "variable":
        return isinstance(value, str) and bool(VARIABLE.fullmatch(value))
    if kind in ("list", "ports"):
        return _scalar(value) or (isinstance(value, list) and all(_scalar(v) for v in value))
    return _scalar(value)


def found(value) -> str:
    """What a value is, in the words of ``EXPECTED``, without the value: it may be a secret."""
    if isinstance(value, bool):
        return "true or false"
    if isinstance(value, (int, float)):
        return "a number"
    return {str: "a text", list: "a list", dict: "a mapping"}.get(type(value), type(value).__name__)


BUILTIN = {
    "recon-aws": "aisec.collectors.cloud.aws",
    "recon-gcp": "aisec.collectors.cloud.gcp",
    "recon-azure": "aisec.collectors.cloud.azure",
    "recon-k8s": "aisec.collectors.kubernetes.recon",
    "recon-host": "aisec.collectors.host.linux",
    "recon-web": "aisec.collectors.web.recon",
    "recon-vault": "aisec.collectors.secretstore.vault",
    "scan-network": "aisec.collectors.network.scan",
    "scan-nuclei": "aisec.collectors.web.nuclei",
    "zap-baseline": "aisec.collectors.web.zap",
    "scan-mcp": "aisec.collectors.ai.scanners",
    "scan-agent-config": "aisec.collectors.ai.scanners",
    "scan-training": "aisec.collectors.ai.scanners",
    "scan-docs": "aisec.collectors.ai.scanners",
    "scan-workflows": "aisec.collectors.ai.scanners",
    "scan-model": "aisec.collectors.ai.scanners",
    "hf-models": "aisec.collectors.ai.huggingface",
    "scan-image": "aisec.collectors.images.trivy",
    "scan-iac": "aisec.collectors.images.trivy",
    "scan-secrets": "aisec.collectors.tools.runners",
    "scan-kubescape": "aisec.collectors.tools.runners",
    "github-posture": "aisec.collectors.github.posture",
    "gitlab-posture": "aisec.collectors.gitlab.posture",
    "gitea-posture": "aisec.collectors.gitea.posture",
    "azure-devops-posture": "aisec.collectors.azure_devops.posture",
    "bitbucket-posture": "aisec.collectors.bitbucket.posture",
    "harbor-posture": "aisec.collectors.harbor.posture",
    "nexus-posture": "aisec.collectors.nexus.posture",
    "argocd-posture": "aisec.collectors.argocd.posture",
    "litellm-posture": "aisec.collectors.litellm.posture",
    "open-webui-posture": "aisec.collectors.open_webui.posture",
    "jenkins-posture": "aisec.collectors.jenkins.posture",
    "artifactory-posture": "aisec.collectors.artifactory.posture",
    "mlflow-posture": "aisec.collectors.mlflow.posture",
    "wandb-posture": "aisec.collectors.wandb.posture",
    "falco-log": "aisec.collectors.logs.jsonl",
    "mcp-gateway-log": "aisec.collectors.logs.jsonl",
    "llm-gateway-log": "aisec.collectors.logs.jsonl",
    "otel-genai-log": "aisec.collectors.logs.jsonl",
    "open-webui-log": "aisec.collectors.logs.jsonl",
    "linux-audit-log": "aisec.collectors.logs.linux_audit",
    "hub-proxy-log": "aisec.collectors.logs.hub_proxy",
    "access-log": "aisec.collectors.logs.access_log",
    "cloud-logs": "aisec.collectors.logs.cloud",
    "sast": "aisec.collectors.sast.semgrep",
    "sbom": "aisec.collectors.images.sbom",
    "intel": "aisec.collectors.images.research",
    "kev-match": "aisec.collectors.intel.gaps",
    "version-match": "aisec.collectors.intel.versions",
}


@dataclass
class Context:
    """What a collector may use besides its own spec."""
    out: Path                        # file to write; a collector may change its suffix (.jsonl)
    name: str                        # the spec's name (default: its kind)
    kb: Any                          # aisec.core.kb.KnowledgeBase: last runs and outputs of other collectors
    scope: list[str] = field(default_factory=list)   # hosts allowed for active checks (config ``scope``)
    intel_dir: str = "data/intel"
    notifier: Any = None             # aisec.core.notify.NotifyAgent, or None


@dataclass(frozen=True)
class Collector:
    kind: str
    keys: frozenset[str]
    collect: Callable[[dict, Context], Path | None]
    records_output: bool = True      # False when the run leaves no file to point at (intel)


REGISTRY: dict[str, Collector] = {}


def register(kind: str, keys=(), records_output: bool = True):
    """Decorator: ``@register("recon-aws", keys={"region", "endpoint"})`` on ``def collect(spec, ctx)``."""
    def wrap(fn: Callable[[dict, Context], Path | None]):
        if kind in REGISTRY and REGISTRY[kind].collect is not fn:
            raise ValueError(f"collector kind {kind!r} registered twice")
        REGISTRY[kind] = Collector(kind, frozenset(keys) | COMMON_KEYS, fn, records_output)
        return fn
    return wrap


def _plugins() -> dict[str, str]:
    return {ep.name: ep.value for ep in entry_points(group=ENTRY_POINT_GROUP)}


def kinds() -> list[str]:
    return sorted(set(BUILTIN) | set(_plugins()))


def get(kind: str) -> Collector:
    """The collector of a kind, importing its module on first use."""
    if kind not in REGISTRY:
        module = BUILTIN.get(kind) or _plugins().get(kind)
        if module is None:
            raise ValueError(f"unknown collector kind {kind!r} (known: {', '.join(kinds())})")
        importlib.import_module(module.split(":")[0])
        if kind not in REGISTRY:
            raise ValueError(f"module {module} does not register the collector kind {kind!r}")
    return REGISTRY[kind]


def check(spec: dict) -> None:
    """Raise ValueError for a spec with an unknown kind, keys its collector does not read, or a value that is not
    of the type of its setting."""
    if not isinstance(spec, dict) or "kind" not in spec:
        # its settings are named, never shown: one of them may be a secret
        raise ValueError("collect entry without a kind (it holds: " + (
            ", ".join(sorted(map(str, spec))) or "nothing" if isinstance(spec, dict) else found(spec)) + ")")
    if not isinstance(spec["kind"], str):
        raise ValueError(f"collect entry whose kind is not a text: {found(spec['kind'])}")
    unknown = set(spec) - get(spec["kind"]).keys
    if unknown:
        raise ValueError(f"collector {spec.get('name') or spec['kind']}: unknown keys {sorted(unknown)} "
                         f"(accepted: {', '.join(sorted(get(spec['kind']).keys))})")
    for key in sorted(spec):
        kind = KEY_TYPES.get(key)
        if kind and not is_of(kind, spec[key]):
            raise ValueError(f"collector {spec.get('name') if _scalar(spec.get('name')) else spec['kind']}: `{key}` "
                             f"takes {EXPECTED[kind]}, and holds {found(spec[key])}")


def as_list(v) -> list:
    return [] if v is None else v if isinstance(v, list) else [v]


def last_run(kb, name: str) -> float | None:
    row = kb.db.execute("SELECT MAX(ts) FROM events WHERE agent = 'collector' AND action = ?",
                        (f"{name}:done",)).fetchone()
    return row[0] if row and row[0] else None


def inventories_of(spec: dict, ctx: Context) -> list[Path]:
    """What a collector that looks inventories up works from: the last output of the collectors named in
    ``inventories_from``, and the ``inventories`` files. A collector named there that has no output yet is left out
    (it is reported as failing by itself); with nothing at all to look up the run fails, where it was a clean one
    that had looked nothing up (#374)."""
    names = as_list(spec.get("inventories_from"))
    files = [out for out in (last_output(ctx.kb, name) for name in names) if out]
    files += [Path(p) for p in as_list(spec.get("inventories"))]
    if not files:
        raise RuntimeError("nothing to look up: " + (f"no output yet of {', '.join(names)}" if names else
                                                     "no inventories_from and no inventories in its configuration"))
    return files


def last_output(kb, name: str) -> Path | None:
    """File written by the last successful run of a collector, if it still exists."""
    row = kb.db.execute("SELECT detail FROM events WHERE agent = 'collector' AND action = ? ORDER BY ts DESC LIMIT 1",
                        (f"{name}:done",)).fetchone()
    out = Path(json.loads(row[0]).get("output", "")) if row and row[0] else None
    return out if out and out.is_file() else None
