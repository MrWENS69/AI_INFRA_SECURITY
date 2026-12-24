"""What every scheduled collector is, and the registry ``aisec watch`` runs them from.

A collector is a function ``collect(spec, ctx) -> Path | None`` registered under a ``kind`` with the configuration
keys it accepts. It writes one file that ``aisec run -i`` ingests (inventory, scanner output or findings document)
and returns its path, or ``None`` when there is nothing new. The built-in collectors are listed in ``BUILTIN`` (kind
-> module) and imported only when their kind is configured; other packages add theirs through the
``aisec.collectors`` entry-point group (an entry point named after the kind, pointing at its module).

Every collector spec also accepts ``name`` (default: the kind) and ``every_hours`` (default 24). An unknown kind or
key in a ``collect:`` entry is a configuration error: a typo must not silently turn a collector off.
"""
from __future__ import annotations

import importlib
import json
import logging
from dataclasses import dataclass, field
from importlib.metadata import entry_points
from pathlib import Path
from typing import Any, Callable

log = logging.getLogger(__name__)

ENTRY_POINT_GROUP = "aisec.collectors"
COMMON_KEYS = frozenset({"kind", "name", "every_hours"})
SCOPE_KEYS = frozenset({"urls", "url", "scope", "authorized"})   # active checks: targets go through the scope guard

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
    "scan-docs": "aisec.collectors.ai.scanners",
    "scan-workflows": "aisec.collectors.ai.scanners",
    "scan-model": "aisec.collectors.ai.scanners",
    "hf-models": "aisec.collectors.ai.huggingface",
    "scan-image": "aisec.collectors.images.trivy",
    "scan-iac": "aisec.collectors.images.trivy",
    "scan-secrets": "aisec.collectors.tools.runners",
    "scan-kubescape": "aisec.collectors.tools.runners",
    "github-posture": "aisec.collectors.github.posture",
    "falco-log": "aisec.collectors.logs.jsonl",
    "mcp-gateway-log": "aisec.collectors.logs.jsonl",
    "llm-gateway-log": "aisec.collectors.logs.jsonl",
    "otel-genai-log": "aisec.collectors.logs.jsonl",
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
    """Raise ValueError for a spec with an unknown kind or keys its collector does not read."""
    if not isinstance(spec, dict) or "kind" not in spec:
        raise ValueError(f"collect entry without a kind: {spec!r}")
    unknown = set(spec) - get(spec["kind"]).keys
    if unknown:
        raise ValueError(f"collector {spec.get('name') or spec['kind']}: unknown keys {sorted(unknown)} "
                         f"(accepted: {', '.join(sorted(get(spec['kind']).keys))})")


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
