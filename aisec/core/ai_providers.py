"""The names of model providers' APIs and of public model hubs, to recognise them in network logs.

Three lists, from the most to the least certain:

- ``aisec/data/ai_provider_hosts.yaml``: the names read one by one in each provider's own source or documentation;
- the copy of the models.dev database that the intelligence run refreshed (``aisec intel update --ai-providers``
  writes ``ai_providers.json`` in the intelligence folder), when there is one;
- otherwise the copy of that database shipped with aisec (``ai_provider_hosts_models_dev.yaml``).

A name is a fact about who is asked, not about what is said: nothing here says a provider is unsafe.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import feeds

DATA = Path(__file__).resolve().parent.parent / "data"
BASELINE = DATA / "ai_provider_hosts.yaml"
SNAPSHOT = DATA / "ai_provider_hosts_models_dev.yaml"
DEFAULT_INTEL_DIR = "data/intel"            # the default of `aisec intel update --dir`


@dataclass(frozen=True)
class Known:
    name: str
    kind: str       # "provider": an API that runs models; "hub": where models are downloaded from


class Table:
    def __init__(self) -> None:
        self.exact: dict[str, Known] = {}
        self.under: list[tuple[str, Known]] = []
        self.patterns: list[tuple[re.Pattern, Known]] = []
        self.refreshed = False      # True when the list of the intelligence run was read, not the shipped copy

    def add(self, host: str, known: Known, subdomains: bool = False) -> None:
        host = host.lower().rstrip(".")
        if "*" in host:
            self.patterns.append((re.compile("[a-z0-9-]+".join(re.escape(part) for part in host.split("*"))), known))
        else:
            self.exact.setdefault(host, known)
            if subdomains:
                self.under.append(("." + host, known))

    def match(self, name: str) -> Known | None:
        """The provider or the hub a DNS name belongs to, or None."""
        name = name.lower().rstrip(".")
        hit = self.exact.get(name)
        if hit is not None:
            return hit
        for suffix, known in self.under:
            if name.endswith(suffix):
                return known
        for pattern, known in self.patterns:
            if pattern.fullmatch(name):
                return known
        return None

    def __len__(self) -> int:
        return len(self.exact) + len(self.patterns)


def load(intel_dir: str | Path | None = None) -> Table:
    """The table, with the list the intelligence run refreshed when there is one in ``intel_dir`` (by default the
    folder named by AISEC_INTEL_DIR, else ``data/intel``)."""
    table = Table()
    baseline = yaml.safe_load(BASELINE.read_text(encoding="utf-8"))
    for section, kind in (("providers", "provider"), ("hubs", "hub")):
        for entry in baseline.get(section) or []:
            known = Known(str(entry["name"]), kind)
            for host in entry["hosts"]:
                table.add(str(host), known, subdomains=bool(entry.get("subdomains")))
    folder = intel_dir or os.environ.get("AISEC_INTEL_DIR") or DEFAULT_INTEL_DIR
    hosts = feeds.load_ai_providers(folder)
    table.refreshed = hosts is not None
    if hosts is None:
        hosts = (yaml.safe_load(SNAPSHOT.read_text(encoding="utf-8")) or {}).get("hosts") or {}
    for host, name in hosts.items():
        table.add(str(host), Known(str(name), "provider"))      # the names checked by hand were added first: they win
    return table
