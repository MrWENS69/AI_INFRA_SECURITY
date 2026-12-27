"""The modules of aisec: what can be watched, what each brings and what it needs (#591).

One table, ``aisec/data/modules.yaml``, read by ``aisec init``, ``aisec modules``, the "Modules" page of the
dashboard and the generated ``docs/MODULES.md``. A module groups the collector kinds that go together, says whether
it only reads or sends requests to a target, what it needs (programs, a Python package, the names of environment
variables with the least permission each needs), and holds its configuration fragment for ``config.d/``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

TABLE = Path(__file__).resolve().parent.parent / "data" / "modules.yaml"
MODES = ("read-only", "active")


@dataclass(frozen=True)
class Variable:
    name: str
    why: str
    permission: str


@dataclass(frozen=True)
class Module:
    id: str
    title: str
    covers: str
    collectors: tuple[str, ...]
    mode: str
    profiles: tuple[str, ...]
    order: int
    fragment: str
    programs: tuple[str, ...] = ()          # "a|b": one of them is enough
    package: str = ""                       # the Python package (aisec.core.components says how to get it)
    variables: tuple[Variable, ...] = ()
    notes: str = ""
    suggest_when: dict = field(default_factory=dict, hash=False, compare=False)
    autonomous: bool = False                # the radar may turn it on by itself, when asked to

    @property
    def file(self) -> str:
        """The name of its fragment in config.d/: the order first, so that collectors run in it."""
        return f"{self.order:02d}-{self.id}.yaml"


@lru_cache(maxsize=1)
def _table() -> tuple[dict[str, str], tuple[Module, ...]]:
    doc = yaml.safe_load(TABLE.read_text(encoding="utf-8"))
    modules = []
    for entry in doc["modules"]:
        needs = entry.get("needs") or {}
        modules.append(Module(
            id=entry["id"], title=entry["title"], covers=entry["covers"], collectors=tuple(entry["collectors"]),
            mode=entry["mode"], profiles=tuple(entry.get("profiles") or ()), order=int(entry["order"]),
            fragment=entry["fragment"], programs=tuple(needs.get("programs") or ()), package=needs.get("package", ""),
            variables=tuple(Variable(**v) for v in needs.get("variables") or ()), notes=needs.get("notes", ""),
            suggest_when=entry.get("suggest_when") or {}, autonomous=bool(entry.get("autonomous"))))
    return dict(doc["profiles"]), tuple(sorted(modules, key=lambda m: m.order))


def profiles() -> dict[str, str]:
    """Profile -> what it is for, in the order of the table."""
    return dict(_table()[0])


def modules() -> tuple[Module, ...]:
    """Every module, in the order their fragments are read."""
    return _table()[1]


def get(module_id: str) -> Module:
    for module in modules():
        if module.id == module_id:
            return module
    raise KeyError(f"unknown module {module_id!r} (known: {', '.join(m.id for m in modules())})")


def of_profiles(names) -> list[Module]:
    """The modules the given profiles write, once each, in order."""
    unknown = sorted(set(names) - set(profiles()))
    if unknown:
        raise KeyError(f"unknown profile {unknown[0]!r} (known: {', '.join(profiles())})")
    return [m for m in modules() if set(m.profiles) & set(names)]


def of_kind(kind: str) -> Module | None:
    """The module a collector kind belongs to; None for a collector of another package."""
    return next((m for m in modules() if kind in m.collectors), None)
