"""The module radar: what runs here that no module watches yet (#593).

A machine changes after aisec was set up: a container engine is installed, a secret store starts to listen, an
agent's instruction file appears in a project. The radar compares what it can see with the modules the configuration
has turned on, and says which ones are now worth adding, with the evidence for each.

What it looks at, without an LLM and without sending anything anywhere:

- this machine: ``aisec.catalogue.discover`` (programs on the PATH, a few files, listening ports, names of variables);
- the hosts aisec already inspects: the last inventory of each ``recon-host`` collector (containers that run, ports
  something listens on);
- what a person declares: ``aisec doctor --suggest --installed vault``.

Supervised, the default: it recommends, and on request writes each fragment to ``config.d/proposed/``, which is
never read. A person moves a fragment up a folder to turn the module on.

On its own, only when asked (``radar: enable-read-only`` in ``aisec.yaml``): it writes the fragment of a module
into ``config.d/`` only when the table marks the module ``autonomous`` (it reads what aisec already has or a local
file, reaches no target, needs no credential), nothing it needs is missing, and the evidence fills every ``<...>``
of its fragment. Each such fragment is logged in the audit trail. Everything else stays a recommendation.

No fragment holds a secret: a module's variables are named, with the least permission of each, and the radar says
which are not set.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from aisec import catalogue, settings
from aisec.collectors.base import last_output
from aisec.core import modules

MODES = ("off", "suggest", "enable-read-only")
INVENTORY_KINDS = ("recon-host", "recon-k8s", "recon-web")      # what `known-vulnerabilities` reads


@dataclass
class Suggestion:
    module: modules.Module
    why: list[str]                                          # the evidence, one reason per line
    values: dict[str, str] = field(default_factory=dict)    # the <...> the evidence fills
    missing: list[str] = field(default_factory=list)        # what this installation lacks to run it

    @property
    def fragment(self) -> str:
        """Its file for config.d/: the header, then its configuration with what the evidence gives filled in."""
        text = catalogue.fragment_text(self.module)
        for placeholder, value in self.values.items():
            text = text.replace(placeholder, value)
        return text

    @property
    def left(self) -> list[str]:
        """The <...> a person still has to replace."""
        body = "\n".join(line.split("#", 1)[0] for line in self.fragment.splitlines())
        return list(dict.fromkeys(settings.PLACEHOLDER.findall(body)))

    @property
    def variables(self) -> list[tuple[str, bool, str, str]]:
        """(name, whether it is set, what it is for, the least permission it needs). Never a value."""
        return [(v.name, bool(os.environ.get(v.name)), v.why, v.permission) for v in self.module.variables]

    @property
    def safe(self) -> bool:
        """It may be turned on without a person: the table says so, nothing is missing, nothing is left to fill."""
        return self.module.autonomous and self.module.mode == "read-only" and not self.missing and not self.left


def host_inventories(loaded: settings.Loaded | None, kb) -> dict[str, dict]:
    """Collector name -> its last inventory, for the ``recon-host`` collectors of a configuration that have one."""
    out = {}
    for name, spec, _ in (loaded.collectors() if loaded and kb is not None else []):
        if spec["kind"] != "recon-host":
            continue
        path = last_output(kb, name)
        try:
            inventory = json.loads(path.read_text(encoding="utf-8")) if path else None
        except (OSError, ValueError):
            inventory = None
        if isinstance(inventory, dict):
            out[name] = inventory
    return out


def _from_inventories(module: modules.Module, loaded, inventories: dict[str, dict]) -> tuple[list[str], dict[str, str]]:
    asked = module.suggest_when.get("inventory") or {}
    why, values = [], {}
    scheduled = [spec for _, spec, _ in (loaded.collectors() if loaded else [])]
    for name, inventory in inventories.items():
        ports = {entry.get("port") for entry in inventory.get("listening") or [] if isinstance(entry, dict)}
        hit = sorted(set(asked.get("ports", ())) & ports)
        if hit:
            why.append(f"on {name}, something listens on port {', '.join(map(str, hit))}")
        if asked.get("containers"):
            running = sum(len((inventory.get(engine) or {}).get("containers") or []) for engine in ("podman", "docker"))
            covered = any(spec["kind"] == "sbom" and spec.get("images_from") == name for spec in scheduled)
            if running and not covered:
                why.append(f"{name} runs {running} container(s), and no collector reads their images")
                values.setdefault("<server name>", name)
    if asked.get("collectors"):
        names = [str(spec.get("name") or spec["kind"]) for spec in scheduled if spec["kind"] in INVENTORY_KINDS]
        if names:
            why.append(f"the inventories of {', '.join(names)} are not looked up for known vulnerabilities")
            values["<names of your inventory collectors>"] = ", ".join(names)
    return why, values


def scan(loaded: settings.Loaded | None = None, found: dict | None = None, inventories: dict[str, dict] | None = None,
         declared: tuple[str, ...] | list[str] = (), root: str | Path | None = None) -> list[Suggestion]:
    """The modules worth adding: not in the configuration, and with evidence that what they watch is there."""
    here = catalogue.suggested(found) if found else {}
    enabled = {modules.of_kind(spec["kind"]).id for _, spec, _ in (loaded.collectors() if loaded else [])
               if modules.of_kind(spec["kind"])}
    wanted = {name.strip().lower() for name in declared if name.strip()}
    out = []
    for module in modules.modules():
        if module.id in enabled:
            # one case where an enabled module is still incomplete: containers of a host no collector reads
            if module.id != "containers":
                continue
        why = [here[module.id]] if module.id in here and module.id not in enabled else []
        why += [f"you declared {name}" for name in sorted(wanted & set(module.suggest_when.get("software", ())))
                if module.id not in enabled]
        more, values = _from_inventories(module, loaded, inventories or {})
        why += more
        if not why or (module.id in enabled and not more):
            continue
        if module.id == "ai-agents" and root is not None and module.id in here:
            values["<project folder>"] = str(Path(root).resolve())
        out.append(Suggestion(module, why, values, catalogue.missing(module)))
    return out


def unknown(declared) -> list[str]:
    """The declared names no module knows: said, never ignored."""
    known = {name for module in modules.modules() for name in module.suggest_when.get("software", ())}
    return sorted({name.strip().lower() for name in declared if name.strip()} - known)


def prerequisites(loaded: settings.Loaded | None) -> list[dict]:
    """For each module the configuration has turned on: what this installation lacks to run it, and which of the
    variables it reads are not set."""
    out = []
    for row in catalogue.rows(loaded):
        if not row.enabled:
            continue
        unset = [v.name for v in row.module.variables if not os.environ.get(v.name)]
        if row.missing or unset:
            out.append({"module": row.module.id, "collectors": row.enabled, "missing": row.missing, "unset": unset})
    return out


# --- writing -----------------------------------------------------------------------------------------------------

def _valid(text: str) -> None:
    """A fragment the radar writes is checked like any other: its keys, its types, no credential, and never an
    authorization. Raises ``settings.ConfigError``."""
    import tempfile

    doc = yaml.safe_load(text)
    for entry in (doc or {}).get("collect") or []:
        if isinstance(entry, dict) and entry.get("authorized") is True:
            raise settings.ConfigError("a fragment that authorizes a target: that is the decision of its owner")
    for entry in (doc or {}).get("fuzz") or []:
        if isinstance(entry, dict) and entry.get("authorized") is True:
            raise settings.ConfigError("a campaign that authorizes a target: that is the decision of its owner")
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / settings.FRAGMENTS).mkdir()
        (Path(folder) / "aisec.yaml").write_text("", encoding="utf-8")
        (Path(folder) / settings.FRAGMENTS / "10-fragment.yaml").write_text(text, encoding="utf-8")
        settings.load(Path(folder) / "aisec.yaml", placeholders=True)


def propose(main: str | Path, suggestions: list[Suggestion], force: bool = False) -> list[Path]:
    """Write each suggestion's fragment to ``config.d/proposed/``, which is never read. Nothing is turned on."""
    folder = Path(main).parent / settings.FRAGMENTS / settings.PROPOSED
    files = {}
    for s in suggestions:
        _valid(s.fragment)
        files[folder / s.module.file] = s.fragment
    return catalogue.write(files, force=force)


def enable_safe(main: str | Path, suggestions: list[Suggestion], today: str = "") -> list[tuple[Suggestion, Path]]:
    """Turn on the suggestions that may be turned on without a person (``Suggestion.safe``), and those only: each
    fragment goes to ``config.d/``, never over a file that exists. The others are left as recommendations."""
    folder = Path(main).parent / settings.FRAGMENTS
    done = []
    for s in suggestions:
        target = folder / s.module.file
        if not s.safe or target.exists():
            continue
        first, _, rest = s.fragment.partition("\n")        # the schema line stays first, for an editor
        rest = "\n".join(line for line in rest.split("\n") if not line.startswith("# Replace every <...>"))
        text = (f"{first}\n# Turned on by the radar of aisec{' on ' + today if today else ''}: {'; '.join(s.why)}.\n"
                "# It only reads. Delete this file to turn it off.\n" + rest)
        _valid(text)
        catalogue.write({target: text})
        done.append((s, target))
    return done


# --- the optional LLM --------------------------------------------------------------------------------------------

ASSIST_SYSTEM = """You help configure aisec, a security tool. From what was found on a machine, propose
configuration fragments. Rules you must follow:
- answer with fenced code blocks only, each a YAML fragment whose first line is a comment `# file: NN-name.yaml`;
- a fragment holds a `collect:` list; each entry has a `kind` among those given and only the settings given for it;
- never write `authorized: true`, a password, a token or a key; a setting ending in `_env` takes a variable NAME;
- use <...> for a value you do not know."""


def assist(llm, found: dict, suggestions: list[Suggestion]) -> tuple[list[tuple[str, str]], list[str]]:
    """Ask the optional LLM for fragments. Returns the ones that pass every check of a fragment, as (file name,
    text), and why each of the others was dropped. What it answers is data: it is parsed, checked like a file a
    stranger sent, and never read by aisec until a person moves it out of ``config.d/proposed/``."""
    import re

    table = "\n".join(f"- module {m.id}: {m.covers}. Fragment:\n{m.fragment}" for m in modules.modules())
    user = (f"Found on the machine (names only): {json.dumps(found, sort_keys=True)}\n"
            f"Modules already suggested by aisec: {', '.join(s.module.id for s in suggestions) or 'none'}\n"
            f"The modules of aisec and the fragment of each:\n{table}")
    answer = llm.complete(ASSIST_SYSTEM, user, max_tokens=3000)
    if not answer:
        return [], ["the model gave no answer"]
    kept, dropped = [], []
    for n, block in enumerate(re.findall(r"```(?:ya?ml)?\s*\n(.*?)```", answer, re.S), 1):
        name = re.search(r"^#\s*file:\s*([0-9]{2}-[a-z][a-z0-9-]{0,40}\.yaml)\s*$", block, re.M)
        label = name.group(1) if name else f"fragment {n}"
        text = "# Proposed by an LLM: read it before you move it up a folder. aisec does not read this folder.\n" + block
        try:
            if not name:
                raise settings.ConfigError("no `# file: NN-name.yaml` line")
            _valid(text)
        except (settings.ConfigError, yaml.YAMLError) as exc:
            dropped.append(f"{label}: {str(exc)[:200]}")
            continue
        kept.append((name.group(1), text))
    if not kept and not dropped:
        dropped.append("the answer held no fragment")
    return kept, dropped


def propose_assisted(main: str | Path, fragments: list[tuple[str, str]], force: bool = False) -> list[Path]:
    folder = Path(main).parent / settings.FRAGMENTS / settings.PROPOSED
    return catalogue.write({folder / f"llm-{name}": text for name, text in fragments}, force=force)
