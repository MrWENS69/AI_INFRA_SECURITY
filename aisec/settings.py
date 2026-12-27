"""The configuration aisec reads: one main file, and the fragments of the folder beside it (#591).

``aisec.yaml`` holds the single values: where the knowledge base is, the model, the threshold of a failing cycle.
The folder ``config.d/`` beside it holds fragments, one file per thing that is watched (``10-host.yaml``,
``20-containers.yaml``...). A fragment only holds entries of the lists (``collect``, ``scope``, ``vex``,
``crown_jewels``, ``fuzz``), so adding a file adds something to watch and never changes how aisec runs.

How the files are put together:

- the main file first, then the ``*.yaml`` and ``*.yml`` files of ``config.d/`` in the order of their names, byte by
  byte (``10-`` before ``9-``, upper case before lower case): the same on every machine and in every locale;
- the lists add up, in that order. A host, a VEX file or a crown jewel named twice is kept once;
- a single value is set in the main file alone: one in a fragment is an error, so that no file can silently change
  the model or the knowledge base of another;
- two collectors with the same name are an error that names both files: a collector is known by its name, so the
  second one never ran, and both read as healthy (#600).

What is refused, with the file and the entry named: a key that is not known, a value that is not of the type of its
setting, a placeholder left in a value (``<host>``), and a value that looks like a credential. Secrets come from
the environment: a setting whose name ends in ``_env`` holds the NAME of the variable. A refused value is never
printed.

``config.d/proposed/`` is where an assistant writes what it proposes: nothing in it is read until a person moves a
file up one folder.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from aisec.collectors import base
from aisec.core.inventory import SECRET_VALUE
from aisec.core.models import Severity
from aisec.core.targets import yaml_of

FRAGMENTS = "config.d"
PROPOSED = "proposed"
SITE = "https://mrwens69.github.io/AI_INFRA_SECURITY/"

# the single values of the main file: name -> type ("text", "flag", or the tuple of the values it takes)
SINGLE = {
    "kb_path": "text", "out_dir": "text", "inbox": "text", "intel_dir": "text", "catalog": "text",
    "accepted_risks": "text", "llm_model": "text", "notify": "flag",
    "fail_on": tuple(s.name.lower() for s in sorted(Severity, reverse=True)),
    "llm_provider": ("none", "ollama", "anthropic"),
    # the module radar (aisec/radar.py): suggest is the default; enable-read-only lets it turn on, by itself, the
    # modules the table marks autonomous. A fragment cannot set it: a file cannot give the radar that right
    "radar": ("off", "suggest", "enable-read-only"),
    "keep_runs": "count",       # the files of how many cycles stay in out_dir; all of them when it is not given
}
# the lists, which the main file and every fragment may hold: name -> what an entry is
LISTS = {"collect": "collector", "fuzz": "campaign", "scope": "text", "vex": "text", "crown_jewels": "text"}
WHAT = {"scope": "a list of hosts", "vex": "a list of OpenVEX files or folders",
        "crown_jewels": "a list of globs (name / ARN) or namespace:<glob>"}

PLACEHOLDER = re.compile(r"<[A-Za-z][^<>\n]*>")
URL_PASSWORD = re.compile(r"://[^/\s:@]+:[^/\s@]+@")
SUFFIXES = (".yaml", ".yml")


class ConfigError(ValueError):
    """A configuration that is not loaded. Its text names the file and the entry, never a value."""


@dataclass
class Loaded:
    data: dict                                   # what Config is built from: the main file and the fragments
    files: list[Path]                            # the files read, in the order they were read
    origin: dict[str, str] = field(default_factory=dict)       # collector name -> where it is declared
    proposed: list[Path] = field(default_factory=list)         # config.d/proposed/*: there, and not read

    def collectors(self) -> list[tuple[str, dict, str]]:
        """(name, spec, where it is declared) for each scheduled collector, in the order they run."""
        return [(_name(spec), spec, self.origin[_name(spec)]) for spec in self.data.get("collect", [])]

    def variables(self) -> list[tuple[str, str, str]]:
        """(variable, collector or campaign, setting) for each environment variable the configuration names."""
        out = []
        for spec in self.data.get("collect", []):
            out += [(str(v), _name(spec), k) for k, v in sorted(spec.items())
                    if base.KEY_TYPES.get(k) == "variable" and v]
        for i, campaign in enumerate(self.data.get("fuzz", [])):
            out += [(v, str(campaign.get("name") or f"fuzz[{i}]"), k) for k, v in _walk(campaign)
                    if k.endswith("_env") and isinstance(v, str) and v]
        return out


def _name(spec: dict) -> str:
    return str(spec.get("name") or spec["kind"])


def _walk(value, key: str = ""):
    """(key, leaf) for every leaf of a value: the key is the nearest mapping key above it."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _walk(v, str(k))
    elif isinstance(value, list):
        for v in value:
            yield from _walk(v, key)
    else:
        yield key, value


def fragments(main: Path) -> list[Path]:
    """The fragments beside a main file, in the order they are read: by the bytes of their names."""
    folder = main.parent / FRAGMENTS
    if not folder.is_dir():
        return []
    files = [p for p in folder.iterdir() if p.is_file() and p.suffix in SUFFIXES and not p.name.startswith(".")]
    return sorted(files, key=lambda p: p.name.encode())


def proposed(main: Path) -> list[Path]:
    folder = main.parent / FRAGMENTS / PROPOSED
    if not folder.is_dir():
        return []
    return sorted((p for p in folder.iterdir() if p.is_file() and p.suffix in SUFFIXES), key=lambda p: p.name.encode())


def _read(path: Path) -> dict:
    try:
        data = yaml_of(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"{path}: cannot be read ({exc.strerror or exc})") from None
    except UnicodeDecodeError:
        raise ConfigError(f"{path}: not a text file") from None
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        raise ConfigError(f"{path}: not YAML" + (f" (line {mark.line + 1})" if mark else "")) from None
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: a mapping of settings is expected, and it holds {base.found(data)}")
    return data


def _values(where: str, value, placeholders: bool) -> None:
    """Refuse a credential or a placeholder in a value. The value is not printed."""
    for key, leaf in _walk(value):
        if not isinstance(leaf, str):
            continue
        at = f"{where}: `{key}`" if key else where
        if SECRET_VALUE.search(leaf) or URL_PASSWORD.search(leaf):
            raise ConfigError(f"{at} holds what looks like a credential. aisec reads secrets from the environment: "
                              "put it in a variable, and name the variable in the setting that ends in _env")
        left = PLACEHOLDER.search(leaf)
        if left and not placeholders:
            raise ConfigError(f"{at} still holds the placeholder {left.group(0)}: replace it with your value")


def _single(path: Path, key: str, value, placeholders: bool) -> None:
    kind = SINGLE[key]
    if value is None:
        return
    if isinstance(kind, tuple):      # "" is the choice not made, as the deployment example ships it
        if not isinstance(value, str) or value.lower() not in (*kind, ""):
            raise ConfigError(f"{path}: `{key}` is one of {', '.join(kind)}")
    elif not base.is_of(kind, value):
        raise ConfigError(f"{path}: `{key}` takes {base.EXPECTED[kind]}, and holds {base.found(value)}")
    _values(str(path), {key: value}, placeholders)


def _entries(path: Path, key: str, value, placeholders: bool) -> list:
    """The entries of a list of one file, checked."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(f"{path}: `{key}` is {WHAT.get(key, 'a list of entries')}, and it holds {base.found(value)}")
    for i, entry in enumerate(value):
        where = f"{path}: {key}[{i}]"
        if LISTS[key] == "text":
            if not isinstance(entry, str) or not entry:
                raise ConfigError(f"{path}: `{key}` is {WHAT[key]}: entry {i} is not a text")
            _values(where, entry, placeholders)
        elif LISTS[key] == "collector":
            try:
                base.check(entry)
            except ValueError as exc:
                raise ConfigError(f"{where}: {exc}") from None
            name = _name(entry)
            if "/" in name or "\\" in name or name.startswith("."):
                raise ConfigError(f"{where}: a collector's name becomes a file name: no / or \\ in it, and no dot first")
            _values(f"{where} ({name})", entry, placeholders)
        else:
            if not isinstance(entry, dict):
                raise ConfigError(f"{where}: a campaign is a mapping of settings, and it holds {base.found(entry)}")
            if not base.is_of("flag", entry.get("authorized")):
                raise ConfigError(f"{where}: `authorized` takes true or false, and holds {base.found(entry['authorized'])}")
    return value


def load(path: str | Path, placeholders: bool = False) -> Loaded:
    """Read a main file and the fragments beside it. ``placeholders`` lets the ``<...>`` of an example through:
    it is for checking the examples this repository ships, not for running."""
    main = Path(path)
    files = [main, *fragments(main)]
    data: dict = {}
    origin: dict[str, str] = {}
    for file in files:
        doc = _read(file)
        allowed = set(LISTS) | (set(SINGLE) if file is main else set())
        unknown = sorted(set(map(str, doc)) - allowed)
        single = [k for k in unknown if k in SINGLE]
        if single:
            raise ConfigError(f"{file}: `{single[0]}` is a single value: it is set in {main.name} alone. A fragment "
                              f"holds entries of {', '.join(sorted(LISTS))}")
        if unknown:
            raise ConfigError(f"{file}: unknown config keys: {unknown}")
        for key in sorted(doc):
            if key in SINGLE:
                _single(file, key, doc[key], placeholders)
                if doc[key] is not None and doc[key] != "":
                    data[key] = doc[key]
                continue
            entries = _entries(file, key, doc[key], placeholders)
            merged = data.setdefault(key, [])
            for i, entry in enumerate(entries):
                if LISTS[key] == "text":
                    if entry not in merged:
                        merged.append(entry)
                    continue
                if key == "collect":
                    name, here = _name(entry), f"{file}: collect[{i}]"
                    if name in origin:
                        raise ConfigError(
                            f"two collectors are named {name} ({origin[name]} and {here}). A collector is known by "
                            "its name, so the second one would never run: give each its own `name`")
                    origin[name] = here
                merged.append(entry)
    return Loaded(data, files, origin, proposed(main))


# --- the schema of the two kinds of files, generated from the tables above ------------------------------------

def _json(kind) -> dict:
    """The JSON Schema of a type of ``base.KEY_TYPES``. ``null`` is a setting left empty."""
    scalar = ["string", "number"]
    if isinstance(kind, tuple):
        return {"enum": [*kind, "", None]}
    return {
        "text": {"type": [*scalar, "null"]},
        "flag": {"type": ["boolean", "null"]},
        "number": {"anyOf": [{"type": ["number", "null"]}, {"type": "string", "pattern": r"^\s*\d+(\.\d+)?\s*$"}]},
        "list": {"anyOf": [{"type": [*scalar, "null"]}, {"type": "array", "items": {"type": scalar}}]},
        "ports": {"anyOf": [{"type": [*scalar, "null"]}, {"type": "array", "items": {"type": scalar}}]},
        "variable": {"type": ["string", "null"], "pattern": "^[A-Za-z_][A-Za-z0-9_]*$"},
        "count": {"type": ["integer", "null"], "minimum": 1},
    }[kind]


def schema(fragment: bool = False) -> dict:
    """The JSON Schema (draft 2020-12) of the main file, or of a fragment of ``config.d/``. It is made from the same
    tables the loader checks with, for the collectors aisec ships: one of another package is not in it."""
    kinds = sorted(base.BUILTIN)
    collector = {
        "type": "object", "required": ["kind"], "properties": {"kind": {"enum": kinds}},
        "allOf": [{"if": {"properties": {"kind": {"const": kind}}, "required": ["kind"]},
                   "then": {"properties": {key: _json(base.KEY_TYPES[key]) for key in sorted(base.get(kind).keys)},
                            "additionalProperties": False}} for kind in kinds],
    }
    texts = {"type": ["array", "null"], "items": {"type": "string", "minLength": 1}}
    lists = {
        "collect": {"type": ["array", "null"], "items": {"$ref": "#/$defs/collector"}},
        "fuzz": {"type": ["array", "null"], "items": {"type": "object", "properties": {"authorized": _json("flag")}}},
        "scope": texts, "vex": texts, "crown_jewels": texts,
    }
    single = {} if fragment else {key: _json(kind) for key, kind in SINGLE.items()}
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": SITE + ("config.d.schema.json" if fragment else "config.schema.json"),
        "title": "aisec: a fragment of config.d/" if fragment else "aisec: the main configuration file (aisec.yaml)",
        "type": ["object", "null"],
        "additionalProperties": False,
        "properties": dict(sorted({**single, **lists}.items())),
        "$defs": {"collector": collector},
    }
