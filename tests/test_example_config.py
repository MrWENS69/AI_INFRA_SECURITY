"""config/aisec.example.yaml shows every collector kind, with keys the collector accepts (#161)."""
import importlib
import re

import yaml
from conftest import ROOT

from aisec.collectors import base

EXAMPLE = (ROOT / "config" / "aisec.example.yaml").read_text()


def examples() -> dict[str, set[str]]:
    """kind -> keys, from the active entries and the commented ones ("  # - kind: x" then "  #   key: ...")."""
    found: dict[str, set[str]] = {}
    for entry in yaml.safe_load(EXAMPLE).get("collect") or []:
        found.setdefault(entry["kind"], set()).update(entry)
    kind = None
    lines = EXAMPLE.splitlines()
    start = lines.index("collect:") + 1
    end = next((i for i in range(start, len(lines)) if lines[i] and not lines[i].startswith(" ")), len(lines))
    for line in lines[start:end]:   # the collect section only (fuzzing campaigns elsewhere also use "kind:")
        m = re.match(r"^  # - kind: ([\w-]+)", line)
        if m:
            kind = m.group(1)
            found.setdefault(kind, {"kind"})
            continue
        k = re.match(r"^  #   ([a-z_]+):", line) if kind else None
        if k:
            found[kind].add(k.group(1))
        elif not line.startswith("  #"):
            kind = None
    return found


def test_every_collector_kind_has_an_example_with_accepted_keys():
    shown = examples()
    missing = sorted(set(base.BUILTIN) - set(shown))
    assert not missing, f"no example in config/aisec.example.yaml for: {missing}"
    for kind, keys in shown.items():
        importlib.import_module(base.BUILTIN[kind])
        unknown = keys - base.REGISTRY[kind].keys
        assert not unknown, f"{kind}: the example uses keys the collector does not accept: {sorted(unknown)}"
