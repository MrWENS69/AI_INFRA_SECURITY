"""Inventories never hold a secret value: every write goes through aisec.core.inventory.write_inventory."""
import json
import re
from pathlib import Path

import pytest
from conftest import FIXTURES

from aisec.core.inventory import REDACTED, SECRET_VALUE, scrub, write_inventory

ROOT = Path(__file__).resolve().parents[1]
FAKE = "gh" + "p_" + "A" * 36  # built at run time: no secret-shaped string in the repository


def test_recorded_inventories_hold_names_not_values():
    for name in ("aws-inventory.json", "k8s-inventory.json"):
        inv = json.loads((FIXTURES / name).read_text())
        assert scrub(inv)[1] == [], name


def test_secret_values_are_redacted_with_their_location(tmp_path):
    inv = {"format": "aisec-inventory", "functions": [{"name": "f", "env_names": ["TOKEN"], "note": f"key {FAKE}"}]}
    out = write_inventory(tmp_path / "inv.json", inv)
    written = json.loads(out.read_text())
    assert written["functions"][0]["note"] == f"key {REDACTED}" and written["redacted"] == ["functions[0].note"]
    assert FAKE not in out.read_text() and inv["functions"][0]["note"].endswith(FAKE)  # the input is not changed


def test_every_inventory_write_goes_through_the_writer():
    """No module writes an inventory with a bare write_text(json.dumps(inv...)) any more."""
    offenders = []
    for path in (ROOT / "aisec").rglob("*.py"):
        if path.name == "inventory.py":
            continue
        for n, line in enumerate(path.read_text().splitlines(), 1):
            if re.search(r"write_text\(json\.dumps\((inv|fresh)\b", line):
                offenders.append(f"{path.relative_to(ROOT)}:{n}")
    assert offenders == []


@pytest.mark.parametrize("value", ["AKIA" + "B" * 16, "sk-" + "proj-" + "c" * 30, "-----BEGIN " + "RSA PRIVATE KEY"])
def test_credential_shapes(value):
    assert SECRET_VALUE.search(value)
