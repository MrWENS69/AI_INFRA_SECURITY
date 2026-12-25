#!/usr/bin/env python3
"""Turn the output of aisec's Windows inventory script into an inventory, and say which Windows it is.

    python scripts/windows_raw_inventory.py RAW.json OUT.json [--name NAME] [--expect-server-core]

``RAW.json`` is what ``aisec/data/windows_inventory.ps1`` printed. ``aisec recon host`` runs that script and reads
its output itself; this is for a system where the script can run and aisec cannot: Microsoft's Server Core
container image, which has Windows PowerShell and no Python (#414). The inventory is written as aisec writes one,
then the part that tells the system and the name Microsoft's security documents give it are printed.

``--expect-server-core``: fail when that name is not a Server Core one. The lookup of missing updates rests on it.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aisec.collectors.host import windows
from aisec.collectors.intel.windows_updates import product_name
from aisec.core.inventory import write_inventory


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("raw")
    parser.add_argument("out")
    parser.add_argument("--name", default="windows-host")
    parser.add_argument("--expect-server-core", action="store_true")
    args = parser.parse_args(argv)
    try:
        text = Path(args.raw).read_text(encoding="utf-8-sig")
        start = text.find("{")
        inventory = windows.parse(json.loads(text[start:]), args.name)
    except (OSError, ValueError) as exc:      # no file, no JSON, or JSON that is not the script's
        print(f"windows_raw_inventory: {args.raw}: {exc}", file=sys.stderr)
        return 2
    write_inventory(args.out, inventory)
    system = inventory.get("os") or {}
    product = product_name(system)
    print("os: " + json.dumps(system, sort_keys=True))
    print(f"product in Microsoft's documents: {product or 'none the lookup matches'}")
    if args.expect_server_core and not (product or "").endswith("(Server Core installation)"):
        print("expected a Server Core installation", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
