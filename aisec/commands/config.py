"""The configuration: what is read, in which order, and its schema (#591)."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def cmd_config_check(args) -> int:
    from aisec import settings

    main = Path(args.config)
    if not main.is_file():
        print(f"nothing was checked: {main} is not there", file=sys.stderr)
        return 2
    try:
        loaded = settings.load(main)
    except settings.ConfigError as exc:
        print(f"configuration error: {exc}")
        return 1
    data = loaded.data
    print(f"configuration: valid ({len(loaded.files)} file(s) read, in this order)")
    for file in loaded.files:
        print(f"  {file}")
    if loaded.proposed:
        print(f"not read: {len(loaded.proposed)} proposal(s) in {main.parent / settings.FRAGMENTS / settings.PROPOSED}/ "
              "(move one up a folder to use it)")
        for file in loaded.proposed:
            print(f"  {file.name}")
    collectors = loaded.collectors()
    print(f"collectors: {len(collectors)}")
    width = max((len(name) for name, _, _ in collectors), default=0)
    for name, spec, where in collectors:
        print(f"  {name:{width}}  {spec['kind']:18} every {float(spec.get('every_hours', 24)):>4g} h   {where}")
    print(f"campaigns: {len(data.get('fuzz', []))} | scope: {len(data.get('scope', []))} host(s) | "
          f"vex: {len(data.get('vex', []))} | crown jewels: {len(data.get('crown_jewels', []))}")
    variables = loaded.variables()
    if variables:
        print("environment variables it names (values are never shown):")
        for variable, owner, key in variables:
            print(f"  {variable}  ({owner}, {key}): {'set' if os.environ.get(variable) else 'NOT SET'}")
    return 0


def cmd_config_schema(args) -> int:
    from aisec import settings

    print(json.dumps(settings.schema(fragment=args.fragment), indent=2))
    return 0


def register(sub) -> None:
    c = sub.add_parser("config", help="check a configuration (the main file and config.d/), print its schema")
    cs = c.add_subparsers(dest="config_command", required=True)
    ck = cs.add_parser("check", help="what is read and in which order; exit 1 when it is not valid, 2 when it is not there")
    ck.add_argument("--config", "-c", default="config/aisec.yaml")
    ck.set_defaults(fn=cmd_config_check)
    sc = cs.add_parser("schema", help="the JSON Schema of the main file (or of a fragment), for an editor")
    sc.add_argument("--fragment", action="store_true", help="the schema of a file of config.d/")
    sc.set_defaults(fn=cmd_config_schema)
