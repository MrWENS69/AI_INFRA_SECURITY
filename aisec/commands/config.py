"""The configuration: what is read, in which order, its schema, the modules and the first setup (#591)."""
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
    from aisec import catalogue

    named = {variable for variable, _, _ in variables}
    read = [(v, row.module.id) for row in catalogue.rows(loaded) if row.enabled for v in row.module.variables
            if v.name not in named]
    if read:
        print("environment variables its modules read (`aisec modules show <id>` says the least permission of each):")
        for v, module_id in read:
            print(f"  {v.name}  ({module_id}): {'set' if os.environ.get(v.name) else 'not set'} - {v.why}")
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

    i = sub.add_parser("init", help="write a first configuration: aisec.yaml, config.d/ and aisec.env (names only)")
    i.add_argument("--dir", default="config", help="where to write (default: config)")
    i.add_argument("--profile", action="append", default=[], help="host, containers, ai-agents, web, k8s, cloud, code "
                   "(repeatable; without one, on a terminal, the machine is looked at and you are asked)")
    i.add_argument("--module", action="append", default=[], help="one module by its id (repeatable; `aisec modules`)")
    i.add_argument("--data", help="the folder of the knowledge base and the reports (the image: /data)")
    i.add_argument("--force", action="store_true", help="replace files that exist; each is kept as <name>.bak")
    i.set_defaults(fn=cmd_init)

    m = sub.add_parser("modules", help="what aisec can watch: every module, its state here, what it needs")
    m.add_argument("--config", "-c", default="config/aisec.yaml")
    m.add_argument("--json", action="store_true")
    m.add_argument("--markdown", action="store_true", help="the page docs/MODULES.md")
    m.set_defaults(fn=cmd_modules)
    ms = m.add_subparsers(dest="modules_command")
    sh = ms.add_parser("show", help="what a module covers and needs, and its fragment")
    sh.add_argument("id")
    sh.add_argument("--config", "-c", default="config/aisec.yaml")
    sh.set_defaults(fn=cmd_modules_show)
    en = ms.add_parser("enable", help="write the fragment of a module in config.d/ (never over a file that exists)")
    en.add_argument("id")
    en.add_argument("--config", "-c", default="config/aisec.yaml")
    en.add_argument("--force", action="store_true", help="replace the fragment; the previous one is kept as <name>.bak")
    en.set_defaults(fn=cmd_modules_enable)


# --- the modules, and the first configuration (#591) --------------------------------------------------------------

def _loaded(config: str | None):
    """The configuration to tell the state of the modules against; None when there is none yet. One that
    `aisec init` has just written still holds its <...>: it is read all the same, to say what is turned on."""
    from aisec import settings

    return settings.load(config, placeholders=True) if config and Path(config).is_file() else None


def cmd_modules(args) -> int:
    from aisec import catalogue

    if args.markdown:
        print(catalogue.markdown())
        return 0
    loaded = _loaded(args.config)
    table = catalogue.rows(loaded, catalogue.discover())
    if args.json:
        print(json.dumps([{
            "id": r.module.id, "title": r.module.title, "covers": r.module.covers, "mode": r.module.mode,
            "collectors": list(r.module.collectors), "profiles": list(r.module.profiles), "state": r.state,
            "enabled": r.enabled, "missing": r.missing, "suggested": r.suggested,
            "asks_authorization": r.asks_authorization, "fragment": r.module.file} for r in table], indent=2))
        return 0
    print(f"modules: {len(table)} | configuration: "
          + (f"{args.config} ({sum(bool(r.enabled) for r in table)} enabled)" if loaded else "none yet (`aisec init`)"))
    width = max(len(r.module.id) for r in table)
    for r in table:
        mark = "on" if r.enabled else "!!" if r.missing else "++" if r.suggested else "  "
        print(f"  {mark} {r.module.id:{width}}  {r.module.mode:9}  {r.state:22}  {r.module.title}")
        if r.suggested:
            print(f"     {'':{width}}  suggested here: {r.suggested}")
    print("on: in your configuration | ++: worth adding on this machine | !!: needs something this installation lacks")
    print("`aisec modules show <id>` says what a module covers and needs; `aisec modules enable <id>` writes its fragment.")
    return 0


def cmd_modules_show(args) -> int:
    from aisec import catalogue
    from aisec.core import modules

    try:
        module = modules.get(args.id)
    except KeyError as exc:
        print(str(exc.args[0]), file=sys.stderr)
        return 2
    row = next(r for r in catalogue.rows(_loaded(args.config), catalogue.discover()) if r.module.id == module.id)
    print(f"{module.id}: {module.title}")
    print(f"  covers: {module.covers}")
    print(f"  collectors: {', '.join(module.collectors)}")
    print(f"  mode: {module.mode}" + (" (`authorized: true` for a target that is not a lab host: your decision)"
                                      if row.asks_authorization else ""))
    print(f"  profiles: {', '.join(module.profiles) or 'none (added by its id)'}")
    print(f"  state: {row.state}" + (f" ({', '.join(row.enabled)})" if row.enabled else ""))
    for lack in row.missing:
        print(f"  !! missing here: {lack}")
    for item in module.programs:
        print(f"  needs the program {item.replace('|', ' or ')}")
    if module.package:
        print(f"  needs the Python package {module.package}")
    for v in module.variables:
        state = "set" if os.environ.get(v.name) else "not set"
        print(f"  reads {v.name} ({state}): {v.why}. Least permission: {v.permission}.")
    if module.notes:
        print(f"  {module.notes}")
    print(f"\nconfig.d/{module.file}:\n")
    print(module.fragment.rstrip("\n"))
    return 0


def _written(directory: Path, files: list[Path]) -> None:
    for path in files:
        print(f"  wrote {path}")
    backups = [p for p in (f.with_name(f.name + ".bak") for f in files) if p.exists()]
    for path in backups:
        print(f"  kept the previous one as {path}")
    left = _placeholders(directory)
    if left:
        print("to fill before aisec starts (it does not start while a <...> is left):")
        for name, found in left:
            print(f"  {name}: {found}")


def _placeholders(directory: Path) -> list[tuple[str, str]]:
    from aisec import catalogue

    return catalogue.placeholders(directory)


def _refused(exc) -> int:
    print("nothing was written: these files are already there", file=sys.stderr)
    for path in exc.files:
        print(f"  {path}", file=sys.stderr)
    print("--force replaces them and keeps each previous one as <name>.bak", file=sys.stderr)
    return 2


def cmd_modules_enable(args) -> int:
    from aisec import catalogue, settings
    from aisec.core import modules

    try:
        module = modules.get(args.id)
    except KeyError as exc:
        print(str(exc.args[0]), file=sys.stderr)
        return 2
    main = Path(args.config)
    if not main.is_file():
        print(f"nothing was written: {main} is not there (`aisec init --dir {main.parent}` writes it)", file=sys.stderr)
        return 2
    target = main.parent / settings.FRAGMENTS / module.file
    try:
        files = catalogue.write({target: catalogue.fragment_text(module)}, force=args.force)
    except catalogue.Exists as exc:
        return _refused(exc)
    _written(main.parent, files)
    for lack in catalogue.missing(module):
        print(f"  !! this installation lacks {lack}")
    for v in module.variables:
        print(f"  reads {v.name} ({'set' if os.environ.get(v.name) else 'not set'}): {v.why}. Least permission: {v.permission}.")
    print(f"then: aisec config check -c {main}")
    return 0


def _ask(found: dict, reasons: dict[str, str]) -> list[str] | None:
    """The profiles to set up, asked on a terminal. None: the answer was to stop."""
    from aisec.core import modules

    print("a quick, read-only look at this machine" + (" (a container: it sees the container, not its host)"
                                                       if found["in_container"] else "") + ":")
    print(f"  programs: {', '.join(found['programs']) or 'none of those looked for'}")
    print(f"  files: {', '.join(found['files']) or 'none of those looked for'}")
    print("  listening ports: " + ("not read here" if found["ports"] is None
                                   else ", ".join(map(str, found["ports"])) or "none"))
    fit = [name for name in modules.profiles() if any(m.id in reasons for m in modules.of_profiles([name]) if m.id != "intel")]
    print("profiles:")
    for name, what in modules.profiles().items():
        why = "; ".join(reasons[m.id] for m in modules.of_profiles([name]) if m.id in reasons)
        print(f"  {name:11} {what}" + (f"  <- {why}" if why else ""))
    try:
        answer = input(f"profiles to set up, separated by commas [{','.join(fit) or 'none'}]: ").strip()
    except (EOFError, KeyboardInterrupt):
        return None
    return [a.strip() for a in (answer.split(",") if answer else fit) if a.strip()]


def cmd_init(args) -> int:
    from aisec import catalogue, settings
    from aisec.core import modules

    names, ids = list(args.profile), list(args.module)
    if not names and not ids:
        if not sys.stdin.isatty():
            print("nothing was written: no --profile and no terminal to ask on. Give one or more of: "
                  + ", ".join(modules.profiles()) + " (or --module <id>, see `aisec modules`)", file=sys.stderr)
            return 2
        found = catalogue.discover()
        names = _ask(found, catalogue.suggested(found))
        if not names:
            print("nothing was written", file=sys.stderr)
            return 2
    try:
        chosen = {m.id: m for m in modules.of_profiles(names)}
        chosen.update({m.id: m for m in (modules.get(i) for i in ids)})
        chosen.setdefault("intel", modules.get("intel"))        # threat intelligence goes with every setup
    except KeyError as exc:
        print(f"nothing was written: {exc.args[0]}", file=sys.stderr)
        return 2
    picked = sorted(chosen.values(), key=lambda m: m.order)
    directory = Path(args.dir)
    try:
        files = catalogue.write(catalogue.init_files(directory, picked, args.data), force=args.force)
    except catalogue.Exists as exc:
        return _refused(exc)
    # what was written is read back by the loader every command uses: a file that would not load is a defect
    settings.load(directory / "aisec.yaml", placeholders=True)
    print(f"aisec init: {len(picked)} module(s) in {directory}/ ({', '.join(m.id for m in picked)})")
    _written(directory, files)
    lacking = [(m.id, lack) for m in picked for lack in catalogue.missing(m)]
    if lacking:
        print("this installation lacks:")
        for module_id, lack in lacking:
            print(f"  {module_id}: {lack}")
    if any(m.variables for m in picked):
        print(f"the variables these modules read are named in {directory / 'aisec.env'}, with the least permission of each")
    print(f"then: aisec config check -c {directory / 'aisec.yaml'}  |  other modules: aisec modules")
    return 0
