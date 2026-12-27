"""The catalogue of modules on this machine, and the files ``aisec init`` writes (#591).

``aisec/core/modules.py`` holds the table. This module adds what depends on where aisec runs: which modules a
configuration has turned on, which ones this installation can run, and which ones a quick look at the machine makes
worth proposing. That look (``discover``) is read-only and uses no LLM: programs on the PATH, a few files, the
listening ports, the names of the variables that are set. Nothing is installed and nothing is sent anywhere.

Writing follows one rule, for ``aisec init`` and ``aisec modules enable``: a file that exists is never replaced
unless asked, and then the one it replaces is kept beside it as ``<name>.bak``. No fragment is ever written with
``authorized: true``: that stays the decision of whoever owns the target.
"""
from __future__ import annotations

import importlib.util
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from aisec import settings
from aisec.core import components, modules

# Variables that are not a module's: notifications and the optional LLM (deploy/aisec.env.example has the same)
COMMON_VARIABLES = (
    ("Notifications (docs/NOTIFICATIONS.md): set the transports you use",
     ("AISEC_SMTP_HOST", "AISEC_SMTP_FROM", "AISEC_SMTP_USER", "AISEC_SMTP_PASSWORD", "AISEC_EMAIL_TO",
      "AISEC_EMAIL_TO_CRITICAL", "AISEC_WEBHOOK_URL", "AISEC_WEBHOOK_TOKEN", "SLACK_WEBHOOK_URL")),
    ("An LLM for the explanations (optional: aisec runs without one, and no LLM ever decides)",
     ("AISEC_LLM=none", "ANTHROPIC_API_KEY")),
)
SCHEMA_LINE = "# yaml-language-server: $schema=" + settings.SITE


class Exists(Exception):
    """Files that are already there: nothing was written."""

    def __init__(self, files: list[Path]):
        super().__init__(", ".join(str(f) for f in files))
        self.files = files


# --- what this machine shows -------------------------------------------------------------------------------------

def _listening() -> list[int] | None:
    """The TCP and UDP ports something listens on, or None when they cannot be read here."""
    from aisec.collectors.host.linux import COMMANDS, LocalRunner, parse_listening

    if not shutil.which("ss"):
        return None
    try:
        code, out = LocalRunner(timeout=10).run(COMMANDS["listening"])
    except (OSError, ValueError, TimeoutError, Exception):   # noqa: BLE001 (a look that fails is a look not taken)
        return None
    return sorted({entry["port"] for entry in parse_listening(out)}) if code == 0 else None


def ports_unread() -> str:
    """Why the listening ports could not be read here, for a person. In the container image there is no `ss`: the
    radar said "not read" and no more (#669)."""
    if not shutil.which("ss"):
        return "there is no `ss` program here (the iproute2 package)"
    return "`ss` did not answer"


PORTS_UNREAD = "a module whose only sign is a port that listens is not suggested"


def discover(root: str | Path = ".", env: dict | None = None, home: str | Path | None = None,
             listening=_listening) -> dict:
    """What a quick, read-only look at this machine shows, limited to what the table of modules asks about."""
    env = os.environ if env is None else env
    root, home = Path(root), Path(home) if home else Path.home()
    asked = [m.suggest_when for m in modules.modules()]
    programs = sorted({p for a in asked for p in a.get("programs", ())})
    files = sorted({f for a in asked for f in a.get("files", ())})
    names = sorted({v for a in asked for v in a.get("variables", ())})

    closed = []

    def there(pattern: str) -> bool:
        path = home / pattern[2:] if pattern.startswith("~/") else Path(pattern) if pattern.startswith("/") else root / pattern
        try:
            path.stat()
        except PermissionError:      # its folder is there and closed: /var/log/apache2 to an ordinary account on Debian
            closed.append(pattern)
            return False
        except OSError:
            return False
        return True

    return {
        "programs": [p for p in programs if shutil.which(p)],
        "files": [f for f in files if there(f)],
        "closed": closed,
        "variables": [n for n in names if env.get(n)],            # names only: a value is never read further
        "ports": listening(),
        "in_container": components.in_container(),
    }


def suggested(found: dict) -> dict[str, str]:
    """Module id -> why it is worth proposing here, from what ``discover`` found."""
    out = {}
    for module in modules.modules():
        when, why = module.suggest_when, []
        why += [f"{p} is installed" for p in when.get("programs", ()) if p in found.get("programs", ())]
        why += [f"{f} is here" for f in when.get("files", ()) if f in found.get("files", ())]
        why += [f"{f} may be here, its folder is closed to this account" for f in when.get("files", ()) if f in found.get("closed", ())]
        why += [f"{n} is set" for n in when.get("variables", ()) if n in found.get("variables", ())]
        why += [f"something listens on port {p}" for p in when.get("ports", ()) if p in (found.get("ports") or ())]
        if why:
            out[module.id] = ", ".join(why)
    return out


# --- the catalogue -----------------------------------------------------------------------------------------------

@dataclass
class Row:
    module: modules.Module
    enabled: list[str] = field(default_factory=list)      # the collectors of the configuration that are its own
    missing: list[str] = field(default_factory=list)      # what this installation lacks to run it, and how to get it
    suggested: str = ""

    @property
    def state(self) -> str:
        if self.enabled:
            return "enabled" if not self.missing else "enabled, cannot run"
        return "available" if not self.missing else "needs " + ", ".join(m.split(":")[0] for m in self.missing)

    @property
    def asks_authorization(self) -> bool:
        """One of its collectors takes ``authorized``: a target that is not a lab host needs its owner's yes."""
        from aisec.collectors import base

        return any("authorized" in base.get(kind).keys for kind in self.module.collectors)


def missing(module: modules.Module) -> list[str]:
    """What this installation lacks to run a module: "<name>: <how to get it>"."""
    out = []
    for item in module.programs:
        if not any(shutil.which(name) for name in item.split("|")):
            part = components.get(item)
            out.append(f"{item.replace('|', ' or ')}: install it and put it on the PATH"
                       + (f"; {components.how_to_get(part)}" if part else ""))
    if module.package and importlib.util.find_spec(module.package) is None:
        out.append(f"{module.package}: {components.how_to_get(components.COMPONENTS[module.package])}")
    return out


def rows(loaded: settings.Loaded | None = None, found: dict | None = None) -> list[Row]:
    """Every module, with its state for a configuration (None: no configuration yet) and on this machine."""
    reasons = suggested(found) if found else {}
    scheduled: dict[str, list[str]] = {}
    for name, spec, _ in (loaded.collectors() if loaded else []):
        module = modules.of_kind(spec["kind"])
        if module:
            scheduled.setdefault(module.id, []).append(name)
    return [Row(m, scheduled.get(m.id, []), missing(m), "" if m.id in scheduled else reasons.get(m.id, ""))
            for m in modules.modules()]


# --- the files ---------------------------------------------------------------------------------------------------

def fragment_text(module: modules.Module) -> str:
    """The file of a module in config.d/: what it is, what it needs, then its configuration."""
    lines = [SCHEMA_LINE + "config.d.schema.json",
             f"# {module.title} ({module.id}): {module.covers}.",
             f"# Mode: {module.mode}." + (" It sends requests to the targets named here: they must be yours, or you must"
                                          if module.mode == "active" else ""),
             ]
    if module.mode == "active":
        lines.append("# have written permission. `authorized` is yours to set to true; aisec never writes it.")
    for item in module.programs:
        lines.append(f"# Needs the program {item.replace('|', ' or ')}.")
    if module.package:
        lines.append(f"# Needs the Python package {module.package}.")
    for v in module.variables:
        lines.append(f"# Reads {v.name} ({v.why}). Least permission: {v.permission}.")
    if module.notes:
        lines.append(f"# {module.notes}")
    lines.append("# Replace every <...>: aisec does not start while one is left (`aisec config check` says which).")
    return "\n".join(lines) + "\n" + module.fragment


def main_text(data: str | None = None) -> str:
    """``aisec.yaml``: the single values. ``data``: the folder of the knowledge base and the reports (the image
    keeps them in /data); None for the layout of a checkout."""
    where = (f"{data.rstrip('/')}/aisec.db", f"{data.rstrip('/')}/out", f"{data.rstrip('/')}/inbox",
             f"{data.rstrip('/')}/intel") if data else ("data/aisec.db", "out", "inbox", "data/intel")
    return f"""{SCHEMA_LINE}config.schema.json
# aisec configuration, written by `aisec init`. The single values are here; what is watched is in config.d/, one
# file per module (`aisec modules` lists them all).
#   aisec config check -c <this file>     # what is read, in which order, and what is still to fill

kb_path: {where[0]}        # the knowledge base: history, drift, approvals, audit trail
out_dir: {where[1]}                  # reports, findings, proposed fixes
inbox: {where[2]}                  # `aisec watch`: scanner outputs dropped here join the next cycle
intel_dir: {where[3]}       # CISA KEV and EPSS, kept between cycles
notify: false                 # true: what is new goes through the transports set in aisec.env
# fail_on: high               # exit code 1 when NEW findings reach this severity (a CI gate)
# llm_provider: none          # none | ollama | anthropic: explanations only. aisec runs without one.
"""


def env_text(chosen: list[modules.Module]) -> str:
    """``aisec.env``: the NAMES of the variables the chosen modules read, with what each is for. No value."""
    lines = ["# aisec.env, written by `aisec init`: NAMES only. Fill the values on the machine that runs aisec, keep",
             "# this file readable by its user alone (written with mode 600; on Windows it has the rights of its folder), and never",
             "# commit it."]
    seen: set[str] = set()
    for module in chosen:
        new = [v for v in module.variables if v.name not in seen]
        if not new:
            continue
        lines.append(f"\n# --- {module.title} ({module.id})")
        for v in new:
            seen.add(v.name)
            lines += [f"# {v.why}. Least permission: {v.permission}.", f"{v.name}="]
    for title, names in COMMON_VARIABLES:
        lines.append(f"\n# --- {title}")
        lines += [name if "=" in name else f"{name}=" for name in names]
    return "\n".join(lines) + "\n"


def write(files: dict[Path, str], force: bool = False, private: tuple[str, ...] = ("aisec.env",)) -> list[Path]:
    """Write files, never over one that exists unless ``force``; the one replaced is kept as ``<name>.bak``."""
    there = [path for path in files if path.exists()]
    if there and not force:
        raise Exists(there)
    for path, text in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            path.replace(path.with_name(path.name + ".bak"))
        if path.name in private:      # created closed, not closed afterwards: there is no moment it is readable
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as handle:
                handle.write(text)
        else:
            path.write_text(text, encoding="utf-8")
    return list(files)


def init_files(directory: str | Path, chosen: list[modules.Module], data: str | None = None) -> dict[Path, str]:
    """What ``aisec init`` writes for the chosen modules: the main file, one fragment each, and aisec.env."""
    directory = Path(directory)
    files = {directory / "aisec.yaml": main_text(data)}
    files.update({directory / settings.FRAGMENTS / m.file: fragment_text(m) for m in chosen})
    files[directory / "aisec.env"] = env_text(chosen)
    return files


def placeholders(directory: str | Path) -> list[tuple[str, str]]:
    """(file name, placeholder) for every ``<...>`` left in the fragments that are read, in order."""
    main = Path(directory) / "aisec.yaml"
    out = []
    for file in [main, *settings.fragments(main)]:
        seen = []
        for line in file.read_text(encoding="utf-8").splitlines():
            body = line.split("#", 1)[0]
            for found in settings.PLACEHOLDER.findall(body):
                if found not in seen:
                    seen.append(found)
        out += [(file.name, found) for found in seen]
    return out


# --- docs/MODULES.md ---------------------------------------------------------------------------------------------

def markdown() -> str:
    """docs/MODULES.md, generated from the table: a test fails when the committed file differs."""
    from aisec.collectors import base

    out = ["# Modules", "",
           "<!-- Generated from aisec/data/modules.yaml by `aisec modules --markdown`. Do not edit by hand. -->", "",
           "What aisec can watch, one module at a time: what each brings, what it needs, and the fragment that turns it",
           "on. `aisec modules` shows the same table with the state of each module on your machine and in your",
           "configuration; `aisec init --profile <name>` writes the fragments of a profile; `aisec modules enable <id>`",
           "writes one.", "",
           "## Profiles", "", "| Profile | For | Modules it writes |", "|---|---|---|"]
    for name, what in modules.profiles().items():
        out.append(f"| `{name}` | {what} | {', '.join(f'`{m.id}`' for m in modules.of_profiles([name]))} |")
    out += ["", "## The modules", "", "| Module | What it covers | Collectors | Mode | Needs |", "|---|---|---|---|---|"]
    for m in modules.modules():
        needs = [f"`{p.replace('|', '` or `')}`" for p in m.programs] + ([f"`{m.package}` (Python)"] if m.package else [])
        out.append(f"| [`{m.id}`](#{m.id}) | {m.covers} | {', '.join(f'`{c}`' for c in m.collectors)} | {m.mode} | "
                   f"{', '.join(needs) or '-'} |")
    out += ["", "**Mode.** `read-only`: it reads files, an API or a host with read commands. `active`: it sends requests to",
            "a target you name. An active collector, and any collector that reaches a host that is not a lab host,",
            "needs `authorized: true`: you own the target, or you have written permission. No fragment is ever written",
            "with it.", "",
            "**The radar.** `aisec doctor --suggest` says which of these modules are worth adding on a machine, and",
            "why. It only recommends, unless `radar: enable-read-only` is set in `aisec.yaml`: it may then turn on, by",
            "itself, " + " and ".join(f"`{m.id}`" for m in modules.modules() if m.autonomous) + ", which read what aisec",
            "already has or a local file, reach no target and need no credential. Every other module is turned on by a",
            "person.", "",
            "## Writing a fragment, by hand or with a tool", "",
            "A fragment is a YAML file of `config.d/`, beside `aisec.yaml`. The rules are the same for a person and for",
            "a program or an LLM that writes one after looking at a machine:", "",
            "1. It holds entries of `collect`, `scope`, `vex`, `crown_jewels` and `fuzz`, and nothing else. A single value",
            "   (the knowledge base, the model, the threshold) is set in `aisec.yaml` alone.",
            "2. Each collector entry has a `kind` and, when the same kind is used twice, a `name` of its own. Its settings",
            "   and their types are in the schema: [`config.d.schema.json`](config.d.schema.json), or",
            "   `aisec config schema --fragment`.",
            "3. No secret in a value. A setting whose name ends in `_env` takes the NAME of an environment variable.",
            "4. Never `authorized: true` from a tool: write `authorized: false` and leave the decision to the owner.",
            "5. A file is named `<two digits>-<what it watches>.yaml`; files are read in the byte order of their names,",
            "   and collectors run in that order (an inventory before what reads it).",
            "6. What a tool proposes goes to `config.d/proposed/`, which is never read: a person moves it up a folder.",
            "7. `aisec config check -c aisec.yaml` is the judge: exit 0 when the whole configuration is valid.", ""]
    for m in modules.modules():
        out += [f"## {m.id}", "", f"**{m.title}.** {m.covers[0].upper()}{m.covers[1:]}.", "",
                f"- Collectors: {', '.join(f'`{c}`' for c in m.collectors)}",
                f"- Mode: {m.mode}" + ("" if not any('authorized' in base.get(k).keys for k in m.collectors) else
                                      " (`authorized: true` for a target that is not a lab host)"),
                f"- Profiles: {', '.join(f'`{p}`' for p in m.profiles) or 'none: `aisec modules enable ' + m.id + '`'}"]
        out += [f"- Needs the program `{p.replace('|', '` or `')}`" for p in m.programs]
        out += [f"- Needs the Python package `{m.package}`"] if m.package else []
        out += [f"- Reads `{v.name}`: {v.why}. Least permission: {v.permission}." for v in m.variables]
        out += [f"- {m.notes}"] if m.notes else []
        out += ["", f"`config.d/{m.file}`:", "", "```yaml", m.fragment.rstrip("\n"), "```", ""]
    return "\n".join(out)
