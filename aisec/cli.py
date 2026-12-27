"""Command line: ``uv run aisec <command>`` (see docs/GETTING-STARTED.md). Each area's commands live in
``aisec/commands/``; this module assembles the parser and runs the command."""
from __future__ import annotations

import argparse
import errno
import logging
import os
import signal
import sys
import traceback
from pathlib import Path
from urllib.parse import urlsplit

from aisec import __version__
from aisec.commands import config, exports, gateway, loop, recon, redteam, scan
from aisec.core import components
from aisec.core.sanitize import terminal
from aisec.core.scope import ScopeError
from aisec.core.targets import BadTarget, NothingThere
from aisec.settings import ConfigError


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aisec", description="AI Cloud Security Platform")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version=f"aisec {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    for area in (loop, config, recon, scan, exports, gateway, redteam):
        area.register(sub)
    return p


def denied(exc: PermissionError) -> str:
    """What a refusal of the system says, for a person: which path, whether it was to be written or read, and the
    account the command runs as (in the image it is not the one that owns a mounted folder)."""
    where = str(exc.filename or "a path the system did not name")
    target = Path(where)
    who = f"uid {os.getuid()}" if hasattr(os, "getuid") else "this account"
    try:
        there = target.exists()
    except PermissionError:                                # before Python 3.14 it raises when a folder above is closed
        return f"{where} cannot be read. This command runs as {who}, which may not enter its folder."
    writing = not there or os.access(target, os.R_OK)      # a path that is not there was being created
    if writing and there and not target.is_dir() and hasattr(os, "getuid"):
        owner = target.stat().st_uid
        sudo = (" An earlier run with sudo leaves its files to root: give them back with chown, or point the command at others."
                if owner == 0 != os.getuid() else "")
        return f"{where} cannot be written. This command runs as {who}, and the file belongs to uid {owner}.{sudo}"
    if writing:
        folder = target if there and target.is_dir() else target.parent
        return (f"{where} cannot be written. This command runs as {who}, which may not write in "
                f"{folder.resolve()}. Give that folder to this account, or point the command at one it may write.")
    return f"{where} cannot be read. This command runs as {who}."


def failed(exc: OSError) -> str | None:
    """A file that is not there, a host that does not answer, a port already taken, a full disk: what happened, in a
    sentence. None when it is a defect of aisec, which is shown as one (a file of the package that is not there)."""
    import requests

    if isinstance(exc, requests.RequestException):
        host = urlsplit(str(getattr(exc.request, "url", None) or "")).netloc.rpartition("@")[2]
        if exc.response is not None:                    # the address may hold a key: the host and the status only
            return f"{host} answered {exc.response.status_code} {exc.response.reason or ''}".rstrip()
        if isinstance(exc, ValueError):                 # an address that is not one, a body that is not JSON
            return str(exc)
        why = "in time" if isinstance(exc, requests.Timeout) else "(no connection)"
        return f"{host} did not answer {why}" if host else str(exc)
    if exc.filename is not None:
        name = os.fsdecode(exc.filename) if isinstance(exc.filename, (str, bytes)) else str(exc.filename)
        if Path(name).is_absolute() and Path(name).is_relative_to(Path(__file__).resolve().parent):
            return None
        return f"{name} was not found" if exc.errno == errno.ENOENT else f"{name}: {(exc.strerror or str(exc)).lower()}"
    if exc.errno == errno.EADDRINUSE:
        return "another program already listens on this port: give another one with --port"
    return (exc.strerror.lower() if exc.errno and exc.strerror else str(exc)) or None


def _while_parsing(exc: RecursionError) -> bool:
    """Whether the recursion is the one of a JSON or YAML parser of Python."""
    frames = [Path(frame.filename).parent.name for frame in traceback.extract_tb(exc.__traceback__)]
    return bool({"json", "yaml"} & set(frames[-5:]))


def main(argv: list[str] | None = None) -> int:
    if hasattr(signal, "SIGPIPE"):  # `aisec ... | head` must not print a traceback
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    for stream in (sys.stdout, sys.stderr):  # a Windows pipe or `> file` has no arrow nor most of the world's letters
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    argv = list(sys.argv[1:] if argv is None else argv)
    server_command: list[str] = []
    if argv[:1] == ["mcp-gateway"] and "--" in argv:  # aisec mcp-gateway run [options] -- <server command>
        cut = argv.index("--")
        argv, server_command = argv[:cut], argv[cut + 1:]
    args = build_parser().parse_args(argv)
    if server_command:
        args.server_command = server_command
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    if getattr(args, "command", None) == "lab" and args.port is None:
        args.port = {"llm-app": 8081, "api": 8082, "llm-agent": 8083}.get(args.target)   # training: no server
    try:
        return int(args.fn(args) or 0)
    except (NothingThere, BadTarget) as exc:
        # a path given to a scanner that is not there, or a folder with nothing in it: said in a line, and the exit
        # code is not the one of a scan with nothing to report (#367)
        print(f"nothing was looked at: {exc}", file=sys.stderr)
        return 2
    except RecursionError as exc:
        # an input nested deeper than Python's JSON and YAML parsers follow; anywhere else it is a defect of aisec
        if args.verbose or not _while_parsing(exc):
            raise
        print("nothing was looked at: an input is nested too deeply to be read", file=sys.stderr)
        return 2
    except ConfigError as exc:
        # a typo, a value of the wrong type, a collector named twice: the file and the entry in one sentence, where
        # it was a traceback (#591). Nothing ran on a configuration that is not the one that was meant.
        print(f"configuration error: {exc}", file=sys.stderr)
        print("nothing was looked at. `aisec config check -c <file>` shows what is read.", file=sys.stderr)
        return 2
    except ScopeError as exc:
        # a target nobody said may be tested: a refusal of aisec, which is a PermissionError too. The line below spoke
        # of a folder that cannot be written.
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except PermissionError as exc:
        # a folder this account may not write (the volume of a container, owned by another user), or a file it may
        # not read: the path and who is asking, in a line. It was a traceback from pathlib: `aisec init` in the
        # image, on a volume of the host's user (#665). A collector of a cycle fails by itself and never
        # comes here.
        print(f"permission denied: {denied(exc)}", file=sys.stderr)
        return 2
    except ModuleNotFoundError as exc:
        # an optional part that this installation or this image was built without: a sentence that says which one
        # and how to get it (#590). Any other missing package is a defect, and fails as it does.
        said = components.missing(exc.name)
        if said is None:
            raise
        print(f"nothing was looked at: {said}", file=sys.stderr)
        return 2
    except OSError as exc:
        # what is outside aisec and did not work. `aisec -v ...` still shows where.
        said = None if args.verbose else failed(exc)
        if said is None:
            raise
        print(f"stopped: {terminal(said)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
