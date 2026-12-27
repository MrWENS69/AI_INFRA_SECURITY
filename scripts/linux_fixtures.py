"""Record what a real Linux host answers to the hardening commands of ``aisec recon host`` (#481 to #485).

    uv run python scripts/linux_fixtures.py OUT_DIR

Runs the collector on this machine, as the account that starts it, and writes in ``OUT_DIR``: the answer to each
fixed command (``<part>.txt``), the answers to the commands built from them (``built.json``, command -> answer), and
the hardening part of the inventory (``hardening.json``). The tests replay these files
(``tests/fixtures/host/linux-hardening``). The commands only read; what they answer holds no password field, no
command line of a service, no line of a crontab and no command of a sudo rule: read
``aisec/collectors/host/linux_hardening.py``.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from aisec.collectors.host import linux_hardening


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    out = Path(args[0])
    out.mkdir(parents=True, exist_ok=True)
    fixed = {command: name for name, command in linux_hardening.COMMANDS.items()}
    built: dict[str, str] = {}

    def run(command: str) -> str:
        answer = subprocess.run(["sh", "-c", command], capture_output=True,
                                encoding="utf-8", errors="replace", timeout=120).stdout
        if command in fixed:
            (out / f"{fixed[command]}.txt").write_text(answer, encoding="utf-8")
        else:
            built[command] = answer
        return answer

    hardening = linux_hardening.collect(run)
    (out / "built.json").write_text(json.dumps(built, indent=1), encoding="utf-8")
    (out / "hardening.json").write_text(json.dumps(hardening, indent=1), encoding="utf-8")
    if hardening is None:
        print("the host answered none of the commands: nothing was read", file=sys.stderr)
        return 2
    services = hardening.get("services") or {}
    print(f"{len(fixed)} fixed command(s), {len(built)} built from their answers -> {out}")
    print(f"systemd: {hardening.get('systemd')} | services: {services.get('count')} listed, {services.get('as_root')} as root, "
          f"{services.get('not_absolute')} program(s) not an absolute path | files looked at: {len(hardening.get('files') or {})}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
