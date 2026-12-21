"""OWASP ZAP baseline (collector kind ``zap-baseline``, ``aisec scan zap``): ZAP's passive scan of a site.

``zap-baseline.py`` spiders the site for a minute and runs ZAP's *passive* rules on what it sees: headers, cookies,
information leaks, no attack payload. It runs in ZAP's official image, pinned by digest, with Docker or Podman.
Targets go through the scope guard like every active check (lab hosts by default; anything else listed in the scope
and confirmed with ``authorized``). The JSON report is parsed by ``aisec.ingest.zap``.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from aisec.collectors.base import SCOPE_KEYS, Context, as_list, register
from aisec.core.models import findings_document
from aisec.core.scope import check_target
from aisec.ingest import zap as zap_parser

# ZAP 2.17.1 (ghcr.io/zaproxy/zaproxy:2.17.1, digest of the published multi-arch image)
IMAGE = "ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"


def engine() -> str:
    for name in ("docker", "podman"):
        if shutil.which(name):
            return name
    raise RuntimeError("ZAP baseline needs Docker or Podman to run ZAP's image")


def command(url: str, workdir: Path, runtime: str = "docker", minutes: int = 1) -> list[str]:
    """The container command: passive baseline only (no -a / active rules), host network so loopback lab sites are
    reachable, the report written to the mounted work directory."""
    return [runtime, "run", "--rm", "--network", "host", "-v", f"{workdir.resolve()}:/zap/wrk:rw", IMAGE,
            "zap-baseline.py", "-t", url, "-m", str(minutes), "-J", "zap-report.json", "-I"]


def scan(url: str, out_dir: str | Path, scope: tuple[str, ...] = (), authorized: bool = False, minutes: int = 1,
         timeout: int = 900) -> dict:
    check_target(url, scope, authorized)  # before anything starts
    work = Path(out_dir)
    work.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(command(url, work, engine(), minutes), capture_output=True, text=True, timeout=timeout)
    report = work / "zap-report.json"
    if not report.is_file():  # exit codes 1 / 2 only mean warnings / failures were found
        raise RuntimeError(f"ZAP baseline wrote no report (exit {proc.returncode}): {proc.stderr.strip()[-500:]}")
    return json.loads(report.read_text())


@register("zap-baseline", keys=SCOPE_KEYS | {"minutes"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``zap-baseline``: ZAP's passive scan of ``urls``; hosts that are not lab hosts must be in ``scope`` with
    ``authorized: true``. Needs Docker or Podman."""
    findings = []
    scope = tuple(ctx.scope) + tuple(as_list(spec.get("scope")))
    for url in as_list(spec.get("urls") or spec.get("url")):
        report = scan(url, ctx.out.parent / f"{ctx.name}-zap", scope, bool(spec.get("authorized")),
                      int(spec.get("minutes", 1)))
        findings += zap_parser.parse(report)
    ctx.out.write_text(json.dumps(findings_document(findings), default=str))
    return ctx.out
