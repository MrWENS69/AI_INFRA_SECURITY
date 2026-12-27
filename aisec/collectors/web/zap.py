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
from aisec.collectors.web.recon import NotReached, unreachable
from aisec.core.models import findings_document
from aisec.core.scope import check_target, confirmed
from aisec.ingest import zap as zap_parser

# ZAP 2.17.1 (ghcr.io/zaproxy/zaproxy:2.17.1, digest of the published multi-arch image)
IMAGE = "ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"


def engine() -> str:
    for name in ("docker", "podman"):
        if shutil.which(name):
            return name
    raise RuntimeError("ZAP baseline needs Docker or Podman to run ZAP's image")


MARK = "===AISEC-ZAP-REPORT==="
# zap-baseline.py writes into /zap/wrk as the image's zap user (uid 1000): a host folder mounted there would have to
# be writable by that uid (world-writable in practice). A tmpfs inside the container avoids that; the report comes
# back on stdout after a marker. The URL and the duration are positional arguments of sh, never parsed as shell code.
SCRIPT = f'zap-baseline.py -t "$1" -m "$2" -J zap-report.json -I; echo {MARK}; cat /zap/wrk/zap-report.json'


def command(url: str, runtime: str = "docker", minutes: int = 1) -> list[str]:
    """The container command: passive baseline only (no -a / active rules), host network so loopback lab sites are
    reachable, the report printed after ``MARK``."""
    return [runtime, "run", "--rm", "--network", "host", "--tmpfs", "/zap/wrk:rw,mode=1777", "--entrypoint", "sh",
            IMAGE, "-c", SCRIPT, "sh", url, str(int(minutes))]


def scan(url: str, out_dir: str | Path, scope: tuple[str, ...] = (), authorized: bool = False, minutes: int = 1,
         timeout: int = 900) -> dict:
    check_target(url, scope, authorized)  # before anything starts
    # a site that does not answer is not scanned, as for the web reconnaissance and nuclei (#356): what ZAP reports
    # for such a site is then never read as a result
    silent = unreachable(url)
    if silent:
        raise NotReached(f"{url} did not answer: {silent}. ZAP was not started")
    work = Path(out_dir)
    work.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(command(url, engine(), minutes), capture_output=True,
                          encoding="utf-8", errors="replace", timeout=timeout)
    _, mark, body = (proc.stdout or "").partition(MARK)
    try:
        report = json.loads(body) if mark else None
    except ValueError:
        report = None
    if not isinstance(report, dict):  # zap-baseline's exit codes 1 / 2 only mean warnings / failures were found
        tail = ((proc.stdout or "") + (proc.stderr or "")).strip()[-800:]
        raise RuntimeError(f"ZAP baseline returned no report (exit {proc.returncode}): {tail}")
    (work / "zap-report.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    return report


@register("zap-baseline", keys=SCOPE_KEYS | {"minutes"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``zap-baseline``: ZAP's passive scan of ``urls``; hosts that are not lab hosts must be in ``scope`` with
    ``authorized: true``. Needs Docker or Podman."""
    findings = []
    scope = tuple(ctx.scope) + tuple(as_list(spec.get("scope")))
    for url in as_list(spec.get("urls") or spec.get("url")):
        report = scan(url, ctx.out.parent / f"{ctx.name}-zap", scope, confirmed(spec.get("authorized")),
                      int(spec.get("minutes", 1)))
        findings += zap_parser.parse(report)
    ctx.out.write_text(json.dumps(findings_document(findings), default=str), encoding="utf-8")
    return ctx.out
