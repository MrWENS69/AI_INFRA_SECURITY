"""`aisec scan nuclei`: run nuclei on in-scope sites and write its results for `aisec run -i`.

Active scanning: targets go through the scope guard (``aisec/core/scope.py``). nuclei runs with ``-omit-raw`` (no raw
request / response in the output, so a matched secret is not written), intrusive / DoS / fuzzing templates
excluded, a rate limit, and no update check. Install the pinned release and check its SHA-256 (values below and
in docs/GETTING-STARTED.md); templates come from nuclei's own download or ``--templates``.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from aisec.collectors.base import SCOPE_KEYS, Context, as_list, register
from aisec.collectors.web.recon import NotReached, unreachable
from aisec.core import components
from aisec.core.scope import check_target, confirmed

NUCLEI_VERSION = "3.11.1"
NUCLEI_SHA256 = {"linux_amd64": "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6",
                 "linux_arm64": "8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07"}
EXCLUDED_TAGS = "dos,fuzz,intrusive,bruteforce,brute-force"


def command(nuclei: str, urls: list[str], out: str | Path, templates: str | None = None,
            severity: str = "low,medium,high,critical", rate_limit: int = 10) -> list[str]:
    cmd = [nuclei, "-jsonl", "-o", str(out), "-omit-raw", "-silent", "-no-color", "-disable-update-check",
           "-rate-limit", str(rate_limit), "-concurrency", "10", "-exclude-tags", EXCLUDED_TAGS,
           "-severity", severity]
    if templates:
        cmd += ["-t", str(templates)]
    for url in urls:
        cmd += ["-u", url]
    return cmd


def _env() -> dict:
    """nuclei keeps its config and cache under $HOME: a temporary one works in a read-only container."""
    home = Path(tempfile.gettempdir()) / "aisec-nuclei-home"
    home.mkdir(parents=True, exist_ok=True)
    return {**os.environ, "HOME": str(home)}


def update_templates(templates: str | Path, nuclei: str | None = None, max_age_hours: float = 24,
                     timeout: int = 1800) -> bool:
    """Install / update nuclei-templates into a writable folder (the data volume), at most once per max_age."""
    nuclei = nuclei or shutil.which("nuclei")
    if not nuclei:
        raise FileNotFoundError(f"{components.missing('nuclei')} Outside the image: the pinned release (docs, section 22)")
    folder = Path(templates)
    marker = folder / ".aisec-updated"
    if marker.exists() and time.time() - marker.stat().st_mtime < max_age_hours * 3600:
        return False
    folder.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run([nuclei, "-update-templates", "-update-template-dir", str(folder), "-silent", "-no-color"],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=timeout, env=_env())
    if proc.returncode != 0:
        raise RuntimeError(f"nuclei template update failed ({proc.returncode}): {proc.stderr.strip()[-500:]}")
    marker.write_text(str(int(time.time())), encoding="utf-8")
    return True


def not_reached(urls: list[str], timeout: int = 10) -> dict[str, str]:
    """The targets that do not answer a request, each with what the connection said. nuclei scans such a target
    without a word and without a result, which reads as a target with nothing to report (#356)."""
    return {url: why for url in urls if (why := unreachable(url, timeout))}


def scan(urls: list[str], out: str | Path, scope: list[str], authorized: bool, templates: str | None = None,
         severity: str = "low,medium,high,critical", nuclei: str | None = None, timeout: int = 3600,
         skip: tuple[str, ...] = ()) -> Path:
    """``skip``: targets known not to answer, left out of the scan (the caller says so). Without it, a target that
    does not answer stops the scan: NotReached, before nuclei is started."""
    for url in urls:
        check_target(url, scope, authorized)  # before anything is sent
    nuclei = nuclei or shutil.which("nuclei")
    if not nuclei:
        raise FileNotFoundError(f"{components.missing('nuclei')} Outside the image: the pinned release (docs, section 22)")
    urls = [url for url in urls if url not in skip]
    gone = not_reached(urls)
    if gone or not urls:
        raise NotReached("; ".join(f"{url} did not answer: {why}" for url, why in gone.items())
                         or "no target left to scan")
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(command(nuclei, urls, out, templates, severity), capture_output=True,
                          encoding="utf-8", errors="replace",
                          timeout=timeout, env=_env())
    if proc.returncode != 0:
        raise RuntimeError(f"nuclei failed ({proc.returncode}): {proc.stderr.strip()[-800:]}")
    if not Path(out).exists():
        Path(out).write_text("", encoding="utf-8")  # nothing found
    return Path(out)


@register("scan-nuclei", keys=SCOPE_KEYS | {"templates", "nuclei", "templates_max_age_hours", "severity"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``scan-nuclei``: nuclei on in-scope sites; ``templates`` is a writable folder updated at most once a day."""
    urls = as_list(spec.get("urls") or spec.get("url"))
    allowed = list(ctx.scope) + as_list(spec.get("scope"))
    for url in urls:  # refuse before updating templates or starting anything
        check_target(url, allowed, confirmed(spec.get("authorized")))
    templates = spec.get("templates", "data/nuclei-templates")
    update_templates(templates, spec.get("nuclei"), float(spec.get("templates_max_age_hours", 24)))
    return scan(urls, ctx.out.with_suffix(".jsonl"), allowed, confirmed(spec.get("authorized")), templates,
                spec.get("severity", "low,medium,high,critical"), spec.get("nuclei"))
