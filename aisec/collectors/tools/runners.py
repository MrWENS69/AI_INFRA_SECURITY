"""TruffleHog and Kubescape run by aisec (``aisec scan secrets`` / ``aisec scan kubescape``, collector kinds
``scan-secrets`` and ``scan-kubescape``).

Both are separate binaries (TruffleHog: AGPL-3.0, Kubescape: Apache-2.0), found on the PATH; their JSON is parsed
by ``aisec.ingest.trufflehog`` and ``aisec.ingest.kubescape``. TruffleHog reads a git repository's history (or a
folder) and, unless ``verify`` is off, asks each provider whether a credential still works; the secret itself never
leaves its output, and aisec does not keep it. Kubescape reads a cluster through a kubeconfig, read-only, and keeps
its results local (``--keep-local``).
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from aisec.collectors.base import Context, as_list, register
from aisec.core import components
from aisec.core.models import findings_document
from aisec.ingest import kubescape as kubescape_parser
from aisec.ingest import read_json_any
from aisec.ingest import trufflehog as trufflehog_parser

FRAMEWORKS = ("nsa", "mitre", "cis-v1.10.0", "allcontrols")


def _binary(name: str, hint: str) -> str:
    path = shutil.which(name)
    if not path:
        raise RuntimeError(f"{components.missing(name) or name + ' is not on the PATH.'} Outside the image: {hint}")
    return path


def trufflehog_command(binary: str, target: str, verify: bool = True) -> list[str]:
    path = Path(target).resolve()  # absolute: a folder named like an option is never read as one
    source = ["git", f"file://{path}"] if (path / ".git").exists() else ["filesystem", str(path)]
    return [binary, *source, "--json", "--no-update", *([] if verify else ["--no-verification"])]


def scan_secrets(target: str | Path, out: str | Path, verify: bool = True, timeout: int = 1800) -> list[dict]:
    if not Path(target).exists():
        raise FileNotFoundError(f"{target} does not exist")
    binary = _binary("trufflehog", "install it from its GitHub release and check its SHA-256 (docs/GETTING-STARTED.md)")
    proc = subprocess.run(trufflehog_command(binary, str(target), verify), capture_output=True,
                          encoding="utf-8", errors="replace",
                          timeout=timeout)
    if proc.returncode not in (0, 183):  # 183: --fail and results found
        raise RuntimeError(f"trufflehog failed ({proc.returncode}): {proc.stderr.strip()[-500:]}")
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    rows = [json.loads(line) for line in proc.stdout.splitlines() if line.strip().startswith("{")]
    rows = [r for r in rows if "DetectorName" in r]
    # never written as TruffleHog printed it: the raw secret fields are dropped before anything reaches the disk
    clean = [{k: v for k, v in r.items() if k not in trufflehog_parser.DROP} for r in rows]
    Path(out).write_text("\n".join(json.dumps(r) for r in clean) + ("\n" if clean else ""), encoding="utf-8")
    return clean


def kubescape_command(binary: str, out: str | Path, frameworks: tuple[str, ...] = ("nsa",),
                      kubeconfig: str | None = None) -> list[str]:
    unknown = [f for f in frameworks if f not in FRAMEWORKS]
    if unknown:
        raise ValueError(f"unknown framework(s) {unknown}: {', '.join(FRAMEWORKS)}")
    cmd = [binary, "scan", "framework", ",".join(frameworks), "--keep-local", "--format", "json", "--output", str(out)]
    return cmd + (["--kubeconfig", kubeconfig] if kubeconfig else [])


def scan_kubescape(out: str | Path, frameworks: tuple[str, ...] = ("nsa",), kubeconfig: str | None = None,
                   timeout: int = 1800) -> dict:
    binary = _binary("kubescape", "install it from its GitHub release and check its SHA-256 (docs/GETTING-STARTED.md)")
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(kubescape_command(binary, out, frameworks, kubeconfig), capture_output=True,
                          encoding="utf-8", errors="replace",
                          timeout=timeout)
    if not Path(out).is_file():
        raise RuntimeError(f"kubescape wrote no report ({proc.returncode}): {proc.stderr.strip()[-500:]}")
    return read_json_any(out)


@register("scan-secrets", keys={"paths", "verify"})
def scheduled_secrets(spec: dict, ctx: Context) -> Path:
    """``scan-secrets``: TruffleHog on each repository or folder of ``paths`` (``verify: false`` to stay offline)."""
    findings = []
    for n, path in enumerate(as_list(spec.get("paths"))):
        rows = scan_secrets(path, ctx.out.parent / f"{ctx.name}-{n}.trufflehog.jsonl", bool(spec.get("verify", True)))
        findings += trufflehog_parser.parse(rows)
    ctx.out.write_text(json.dumps(findings_document(findings), default=str), encoding="utf-8")
    return ctx.out


@register("scan-kubescape", keys={"frameworks", "kubeconfig"})
def scheduled_kubescape(spec: dict, ctx: Context) -> Path:
    """``scan-kubescape``: Kubescape on the cluster of ``kubeconfig`` (default: the current one) for
    ``frameworks`` (default nsa)."""
    report = scan_kubescape(ctx.out.parent / f"{ctx.name}.kubescape.json",
                            tuple(as_list(spec.get("frameworks"))) or ("nsa",), spec.get("kubeconfig"))
    ctx.out.write_text(json.dumps(findings_document(kubescape_parser.parse(report)), default=str), encoding="utf-8")
    return ctx.out
