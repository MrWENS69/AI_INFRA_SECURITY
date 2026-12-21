"""Scheduled collectors: the agents that fetch their own inputs in ``aisec watch``.

Configured under ``collect:`` (see config/aisec.example.yaml), each with ``every_hours`` (default 24):

* ``recon-aws``  read-only AWS inventory -> attack paths (``region``, optional ``endpoint`` for the moto lab)
* ``recon-k8s``  read-only Kubernetes inventory -> attack paths (``kubeconfig`` / ``context`` / ``api``);
  ``combine_with: <recon-aws collector name>`` adds the pod -> IAM role moves of EKS (IRSA, Pod Identity, node role)
* ``recon-host`` read-only Linux host inventory over SSH (``target: ssh://user@host``, optional ``identity``,
  ``known_hosts``; ``authorized: true`` for hosts that are not lab hosts) -> host findings
* ``recon-web``  external checks of sites (``urls``, optional ``http_url``; hosts that are not lab hosts must be in
  ``scope`` with ``authorized: true``) -> TLS, headers, exposed files
* ``scan-nuclei`` nuclei on in-scope sites (``urls``, ``scope`` / ``authorized`` as recon-web, ``templates``: a
  writable folder updated at most once a day, ``severity``)
* ``sast``       Semgrep profile on a project folder (``path``, ``profile``, ``registry``), scanned in place
* ``sbom``       SBOM -> advisories: ``path`` (an SBOM file), ``uv_project`` (exports its uv.lock), ``lockfile``
  (composer.lock, package-lock.json, or any format trivy fs reads), ``image`` (scanned with Trivy; optional
  ``platform: linux/arm64``), ``images_from: <recon-host collector>`` (every container it found)
* ``intel``      CISA KEV + EPSS update; alerts on open findings whose risk changed

The time of each collector's last successful run is kept in the knowledge base (events table), so a restart
does not re-run everything. A failing collector is logged and skipped; it never stops the loop.
"""
from __future__ import annotations

import json
import logging
import subprocess
import time
from pathlib import Path

log = logging.getLogger(__name__)
KINDS = ("recon-aws", "recon-k8s", "recon-host", "recon-web", "scan-nuclei", "scan-mcp", "scan-model", "scan-workflows",
         "scan-docs", "falco-log", "mcp-gateway-log", "sast", "sbom", "intel")


def _name(spec: dict) -> str:
    return spec.get("name") or spec["kind"]


def last_run(kb, name: str) -> float | None:
    row = kb.db.execute("SELECT MAX(ts) FROM events WHERE agent = 'collector' AND action = ?",
                        (f"{name}:done",)).fetchone()
    return row[0] if row and row[0] else None


def due(kb, spec: dict, now: float) -> bool:
    last = last_run(kb, _name(spec))
    return last is None or now - last >= float(spec.get("every_hours", 24)) * 3600


def _recon_aws(spec: dict, out: Path) -> Path:
    from aisec.collectors.cloud.aws import AwsRecon

    inv = AwsRecon(region=spec.get("region", "eu-west-1"), endpoint=spec.get("endpoint"),
                   scps=[json.loads(Path(f).read_text()) for f in spec.get("scps", [])]).collect()
    out.write_text(json.dumps(inv, indent=1))
    return out


def last_output(kb, name: str) -> Path | None:
    """File written by the last successful run of a collector, if it still exists."""
    row = kb.db.execute("SELECT detail FROM events WHERE agent = 'collector' AND action = ? ORDER BY ts DESC LIMIT 1",
                        (f"{name}:done",)).fetchone()
    out = Path(json.loads(row[0]).get("output", "")) if row and row[0] else None
    return out if out and out.is_file() else None


def _recon_k8s(spec: dict, out: Path, kb) -> Path:
    from aisec.collectors.kubernetes.recon import K8sRecon
    from aisec.paths.graph import combine

    inv = K8sRecon(kubeconfig=spec.get("kubeconfig"), api=spec.get("api"), context=spec.get("context")).collect()
    aws = last_output(kb, spec["combine_with"]) if spec.get("combine_with") else None
    if spec.get("combine_with") and aws is None:
        log.warning("collector %s: no output of %s yet, Kubernetes graph only", _name(spec), spec["combine_with"])
    out.write_text(json.dumps(combine([json.loads(aws.read_text()), inv]) if aws else inv, indent=1))
    return out


def _recon_host(spec: dict, out: Path) -> Path:
    from aisec.collectors.host.linux import HostRecon, SshRunner

    runner = SshRunner(spec["target"], identity=spec.get("identity"), known_hosts=spec.get("known_hosts"),
                       authorized=bool(spec.get("authorized")))
    out.write_text(json.dumps(HostRecon(runner, spec.get("name") or runner.host).collect(), indent=1))
    return out


def _recon_web(spec: dict, out: Path, scope: list[str]) -> Path:
    from aisec.collectors.web.recon import WebRecon
    from aisec.core.scope import check_target
    from aisec.ingest import web
    from aisec.redteam.llm import findings_document

    findings = []
    for url in _as_list(spec.get("urls") or spec.get("url")):
        allowed = list(scope) + _as_list(spec.get("scope"))
        check_target(url, allowed, bool(spec.get("authorized")))
        findings += web.parse(WebRecon(url, http_url=spec.get("http_url"), scope=tuple(allowed),
                                       authorized=bool(spec.get("authorized"))).collect())
    out.write_text(json.dumps(findings_document(findings), default=str))
    return out


def _scan_nuclei(spec: dict, out: Path, scope: list[str]) -> Path:
    from aisec.collectors.web import nuclei as scan_nuclei
    from aisec.core.scope import check_target

    urls = _as_list(spec.get("urls") or spec.get("url"))
    allowed = list(scope) + _as_list(spec.get("scope"))
    for url in urls:  # refuse before updating templates or starting anything
        check_target(url, allowed, bool(spec.get("authorized")))
    templates = spec.get("templates", "data/nuclei-templates")
    scan_nuclei.update_templates(templates, spec.get("nuclei"), float(spec.get("templates_max_age_hours", 24)))
    return scan_nuclei.scan(urls, out.with_suffix(".jsonl"), allowed, bool(spec.get("authorized")), templates,
                            spec.get("severity", "low,medium,high,critical"), spec.get("nuclei"))


def _scan_mcp(spec: dict, out: Path, scope: list[str], kb, name: str) -> Path:
    """MCP configurations and tool lists; descriptions that changed since the last run are reported."""
    from aisec.ai import mcp_scan
    from aisec.core.scope import check_target

    previous = last_output(kb, name)
    baseline = json.loads(previous.read_text()) if previous else None
    allowed = tuple(scope) + tuple(_as_list(spec.get("scope")))
    authorized = bool(spec.get("authorized"))
    for url in _as_list(spec.get("urls") or spec.get("url")):  # refuse before reading anything
        check_target(url, allowed, authorized)
    inv = mcp_scan.build_inventory(_as_list(spec.get("paths") or spec.get("path")), _as_list(spec.get("tools")),
                                   _as_list(spec.get("urls") or spec.get("url")), None,
                                   bool(spec.get("fetch_remote")), allowed, authorized,
                                   bool(spec.get("user_configs")), baseline)
    out.write_text(json.dumps(inv, indent=1))
    return out


FOLLOW_MAX_BYTES = 50 * 1024 * 1024


def _follow_jsonl(spec: dict, out: Path, name: str) -> Path | None:
    """New lines of a JSON-lines log (Falco file_output, the MCP gateway log) since the last run; a rotated file
    restarts from the beginning; a line still being written waits for the next run."""
    log_path = Path(spec["path"])
    state_file = out.parent / f"{name}.offset.json"
    state = json.loads(state_file.read_text()) if state_file.is_file() else {}
    st = log_path.stat()
    offset = int(state.get("offset", 0)) if state.get("inode") == st.st_ino and st.st_size >= int(state.get("offset", 0)) else 0
    with log_path.open("rb") as fh:
        fh.seek(offset)
        chunk = fh.read(FOLLOW_MAX_BYTES)
    complete = chunk[: chunk.rfind(b"\n") + 1]           # a line being written stays for the next run
    state_file.write_text(json.dumps({"inode": st.st_ino, "offset": offset + len(complete)}))
    lines = [line for line in complete.decode("utf-8", errors="replace").split("\n") if line.startswith("{")]
    if not lines:
        return None
    target = out.with_suffix(".jsonl")
    target.write_text("\n".join(lines) + "\n")
    return target


def _sast(spec: dict, out: Path) -> Path:
    from aisec.collectors.sast import semgrep as sast

    sast.scan(spec["path"], out, profile=spec.get("profile", "php"), registry=_as_list(spec.get("registry")))
    return out


def _as_list(v) -> list:
    return [] if v is None else v if isinstance(v, list) else [v]


def _dedupe(trivy_findings: list, osv: list) -> list:
    """OSV and Trivy can report the same CVE on the same package: keep Trivy's (it also covers OS packages)."""
    seen = {(f.resource.split("@")[0].lower(), c) for f in trivy_findings for c in (f.cves or [f.rule_id])}
    return [f for f in osv if not any((f.resource.split("@")[0].lower(), c) in seen for c in (f.cves or [f.rule_id]))]


def _sbom(spec: dict, out: Path, cache: str, kb=None) -> Path:
    """SBOM -> advisories. Sources (any combination): path (an SBOM file), uv_project, lockfile (composer.lock,
    package-lock.json natively; other formats through trivy fs), image (registry / local engine / .tar archive,
    optional platform such as linux/arm64), images_from (the containers of a recon-host collector's last run)."""
    from aisec.collectors.host.linux import running_images
    from aisec.collectors.images import sbom as sbom_sources
    from aisec.collectors.images.research import OsvClient, osv_findings, sbom_purls
    from aisec.ingest import trivy as trivy_parser
    from aisec.redteam.llm import findings_document

    work = out.with_suffix("")
    work.mkdir(parents=True, exist_ok=True)
    sboms: list[tuple[Path, str]] = []   # (CycloneDX / SPDX file, location shown in findings)
    purls: list[tuple[str, str]] = []    # (purl, location) from lockfiles read natively
    if spec.get("uv_project"):
        sbom = out.with_suffix(".cdx.json")
        subprocess.run(["uv", "export", "--frozen", "--format", "cyclonedx1.5", "--all-extras", "--no-dev",
                        "-o", str(sbom.resolve())], cwd=spec["uv_project"], check=True, capture_output=True, timeout=300)
        sboms.append((sbom, sbom.name))
    for path in _as_list(spec.get("path")):
        sboms.append((Path(path), Path(path).name))
    images: dict[str, list[str]] = {ref: [] for ref in _as_list(spec.get("image"))}  # ref -> containers using it
    if spec.get("images_from") and kb is not None:
        inv_file = last_output(kb, spec["images_from"])
        if inv_file:
            for c in running_images(json.loads(inv_file.read_text())):
                images.setdefault(sbom_sources.registry_ref(c["image"], c["digest"]), []).append(c["container"])
    trivy = sbom_sources.find_trivy(spec.get("trivy")) if images or any(
        sbom_sources.lockfile_purls(p) is None for p in _as_list(spec.get("lockfile"))) else None
    for i, lock in enumerate(_as_list(spec.get("lockfile"))):
        native = sbom_sources.lockfile_purls(lock)
        if native is None:
            sboms.append((sbom_sources.path_sbom(lock, work / f"lockfile-{i}.cdx.json", trivy), Path(lock).name))
        else:
            purls += [(p, Path(lock).name) for p in native]
    scanned = []
    for i, (ref, containers) in enumerate(images.items()):  # one scan per image, whatever runs it
        location = (f"container{'s' if len(containers) > 1 else ''} {', '.join(containers)} ({ref})"
                    if containers else ref)
        sbom = sbom_sources.image_sbom(ref, work / f"image-{i}.cdx.json", trivy, platform=spec.get("platform"))
        report = sbom_sources.scan_sbom(sbom, work / f"image-{i}.trivy.json", trivy)
        for f in trivy_parser.parse(report):
            f.location = location
            f.tags = sorted(set(f.tags) | {"running-image"})
            scanned.append(f)
        sboms.append((sbom, location))
    client = OsvClient(cache_dir=cache)
    osv = []
    for sbom, location in sboms:
        osv += osv_findings(sbom_purls(json.loads(sbom.read_text())), client, location=location)
    by_location: dict[str, list[str]] = {}
    for purl, location in purls:
        by_location.setdefault(location, []).append(purl)
    for location, items in by_location.items():
        osv += osv_findings(items, client, location=location)
    out.write_text(json.dumps(findings_document(scanned + _dedupe(scanned, osv)), default=str))
    return out


def run_collectors(config, kb, now: float | None = None, notifier=None, force: bool = False) -> list[Path]:
    """Run the collectors that are due. Returns the files to ingest this cycle."""
    now = time.time() if now is None else now
    produced: list[Path] = []
    folder = Path(config.out_dir) / "collect"
    folder.mkdir(parents=True, exist_ok=True)
    for spec in config.collect:
        name, kind = _name(spec), spec.get("kind")
        if kind not in KINDS:
            log.warning("collector %s: unknown kind %r", name, kind)
            continue
        if not force and not due(kb, spec, now):
            continue
        out = folder / f"{name}-{int(now)}.json"
        try:
            if kind == "recon-aws":
                produced.append(_recon_aws(spec, out))
            elif kind == "recon-k8s":
                produced.append(_recon_k8s(spec, out, kb))
            elif kind == "recon-host":
                produced.append(_recon_host(spec, out))
            elif kind == "recon-web":
                produced.append(_recon_web(spec, out, getattr(config, "scope", []) or []))
            elif kind == "scan-nuclei":
                produced.append(_scan_nuclei(spec, out, getattr(config, "scope", []) or []))
            elif kind == "scan-mcp":
                produced.append(_scan_mcp(spec, out, getattr(config, "scope", []) or [], kb, name))
            elif kind == "scan-docs":
                from aisec.ai import scan_docs

                out.write_text(json.dumps(scan_docs.scan(_as_list(spec.get("paths") or spec.get("path")))))
                produced.append(out)
            elif kind == "scan-workflows":
                from aisec.ai import scan_workflows

                out.write_text(json.dumps(scan_workflows.scan(_as_list(spec.get("paths") or spec.get("path")))))
                produced.append(out)
            elif kind == "scan-model":
                from aisec.ai import scan_model

                out.write_text(json.dumps(scan_model.scan(_as_list(spec.get("paths") or spec.get("path")))))
                produced.append(out)
            elif kind in ("falco-log", "mcp-gateway-log"):
                new_lines = _follow_jsonl(spec, out, name)
                if new_lines:
                    produced.append(new_lines)
            elif kind == "sast":
                produced.append(_sast(spec, out))
            elif kind == "sbom":
                produced.append(_sbom(spec, out, spec.get("cache", "data/osv"), kb))
            else:
                from aisec.collectors.images.research import update_intel

                result = update_intel(config.intel_dir, kb, notifier)
                kb.log(None, "collector", f"{name}:intel", {"kev": result["kev"], "events": len(result["events"])})
            kb.log(None, "collector", f"{name}:done", {"output": str(out) if kind != "intel" else ""})
            log.info("collector %s done", name)
        except Exception as exc:  # noqa: BLE001 - one broken collector must not stop the loop
            kb.log(None, "collector", f"{name}:error", {"error": str(exc)[:500]})
            log.warning("collector %s failed: %s", name, exc)
    return produced
