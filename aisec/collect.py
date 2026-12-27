"""Scheduled collectors: the agents that fetch their own inputs in ``aisec watch``.

Configured under ``collect:`` (see config/aisec.example.yaml), each with ``every_hours`` (default 24):

* ``recon-aws``  read-only AWS inventory -> attack paths (``region``, optional ``endpoint`` for the moto lab)
* ``recon-gcp``  read-only GCP project inventory -> attack paths (``project``, optional ``endpoint`` for the lab)
* ``recon-azure`` read-only Azure subscription inventory -> attack paths (``subscription``, optional ``endpoint``)
* ``recon-k8s``  read-only Kubernetes inventory -> attack paths (``kubeconfig`` / ``context`` / ``api``);
  ``combine_with: <recon-aws, recon-gcp or recon-azure collector name>`` adds the pod -> cloud identity moves
  (EKS: IRSA, Pod Identity, node role; GKE: Workload Identity, node service account; AKS: workload identity,
  kubelet identity)
* ``recon-host`` read-only host inventory over SSH, Linux or Windows with OpenSSH Server (``target:
  ssh://user@host``, optional ``identity``, ``known_hosts``, ``os: linux | windows``, asked to the host by default;
  ``authorized: true`` for hosts that are not lab hosts; ``private_interfaces``: the interfaces of a Linux host that
  are private, so that a sensitive service listening elsewhere is reported; ``cloud_instance``: the instance of the
  cloud account the host is, for the attack paths) -> host findings
* ``recon-vault`` the posture of a Vault-compatible secret store (``url``; ``token_env``: the NAME of the variable
  that holds a token allowed to read the audit devices; ``ca_cert``; ``scope`` / ``authorized`` as recon-web)
* ``recon-web``  external checks of sites (``urls``, optional ``http_url``; hosts that are not lab hosts must be in
  ``scope`` with ``authorized: true``) -> TLS, headers, exposed files
* ``scan-nuclei`` nuclei on in-scope sites (``urls``, ``scope`` / ``authorized`` as recon-web, ``templates``: a
  writable folder updated at most once a day, ``severity``)
* ``sast``       Semgrep profile on a project folder (``path``, ``profile``, ``registry``), scanned in place
* ``sbom``       SBOM -> advisories: ``path`` (an SBOM file), ``uv_project`` (exports its uv.lock), ``lockfile``
  (composer.lock, package-lock.json, or any format trivy fs reads), ``image`` (scanned with Trivy; optional
  ``platform: linux/arm64``), ``images_from: <recon-host collector>`` (every container it found)
* ``intel``      CISA KEV + EPSS update; alerts on open findings whose risk changed
* ``scan-mcp``   MCP configurations of projects (``paths``) and the tools of their servers
* ``scan-agent-config`` the files that instruct coding agents in a project (``path``) against their approved state
  (``baseline``); both read projects that may be mounted read-only
* ``scan-training`` a training run read from outside: its data files (``data``), its code and configuration
  (``code``) and the numbers it writes (``metrics``), against the record a person approved (``baseline``)
* ``cloud-logs`` a folder a bucket of cloud logs is synced to (``path``): AWS CloudTrail for Amazon Bedrock, the
  Azure Activity log, Google Cloud Audit Logs for Vertex AI, the DNS query logs of a network, VPC Flow Logs. Read
  whole at each run; a folder that is not there or holds no such log is a failing collector, not an empty result

Each kind is a collector registered in ``aisec.collectors.base`` (built-in, or another package's through the
``aisec.collectors`` entry points): this module only schedules them. The time of each collector's last successful
run is kept in the knowledge base (events table), so a restart does not re-run everything. A failing collector
never stops the loop, and it is not only logged: what it covers is not tested, so ``health`` says which collectors
are failing, since when and why, for ``aisec collect`` (which then exits 2), for the report of each cycle, and for
one notification when the failures start (#343).
"""
from __future__ import annotations

import json
import logging
import time
from pathlib import Path

from aisec.collectors.base import Context, get, last_run
from aisec.core import components
from aisec.core.sanitize import slack

log = logging.getLogger(__name__)


def _name(spec: dict) -> str:
    return spec.get("name") or spec["kind"]


def due(kb, spec: dict, now: float) -> bool:
    last = last_run(kb, _name(spec))
    return last is None or now - last >= float(spec.get("every_hours", 24)) * 3600


def schedule(config, kb, now: float | None = None) -> list[dict]:
    """Each configured collector with the seconds until it is due again: 0 when it is due now. A cycle that runs
    nothing says so with this, where it said nothing: a change made after a collector's run is not seen before its
    next one, and nothing on the screen told why (#666)."""
    now = time.time() if now is None else now
    out = []
    for spec in config.collect:
        last = last_run(kb, _name(spec))
        every = float(spec.get("every_hours", 24)) * 3600
        out.append({"name": _name(spec), "due_in": 0.0 if last is None else max(0.0, every - (now - last))})
    return out


def in_words(seconds: float) -> str:
    """A wait, as a person says it: "23 h 59 min", "12 min", "less than a minute"."""
    minutes = int(seconds // 60)
    if minutes < 1:
        return "less than a minute"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes:02d} min" if hours else f"{minutes} min"


def health(config, kb) -> list[dict]:
    """Each configured collector from the events its runs left: the time of its last successful run and, when its
    last run failed, the error, since when it has been failing and how many times in a row. A collector that has
    not run yet has neither."""
    rows = kb.db.execute("SELECT ts, action, detail FROM events WHERE agent = 'collector' ORDER BY id").fetchall()
    out = []
    for spec in config.collect:
        name = _name(spec)
        mine = [r for r in rows if r["action"] in (f"{name}:done", f"{name}:error")]
        streak = []
        for r in reversed(mine):
            if r["action"].endswith(":done"):
                break
            streak.append(r)
        out.append({
            "name": name, "kind": spec.get("kind", ""), "last_ok": last_run(kb, name),
            "failing": bool(streak), "failures": len(streak),
            "failing_since": streak[-1]["ts"] if streak else None, "last_failure": streak[0]["ts"] if streak else None,
            "error": json.loads(streak[0]["detail"] or "{}").get("error", "") if streak else ""})
    return out


def not_read(config, kb) -> list[Path]:
    """The outputs of the configured collectors that no finished cycle has read: the cycle failed, the program was
    stopped in the middle, or `aisec collect` ran them. Of a collector that says what is there now, the last output;
    of one that follows a log, all of them, since each holds other lines."""
    out: list[Path] = []
    for spec in config.collect:
        waiting: list[Path] = []
        for row in kb.db.execute("SELECT id, detail FROM events WHERE agent = 'collector' AND action = ? "
                                 "ORDER BY id DESC", (f"{_name(spec)}:done",)):
            written = json.loads(row["detail"] or "{}").get("to_read")
            if written is None or (written and _was_read(kb, row["id"], Path(written).name)):
                break                       # recorded before this was said, or read: so were the ones before it
            if written and Path(written).is_file() and (not waiting or Path(written).suffix == ".jsonl"):
                waiting.append(Path(written))
        out += reversed(waiting)
    return out


def _was_read(kb, since: int, name: str) -> bool:
    for row in kb.db.execute("SELECT e.detail FROM events e JOIN runs r ON r.id = e.run_id WHERE e.id > ? "
                             "AND e.agent = 'orchestrator' AND e.action = 'ingest' AND r.finished_at IS NOT NULL "
                             "ORDER BY e.id", (since,)):
        if name in {Path(f).name for f in json.loads(row["detail"]).get("files", [])}:
            return True
    return False


def run_collectors(config, kb, now: float | None = None, notifier=None, force: bool = False) -> list[Path]:
    """Run the collectors that are due. Returns the files to ingest this cycle."""
    now = time.time() if now is None else now
    produced: list[Path] = []
    folder = Path(config.out_dir) / "collect"
    folder.mkdir(parents=True, exist_ok=True)
    for spec in config.collect:
        name = _name(spec)
        try:
            collector = get(spec.get("kind"))
        except ValueError as exc:
            log.warning("collector %s: %s", name, exc)
            continue
        if not force and not due(kb, spec, now):
            continue
        out = folder / f"{name}-{int(now)}.json"
        ctx = Context(out=out, name=name, kb=kb, scope=list(getattr(config, "scope", []) or []),
                      intel_dir=getattr(config, "intel_dir", "data/intel"), notifier=notifier)
        try:
            written = collector.collect(spec, ctx)
            if written:
                produced.append(written)
            kb.log(None, "collector", f"{name}:done", {"output": str(out) if collector.records_output else "",
                                                       "to_read": str(written) if written else ""})
            log.info("collector %s done", name)
        except Exception as exc:  # noqa: BLE001 - one broken collector must not stop the loop
            if isinstance(exc, ModuleNotFoundError) and components.missing(exc.name):
                exc = RuntimeError(components.missing(exc.name))    # which part is missing, and how to get it (#590)
            kb.log(None, "collector", f"{name}:error", {"error": str(exc)[:500]})
            log.warning("collector %s failed: %s", name, exc)
            state = next((h for h in health(config, kb) if h["name"] == name), None)
            if notifier is not None and state and state["failures"] == 1:
                # once when the failures start, not at every cycle: what this collector covers is no longer tested
                try:
                    notifier.send([("high", f"*Collector {slack(name, 80)} ({slack(spec.get('kind', ''), 40)}) failed*: "
                                            "what it covers is not tested until it runs again. "
                                            f"{slack(str(exc), 300)}")])
                except Exception as sent:  # noqa: BLE001 - a notification that fails must not stop the loop either
                    log.warning("collector %s: the failure could not be notified: %s", name, sent)
    return produced
