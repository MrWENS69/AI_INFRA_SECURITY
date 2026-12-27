"""``cloud-logs``: a folder of cloud log files that ``aisec watch`` reads again at each run.

Cloud logs are delivered to a bucket as many small files, and a bucket is synced to a folder with the cloud's own
tool (``aws s3 sync <bucket> <folder>``, for one). The folder holds one kind of log: AWS CloudTrail, the DNS query
logs of a network, VPC Flow Logs, exported Azure Activity log files, or Google Cloud audit log files.

The whole folder is read at each run, not only what was added: what is new in these logs (an identity that never
ran a model, a workload that starts to ask for a model provider) is told against the days before, so those days
must be there. Keep at least four days of files in the folder; with fewer, the readers say that there is too
little history and call nothing new.

A folder that is not there, or that holds no log this reads, is an error of the collector, not an empty result:
``aisec collect`` then says that the collector is failing, and exits 2. "Not read" is not "nothing found".
"""
from __future__ import annotations

import json
from pathlib import Path

from aisec import ingest
from aisec.collectors.base import Context, register
from aisec.core.models import findings_document


@register("cloud-logs", keys={"path"})
def scheduled(spec: dict, ctx: Context) -> Path:
    folder = Path(spec["path"])
    if not folder.is_dir():
        raise RuntimeError(f"{folder}: not a folder. Sync the bucket of the logs to it first.")
    findings = ingest.load_log_folder(folder)
    if findings is None:
        raise RuntimeError(f"{folder}: no log file that aisec reads in this folder (AWS CloudTrail, DNS query logs, "
                           "VPC Flow Logs, Azure Activity log, Google Cloud Audit Logs). Nothing was read: this is not a "
                           "folder with nothing to report.")
    ctx.out.write_text(json.dumps(findings_document(findings, include_raw=True, collector=ctx.name), indent=1), encoding="utf-8")
    return ctx.out
