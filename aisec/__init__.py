"""AI Cloud Security Platform.

Packages, from the bottom layer up (a package only imports the ones listed before it):
- ``aisec.core``          finding model, knowledge base, scope guard, triage, drift, notifications
- ``aisec.ai``            MCP / document / model / workflow scanners, input guard, MCP gateway
- ``aisec.paths``         attack-path engine (AWS, Kubernetes, EKS)
- ``aisec.collectors``    read-only collectors (cloud, Kubernetes, hosts, web, images, source code)
- ``aisec.ingest``        parsers that turn every scanner output into findings
- ``aisec.remediations``  fix proposals and the executors behind the approval gate
- ``aisec.exports``       report, SARIF, OCSF, AI bill of materials
- ``aisec.redteam``       lab-only fuzzers, lab targets, self-test, bench
The top-level modules (``cli``, ``orchestrator``, ``collect``, ``audit``, ``demo``, ``doctor``) wire them together.
"""
import os as _os
import sys as _sys

__version__ = "0.8.0"


def _keep_the_owner() -> None:
    """``sudo <path>/aisec`` on the installation of an ordinary account: Python writes its compiled files there as root,
    and the next `uv tool upgrade` stops halfway, on files it may not replace, and leaves a broken command."""
    from contextlib import suppress

    owner = _os.stat(__file__)
    if owner.st_uid == 0:
        return
    _sys.dont_write_bytecode = True
    package = _os.path.dirname(_os.path.abspath(__file__))
    for folder in (package, _os.path.dirname(package)):      # what was written before this line runs
        cache = _os.path.join(folder, "__pycache__")
        with suppress(OSError):
            for path in (cache, *(_os.path.join(cache, name) for name in _os.listdir(cache))):
                if _os.lstat(path).st_uid == 0:
                    _os.chown(path, owner.st_uid, owner.st_gid, follow_symlinks=False)


if hasattr(_os, "geteuid") and _os.geteuid() == 0:
    _keep_the_owner()
