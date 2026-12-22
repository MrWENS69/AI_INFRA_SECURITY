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

__version__ = "0.4.15"
