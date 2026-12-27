"""`aisec demo aws`: the whole loop on the moto lab, in one command.

seed a vulnerable mock account -> read-only recon -> attack paths and the fixes that help most -> a proposal that
breaks the admin path -> (only with --approve, a human decision) execute it with Cloud Custodian, verify it, and
show the paths again. Loopback endpoints only: it refuses anything that is not a local moto server.
"""
from __future__ import annotations

import os
import runpy
import shutil
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse

import requests

from aisec.core import net
from aisec.core.sanitize import terminal
from aisec.core.targets import NothingThere

ROOT = Path(__file__).resolve().parents[1]
SEED = ROOT / "lab" / "aws" / "seed_moto.py"


def _say(out, text: str = "") -> None:
    print(text, file=out)


CUSTODIAN = "uv tool install c7n --with c7n-azure --with c7n-gcp --prerelease allow"     # as docs/GETTING-STARTED.md


def _wait_for_the_emulator(endpoint: str, out, patience: float = 60) -> None:
    """The guide starts moto in the background on the line before, and its first start downloads it."""
    if not SEED.is_file():
        raise NothingThere("the demo needs the files of the repository (lab/aws), which an installed aisec does not have: "
                           "git clone it, then `uv run aisec demo aws` in it")
    until, said = time.monotonic() + patience, False
    while True:
        try:
            net.get(f"{endpoint}/moto-api/", timeout=5)
            return
        except requests.ConnectionError:
            if time.monotonic() >= until:
                raise NothingThere(f"no AWS emulator answers at {endpoint}. Start it in another terminal: "
                                   'MOTO_IAM_LOAD_MANAGED_POLICIES=true uvx --from "moto[server]==5.2.7" moto_server '
                                   "-H 127.0.0.1 -p 15000") from None
        if not said:
            _say(out, f"waiting for the AWS emulator (moto) at {endpoint}, {patience:.0f} seconds at most")
            said = True
        time.sleep(0.5)


def run(endpoint: str, approve: bool = False, out=None, workdir: str | Path | None = None) -> dict:
    import sys

    out = out or sys.stdout
    if urlparse(endpoint).hostname not in ("127.0.0.1", "localhost"):
        raise SystemExit("refusing: the demo only runs against a local moto server")
    if approve and not shutil.which("custodian"):
        raise NothingThere(f"--approve runs the fix with Cloud Custodian, which is not installed: {CUSTODIAN}")
    from aisec.collectors.cloud.aws import AwsRecon
    from aisec.core.kb import KnowledgeBase
    from aisec.paths import build_graph, choke_points, inventory_findings
    from aisec.remediations.custodian import CustodianExecutor
    from aisec.remediations.proposals import RemediationAgent

    for k, v in {"AWS_ENDPOINT_URL": endpoint, "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_DEFAULT_REGION": "eu-west-1"}.items():
        os.environ[k] = v
    work = Path(workdir or tempfile.mkdtemp(prefix="aisec-demo-"))
    _say(out, "1. Fresh mock account with known weaknesses (moto, local only)")
    _wait_for_the_emulator(endpoint, out)
    net.post(f"{endpoint}/moto-api/reset", timeout=30).raise_for_status()
    created = runpy.run_path(str(SEED))["main"](endpoint)
    _say(out, f"   seeded: {', '.join(created)}")

    _say(out, "2. Read-only recon and attack paths")
    inv = AwsRecon(region="eu-west-1", endpoint=endpoint).collect()
    graph = build_graph(inv)
    labels = graph.labels
    paths = [p for p in graph.paths() if len(p.edges) >= 2]
    for p in paths:
        _say(out, f"   [{'CRITICAL' if p.target == 'admin' else 'HIGH'}] {p.render(labels)}  (cost {p.cost})")
    _say(out, "3. Fixes that help most")
    for c in choke_points(graph, top=3):
        effect = f"cuts {', '.join(c['cut'])}" if c["cut"] else f"costlier: {', '.join(c['costlier'])}"
        _say(out, f"   - {c['fix']} -> {effect}{' [automatable]' if c['automatable'] else ''}")

    from aisec.redteam.validate import AwsLab, validate

    lab = AwsLab(endpoint)
    replay = {r.target: r for r in validate(inv, aws=lab)[0]}
    if "admin" in replay:
        _say(out, "   Replayed on the lab, step by step: "
                  + ("validated" if replay["admin"].validated else f"broken at step {replay['admin'].failed_at + 1}"))
    admin = next((f for f in inventory_findings(inv) if f.rule_id == "path-to-admin"), None)
    result = {"paths_before": len(paths), "admin_cost_before": admin.raw["cost"] if admin else None,
              "admin_validated_before": bool(replay.get("admin") and replay["admin"].validated)}
    if not admin:
        _say(out, "No path to admin: nothing to break.")
        return result
    kb = KnowledgeBase(work / "demo.db")
    kb.record_findings(kb.start_run({"attack-path"}), [admin])
    proposal = RemediationAgent().propose(admin)
    pid = kb.save_proposal(1, proposal)
    _say(out, f"4. Proposal #{pid}: {terminal(proposal.title)}")  # escapes are for reports
    _say(out, "   " + proposal.policy.replace("\n", "\n   "))
    if not approve:
        _say(out, "   Not applied: destructive changes need a human decision. Re-run with --approve to execute it.")
        return result
    kb.decide(pid, approve=True, who="demo --approve")
    applied = CustodianExecutor(kb, work / "out", region="eu-west-1").apply(pid, execute=True)
    _say(out, f"5. Executed with Cloud Custodian and verified: {applied['status']}")
    after = build_graph(AwsRecon(region="eu-west-1", endpoint=endpoint).collect())
    admin_after = next((p for p in after.paths() if p.target == "admin"), None)
    _say(out, "6. Admin path after the fix: "
              + (f"{admin_after.render(after.labels)} (cost {result['admin_cost_before']} -> {admin_after.cost})"
                 if admin_after else "gone"))
    again = next((r for r in validate(inv, aws=lab)[0] if r.target == "admin"), None)
    if again and not again.validated:
        step = again.steps[again.failed_at]
        _say(out, f"7. Same replay after the fix: broken at step {again.failed_at + 1} ({terminal(step.technique)})")
    result.update(status=applied["status"], admin_cost_after=admin_after.cost if admin_after else None,
                  admin_broken_at=again.failed_at if again and not again.validated else None)
    return result


def run_eks(endpoint: str, kubeconfig: str, approve: bool = False, out=None, workdir: str | Path | None = None) -> dict:
    """`aisec demo eks`: the Kubernetes lab and the moto lab in one graph. A pod exposed by the cluster reaches
    the EKS node role through the metadata service; the approved Kubernetes plan closes the entry point and a
    fresh inventory verifies it. Both labs must be local (loopback); the cluster lab is re-applied at the start
    and restored at the end, so the demo can run again."""
    import subprocess
    import sys

    out = out or sys.stdout
    if urlparse(endpoint).hostname not in ("127.0.0.1", "localhost"):
        raise SystemExit("refusing: the demo only runs against a local moto server")
    from aisec.collectors.cloud.aws import AwsRecon
    from aisec.collectors.kubernetes.recon import K8sRecon
    from aisec.core.kb import KnowledgeBase
    from aisec.paths import build_graph, choke_points, combine, inventory_findings
    from aisec.remediations.kubernetes import KubernetesExecutor
    from aisec.remediations.proposals import RemediationAgent

    if not Path(kubeconfig).is_file():
        raise NothingThere(f"no lab cluster: {kubeconfig} does not exist (lab/k8s/start.sh starts one and writes it)")
    recon_k8s = K8sRecon(kubeconfig=kubeconfig)
    if urlparse(recon_k8s.server).hostname not in ("127.0.0.1", "localhost"):
        raise SystemExit("refusing: the demo only changes a local lab API server (lab/k8s/start.sh)")
    lab_kubectl = Path(kubeconfig).resolve().parent / "bin" / "kubectl"
    kubectl = str(lab_kubectl) if lab_kubectl.is_file() else shutil.which("kubectl")
    if not kubectl:
        raise SystemExit("kubectl not found (lab/k8s/start.sh installs one next to the lab kubeconfig)")
    scenario = ROOT / "lab" / "k8s" / "scenario.yaml"

    def apply_scenario() -> None:
        subprocess.run([kubectl, "--kubeconfig", kubeconfig, "apply", "-f", str(scenario)], check=True,
                       capture_output=True, timeout=120)

    for k, v in {"AWS_ENDPOINT_URL": endpoint, "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_DEFAULT_REGION": "eu-west-1"}.items():
        os.environ[k] = v
    work = Path(workdir or tempfile.mkdtemp(prefix="aisec-demo-eks-"))
    _say(out, "1. Labs: fresh mock AWS account (moto) and the Kubernetes lab scenario (local API server)")
    _wait_for_the_emulator(endpoint, out)
    net.post(f"{endpoint}/moto-api/reset", timeout=30).raise_for_status()
    runpy.run_path(str(SEED))["main"](endpoint)
    apply_scenario()

    def inventory() -> dict:
        return combine([AwsRecon(region="eu-west-1", endpoint=endpoint).collect(), recon_k8s.collect()])

    _say(out, "2. Read-only recon of both, one attack graph")
    inv = inventory()
    graph = build_graph(inv)
    labels = graph.labels
    def crossing(nodes: list[str]) -> bool:  # from a Kubernetes pod into an IAM role
        return any(n.startswith("pod:") for n in nodes) and any(n.startswith("role:") for n in nodes)

    for p in [p for p in graph.paths() if len(p.edges) >= 2]:
        level = "CRITICAL" if graph.nodes[p.target]["kind"] in ("admin", "node") else "HIGH"
        _say(out, f"   [{level}]{' [Kubernetes -> AWS]' if crossing(p.nodes) else ''} {p.render(labels)}  (cost {p.cost})")
    _say(out, "3. Fixes that help most")
    for c in choke_points(graph, top=4):
        effect = f"cuts {', '.join(c['cut'])}" if c["cut"] else f"costlier: {', '.join(c['costlier'])}"
        _say(out, f"   - {c['fix']} -> {effect}{' [automatable]' if c['automatable'] else ''}")

    pods = {n for n in graph.nodes if n.startswith("pod:")}
    cross = [f for f in inventory_findings(inv) if crossing(f.raw["path"])]
    # prefer a target that only the cluster leads to (no AWS-only route): the demo then shows what the fix changes
    path = next((f for f in cross if graph.shortest(f.raw["path"][-1], avoid=pods | graph.admins()) is None),
                cross[0] if cross else None)
    if path is None:
        _say(out, "No path from the cluster into AWS: nothing to break.")
        return {"cross_path": None}
    target = path.raw["path"][-1]
    result = {"cross_path": path.resource, "cost_before": path.raw["cost"]}
    kb = KnowledgeBase(work / "demo.db")
    kb.record_findings(kb.start_run({"attack-path"}), [path])
    proposal = RemediationAgent().propose(path)
    pid = kb.save_proposal(1, proposal)
    _say(out, f"4. Proposal #{pid} ({proposal.policy_kind}): {terminal(proposal.title)}")
    _say(out, "   " + proposal.policy.replace("\n", "\n   "))
    executor = KubernetesExecutor(kb, recon_k8s)
    _say(out, f"   server-side dry-run: {'; '.join(executor.apply(pid)['dryrun'])}")
    if not approve:
        _say(out, "   Not applied: destructive changes need a human decision. Re-run with --approve to execute it.")
        return result
    try:
        kb.decide(pid, approve=True, who="demo --approve")
        applied = executor.apply(pid, execute=True)
        _say(out, f"5. Applied ({'; '.join(applied['applied'])}) and verified: {applied['status']}")
        after = build_graph(inventory())
        again = after.shortest(target, avoid=after.admins())  # like the data paths: the route that skips admin
        _say(out, f"6. Path to {labels[target]} after the fix: "
                  + (f"{again.render(after.labels)} (cost {result['cost_before']} -> {again.cost})" if again else "gone"))
        result.update(status=applied["status"], cost_after=again.cost if again else None)
    finally:
        apply_scenario()
        _say(out, "   (Kubernetes lab restored: the demo can run again)")
    return result
