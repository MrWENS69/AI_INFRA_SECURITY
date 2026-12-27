"""Executor Agent: run an approved Cloud Custodian remediation and verify it (detect -> fix -> verify loop).

Safety rules:
- a dry-run always runs first and is the only thing done without ``execute=True``;
- execution requires the proposal to be ``approved`` by a human (``aisec approvals approve``);
- after execution the same policy runs again in dry-run: 0 matching resources = verified;
- every step is written to the knowledge base audit trail.
Credentials come from the environment (AWS_PROFILE / OIDC role...), never from aisec.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path

from aisec.core.kb import KnowledgeBase


class ExecutionRefused(PermissionError):
    pass


def _count(output_dir: Path) -> int:
    return sum(len(json.loads(f.read_text(encoding="utf-8") or "[]")) for f in output_dir.glob("*/resources.json"))


class CustodianExecutor:
    name = "executor"

    def __init__(self, kb: KnowledgeBase, out_dir: str | Path = "out", custodian: str | None = None,
                 region: str | None = None, timeout: int = 1800):
        self.kb = kb
        self.out = Path(out_dir)
        self.custodian = custodian or shutil.which("custodian")
        self.region = region
        self.timeout = timeout

    def _run(self, policy_file: Path, output: Path, dryrun: bool) -> int:
        # --cache-period 0: c7n caches API results for 15 min by default, which would make the verification
        # run see the state from before the fix
        cmd = [self.custodian, "run", "-s", str(output), "--cache-period", "0"]
        if dryrun:
            cmd.append("--dryrun")
        if self.region:
            cmd += ["-r", self.region]
        proc = subprocess.run([*cmd, str(policy_file)], capture_output=True,
                              encoding="utf-8", errors="replace", timeout=self.timeout)
        if proc.returncode != 0:
            raise RuntimeError(f"custodian failed ({proc.returncode}): {proc.stderr[-1500:]}")
        return _count(output)

    def apply(self, proposal_id: int, execute: bool = False, who: str = "human") -> dict:
        if not self.custodian:
            raise FileNotFoundError("custodian CLI not found (uv tool install c7n ...)")
        p = self.kb.get_proposal(proposal_id)
        if p is None:
            raise KeyError(f"no proposal {proposal_id}")
        if p.get("policy_kind") != "custodian" or not p.get("policy"):
            raise ExecutionRefused(f"proposal {proposal_id} has no Custodian policy to run")
        if execute and p["status"] != "approved":
            raise ExecutionRefused(f"proposal {proposal_id} is '{p['status']}': approve it first "
                                   f"(aisec approvals approve {proposal_id} --by <name>)")
        work = self.out / "custodian" / f"proposal-{proposal_id}" / time.strftime("%Y%m%d-%H%M%S")
        work.mkdir(parents=True, exist_ok=True)
        policy_file = work / "policy.yml"
        policy_file.write_text(p["policy"] + "\n", encoding="utf-8")

        result = {"proposal_id": proposal_id, "workdir": str(work), "executed": False}
        result["dryrun_matched"] = self._run(policy_file, work / "dryrun", dryrun=True)
        self.kb.log(None, self.name, "custodian-dryrun", {"proposal_id": proposal_id, "matched": result["dryrun_matched"]})
        if execute:
            self._run(policy_file, work / "execute", dryrun=False)
            result["executed"] = True
            self.kb.log(None, self.name, "custodian-executed", {"proposal_id": proposal_id, "by": who})
            remaining = self._run(policy_file, work / "verify", dryrun=True)
            result["remaining_after_fix"] = remaining
            status = "applied-verified" if remaining == 0 else "applied-unverified"
            self.kb.set_proposal_status(proposal_id, status)
            self.kb.log(None, self.name, status, {"proposal_id": proposal_id, "remaining": remaining})
            result["status"] = status
        return result
