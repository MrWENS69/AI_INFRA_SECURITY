"""Prove attack paths on the labs, step by step (``aisec paths --validate``). Lab endpoints only.

aisec computes attack paths from configuration. On the labs (the moto AWS mock, the local Kubernetes API server) it
can replay them: every step of a path is checked against the lab as it is *now*, in order, and the path is
``validated`` only when every step holds. The first step that no longer holds is reported, which is how an approved
fix is proven: the same replay fails at the fixed step.

Each step gets two checks:

- the move is still in the graph built from a fresh read-only recon of the lab (the live configuration);
- where the lab can actually decide it, an active probe with the lab's own credentials, read-only or dry-run:
  STS issues the stolen role's credentials (AWS: IMDSv1, compromised host); the console password still has no MFA;
  the Kubernetes API server answers a SubjectAccessReview for the service account (cluster-admin, privilege
  escalation verbs, secret reads, exec), and admits or rejects a privileged pod in a server-side dry run made as
  that service account (Pod Security admission and RBAC decide, nothing is created).

moto does not enforce IAM policies, so on AWS a permission step is checked on the live configuration, not by calling
the API with the stolen credentials. Nothing here sends traffic to an instance or a pod.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from urllib.parse import urlparse

from aisec.core.scope import ScopeError, is_lab_host
from aisec.paths import ADMIN, INTERNET, K8S_ADMIN, build_graph, combine, is_host

CONFIRMED, REFUTED, CONFIG = "confirmed", "refuted", "configuration"


@dataclass
class Step:
    src: str
    dst: str
    technique: str
    status: str            # confirmed (probe) | configuration (live config only) | refuted
    evidence: str = ""


@dataclass
class PathResult:
    target: str
    nodes: list[str]
    validated: bool
    failed_at: int | None = None      # index of the first step that does not hold
    steps: list[Step] = field(default_factory=list)
    other_route_cost: int | None = None   # broken path, but the live graph still reaches the target another way

    @property
    def key(self) -> str:
        return " -> ".join(self.nodes)

    @property
    def exercised(self) -> int:
        """Steps an active probe confirmed (the others hold on the live configuration only)."""
        return sum(s.status == CONFIRMED for s in self.steps)

    @property
    def dynamic(self) -> bool:
        """Holds end to end and at least one step was exercised on the lab: counts as confirmed dynamically."""
        return self.validated and self.exercised > 0

    def to_dict(self) -> dict:
        return {"target": self.target, "nodes": self.nodes, "key": self.key, "validated": self.validated,
                "failed_at": self.failed_at, "steps": [asdict(s) for s in self.steps],
                "exercised": self.exercised, "dynamic": self.dynamic, "other_route_cost": self.other_route_cost}


def _require_lab(url: str, what: str) -> None:
    host = urlparse(url).hostname or ""
    if not is_lab_host(host):
        raise ScopeError(f"{what} {host or url!r} is not a lab endpoint: --validate replays attacks, so it only runs "
                         "against the labs (loopback or *.lab / *.local / *.test hosts)")


class AwsLab:
    """The moto lab: fresh inventories through the read-only recon, probes with the lab's own test credentials."""

    def __init__(self, endpoint: str, region: str = "eu-west-1"):
        _require_lab(endpoint, "AWS endpoint")
        import os

        import boto3

        self.endpoint, self.region = endpoint, region
        for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):  # moto accepts any value; never real keys here
            os.environ.setdefault(name, "testing")
        self.session = boto3.session.Session(region_name=region)

    def client(self, service: str):
        return self.session.client(service, endpoint_url=self.endpoint)

    def inventory(self) -> dict:
        from aisec.collectors.cloud.aws import AwsRecon

        return AwsRecon(region=self.region, endpoint=self.endpoint, session=self.session).collect()

    def _role_arn(self, name: str) -> str:
        return self.client("iam").get_role(RoleName=name)["Role"]["Arn"]

    def _sts_issues(self, role: str) -> bool:
        """Does STS hand out temporary credentials for the role? Only the answer is kept, never the credentials."""
        resp = self.client("sts").assume_role(RoleArn=self._role_arn(role), RoleSessionName="aisec-validate",
                                              DurationSeconds=900)
        return "Credentials" in resp

    def probe(self, src: str, dst: str, technique: str) -> tuple[str, str] | None:
        if technique.startswith("instance credentials") and dst.startswith("role:"):
            iid, role = src.split(":", 1)[1], dst.split(":", 1)[1]
            inst = self.client("ec2").describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
            tokens = (inst.get("MetadataOptions") or {}).get("HttpTokens", "optional")
            if "IMDSv1" in technique and tokens != "optional":
                return REFUTED, f"{iid} requires IMDSv2 tokens: an SSRF no longer gets credentials"
            if not self._sts_issues(role):
                return REFUTED, f"STS no longer issues credentials for role {role}"
            how = "without a token (HttpTokens optional)" if tokens == "optional" else "with code execution on the host"
            return CONFIRMED, (f"the metadata service of {iid} serves role {role} {how}; STS issued its temporary "
                               "credentials (15 minutes, not kept)")
        if technique.startswith(("task role credentials", "execution role credentials")) and dst.startswith("role:"):
            role = dst.split(":", 1)[1]
            if not self._sts_issues(role):
                return REFUTED, f"STS no longer issues credentials for role {role}"
            return CONFIRMED, (f"{src} runs with role {role}; STS issued its temporary credentials (15 minutes, not "
                               "kept), what code running in the workload gets")
        if technique.startswith("console password without MFA") and src == INTERNET and dst.startswith("user:"):
            user = dst.split(":", 1)[1]
            iam = self.client("iam")
            try:
                iam.get_login_profile(UserName=user)
            except iam.exceptions.NoSuchEntityException:
                return REFUTED, f"{user} has no console password any more"
            if iam.list_mfa_devices(UserName=user)["MFADevices"]:
                return REFUTED, f"{user} has an MFA device now"
            return CONFIRMED, f"{user} signs in with a password only (no MFA device)"
        return None


class K8sLab:
    """The local Kubernetes API server: fresh inventories through the recon, SubjectAccessReviews and server-side
    dry runs made as the service account (impersonation by the lab admin)."""

    def __init__(self, kubeconfig: str | None = None, api: str | None = None):
        from aisec.collectors.kubernetes.recon import K8sRecon

        self.recon = K8sRecon(kubeconfig=kubeconfig, api=api)
        _require_lab(self.recon.server, "Kubernetes API server")
        if self.recon.verify is False:  # the lab API server's self-signed certificate (insecure-skip-tls-verify)
            import urllib3

            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def inventory(self) -> dict:
        return self.recon.collect()

    def _post(self, path: str, body: dict, headers: dict | None = None):
        return self.recon.session.post(self.recon.server + path, json=body, timeout=30, verify=self.recon.verify,
                                       headers=headers)

    def can(self, sa: str, verb: str, resource: str, namespace: str = "", name: str = "", group: str = "",
            subresource: str = "") -> bool:
        ns, sa_name = sa.split("/", 1)
        attrs = {"verb": verb, "resource": resource, "group": group}
        attrs.update({k: v for k, v in (("namespace", namespace), ("name", name), ("subresource", subresource)) if v})
        resp = self._post("/apis/authorization.k8s.io/v1/subjectaccessreviews", {
            "apiVersion": "authorization.k8s.io/v1", "kind": "SubjectAccessReview",
            "spec": {"user": f"system:serviceaccount:{ns}:{sa_name}",
                     "groups": ["system:serviceaccounts", f"system:serviceaccounts:{ns}", "system:authenticated"],
                     "resourceAttributes": attrs}})
        resp.raise_for_status()
        return bool((resp.json().get("status") or {}).get("allowed"))

    def dry_run_escape_pod(self, sa: str, namespace: str) -> tuple[bool, str]:
        """Would the API server admit a privileged, host-mounting pod created by this service account?"""
        ns, sa_name = sa.split("/", 1)
        pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"generateName": "aisec-validate-"},
               "spec": {"containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10",
                                        "securityContext": {"privileged": True},
                                        "volumeMounts": [{"name": "host", "mountPath": "/host"}]}],
                        "volumes": [{"name": "host", "hostPath": {"path": "/"}}]}}
        # No group header: the API server then gives the impersonated service account the groups its token has
        # (system:serviceaccounts, system:serviceaccounts:<namespace>, system:authenticated). A group header
        # replaces them: with system:serviceaccounts alone, a right or an exemption that comes through the group
        # of the namespace was not seen
        resp = self._post(f"/api/v1/namespaces/{namespace}/pods?dryRun=All", pod, headers={
            "Impersonate-User": f"system:serviceaccount:{ns}:{sa_name}"})
        if resp.status_code in (200, 201):
            return True, "admitted in a server-side dry run (nothing created)"
        reason = (resp.json().get("message") if resp.headers.get("content-type", "").startswith("application/json")
                  else resp.text) or str(resp.status_code)
        return False, str(reason)[:300]

    def probe(self, src: str, dst: str, technique: str) -> tuple[str, str] | None:
        if not src.startswith("sa:"):
            return None
        sa = src[3:]
        if dst in (ADMIN, K8S_ADMIN) and technique.startswith("bound to cluster-admin"):
            ok = self.can(sa, "*", "*", group="*")
            return (CONFIRMED, f"the API server allows {sa} every verb on every resource (SubjectAccessReview)") if ok \
                else (REFUTED, f"the API server no longer allows {sa} '*' on '*'")
        if dst in (ADMIN, K8S_ADMIN) and technique.startswith("RBAC privilege escalation"):
            for verb, res in (("bind", "clusterroles"), ("escalate", "clusterroles"), ("impersonate", "users"),
                              ("create", "clusterrolebindings")):
                if self.can(sa, verb, res, group="rbac.authorization.k8s.io" if res != "users" else ""):
                    return CONFIRMED, f"the API server allows {sa} to {verb} {res} (SubjectAccessReview)"
            return REFUTED, f"the API server no longer allows {sa} bind / escalate / impersonate / create bindings"
        if dst.startswith("secret:k8s/") and technique.startswith("read the secret"):
            ns, name = dst[len("secret:k8s/"):].split("/", 1)
            return (CONFIRMED, f"the API server allows {sa} to get secret {ns}/{name}") if self.can(
                sa, "get", "secrets", ns, name) else (REFUTED, f"{sa} can no longer read secret {ns}/{name}")
        if dst.startswith("pod:") and technique.startswith("kubectl exec"):
            ns, name = dst[4:].split("/", 1)
            return (CONFIRMED, f"the API server allows {sa} to exec into {ns}/{name}") if self.can(
                sa, "create", "pods", ns, name, subresource="exec") else (REFUTED, f"{sa} can no longer exec into {ns}/{name}")
        m = re.match(r"create a privileged / hostPath pod in (.+?) \(", technique)
        if m and dst.startswith("node:"):
            where = m.group(1)
            ns = sa.split("/")[0] if where == "any namespace" else where.split(",")[0].strip()
            admitted, why = self.dry_run_escape_pod(sa, ns)
            return (CONFIRMED, f"a privileged hostPath pod made as {sa} in {ns}: {why}") if admitted \
                else (REFUTED, f"a privileged hostPath pod made as {sa} is rejected: {why}")
        return None


def refuse_host(inv: dict) -> None:
    """Said before anything a lab needs is asked for (moto's client, a kubeconfig): none of it would help."""
    if any(is_host(part) for part in inv.get("parts") or [inv]):
        raise ValueError("the paths of a host are not replayed: the labs hold a cloud account and a cluster, no host")


def _labs_for(inv: dict, aws: AwsLab | None, k8s: K8sLab | None) -> dict:
    """A fresh inventory of the same shape (AWS, Kubernetes or both)."""
    refuse_host(inv)
    cloud = inv.get("cloud")
    if cloud == "combined":
        if not (aws and k8s):
            raise ValueError("a combined (EKS) inventory needs both --endpoint and --kubeconfig")
        return combine([aws.inventory(), k8s.inventory()])
    if cloud == "kubernetes":
        if not k8s:
            raise ValueError("a Kubernetes inventory needs --kubeconfig (or --api) of the lab API server")
        return k8s.inventory()
    if not aws:
        raise ValueError("an AWS inventory needs --endpoint of the moto lab")
    return aws.inventory()


def validate(inv: dict, aws: AwsLab | None = None, k8s: K8sLab | None = None, crown_jewels: tuple[str, ...] = (),
             all_paths: bool = False) -> tuple[list[PathResult], dict]:
    """Replay the multi-step paths of ``inv`` (every path with ``all_paths``) on the labs; returns the results and
    the fresh inventory, with the results under ``validation`` (``aisec run`` then marks validated paths)."""
    fresh = _labs_for(inv, aws, k8s)
    live = build_graph(fresh, crown_jewels)
    live_moves = {(e.src, e.dst, e.technique) for e in live.edges}
    results = []
    for path in build_graph(inv, crown_jewels).paths():
        if len(path.edges) < 2 and not all_paths:
            continue
        steps: list[Step] = []
        failed = None
        for i, e in enumerate(path.edges):
            if (e.src, e.dst, e.technique) not in live_moves:
                steps.append(Step(e.src, e.dst, e.technique, REFUTED, "no longer in the live configuration of the lab"))
                failed = i
                break
            probed = None
            for lab in (aws, k8s):
                if lab is not None and probed is None:
                    probed = lab.probe(e.src, e.dst, e.technique)
            status, evidence = probed or (CONFIG, "present in the live configuration (no active probe for this move)")
            steps.append(Step(e.src, e.dst, e.technique, status, evidence))
            if status == REFUTED:
                failed = i
                break
        other = None
        if failed is not None:
            route = live.shortest(path.target, avoid=set() if path.target in live.admins() else live.admins())
            other = route.cost if route else None
        results.append(PathResult(path.target, path.nodes, failed is None, failed, steps, other))
    fresh["validation"] = {r.key: r.to_dict() for r in results}
    return results, fresh
