"""Attack-path graph: how an attacker on the internet chains misconfigurations to reach admin or data.

Input is an inventory snapshot (``format: aisec-inventory``, written by ``aisec recon aws``). The graph
has one node per principal / workload / data store, plus two special nodes: ``internet`` (start) and
``admin`` (full control of the account). Edges are attacker moves, each with a cost (rough effort)
and the fix that removes the edge:

    internet -> instance   exposed service: security group open to 0.0.0.0/0 and a public IP
    instance -> role       instance credentials: IMDSv1 (SSRF is enough, cost 1) or IMDSv2 (needs code exec, cost 3)
    internet -> function   public Lambda function URL (AuthType NONE and a public resource policy)
    function -> role       the function's execution role
    principal -> role      lambda:UpdateFunctionCode on a function, sagemaker:CreatePresignedNotebookInstanceUrl on a
                           notebook, or iam:PassRole + lambda:CreateFunction / sagemaker:CreateNotebookInstance /
                           ec2:RunInstances for a role that trusts that service
    internet -> api -> function   public API Gateway REST method / HTTP route without authorization invoking a Lambda
    internet -> cdn -> ...  CloudFront: an S3 origin with origin access control (private bucket served publicly)
                           unless signed URLs are required; a load balancer origin (internal ones too: VPC origins)
    internet -> lb -> target   internet-facing ALB / NLB (security groups open) to its instances or ECS services,
                           public IP or not
    internet -> service    ECS service with public IP and an open security group; service -> its task role through
                           the container credentials endpoint (no token: an SSRF is enough)
    internet -> role       trust policy open to Principal *, or GitHub OIDC without a sub condition (any repo)
    external -> role       cross-account trust (cost 1 without sts:ExternalId, 2 with); the external account
                           itself is reached from the internet at cost 3 (vendor / partner compromise)
    internet -> user       console password without MFA (spraying / stuffing); or an active access key older than 90 days (cost 3)
    principal -> admin     AdministratorAccess / Allow * on *, or an IAM privilege-escalation action on *
    principal -> role      sts:AssumeRole allowed on the role
    principal -> bucket    s3 read allowed on the bucket (identity policy or bucket policy)
    workload -> env secret credentials in plaintext environment variables of a Lambda function / ECS task (names only),
                           or in EC2 user data (read through the metadata service)
    workload -> database   the database security group allows the workload's security group (network path)
    principal -> secret    secretsmanager:GetSecretValue / ssm:GetParameter (SecureString); secret -> database when
                           it holds its master credentials
    internet -> bucket     public bucket (ACL or policy, not blocked by a public access block)
    internet -> database   publicly accessible database
    admin -> every data store

Paths are the cheapest (Dijkstra) from ``internet`` to ``admin`` and to each data store without going
through ``admin`` (once admin is reachable everything is, which would only repeat the same chain).
Multi-step paths become findings (source ``attack-path``); findings from other scanners whose resource
sits on a path are tagged ``attack-path`` so triage raises their priority.

IAM evaluation: identity policies (Action / NotAction, Resource / NotResource, explicit Deny wins), the
permissions boundary, SCPs given to the inventory, and role trust policies for sts:AssumeRole. Conditions are
evaluated only where the attacker context decides them: the attacker has no MFA (so the AWS "force MFA"
policy blocks a sprayed password), and uses a compromised IAM user from their own network (so aws:SourceIp
ranges, aws:SourceVpc and aws:SourceVpce conditions are decided for users, not for roles used from a workload).
Any other conditional Deny is ignored and conditional Allow counts, so a path stays an upper bound to confirm,
not a proof. Bucket policies are read for same-account access (grants and explicit Denies).
"""
from __future__ import annotations

import fnmatch
import heapq
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from aisec.ai import workloads as ai_workloads
from aisec.core.models import Finding, Severity
from aisec.core.sanitize import mermaid_label
from aisec.paths import netpol

FORMAT = "aisec-inventory"
STALE_KEY_DAYS = 90   # active access keys older than this are counted as an entry point (leak risk grows with age)
INTERNET, ADMIN = "internet", "admin"
K8S_ADMIN = "k8s-admin"  # cluster admin when a cluster and an AWS account share one graph (combine())
OPEN_CIDRS = {"0.0.0.0/0", "::/0"}
# Self-service privilege escalation when allowed on "*" (Rhino Security Labs' AWS IAM privesc methods).
PRIVESC_ACTIONS = [
    "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:AttachUserPolicy", "iam:AttachGroupPolicy",
    "iam:AttachRolePolicy", "iam:PutUserPolicy", "iam:PutGroupPolicy", "iam:PutRolePolicy", "iam:AddUserToGroup",
    "iam:UpdateAssumeRolePolicy", "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile",
]


@dataclass
class Edge:
    src: str
    dst: str
    technique: str
    cost: int
    fix: str
    remedy: dict | None = None   # Cloud Custodian resource / filters / actions that remove this move (when automatable)
    residual: tuple[str, int] | None = None   # (technique, cost) of what is left once the fix is applied


@dataclass
class AttackPath:
    target: str
    nodes: list[str]
    edges: list[Edge]

    @property
    def cost(self) -> int:
        return sum(e.cost for e in self.edges)

    def render(self, labels: dict[str, str]) -> str:
        return " -> ".join(labels.get(n, n) for n in self.nodes)


@dataclass
class AttackGraph:
    nodes: dict[str, dict] = field(default_factory=dict)   # id -> {kind, label, keys}
    edges: list[Edge] = field(default_factory=list)

    def add_node(self, nid: str, kind: str, label: str, keys: list[str] | None = None) -> None:
        self.nodes.setdefault(nid, {"kind": kind, "label": label, "keys": sorted({k for k in (keys or []) if k})})

    def add_edge(self, src: str, dst: str, technique: str, cost: int, fix: str, remedy: dict | None = None,
                 residual: tuple[str, int] | None = None) -> None:
        if src != dst:
            self.edges.append(Edge(src, dst, technique, cost, fix, remedy, residual))

    @property
    def labels(self) -> dict[str, str]:
        return {n: d["label"] for n, d in self.nodes.items()}

    def shortest(self, target: str, avoid: set[str] | None = None) -> AttackPath | None:
        avoid = avoid or set()
        out: dict[str, list[Edge]] = {}
        for e in self.edges:
            if e.src not in avoid and e.dst not in avoid:
                out.setdefault(e.src, []).append(e)
        best = {INTERNET: 0}
        prev: dict[str, Edge] = {}
        queue = [(0, INTERNET)]
        while queue:
            cost, node = heapq.heappop(queue)
            if node == target:
                break
            if cost > best.get(node, 1 << 30):
                continue
            for e in out.get(node, []):
                c = cost + e.cost
                if c < best.get(e.dst, 1 << 30):
                    best[e.dst], prev[e.dst] = c, e
                    heapq.heappush(queue, (c, e.dst))
        if target not in prev:
            return None
        edges, node = [], target
        while node != INTERNET:
            edges.append(prev[node])
            node = prev[node].src
        edges.reverse()
        return AttackPath(target, [INTERNET] + [e.dst for e in edges], edges)

    def admins(self) -> set[str]:
        return {n for n, d in self.nodes.items() if d["kind"] == "admin"}

    def paths(self) -> list[AttackPath]:
        found = []
        admins = self.admins()
        for nid in sorted(admins):
            p = self.shortest(nid)
            if p:
                found.append(p)
        for nid, d in self.nodes.items():
            if d["kind"] in ("bucket", "database", "secret", "node"):
                p = self.shortest(nid, avoid=admins)  # the route that does not need admin first
                if p:
                    found.append(p)
        return sorted(found, key=lambda p: (p.target not in admins, p.cost, len(p.edges)))


def choke_points(g: AttackGraph, top: int = 10) -> list[dict]:
    """Which single fix helps most? Remove the moves one fix removes, recompute every path, and rank the fixes by
    paths cut (admin counts 3) and paths made more expensive. Computed on the whole graph, so alternative routes
    are taken into account (a fix on a step that has a detour cuts nothing)."""
    labels = g.labels
    before = {p.target: p for p in g.paths()}
    groups: dict[str, list[Edge]] = {}
    for e in g.edges:
        if e.fix:
            groups.setdefault(e.fix, []).append(e)
    ranked = []
    for fix, edges in groups.items():
        removed = {id(e) for e in edges}
        kept = [e for e in g.edges if id(e) not in removed]
        kept += [Edge(e.src, e.dst, e.residual[0], e.residual[1], "") for e in edges if e.residual]
        after = {p.target: p for p in AttackGraph(g.nodes, kept).paths()}
        cut = [t for t in before if t not in after]
        costlier = [t for t in before if t in after and after[t].cost > before[t].cost]
        score = sum(3 if g.nodes[t]["kind"] == "admin" else 1 for t in cut) + 0.5 * len(costlier)
        if score:
            ranked.append({"fix": fix, "score": score, "cut": [labels[t] for t in cut],
                           "costlier": [f"{labels[t]} ({before[t].cost} -> {after[t].cost})" for t in costlier],
                           "automatable": any(e.remedy for e in edges)})
    return sorted(ranked, key=lambda r: (-r["score"], r["fix"]))[:top]


def _imdsv2_remedy(instance_id: str) -> dict:
    return {"resource": "aws.ec2", "filters": [{"InstanceId": instance_id}, {"MetadataOptions.HttpTokens": "optional"}],
            "actions": [{"type": "set-metadata-access", "tokens": "required"}]}


def custodian_policy(finding: Finding) -> tuple[str, str] | None:
    """(fix, Custodian policy YAML) for the first automatable step of an attack-path finding, or None.

    The filters pin the exact resource and its vulnerable state, so the same policy run again after the fix
    matches nothing: that is how the Executor verifies it."""
    import yaml

    from aisec.core.sanitize import is_safe_identifier

    for e in finding.raw.get("edges", []):
        remedy = e.get("remedy")
        if not remedy or remedy.get("kind") == "kubernetes":
            continue
        ids = [v for f in remedy["filters"] for k, v in f.items() if k != "type" and isinstance(v, str)]
        if not all(is_safe_identifier(v) for v in ids):
            return None  # never template unexpected characters into an executable policy
        name = re.sub(r"[^a-z0-9-]", "-", f"break-path-{remedy['resource'].split('.')[-1]}-{ids[0] if ids else 'x'}".lower())
        policy = {"name": name[:120], "resource": remedy["resource"], "filters": remedy["filters"],
                  "actions": remedy["actions"]}
        return e.get("fix", ""), yaml.safe_dump({"policies": [policy]}, sort_keys=False).strip()
    return None


_K8S_NAMESPACE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_K8S_NAME = re.compile(r"^[a-z0-9]([-a-z0-9.:]{0,251}[a-z0-9])?$")  # RBAC names may contain ':'
K8S_OPERATIONS = ("service-cluster-ip", "remove-binding-subject", "quarantine-pod", "release-pod")


def kubernetes_plan(finding: Finding) -> tuple[str, str] | None:
    """(fix, JSON plan) for the first Kubernetes step of an attack-path finding that can be fixed by an API call,
    or None. The plan names the cluster it was computed for; KubernetesExecutor refuses any other cluster, runs it
    as a server-side dry-run first, and verifies by rebuilding the graph: the step (from -> to) must be gone."""
    for e in finding.raw.get("edges", []):
        remedy = e.get("remedy") or {}
        if remedy.get("kind") != "kubernetes":
            continue
        for op in remedy["operations"]:
            subject = op.get("subject") or {}
            names = [op.get("name", ""), subject.get("name", "")] if op["op"] == "remove-binding-subject" \
                else [op.get("name", "")]
            spaces = [n for n in (op.get("namespace"), subject.get("namespace")) if n]
            if op["op"] not in K8S_OPERATIONS or not all(_K8S_NAME.match(n) for n in names) or \
                    not all(_K8S_NAMESPACE.match(n) for n in spaces):
                return None  # never send unexpected identifiers to the API
        plan = {"cluster": finding.raw.get("cluster", ""), "fix": e.get("fix", ""),
                "operations": remedy["operations"], "verify": {"from": e["from"], "to": e["to"]}}
        return e.get("fix", ""), json.dumps(plan, indent=1)
    return None


def quarantine_plan(finding: Finding) -> tuple[str, str] | None:
    """(fix, JSON plan) isolating the pod of a runtime alert, or None. Needs the cluster the pod was seen in
    (``raw["k8s"]``, set by aisec.ingest.falco.link_kubernetes) and a CNI that enforces NetworkPolicies."""
    k = finding.raw.get("k8s") or {}
    ns, pod = str(k.get("namespace", "")), str(k.get("pod", ""))
    if not (k.get("cluster") and k.get("enforcer") and _K8S_NAMESPACE.match(ns) and _K8S_NAME.match(pod)):
        return None
    fix = f"quarantine pod {ns}/{pod}: deny-all NetworkPolicy, pod taken out of its Service and ReplicaSet"
    plan = {"cluster": k["cluster"], "fix": fix, "operations": [{"op": "quarantine-pod", "namespace": ns, "name": pod}],
            "verify": {"quarantine": {"namespace": ns, "name": pod}},
            "rollback": [{"op": "release-pod", "namespace": ns, "name": pod}]}
    return fix, json.dumps(plan, indent=1)


def remediation_plan(finding: Finding) -> tuple[str, str, str] | None:
    """(kind, fix, policy) for the first automatable step of the path: a Custodian policy or a Kubernetes plan."""
    for e in finding.raw.get("edges", []):
        kind = (e.get("remedy") or {}).get("kind", "custodian" if e.get("remedy") else None)
        if kind == "kubernetes":
            plan = kubernetes_plan(Finding(**{**finding.__dict__, "raw": {**finding.raw, "edges": [e]}}))
            return ("kubernetes", *plan) if plan else None
        if kind == "custodian":
            policy = custodian_policy(Finding(**{**finding.__dict__, "raw": {**finding.raw, "edges": [e]}}))
            return ("custodian", *policy) if policy else None
    return None


# ---------------------------------------------------------------- IAM evaluation
# Statements of well-known AWS managed policies, used next to what recon read (or instead, if it could not read it).
MANAGED_STATEMENTS = {
    "AdministratorAccess": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    "PowerUserAccess": [{"Effect": "Allow", "NotAction": ["iam:*", "organizations:*", "account:*"], "Resource": "*"}],
    "AmazonS3FullAccess": [{"Effect": "Allow", "Action": ["s3:*", "s3-object-lambda:*"], "Resource": "*"}],
    "AmazonS3ReadOnlyAccess": [{"Effect": "Allow", "Action": ["s3:Get*", "s3:List*", "s3:Describe*"], "Resource": "*"}],
}
# Account admin = every one of these is allowed on "*" (a Deny, boundary or SCP on any of them is not admin).
ADMIN_PROBES = ("iam:AttachRolePolicy", "iam:CreateUser", "sts:AssumeRole", "ec2:RunInstances", "s3:GetObject",
                "kms:Decrypt")


def _as_list(v) -> list:
    return v if isinstance(v, list) else ([] if v is None else [v])


def _match(patterns: list, value: str, ignore_case: bool) -> bool:
    if ignore_case:
        return any(fnmatch.fnmatchcase(value.lower(), str(p).lower()) for p in patterns)
    return any(fnmatch.fnmatchcase(value, str(p)) for p in patterns)


def _applies(st: dict, action: str, resource: str) -> bool:
    if "Action" in st:
        ok = _match(_as_list(st["Action"]), action, True)
    elif "NotAction" in st:
        ok = not _match(_as_list(st["NotAction"]), action, True)
    else:
        return False
    if "Resource" in st:
        return ok and _match(_as_list(st["Resource"]), resource, False)
    if "NotResource" in st:
        return ok and not _match(_as_list(st["NotResource"]), resource, False)
    return ok


# What we know about the attacker's requests. Any principal: no MFA (stolen password, SSRF'd instance credentials,
# leaked keys). IAM users: also used from the attacker's own network (not your IP ranges, not your VPC). Roles reached
# through a workload may be used from inside it, so network conditions stay undecided for them.
ATTACKER_CONTEXT = {"aws:multifactorauthpresent": False}
EXTERNAL_CONTEXT = {"aws:multifactorauthpresent": False, "network": "external"}
_NETWORK_KEYS = ("aws:sourcevpc", "aws:sourcevpce")


def _verdict(base: str, if_exists: bool, key: str, values: list[str], ctx: dict) -> bool | None:
    if base == "Bool" and key in ctx:
        return ctx[key] in {v.lower() == "true" for v in values}
    if ctx.get("network") != "external":
        return None
    if key == "aws:sourceip" and base in ("IpAddress", "NotIpAddress"):
        anywhere = any(v in ("0.0.0.0/0", "::/0") for v in values)  # the attacker is outside any narrower range
        return anywhere if base == "IpAddress" else not anywhere
    if key in _NETWORK_KEYS:  # absent from requests made from the internet
        if base == "Null":
            return any(v.lower() == "true" for v in values)
        if base.startswith(("StringNot", "ArnNot")):
            return True
        if base.startswith(("String", "Arn")):
            return if_exists
    return None


def _condition(st: dict, ctx: dict = ATTACKER_CONTEXT) -> bool | None:
    """Does the statement's Condition hold for the attacker? True / False when every operator is decidable from
    the context (MFA; for external use also aws:SourceIp, aws:SourceVpc, aws:SourceVpce), None otherwise."""
    cond = st.get("Condition")
    if not cond:
        return True
    verdicts = []
    for op, pairs in cond.items():
        base, if_exists = op.removesuffix("IfExists"), op.endswith("IfExists")
        for key, values in pairs.items():
            verdicts.append(_verdict(base, if_exists, key.lower(), [str(v) for v in _as_list(values)], ctx))
    if False in verdicts:
        return False
    return True if all(v is True for v in verdicts) else None


def _decide(statements: list[dict], action: str, resource: str, deny_only: bool = False,
            ctx: dict = ATTACKER_CONTEXT) -> bool:
    """Explicit Deny wins, else any Allow. Conditions are evaluated only when the attacker context decides them;
    an undecidable conditional Deny is ignored and an undecidable conditional Allow counts, so the answer stays
    an upper bound. ``deny_only``: no Allow needed (an SCP list given without FullAWSAccess)."""
    allowed = deny_only
    for st in statements:
        if not _applies(st, action, resource):
            continue
        holds = _condition(st, ctx)
        if st.get("Effect") == "Deny":
            if holds is True:
                return False
        elif st.get("Effect") == "Allow" and holds is not False:
            allowed = True
    return allowed


def _identity(p: dict) -> list[dict]:
    extra = [st for name in p.get("policy_names", []) for st in MANAGED_STATEMENTS.get(name, [])]
    return list(p.get("statements", [])) + extra


def _can(p: dict, scps: list[dict], action: str, resource: str = "*", ctx: dict = ATTACKER_CONTEXT) -> bool:
    """Identity policies, then the permissions boundary, then the SCPs: all three must allow."""
    if not _decide(_identity(p), action, resource, ctx=ctx):
        return False
    if p.get("boundary") is not None and not _decide(p["boundary"], action, resource, ctx=ctx):
        return False
    if scps and not _decide(scps, action, resource, deny_only=not any(s.get("Effect") == "Allow" for s in scps),
                            ctx=ctx):
        return False
    return True


def _names_principal(st: dict, principal: dict, account: str) -> bool:
    """Does a resource-policy statement's Principal cover this principal (its ARN, its account, or anyone)?"""
    principals = st.get("Principal")
    if principals == "*":
        return True
    aws = _as_list((principals or {}).get("AWS"))
    who = {principal.get("arn", ""), f"arn:aws:iam::{account}:root", account, "*"}
    return any(a in who for a in aws)


def _bucket_read(p: dict, scps: list[dict], bucket: dict, account: str,
                 ctx: dict = ATTACKER_CONTEXT) -> str | None:
    """How this principal can read the bucket: "identity", "bucket policy", or None.

    Same account: an Allow in either the identity policies or the bucket policy is enough, an explicit
    (unconditional) Deny in either wins, SCPs always apply. A bucket-policy grant is not limited by the
    principal's permissions boundary here (upper bound)."""
    resource = f"arn:aws:s3:::{bucket['name']}/*"
    policy = [st for st in bucket.get("policy") or [] if _names_principal(st, p, account)]
    if any(st.get("Effect") == "Deny" and _condition(st, ctx) is True and _applies(st, "s3:GetObject", resource)
           for st in policy):
        return None
    if _can(p, scps, "s3:GetObject", resource, ctx):
        return "identity"
    if scps and not _decide(scps, "s3:GetObject", resource,
                            deny_only=not any(st.get("Effect") == "Allow" for st in scps), ctx=ctx):
        return None
    if any(st.get("Effect") == "Allow" and _condition(st, ctx) is not False
           and _applies(st, "s3:GetObject", resource) for st in policy):
        return "bucket policy"
    return None


GITHUB_OIDC = "token.actions.githubusercontent.com"
ORG_LIMITS = ("aws:principalorgid", "aws:principalaccount", "aws:sourceaccount", "aws:principalorgpaths")


def _condition_values(st: dict) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for cond in (st.get("Condition") or {}).values():
        for k, v in cond.items():
            out.setdefault(k.lower(), []).extend(str(x) for x in _as_list(v))
    return out


def trust_entry_points(role: dict, account: str) -> list[tuple[str, str, str, int, str]]:
    """Ways in through the role's trust policy that do not start from a principal of this account:
    (source node id, source label, technique, cost, fix)."""
    out = []
    name = role["name"]
    for st in role.get("trust") or []:
        if st.get("Effect") != "Allow":
            continue
        actions = [a.lower() for a in _as_list(st.get("Action"))]
        conds = _condition_values(st)
        principal = st.get("Principal")
        if any(fnmatch.fnmatchcase("sts:assumerole", a) for a in actions):
            aws = ["*"] if principal == "*" else _as_list((principal or {}).get("AWS") if isinstance(principal, dict) else [])
            if "*" in aws and not any(k in conds for k in ORG_LIMITS):
                out.append((INTERNET, "internet", "trust policy allows Principal * (any AWS account)", 1,
                            f"Restrict the trust policy of {name} to named principals"))
            for a in aws:
                m = re.match(r"^(?:arn:aws:iam::)?(\d{12})(?::|$)", a)
                if m and m.group(1) != account:
                    external = "sts:externalid" in conds
                    out.append((f"external:{m.group(1)}", f"external AWS account {m.group(1)}",
                                "cross-account trust " + ("with an ExternalId" if external
                                                          else "without an ExternalId (confused deputy)"),
                                2 if external else 1,
                                f"Review the cross-account trust of {name} (narrow the principal, require sts:ExternalId)"))
        if any(fnmatch.fnmatchcase("sts:assumerolewithwebidentity", a) for a in actions):
            federated = _as_list((principal or {}).get("Federated") if isinstance(principal, dict) else [])
            if any(f.endswith(GITHUB_OIDC) for f in federated):
                subs = conds.get(f"{GITHUB_OIDC}:sub", [])
                fix = (f"Pin the GitHub OIDC trust of {name} to one repository and branch "
                       f"({GITHUB_OIDC}:sub = repo:<org>/<repo>:ref:refs/heads/main)")
                if not subs or any(v in ("*", "repo:*") or v.startswith("repo:*") for v in subs):
                    out.append((INTERNET, "internet", "GitHub OIDC trust without a sub condition: any GitHub "
                                "Actions workflow, in any repository, can assume it", 1, fix))
                elif any(re.fullmatch(r"repo:[^/]+/\*(:.*)?", v) for v in subs):
                    org = next(v.split(":")[1].split("/")[0] for v in subs if re.fullmatch(r"repo:[^/]+/\*(:.*)?", v))
                    out.append((INTERNET, "internet", f"GitHub OIDC trust for every repository of {org}: any "
                                "workflow there (pull requests included) can assume it", 2, fix))
    return out


def _trusts_service(role: dict, service: str) -> bool:
    """Does the role trust an AWS service (lambda.amazonaws.com...)? Unknown trust = no (avoids an edge per role)."""
    for st in role.get("trust") or []:
        if st.get("Effect") == "Allow" and _match(_as_list(st.get("Action")), "sts:AssumeRole", True) and \
                service in _as_list((st.get("Principal") or {}).get("Service") if isinstance(st.get("Principal"), dict)
                                    else []):
            return True
    return False


def _trusts(role: dict, principal: dict, account: str) -> bool:
    """Does the role's trust policy let this principal assume it? Unknown trust (old inventory) = yes."""
    trust = role.get("trust")
    if trust is None:
        return True
    who = {principal.get("arn", ""), f"arn:aws:iam::{account}:root", account, "*"}
    for st in trust:
        if st.get("Effect") != "Allow" or not _match(_as_list(st.get("Action")), "sts:AssumeRole", True):
            continue
        principals = st.get("Principal")
        aws = principals if principals == "*" else _as_list((principals or {}).get("AWS"))
        if aws == "*" or any(a in who for a in _as_list(aws)):
            return True
    return False


# ---------------------------------------------------------------- inventory -> graph
# ---------------------------------------------------------------- Kubernetes
_RBAC = "rbac.authorization.k8s.io"


def _k8s_allows(rule: dict, verb: str, resource: str, group: str = "") -> bool:
    if rule.get("resourceNames"):
        return False  # limited to named objects: not a general capability (conservative here, upper bound elsewhere)
    verbs, resources, groups = rule.get("verbs") or [], rule.get("resources") or [], rule.get("apiGroups") or [""]
    return ("*" in verbs or verb in verbs) and ("*" in resources or resource in resources) and \
        ("*" in groups or group in groups)


def _k8s_grants(inv: dict, ns: str, sa: str, with_bindings: bool = False) -> list:
    """(scope, rules) granted to a service account: scope is a namespace, or "*" for cluster-wide bindings.
    with_bindings: (scope, rules, binding, direct) where direct = the service account itself is a subject."""
    groups = {"system:serviceaccounts", f"system:serviceaccounts:{ns}", "system:authenticated"}
    roles = {(r["namespace"], r["name"]): r["rules"] for r in inv.get("roles", [])}
    cluster_roles = {r["name"]: r["rules"] for r in inv.get("cluster_roles", [])}
    grants = []
    for b in inv.get("role_bindings", []) + inv.get("cluster_role_bindings", []):
        if not any((x.get("kind") == "ServiceAccount" and x.get("name") == sa and x.get("namespace", b["namespace"]) == ns)
                   or (x.get("kind") == "Group" and x.get("name") in groups) for x in b.get("subjects", [])):
            continue
        ref = b.get("role_ref", {})
        rules = roles.get((b["namespace"], ref.get("name")), []) if ref.get("kind") == "Role" else \
            cluster_roles.get(ref.get("name"), [])
        direct = any(x.get("kind") == "ServiceAccount" and x.get("name") == sa and x.get("namespace", b["namespace"]) == ns
                     for x in b.get("subjects", []))
        grants.append((b["namespace"] or "*", rules, b, direct) if with_bindings else (b["namespace"] or "*", rules))
    return grants


def _build_k8s(inv: dict, g: AttackGraph, admin: str = ADMIN) -> AttackGraph:
    cluster = inv.get("cluster", "")
    g.add_node(admin, "admin", f"cluster admin ({cluster})" if cluster else "cluster admin")
    node = "node:cluster"
    g.add_node(node, "node", "cluster node (container escape)")
    sas = {(a["namespace"], a["name"]): a for a in inv.get("service_accounts", [])}
    protected = inv.get("admission") or {}  # {namespace: why new escape pods are rejected}, see aisec.collectors.kubernetes.admission
    namespaces = {n["name"] for n in inv.get("namespaces", [])}
    admission_state = ("admission evaluated" if "admission" in inv
                       else "admission not evaluated: an admission policy may block it")

    def blocked(target_ns: str) -> bool:
        if target_ns == "*":
            return bool(namespaces) and namespaces <= protected.keys()
        return target_ns in protected

    for sec in inv.get("secrets", []):
        g.add_node(f"secret:k8s/{sec['namespace']}/{sec['name']}", "secret", f"secret {sec['namespace']}/{sec['name']}",
                   [f"k8s:{sec['namespace']}/{sec['name']}"])
    for (ns, name) in sas:
        g.add_node(f"sa:{ns}/{name}", "service-account", f"service account {ns}/{name}", [f"k8s:{ns}/{name}"])
    for p in inv.get("pods", []):
        pid = f"pod:{p['namespace']}/{p['name']}"
        g.add_node(pid, "pod", f"pod {p['namespace']}/{p['name']}",
                   [f"k8s:{p['namespace']}/{p['name']}", *(f"image:{i}" for i in p.get("images", []))])
        sa = sas.get((p["namespace"], p["service_account"]), {})
        automount = p.get("automount") if p.get("automount") is not None else sa.get("automount")
        mounted = p["token_mounted"] if "token_mounted" in p else automount is not False  # what the pod really has
        if mounted and f"sa:{p['namespace']}/{p['service_account']}" in g.nodes:
            g.add_edge(pid, f"sa:{p['namespace']}/{p['service_account']}", "service account token mounted in the pod "
                       "(readable after code execution)", 2,
                       f"Set automountServiceAccountToken: false on {p['namespace']}/{p['name']} if it does not call the API")
        if p.get("privileged") or p.get("host_path") or p.get("host_pid"):
            why = ", ".join(k for k, v in (("privileged", p.get("privileged")), ("hostPath", p.get("host_path")),
                                           ("hostPID", p.get("host_pid"))) if v)
            g.add_edge(pid, node, f"container escape to the node ({why})", 1,
                       f"Remove {why} from {p['namespace']}/{p['name']} and enforce the Kyverno / Pod Security baseline")
    for svc in inv.get("services", []):
        sid = f"k8s-svc:{svc['namespace']}/{svc['name']}"
        g.add_node(sid, "service", f"service {svc['namespace']}/{svc['name']}", [f"k8s:{svc['namespace']}/{svc['name']}"])
        if svc.get("exposed"):
            how = f"ingress {svc['ingress']}" if svc.get("ingress") else svc.get("type", "")
            remedy = {"kind": "kubernetes", "operations": [
                {"op": "service-cluster-ip", "namespace": svc["namespace"], "name": svc["name"]}]} \
                if svc.get("type") in ("LoadBalancer", "NodePort") and not svc.get("ingress") else None
            g.add_edge(INTERNET, sid, f"exposed Kubernetes service ({how})", 0,
                       f"Make {svc['namespace']}/{svc['name']} ClusterIP, or put authentication in front of it", remedy)
        selector = svc.get("selector") or {}
        for p in inv.get("pods", []):
            if selector and p["namespace"] == svc["namespace"] and selector.items() <= p.get("labels", {}).items():
                if not netpol.ingress_from_outside(inv, p, via_ingress=bool(svc.get("ingress")),
                                                   service_ports=svc.get("ports"))[0]:
                    continue  # isolated for ingress and no rule admits traffic from outside the cluster
                w = ai_workloads.classify(p)
                if w and w.risk == "code-execution":  # code execution by design, not through a bug
                    g.add_edge(sid, f"pod:{p['namespace']}/{p['name']}", f"{w.name} runs code for anyone who reaches "
                               f"it: {w.why}", 0, f"Require authentication on {w.name} in {p['namespace']}/{p['name']}")
                    continue
                g.add_edge(sid, f"pod:{p['namespace']}/{p['name']}", "the application in the pod is reachable", 1, "")
    for (ns, name) in sas:
        said, who = f"sa:{ns}/{name}", f"{ns}/{name}"
        grants = _k8s_grants(inv, ns, name)

        def can(verb: str, resource: str, group: str = "", where: str = "*") -> bool:
            return any((scope == "*" or scope == where) and _k8s_allows(r, verb, resource, group)
                       for scope, rules in grants for r in rules)

        if any(scope == "*" and _k8s_allows(r, "*", "*", "*") for scope, rules in grants for r in rules):
            admin_bindings = [b for scope, rules, b, direct in _k8s_grants(inv, ns, name, with_bindings=True)
                              if scope == "*" and direct and any(_k8s_allows(r, "*", "*", "*") for r in rules)]
            remedy = {"kind": "kubernetes", "operations": [
                {"op": "remove-binding-subject", "binding_kind": "ClusterRoleBinding", "name": b["name"],
                 "subject": {"kind": "ServiceAccount", "name": name, "namespace": ns}} for b in admin_bindings]} \
                if admin_bindings else None  # granted through a group: no automatic fix
            g.add_edge(said, admin, "bound to cluster-admin (* on *)", 0, f"Remove the cluster-admin binding of {who}",
                       remedy)
            continue
        if can("create", "clusterrolebindings", _RBAC) or can("bind", "clusterroles", _RBAC) or \
                can("escalate", "clusterroles", _RBAC) or can("impersonate", "users") or can("impersonate", "serviceaccounts"):
            g.add_edge(said, admin, "RBAC privilege escalation (bind / escalate / impersonate / create bindings)", 1,
                       f"Remove bind, escalate, impersonate and binding creation from {who}")
        for sec in inv.get("secrets", []):
            if can("get", "secrets", where=sec["namespace"]) or can("list", "secrets", where=sec["namespace"]):
                g.add_edge(said, f"secret:k8s/{sec['namespace']}/{sec['name']}", "read the secret through the API", 1,
                           f"Remove get / list on secrets from {who}")
        for p in inv.get("pods", []):
            if can("create", "pods/exec", where=p["namespace"]) and (p["namespace"], p["service_account"]) != (ns, name):
                g.add_edge(said, f"pod:{p['namespace']}/{p['name']}", "kubectl exec into the pod", 1,
                           f"Remove create on pods/exec from {who}")
        creatable = [t for t in sorted({n for n, _ in sas} | {"*"}) if can("create", "pods", where=t)]
        open_ns = [t for t in creatable if not blocked(t)]
        if open_ns:
            where = "any namespace" if "*" in open_ns else ", ".join(open_ns)
            g.add_edge(said, node, f"create a privileged / hostPath pod in {where} ({admission_state})", 2,
                       f"Remove create on pods from {who}, or enforce Pod Security baseline on {where}")
        hijacked = {(o_ns, o_name) for (o_ns, o_name) in sas for t in creatable
                    if (o_ns, o_name) != (ns, name) and (t == "*" or o_ns == t)}
        for (o_ns, o_name) in sorted(hijacked):  # admission does not restrict serviceAccountName
            g.add_edge(said, f"sa:{o_ns}/{o_name}", f"create a pod that mounts the token of {o_ns}/{o_name}", 2,
                       f"Remove create on pods from {who}")
    return g


# ---------------------------------------------------------------- Kubernetes <-> AWS
IRSA_ANNOTATION = "eks.amazonaws.com/role-arn"
_SUB_OPERATORS = ("stringequals", "stringlike", "forallvalues:stringequals", "foranyvalue:stringequals",
                  "forallvalues:stringlike", "foranyvalue:stringlike")


def combine(inventories: list[dict]) -> dict:
    """One graph for an AWS account and a Kubernetes cluster (EKS): pod -> IAM role moves are added."""
    if any(i.get("format") != FORMAT for i in inventories):
        raise ValueError("not an aisec inventory")
    aws = [i for i in inventories if i.get("cloud", "aws") == "aws"]
    k8s = [i for i in inventories if i.get("cloud") == "kubernetes"]
    if len(aws) > 1 or len(k8s) > 1 or len(aws) + len(k8s) != len(inventories):
        raise ValueError("combine at most one AWS inventory with at most one Kubernetes inventory")
    return {"format": FORMAT, "cloud": "combined", "parts": aws + k8s}


def _build_combined(inv: dict, g: AttackGraph) -> AttackGraph:
    aws = next((i for i in inv.get("parts", []) if i.get("cloud", "aws") == "aws"), None)
    k8s = next((i for i in inv.get("parts", []) if i.get("cloud") == "kubernetes"), None)
    if aws:
        _build_aws(aws, g)
    if k8s:
        _build_k8s(k8s, g, admin=K8S_ADMIN if aws else ADMIN)
    if aws and k8s:
        _bridge_k8s_aws(aws, k8s, g)
    return g


def irsa_trust(role: dict, issuer: str, namespace: str, service_account: str) -> str | None:
    """Why the role's trust policy accepts this service account's web identity token (IRSA), or None.
    issuer: the cluster's service-account issuer; empty = unknown (match on the service account only)."""
    host = issuer.removeprefix("https://").rstrip("/").lower()
    ident = f"system:serviceaccount:{namespace}:{service_account}"
    for st in role.get("trust") or []:
        if st.get("Effect") != "Allow" or not _match(_as_list(st.get("Action")), "sts:AssumeRoleWithWebIdentity", True):
            continue
        principal = st.get("Principal")
        federated = _as_list(principal.get("Federated")) if isinstance(principal, dict) else []
        for provider in (f.split("oidc-provider/", 1)[1].lower() for f in federated if "oidc-provider/" in f):
            if host and provider != host:
                continue
            subs = [str(v) for op, cond in (st.get("Condition") or {}).items() if op.lower() in _SUB_OPERATORS
                    for k, vals in cond.items() if k.lower() == f"{provider}:sub" for v in _as_list(vals)]
            if not subs:
                return f"the trust of {role['name']} has no sub condition: any service account of the cluster"
            if any(fnmatch.fnmatchcase(ident, v) for v in subs):
                return f"the trust of {role['name']} allows {ident}" + ("" if host else " (cluster issuer unknown)")
    return None


def _node_instance(node: dict, instances: list[dict]) -> dict | None:
    """The EC2 instance behind a Kubernetes node: providerID, else private IP, else private DNS name."""
    pid = node.get("provider_id", "")
    iid = pid.rsplit("/", 1)[-1] if pid.startswith("aws://") else ""
    for inst in instances:
        if iid and inst["id"] == iid:
            return inst
    addresses = set(node.get("addresses", []))
    return next((i for i in instances if i.get("private_ip") and i["private_ip"] in addresses), None) or \
        next((i for i in instances if i.get("private_dns") and i["private_dns"] == node.get("name")), None)


def _imds_remedy(instance: dict) -> dict:
    """IMDSv2 with hop limit 1. Only the settings that differ go in the action: Custodian's set-metadata-access
    skips an instance that already has any one of the requested values (found on the moto lab). The filters pin
    both weaknesses, so if a change ever left IMDSv1 enabled the verification run still matches (unverified)."""
    action: dict = {"type": "set-metadata-access"}
    if instance.get("imds_v1"):
        action["tokens"] = "required"
    if int(instance.get("hop_limit") or 1) >= 2:
        action["hop-limit"] = 1
    return {"resource": "aws.ec2", "filters": [{"InstanceId": instance["id"]}, {"or": [
        {"MetadataOptions.HttpTokens": "optional"},
        {"type": "value", "key": "MetadataOptions.HttpPutResponseHopLimit", "op": "gt", "value": 1}]}],
        "actions": [action]}


def _bridge_k8s_aws(aws: dict, k8s: dict, g: AttackGraph) -> None:
    account = aws.get("account", "")
    roles = {r["name"]: r for r in aws.get("roles", [])}
    issuer = k8s.get("oidc_issuer", "")

    def role_node(arn: str) -> str | None:
        parts = arn.split(":")
        name = arn.rsplit("/", 1)[-1]
        if len(parts) < 6 or (account and parts[4] != account) or f"role:{name}" not in g.nodes:
            return None
        return name

    # 1. IRSA: annotated service account + a trust policy that accepts its token
    for sa in k8s.get("service_accounts", []):
        name = role_node(sa.get("role_arn") or "")
        if not name or f"sa:{sa['namespace']}/{sa['name']}" not in g.nodes:
            continue
        why = irsa_trust(roles[name], issuer, sa["namespace"], sa["name"])
        if why:
            g.add_edge(f"sa:{sa['namespace']}/{sa['name']}", f"role:{name}",
                       f"IRSA: the service account token is exchanged for role {name} ({why})", 0,
                       f"Reduce the permissions of role {name} (IRSA of {sa['namespace']}/{sa['name']}) "
                       "and pin its trust to that service account")
    # 2. EKS Pod Identity associations of this cluster (matched on the API endpoint or the OIDC issuer)
    for cluster in aws.get("eks_clusters", []):
        same = urlparse(cluster.get("endpoint", "")).netloc == k8s.get("cluster") or \
            (issuer and cluster.get("oidc_issuer") == issuer)
        for a in cluster.get("pod_identity", []) if same else []:
            name = role_node(a.get("role_arn", ""))
            said = f"sa:{a['namespace']}/{a['service_account']}"
            if name and said in g.nodes:
                g.add_edge(said, f"role:{name}", f"EKS Pod Identity association: pods of this service account get role "
                           f"{name}", 0, f"Reduce the permissions of role {name} (Pod Identity of "
                           f"{a['namespace']}/{a['service_account']})")
    # 3. nodes are EC2 instances: root on the node, or a pod that reaches the metadata service, gets the node role
    instances = aws.get("instances", [])
    for node in k8s.get("nodes", []):
        inst = _node_instance(node, instances)
        if not inst or not inst.get("role") or f"role:{inst['role']}" not in g.nodes:
            continue
        role = f"role:{inst['role']}"
        g.add_edge("node:cluster", role, f"root on node {node['name']} (EC2 {inst['id']}) reads the node role from "
                   "the metadata service", 0, f"Reduce the permissions of node role {inst['role']} (give pods their "
                   "own role with IRSA / Pod Identity)")
        hop = int(inst.get("hop_limit") or 1)
        for pod in k8s.get("pods", []):
            if pod.get("node") != node["name"]:
                continue
            pid = f"pod:{pod['namespace']}/{pod['name']}"
            if pod.get("host_network"):
                g.add_edge(pid, role, "the pod uses the host network: it reaches the metadata service of node "
                           f"{node['name']} and reads role {inst['role']}", 1,
                           f"Remove hostNetwork from {pod['namespace']}/{pod['name']}")
            elif (inst.get("imds_v1") or hop >= 2) and netpol.egress_to(k8s, pod)[0]:
                why = "IMDSv1" if inst.get("imds_v1") else f"IMDSv2 with hop limit {hop}"
                g.add_edge(pid, role, f"the pod reads node role {inst['role']} from the metadata service ({why})", 1,
                           f"Require IMDSv2 with hop limit 1 on {inst['id']} (node {node['name']})",
                           _imds_remedy(inst))


def build_graph(inv: dict) -> AttackGraph:
    if inv.get("format") != FORMAT:
        raise ValueError("not an aisec inventory")
    g = AttackGraph()
    g.add_node(INTERNET, "internet", "internet")
    if inv.get("cloud") == "combined":
        return _build_combined(inv, g)
    if inv.get("cloud") == "kubernetes":
        return _build_k8s(inv, g)
    return _build_aws(inv, g)


def _build_aws(inv: dict, g: AttackGraph) -> AttackGraph:
    account = inv.get("account", "")
    g.add_node(ADMIN, "admin", f"account admin ({account})" if account else "account admin")
    sgs = {sg["id"]: sg for sg in inv.get("security_groups", [])}
    scps = [st for doc in inv.get("scps", []) for st in _as_list(doc)]
    scp_deny_only = not any(st.get("Effect") == "Allow" for st in scps)

    def open_ports(group_ids: list[str]) -> list[str]:
        ports = []
        for gid in group_ids:
            for rule in sgs.get(gid, {}).get("ingress", []):
                if OPEN_CIDRS & set(rule.get("cidrs", [])):
                    lo, hi = rule.get("from"), rule.get("to")
                    ports.append("all" if lo in (None, -1) else (str(lo) if lo == hi else f"{lo}-{hi}"))
        return ports

    principals: dict[str, dict] = {}
    for r in inv.get("roles", []):
        nid = f"role:{r['name']}"
        g.add_node(nid, "role", f"role {r['name']}", [r["name"], r.get("arn", "")])
        principals[nid] = r
        for src, label, technique, cost, fix in trust_entry_points(r, account):
            if src != INTERNET:
                g.add_node(src, "external", label)
                g.add_edge(INTERNET, src, "compromise of the external account (vendor / partner)", 3, "")
            g.add_edge(src, nid, technique, cost, fix)
    for u in inv.get("users", []):
        nid = f"user:{u['name']}"
        g.add_node(nid, "user", f"user {u['name']}", [u["name"], u.get("arn", "")])
        principals[nid] = u
        stale = [k for k in u.get("access_keys", []) if k.get("age_days", 0) >= STALE_KEY_DAYS]
        if stale:
            oldest = max(k["age_days"] for k in stale)
            g.add_edge(INTERNET, nid, f"long-lived access key ({oldest} days old): one leak from a laptop, a repository "
                       "or CI logs is enough", 3,
                       f"Rotate or delete the access keys of {u['name']}; prefer roles / SSO for people and workloads")
        if u.get("console") and not u.get("mfa"):
            g.add_edge(INTERNET, nid, "console password without MFA (password spraying / credential stuffing)", 2,
                       f"Enforce MFA for {u['name']} (or remove the console password)")
    for b in inv.get("buckets", []):
        nid = f"bucket:{b['name']}"
        g.add_node(nid, "bucket", f"bucket {b['name']}", [b["name"], f"arn:aws:s3:::{b['name']}"])
        if b.get("public"):
            g.add_edge(INTERNET, nid, "public bucket (ACL or policy)", 1,
                       f"Enable the S3 public access block on {b['name']} and remove public grants",
                       {"resource": "aws.s3", "filters": [{"Name": b["name"]}, {"type": "global-grants"}],
                        "actions": [{"type": "set-public-block"}, {"type": "delete-global-grants"}]})
        if _decide(scps, "s3:GetObject", f"arn:aws:s3:::{b['name']}/*", deny_only=scp_deny_only) if scps else True:
            g.add_edge(ADMIN, nid, "admin reads any bucket", 1, "")
    for d in inv.get("databases", []):
        nid = f"database:{d['id']}"
        g.add_node(nid, "database", f"database {d['id']}", [d["id"], d.get("arn", "")])
        if d.get("public"):
            g.add_edge(INTERNET, nid, "publicly accessible database (password guessing / DB CVEs)", 2,
                       f"Set PubliclyAccessible=false on {d['id']}",
                       {"resource": "aws.rds", "filters": [{"DBInstanceIdentifier": d["id"]}, {"PubliclyAccessible": True}],
                        "actions": [{"type": "set-public-access", "state": False}]})
        if _decide(scps, "rds:ModifyDBInstance", d.get("arn") or "*", deny_only=scp_deny_only) if scps else True:
            g.add_edge(ADMIN, nid, "admin resets the master password (rds:ModifyDBInstance)", 1, "")

    for prm in inv.get("parameters", []):
        nid = f"secret:ssm{prm['name'] if prm['name'].startswith('/') else '/' + prm['name']}"
        g.add_node(nid, "secret", f"SSM parameter {prm['name']}", [prm["name"], prm.get("arn", "")])
        if _decide(scps, "ssm:GetParameter", prm.get("arn") or "*", deny_only=scp_deny_only) if scps else True:
            g.add_edge(ADMIN, nid, "admin reads any parameter", 1, "")

    for sec in inv.get("secrets", []):
        nid = f"secret:{sec['name']}"
        g.add_node(nid, "secret", f"secret {sec['name']}", [sec["name"], sec.get("arn", "")])
        if _decide(scps, "secretsmanager:GetSecretValue", sec.get("arn") or "*", deny_only=scp_deny_only) if scps else True:
            g.add_edge(ADMIN, nid, "admin reads any secret", 1, "")
        for d in inv.get("databases", []):
            if sec.get("arn") and d.get("master_secret") == sec["arn"]:
                g.add_edge(nid, f"database:{d['id']}", "the secret holds the database master credentials", 1,
                           f"Rotate the master credentials of {d['id']} and scope who reads {sec['name']}")

    for fn in inv.get("functions", []):
        nid = f"function:{fn['name']}"
        g.add_node(nid, "function", f"function {fn['name']}", [fn["name"], fn.get("arn", "")])
        if fn.get("public"):
            g.add_edge(INTERNET, nid, "public function URL (AuthType NONE): any bug in its code is reachable", 2,
                       f"Set AuthType AWS_IAM on the function URL of {fn['name']} (or put it behind an authenticated API)")
        if fn.get("role") and f"role:{fn['role']}" in g.nodes:
            g.add_edge(nid, f"role:{fn['role']}", "execution role credentials (in the function's environment)", 1,
                       f"Reduce the permissions of role {fn['role']}")

    for api in inv.get("apis", []):
        if api.get("private"):
            continue  # PRIVATE endpoint: reachable only through a VPC endpoint
        open_methods = [m for m in api.get("methods", []) if m.get("auth", "NONE") == "NONE" and not m.get("api_key")
                        and m.get("function") and f"function:{m['function']}" in g.nodes]
        if not open_methods:
            continue
        aid = f"api:{api.get('name') or api['id']}"
        g.add_node(aid, "api", f"API {api.get('name') or api['id']}", [api["id"], api.get("name", "")])
        g.add_edge(INTERNET, aid, f"public {'HTTP' if api.get('kind') == 'http' else 'REST'} API (API Gateway)", 0, "")
        for m in open_methods:
            g.add_edge(aid, f"function:{m['function']}", f"unauthenticated {m['method']} {m['path']} invokes the function: "
                       "any bug in its code is reachable", 2,
                       f"Add an authorizer (IAM, Cognito or Lambda) to {m['method']} {m['path']} of {api.get('name') or api['id']}")

    for svc in inv.get("services", []):
        nid = f"service:{svc.get('cluster', '')}/{svc['name']}"
        g.add_node(nid, "service", f"ECS service {svc['name']}",
                   [svc["name"], svc.get("arn", ""), *(f"image:{i}" for i in svc.get("images", []))])
        ports = open_ports(svc.get("security_groups", []))
        if ports and svc.get("public_ip"):
            g.add_edge(INTERNET, nid, f"exposed task (port {', '.join(sorted(set(ports)))} open to the internet)", 1,
                       f"Disable assignPublicIp on {svc['name']} and put it behind a load balancer / restrict its security groups")
        if svc.get("role") and f"role:{svc['role']}" in g.nodes:
            g.add_edge(nid, f"role:{svc['role']}", "task role credentials from the container credentials endpoint "
                       "(an SSRF is enough: it has no token, unlike IMDSv2)", 1,
                       f"Reduce the permissions of task role {svc['role']}")

    for i in inv.get("instances", []):
        nid = f"instance:{i['id']}"
        g.add_node(nid, "instance", f"instance {i.get('name') or i['id']}",
                   [i["id"], i.get("arn", ""), *i.get("security_groups", [])])
        ports = open_ports(i.get("security_groups", []))
        if ports and i.get("public_ip"):
            g.add_edge(INTERNET, nid, f"exposed service (port {', '.join(sorted(set(ports)))} open to the internet)", 1,
                       f"Restrict the security group(s) of {i['id']} to known sources")
        if i.get("role") and f"role:{i['role']}" in g.nodes:
            if i.get("imds_v1"):
                g.add_edge(nid, f"role:{i['role']}", "instance credentials via IMDSv1 (an SSRF is enough)", 1,
                           f"Require IMDSv2 on {i['id']} (HttpTokens=required)", _imdsv2_remedy(i["id"]),
                           ("instance credentials from a compromised host (IMDSv2)", 3))
            else:
                g.add_edge(nid, f"role:{i['role']}", "instance credentials from a compromised host (IMDSv2)", 3,
                           f"Reduce the permissions of role {i['role']}")

    def publish(lb: dict) -> str:
        """Node for a load balancer and its moves to the instances / ECS services it forwards to."""
        lid = f"lb:{lb['name']}"
        if lid in g.nodes:
            return lid
        g.add_node(lid, "load-balancer", f"load balancer {lb['name']}", [lb["name"], lb.get("arn", ""), lb.get("dns", "")])
        targets = {t for tg in lb.get("target_groups", []) for t in tg.get("targets", [])}
        tg_arns = {tg["arn"] for tg in lb.get("target_groups", [])}
        reach = "the application behind it is reachable from the internet, without a public IP"
        for i in inv.get("instances", []):
            if i["id"] in targets:
                g.add_edge(lid, f"instance:{i['id']}", reach, 1,
                           f"Make {lb['name']} internal, or put authentication / a WAF in front of {i.get('name') or i['id']}")
        for svc in inv.get("services", []):
            if tg_arns & set(svc.get("target_groups", [])):
                g.add_edge(lid, f"service:{svc.get('cluster', '')}/{svc['name']}", reach, 1,
                           f"Make {lb['name']} internal, or put authentication / a WAF in front of {svc['name']}")
        return lid

    for lb in inv.get("load_balancers", []):
        if lb.get("scheme") != "internet-facing":
            continue
        if lb.get("security_groups") and not open_ports(lb["security_groups"]):
            continue  # an ALB whose security groups do not let the internet in
        ports = ", ".join(str(p) for p in lb.get("ports", [])) or "?"
        kind = f"{lb['type']} " if lb.get("type") else ""
        g.add_edge(INTERNET, publish(lb), f"internet-facing {kind}load balancer (port {ports})", 0, "")

    lbs_by_dns = {lb.get("dns", "").lower(): lb for lb in inv.get("load_balancers", []) if lb.get("dns")}
    buckets = {b["name"] for b in inv.get("buckets", [])}
    for dist in inv.get("distributions", []):
        if not dist.get("enabled", True):
            continue
        did = f"cdn:{dist['id']}"
        g.add_node(did, "cdn", f"CloudFront {dist.get('domain') or dist['id']}", [dist["id"], dist.get("domain", "")])
        g.add_edge(INTERNET, did, "public CloudFront distribution", 0, "")
        for origin in dist.get("origins", []):
            if origin.get("id") in dist.get("restricted_origins", []):
                continue  # every behavior for this origin requires signed URLs / cookies
            domain = origin.get("domain", "").lower()
            m = re.match(r"^(.+?)\.s3[.-]", domain)
            if m and origin.get("access_control") and m.group(1) in buckets:
                g.add_edge(did, f"bucket:{m.group(1)}", "served by the CDN through origin access control: private to "
                           "scanners, public to anyone with the URL", 1,
                           f"Require signed URLs / cookies for {m.group(1)} on {dist['id']}, or remove it from the distribution")
            elif domain in lbs_by_dns:
                lb = lbs_by_dns[domain]
                g.add_edge(did, publish(lb), "CDN origin" + (" (VPC origin: an internal load balancer)"
                                                             if lb.get("scheme") != "internet-facing" else ""), 0,
                           f"Restrict {dist['id']} or put authentication / a WAF in front of {lb['name']}")

    for kind, items in (("function", inv.get("functions", [])), ("service", inv.get("services", []))):
        for w in items:
            names = w.get("secret_env") or []
            wid = f"function:{w['name']}" if kind == "function" else f"service:{w.get('cluster', '')}/{w['name']}"
            if not names or wid not in g.nodes:
                continue
            sid = f"secret:env/{w['name']}"
            shown = ", ".join(names[:4]) + (", ..." if len(names) > 4 else "")
            g.add_node(sid, "secret", f"plaintext credentials of {w['name']} ({shown})", [w["name"]])
            g.add_edge(wid, sid, "credentials in plaintext environment variables: any code execution or "
                       "configuration read exposes them", 1,
                       f"Move {shown} of {w['name']} to Secrets Manager / SSM SecureString and read them at runtime")

    for i in inv.get("instances", []):
        kinds = i.get("userdata_secrets") or []
        if not kinds or f"instance:{i['id']}" not in g.nodes:
            continue
        sid = f"secret:userdata/{i['id']}"
        g.add_node(sid, "secret", f"credentials in the user data of {i.get('name') or i['id']} ({', '.join(kinds)})",
                   [i["id"]])
        g.add_edge(f"instance:{i['id']}", sid, "credentials in the instance user data, served by the metadata service"
                   + (" (IMDSv1: an SSRF is enough)" if i.get("imds_v1") else " (IMDSv2: needs code execution)"),
                   1 if i.get("imds_v1") else 3,
                   f"Remove the credentials from the user data of {i['id']} (Secrets Manager / SSM at boot), rotate them",
                   _imdsv2_remedy(i["id"]) if i.get("imds_v1") else None,
                   ("credentials in the instance user data (IMDSv2: needs code execution)", 3) if i.get("imds_v1") else None)

    workloads = [(f"instance:{i['id']}", i.get("security_groups", [])) for i in inv.get("instances", [])]
    workloads += [(f"service:{v.get('cluster', '')}/{v['name']}", v.get("security_groups", []))
                  for v in inv.get("services", [])]
    for d in inv.get("databases", []):
        allowed: set[str] = set()
        for gid in d.get("security_groups", []):
            for rule in sgs.get(gid, {}).get("ingress", []):
                lo, hi, port = rule.get("from"), rule.get("to"), d.get("port")
                if port is None or lo in (None, -1) or (lo or 0) <= port <= (hi if hi not in (None, -1) else lo):
                    allowed.update(rule.get("source_groups", []))
        for wid, groups in workloads:
            if allowed & set(groups) and wid in g.nodes:
                g.add_edge(wid, f"database:{d['id']}", "network access to the database port from this workload "
                           "(database credentials are often on the host)", 2,
                           f"Allow only the workloads that need {d['id']} in its security group")

    for nid, p in principals.items():
        who = p["name"]
        ctx = EXTERNAL_CONTEXT if nid.startswith("user:") else ATTACKER_CONTEXT
        if all(_can(p, scps, a, ctx=ctx) for a in ADMIN_PROBES):
            g.add_edge(nid, ADMIN, "administrator permissions", 0, f"Replace administrator access of {who} with least privilege")
            continue
        action = next((a for a in PRIVESC_ACTIONS if _can(p, scps, a, ctx=ctx)), None)
        if action:
            g.add_edge(nid, ADMIN, f"privilege escalation via {action} on *", 1, f"Remove {action} on * from {who}")
        for other_id, other in principals.items():
            if other_id.startswith("role:") and other_id != nid and \
                    _can(p, scps, "sts:AssumeRole", other.get("arn") or "*", ctx=ctx) and _trusts(other, p, account):
                g.add_edge(nid, other_id, "sts:AssumeRole", 1, f"Restrict sts:AssumeRole of {who}")
        for fn in inv.get("functions", []):
            if fn.get("role") and f"role:{fn['role']}" in principals and fn["role"] != who and \
                    _can(p, scps, "lambda:UpdateFunctionCode", fn.get("arn") or "*", ctx=ctx):
                g.add_edge(nid, f"role:{fn['role']}", f"replace the code of function {fn['name']} "
                           "(lambda:UpdateFunctionCode) to act as its role", 1,
                           f"Remove lambda:UpdateFunctionCode on {fn['name']} from {who}")
        for nb in inv.get("sagemaker_notebooks", []):
            if nb.get("role") and f"role:{nb['role']}" in principals and nb["role"] != who and \
                    _can(p, scps, "sagemaker:CreatePresignedNotebookInstanceUrl", nb.get("arn") or "*", ctx=ctx):
                g.add_edge(nid, f"role:{nb['role']}", f"open SageMaker notebook {nb['name']} "
                           "(sagemaker:CreatePresignedNotebookInstanceUrl) and run code as its role", 1,
                           f"Remove sagemaker:CreatePresignedNotebookInstanceUrl on {nb['name']} from {who}")
        for other_id, other in principals.items():
            if not other_id.startswith("role:") or other_id == nid:
                continue
            for service, run, what, cost in (("lambda.amazonaws.com", "lambda:CreateFunction", "Lambda function", 1),
                                             ("sagemaker.amazonaws.com", "sagemaker:CreateNotebookInstance",
                                              "SageMaker notebook", 1),
                                             ("ecs-tasks.amazonaws.com", "ecs:RunTask", "ECS task", 1),
                                             ("ec2.amazonaws.com", "ec2:RunInstances", "EC2 instance", 2)):
                if _trusts_service(other, service) and _can(p, scps, "iam:PassRole", other.get("arn") or "*", ctx=ctx) \
                        and _can(p, scps, run, ctx=ctx):
                    g.add_edge(nid, other_id, f"pass role {other['name']} to a new {what} (iam:PassRole + {run})",
                               cost, f"Scope iam:PassRole of {who} to the roles it needs")
                    break
        for prm in inv.get("parameters", []):
            if _can(p, scps, "ssm:GetParameter", prm.get("arn") or "*", ctx=ctx):
                pid = f"secret:ssm{prm['name'] if prm['name'].startswith('/') else '/' + prm['name']}"
                g.add_edge(nid, pid, "ssm:GetParameter (SecureString, decrypted with WithDecryption)", 1,
                           f"Scope ssm:GetParameter of {who} to the parameters it needs")
        for sec in inv.get("secrets", []):
            if _can(p, scps, "secretsmanager:GetSecretValue", sec.get("arn") or "*", ctx=ctx):
                g.add_edge(nid, f"secret:{sec['name']}", "secretsmanager:GetSecretValue", 1,
                           f"Scope secretsmanager:GetSecretValue of {who} to the secrets it needs")
        for b in inv.get("buckets", []):
            how = _bucket_read(p, scps, b, account, ctx)
            if how == "identity":
                g.add_edge(nid, f"bucket:{b['name']}", "s3 read access", 1, f"Scope the S3 permissions of {who}")
            elif how == "bucket policy":
                g.add_edge(nid, f"bucket:{b['name']}", "s3 read access granted by the bucket policy", 1,
                           f"Remove {who} from the bucket policy of {b['name']}")
    return g


# ---------------------------------------------------------------- findings
def inventory_findings(inv: dict) -> list[Finding]:
    """Multi-step paths as findings (single-step exposures are already reported by the scanners)."""
    g = build_graph(inv)
    labels = g.labels
    chokes = choke_points(g, top=5)
    cluster = inv.get("cluster") or next((i.get("cluster", "") for i in inv.get("parts", [])
                                          if i.get("cloud") == "kubernetes"), "")  # where Kubernetes plans apply
    out = []
    for p in g.paths():
        if len(p.edges) < 2:
            continue
        kind = g.nodes[p.target]["kind"]
        to_admin = kind in ("admin", "node")  # node takeover: critical too
        fixes = [e.fix for e in p.edges if e.fix]
        steps = "\n".join(f"{n}. {labels[e.src]} -> {labels[e.dst]}: {e.technique}" for n, e in enumerate(p.edges, 1))
        out.append(Finding(
            source="attack-path",
            rule_id=f"path-to-{kind}",
            title=f"Attack path from the internet to {labels[p.target]} in {len(p.edges)} steps",
            severity=Severity.CRITICAL if to_admin else Severity.HIGH,
            resource=labels[p.target],
            location=" -> ".join(p.nodes),
            category="attack-path",
            description=steps,
            remediation="Break the chain at any step (the first one is usually cheapest): " + "; ".join(fixes),
            cloud=inv.get("cloud", "aws"),
            public=True,
            tags=["attack-path", "chained"],
            raw={"path": p.nodes, "cost": p.cost, "labels": {n: labels[n] for n in p.nodes}, "choke_points": chokes,
                 "cluster": cluster,
                 "keys": {n: g.nodes[n]["keys"] for n in p.nodes},
                 "edges": [{"from": e.src, "to": e.dst, "technique": e.technique, "fix": e.fix,
                            **({"remedy": e.remedy} if e.remedy else {})} for e in p.edges]},
        ))
    return out


_TOKEN = re.compile(r"[\s/:,]+")


def _on(key: str, f: Finding) -> bool:
    if not key or len(key) < 3:
        return False
    if key.startswith("image:"):  # container image of a workload: Trivy / Snyk report it as the target or location
        image = key[len("image:"):]
        return any(v == image or v.startswith(image + " ") or v.startswith(image + "@")
                   for v in (f.location, f.resource) if v)
    if key.startswith("k8s:"):  # namespace/name: bare names (default, debug...) are too common to match alone
        ref = re.escape(key[len("k8s:"):])
        return any(re.search(r"(?:^|[\s/:,])" + ref + r"(?:$|[\s/:,])", v) for v in (f.resource, f.location) if v)
    if key in (f.resource, f.location):
        return True
    tokens = set(_TOKEN.split(f.resource)) | set(_TOKEN.split(f.location))
    if key in tokens:
        return True
    # an ARN may be a prefix of the resource (arn:...:role/x -> arn:...:role/x/session) but not of a longer name
    return key.startswith("arn:") and bool(re.search(re.escape(key) + r"(?:$|[/:\s,])", f.resource))


def annotate(findings: list[Finding]) -> int:
    """Tag findings whose resource is a step of an attack path found in the same cycle."""
    paths = [f for f in findings if f.source == "attack-path"]
    n = 0
    for f in findings:
        if f.source == "attack-path":
            continue
        hits, critical = [], False
        for p in paths:
            for node, keys in p.raw.get("keys", {}).items():
                if node not in (INTERNET, ADMIN, K8S_ADMIN) and any(_on(k, f) for k in keys):
                    hits.append(p.resource)
                    critical |= p.severity == Severity.CRITICAL  # account/cluster admin or node takeover
                    break
        if hits:
            if "attack-path" not in f.tags:
                f.tags.append("attack-path")
            f.raw["attack_paths"] = sorted(set(hits))
            f.raw["attack_path_critical"] = critical
            n += 1
    return n


def mermaid(path_findings: list[Finding], max_paths: int = 5) -> str:
    """One Mermaid flowchart for the attack-path findings (GitHub renders it in the Markdown report)."""
    ids: dict[str, str] = {}
    lines = ["flowchart LR"]

    names = {n: label for f in path_findings for n, label in (f.raw.get("labels") or {}).items()}

    def node(n: str) -> str:
        if n not in ids:
            ids[n] = f"n{len(ids)}"
            text = mermaid_label(names.get(n, n))
            shape = ('(("{}"))' if n == INTERNET else '{{"{}"}}' if n in (ADMIN, K8S_ADMIN) else '["{}"]').format(text)
            lines.append(f"    {ids[n]}{shape}")
        return ids[n]

    seen = set()
    for f in [f for f in path_findings if f.source == "attack-path"][:max_paths]:
        for e in f.raw.get("edges", []):
            key = (e["from"], e["to"])
            if key in seen:
                continue
            seen.add(key)
            a, b = node(e["from"]), node(e["to"])
            lines.append(f'    {a} -->|"{mermaid_label(e.get("technique"), 48)}"| {b}')
    return "\n".join(lines) if len(lines) > 1 else ""
