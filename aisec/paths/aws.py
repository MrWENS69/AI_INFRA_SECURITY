"""AWS moves and IAM evaluation: identity and resource policies, permission boundaries, SCPs, conditions, role
trust (federation, GitHub OIDC, cross-account), and the AWS part of the graph.
"""
from __future__ import annotations

import fnmatch
import re

from aisec.paths.graph import ADMIN, INTERNET, OPEN_CIDRS, AttackGraph
from aisec.paths.remedies import _imdsv2_remedy

STALE_KEY_DAYS = 90   # active access keys older than this are counted as an entry point (leak risk grows with age)


# Self-service privilege escalation when allowed on "*" (Rhino Security Labs' AWS IAM privesc methods).
PRIVESC_ACTIONS = [
    "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:AttachUserPolicy", "iam:AttachGroupPolicy",
    "iam:AttachRolePolicy", "iam:PutUserPolicy", "iam:PutGroupPolicy", "iam:PutRolePolicy", "iam:AddUserToGroup",
    "iam:UpdateAssumeRolePolicy", "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile",
]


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
        g.nodes[nid]["open_ports"] = sorted(set(ports)) if i.get("public_ip") else []
        g.nodes[nid]["names"] = [n for n in (i["id"], i.get("arn"), i.get("name")) if n]
        # aisec scan network --cloud-inventory: ports that answered from outside although no security group opens them
        seen = [str(p) for p in sorted((inv.get("observed_open") or {}).get(i["id"], []))]
        if seen and i.get("public_ip"):
            g.nodes[nid]["open_ports"] += seen
            g.add_edge(INTERNET, nid, f"port {', '.join(seen)} answers from the internet (network scan), though no "
                       "security group opens it", 1, f"Find what lets port {', '.join(seen)} of {i['id']} in "
                       "(NACL, host firewall, another device on the address) and close it")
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
