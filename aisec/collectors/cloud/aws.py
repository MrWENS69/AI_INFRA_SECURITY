"""Recon Agent: read-only inventory of an AWS account, written as an ``aisec-inventory`` snapshot.

Covers EC2, security groups, load balancers, CloudFront, API Gateway, IAM, S3, RDS, Secrets Manager (names only), Lambda, ECS and ECR. Only Describe/List/Get calls are made (the same read-only access a CSPM such as Prowler needs:
the ``SecurityAudit`` managed policy is enough). The snapshot feeds ``aisec.paths``.

    uv sync --extra aws
    uv run aisec recon aws --region eu-west-1 --out out/inventory.json                 # real account (read-only)
    uv run aisec recon aws --endpoint http://127.0.0.1:15000 --out out/inventory.json  # moto lab
"""
from __future__ import annotations

import base64
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from aisec.collectors.base import Context, as_list, register
from aisec.core.inventory import SECRET_NAME, write_inventory
from aisec.paths import FORMAT

log = logging.getLogger(__name__)
MAX_IMAGE_PAGES = 5   # pages of 1000 images read per repository of Amazon ECR, to find its newest image and its signature
SIGNATURE = re.compile(r"signature|cosign|sigstore", re.I)   # the artifact type of what signs an image
PUBLIC_GRANTEES = ("http://acs.amazonaws.com/groups/global/AllUsers",
                   "http://acs.amazonaws.com/groups/global/AuthenticatedUsers")


def _statements(doc: Any) -> list[dict]:
    if isinstance(doc, str):
        doc = json.loads(unquote(doc) if doc.lstrip().startswith("%7B") else doc)
    st = (doc or {}).get("Statement", [])
    return st if isinstance(st, list) else [st]


SECRET_VALUE = re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36}\b|\bxox[baprs]-|-----BEGIN [A-Z ]*PRIVATE KEY|"
                          r"://[^/\s:@]+:[^/\s@]+@")


USER_DATA_SECRETS = {
    "aws-access-key": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    "private-key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY"),
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
    "url-with-password": re.compile(r"://[^/\s:@]+:[^/\s@]+@"),
    "password-assignment": re.compile(r"(?i)\b\w*(password|passwd|secret|api_?key|token)\w*\s*[=:]\s*['\"]?[^\s'\"$]{6,}"),
}


def secret_env_names(env: dict) -> list[str]:
    """Names of environment variables that look like credentials (by name or by value). Values are never kept."""
    return sorted(k for k, v in (env or {}).items()
                  if SECRET_NAME.search(k) and v not in ("", None) or SECRET_VALUE.search(str(v or "")))


def _public_invoke(policy: list[dict]) -> bool:
    """A function URL with AuthType NONE answers anyone only if the resource policy allows Principal "*".
    The only condition that does not narrow it is lambda:FunctionUrlAuthType (what AWS adds itself)."""
    for st in policy:
        actions = st.get("Action") if isinstance(st.get("Action"), list) else [st.get("Action")]
        if st.get("Effect") != "Allow" or st.get("Principal") not in ("*", {"AWS": "*"}):
            continue
        if not any(str(a).lower() in ("lambda:invokefunctionurl", "lambda:*", "*") for a in actions):
            continue
        keys = {k.lower() for cond in (st.get("Condition") or {}).values() for k in cond}
        if keys <= {"lambda:functionurlauthtype"}:
            return True
    return False


class AwsRecon:
    def __init__(self, region: str = "us-east-1", endpoint: str | None = None, session=None,
                 scps: list[dict] | None = None):
        import boto3

        kw: dict = {"region_name": region}
        if endpoint:
            kw["endpoint_url"] = endpoint
        self.region = region
        self.endpoint = endpoint
        self.session = session or boto3.session.Session()
        self.client = lambda svc: self.session.client(svc, **kw)
        self._policy_cache: dict[str, list[dict]] = {}
        self.scps = scps or []  # SCP documents that apply to the account (read from the organization's management account)

    # ------------------------------------------------------------ helpers
    @staticmethod
    def _pages(client, op: str, key: str, **kw) -> list:
        out = []
        for page in client.get_paginator(op).paginate(**kw):
            out.extend(page.get(key, []))
        return out

    def _managed_statements(self, iam, arn: str) -> list[dict]:
        if arn not in self._policy_cache:
            try:
                version = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
                doc = iam.get_policy_version(PolicyArn=arn, VersionId=version)["PolicyVersion"]["Document"]
                self._policy_cache[arn] = _statements(doc)
            except Exception as exc:  # noqa: BLE001 - keep the inventory going, record what we could not read
                log.warning("cannot read policy %s: %s", arn, exc)
                self._policy_cache[arn] = []
        return self._policy_cache[arn]

    def _principal(self, iam, kind: str, name: str) -> dict:
        attached = iam.list_attached_role_policies if kind == "role" else iam.list_attached_user_policies
        inline_list = iam.list_role_policies if kind == "role" else iam.list_user_policies
        inline_get = iam.get_role_policy if kind == "role" else iam.get_user_policy
        key = {"RoleName": name} if kind == "role" else {"UserName": name}
        policies = attached(**key).get("AttachedPolicies", [])
        if kind == "user":
            for g in iam.list_groups_for_user(UserName=name).get("Groups", []):
                policies += iam.list_attached_group_policies(GroupName=g["GroupName"]).get("AttachedPolicies", [])
                for pn in iam.list_group_policies(GroupName=g["GroupName"]).get("PolicyNames", []):
                    doc = iam.get_group_policy(GroupName=g["GroupName"], PolicyName=pn)["PolicyDocument"]
                    policies.append({"PolicyName": pn, "_statements": _statements(doc)})
        statements: list[dict] = []
        for p in policies:
            statements += p.get("_statements") or self._managed_statements(iam, p["PolicyArn"])
        for pn in inline_list(**key).get("PolicyNames", []):
            statements += _statements(inline_get(**key, PolicyName=pn)["PolicyDocument"])
        out = {"policy_names": sorted({p["PolicyName"] for p in policies}), "statements": statements}
        details = iam.get_role(**key)["Role"] if kind == "role" else iam.get_user(**key)["User"]
        boundary = (details.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
        if boundary:
            out["boundary"] = self._managed_statements(iam, boundary)
        if kind == "role":
            out["trust"] = _statements(details.get("AssumeRolePolicyDocument") or {})
        return out

    def _user(self, iam, name: str) -> dict:
        try:
            iam.get_login_profile(UserName=name)
            console = True
        except iam.exceptions.NoSuchEntityException:
            console = False
        return {"console": console, "mfa": bool(iam.list_mfa_devices(UserName=name).get("MFADevices")),
                "access_keys": self._access_keys(iam, name), **self._principal(iam, "user", name)}

    @staticmethod
    def _unless_deleted(iam, kind: str, names, read) -> dict[str, dict]:
        """What ``read`` says of each name. One that was deleted since it was listed is left out. A second try tells it
        from one that lost a policy in the meantime."""
        out = {}
        for name in names:
            for last in (False, True):
                try:
                    out[name] = read(name)
                    break
                except iam.exceptions.NoSuchEntityException:
                    if last:
                        log.warning("%s %s was deleted while the inventory ran: left out", kind, name)
        return out

    # ------------------------------------------------------------ collectors
    def collect(self) -> dict:
        ec2, iam, s3, rds = (self.client(s) for s in ("ec2", "iam", "s3", "rds"))
        account = ""
        try:
            account = self.client("sts").get_caller_identity()["Account"]
        except Exception as exc:  # noqa: BLE001
            log.warning("sts: %s", exc)

        security_groups = []
        for sg in self._pages(ec2, "describe_security_groups", "SecurityGroups"):
            ingress = []
            for perm in sg.get("IpPermissions", []):
                cidrs = [r["CidrIp"] for r in perm.get("IpRanges", [])] + \
                        [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", [])]
                ingress.append({"proto": perm.get("IpProtocol"), "from": perm.get("FromPort"),
                                "to": perm.get("ToPort"), "cidrs": cidrs,
                                "source_groups": [g["GroupId"] for g in perm.get("UserIdGroupPairs", []) if g.get("GroupId")]})
            security_groups.append({"id": sg["GroupId"], "name": sg.get("GroupName", ""), "ingress": ingress})

        profile_roles: dict[str, str] = {}
        for prof in self._pages(iam, "list_instance_profiles", "InstanceProfiles"):
            if prof.get("Roles"):
                profile_roles[prof["Arn"]] = prof["Roles"][0]["RoleName"]

        instances = []
        for res in self._pages(ec2, "describe_instances", "Reservations"):
            for i in res.get("Instances", []):
                if (i.get("State") or {}).get("Name") == "terminated":
                    continue
                name = next((t["Value"] for t in i.get("Tags", []) if t["Key"] == "Name"), "")
                instances.append({
                    "id": i["InstanceId"], "name": name,
                    "security_groups": [g["GroupId"] for g in i.get("SecurityGroups", [])],
                    "public_ip": i.get("PublicIpAddress", ""),
                    "imds_v1": (i.get("MetadataOptions") or {}).get("HttpTokens", "optional") != "required",
                    "hop_limit": (i.get("MetadataOptions") or {}).get("HttpPutResponseHopLimit", 1),
                    "private_ip": i.get("PrivateIpAddress", ""), "private_dns": i.get("PrivateDnsName", ""),
                    "role": profile_roles.get((i.get("IamInstanceProfile") or {}).get("Arn", ""), ""),
                    "userdata_secrets": self._user_data_secrets(ec2, i["InstanceId"]),
                })

        listed = {r["RoleName"]: r["Arn"] for r in self._pages(iam, "list_roles", "Roles")
                  if not r["Path"].startswith("/aws-service-role/")}
        roles = [{"name": name, "arn": listed[name], **read} for name, read in
                 self._unless_deleted(iam, "role", listed, lambda name: self._principal(iam, "role", name)).items()]

        listed = {u["UserName"]: u["Arn"] for u in self._pages(iam, "list_users", "Users")}
        users = [{"name": name, "arn": listed[name], **read} for name, read in
                 self._unless_deleted(iam, "user", listed, lambda name: self._user(iam, name)).items()]

        buckets = []
        for b in s3.list_buckets().get("Buckets", []):
            policy = self._bucket_policy(s3, b["Name"])
            public = self._bucket_public(s3, b["Name"]) or any(
                st.get("Effect") == "Allow" and st.get("Principal") in ("*", {"AWS": "*"}) and not st.get("Condition")
                for st in policy) and not self._blocks_public_policy(s3, b["Name"])
            buckets.append({"name": b["Name"], "public": public, "policy": policy})

        functions = self._functions(self.client("lambda"))
        services = self._services(self.client("ecs"))
        load_balancers = self._load_balancers(self.client("elbv2"))
        apis = self._rest_apis(self.client("apigateway")) + self._http_apis(self.client("apigatewayv2"))
        distributions = self._distributions()

        databases = [{"id": d["DBInstanceIdentifier"], "arn": d.get("DBInstanceArn", ""),
                      "public": bool(d.get("PubliclyAccessible")), "engine": d.get("Engine", ""),
                      "port": (d.get("Endpoint") or {}).get("Port"),
                      "security_groups": [g["VpcSecurityGroupId"] for g in d.get("VpcSecurityGroups", [])],
                      "master_secret": (d.get("MasterUserSecret") or {}).get("SecretArn", "")}
                     for d in self._pages(rds, "describe_db_instances", "DBInstances")]
        secrets = [{"name": x["Name"], "arn": x["ARN"]}  # names and ARNs only: secret values are never read
                   for x in self._pages(self.client("secretsmanager"), "list_secrets", "SecretList")]
        parameters = [{"name": x["Name"], "type": x.get("Type", ""),  # SecureString names only, never decrypted
                       "arn": x.get("ARN") or f"arn:aws:ssm:{self.region}:{account}:parameter/{x['Name'].lstrip('/')}"}
                      for x in self._pages(self.client("ssm"), "describe_parameters", "Parameters")
                      if x.get("Type") == "SecureString"]

        ai = self._ai_services()
        return {"format": FORMAT, "cloud": "aws", "account": account, "region": self.region,
                "eks_clusters": self._eks_clusters(), "ecr": self._ecr(), **ai,
                "security_groups": security_groups, "instances": instances, "roles": roles, "users": users,
                "buckets": buckets, "databases": databases, "secrets": secrets, "parameters": parameters, "functions": functions, "services": services,
                "load_balancers": load_balancers, "apis": apis, "distributions": distributions,
                "scps": [_statements(d) for d in self.scps]}

    def _ai_services(self) -> dict:
        """SageMaker notebooks and models, Bedrock invocation logging and guardrails (None: could not be read)."""
        from botocore.exceptions import BotoCoreError, ClientError  # the aws extra

        out: dict = {"sagemaker_notebooks": [], "sagemaker_models": [],
                     "bedrock": {"invocation_logging": None, "guardrails": None, "custom_models": None}}
        try:
            sm = self.client("sagemaker")
            for nb in self._pages(sm, "list_notebook_instances", "NotebookInstances"):
                d = sm.describe_notebook_instance(NotebookInstanceName=nb["NotebookInstanceName"])
                out["sagemaker_notebooks"].append({
                    "name": d["NotebookInstanceName"], "arn": d.get("NotebookInstanceArn", ""),
                    "role": d.get("RoleArn", "").rsplit("/", 1)[-1], "direct_internet": d.get("DirectInternetAccess") == "Enabled",
                    "root_access": d.get("RootAccess", "Enabled") == "Enabled", "kms": bool(d.get("KmsKeyId")),
                    "subnet": d.get("SubnetId", "")})
            for m in self._pages(sm, "list_models", "Models"):
                d = sm.describe_model(ModelName=m["ModelName"])
                out["sagemaker_models"].append({
                    "name": d["ModelName"], "arn": d.get("ModelArn", ""),
                    "role": d.get("ExecutionRoleArn", "").rsplit("/", 1)[-1],
                    "network_isolation": bool(d.get("EnableNetworkIsolation")), "vpc": bool(d.get("VpcConfig"))})
        except (BotoCoreError, ClientError) as exc:
            log.info("SageMaker not listed: %s", exc)
        try:
            bd = self.client("bedrock")
            out["bedrock"]["invocation_logging"] = bool(bd.get_model_invocation_logging_configuration().get("loggingConfig"))
            out["bedrock"]["custom_models"] = len(bd.list_custom_models().get("modelSummaries", []))
            out["bedrock"]["guardrails"] = len(bd.list_guardrails().get("guardrails", []))
        except (BotoCoreError, ClientError) as exc:
            log.info("Bedrock not fully read: %s", exc)
        return out

    def _ecr(self) -> dict:
        """Amazon ECR: who the policies let in, whether a tag can be overwritten, when the images are scanned and
        whether the newest one is signed. ``not_read`` names what was refused: it is not an answer."""
        from botocore.exceptions import BotoCoreError, ClientError  # the aws extra

        out: dict = {"repositories": [], "public_repositories": None, "registry_policy": [], "scan_type": "", "not_read": []}

        def ask(what: str, fn, absent: str = ""):
            """The answer, or None; ``absent`` is the error that only says that there is none."""
            try:
                return fn()
            except (BotoCoreError, ClientError) as exc:
                code = getattr(exc, "response", {}).get("Error", {}).get("Code") or type(exc).__name__
                if code != absent:
                    out["not_read"].append(f"{what}: {code}")
                return None

        ecr = self.client("ecr")
        repositories = ask("the repositories", lambda: self._pages(ecr, "describe_repositories", "repositories"))
        if repositories:
            got = ask("the policy of the registry", ecr.get_registry_policy, "RegistryPolicyNotFoundException")
            out["registry_policy"] = _statements(got["policyText"]) if got else []
            got = ask("the scanning configuration", ecr.get_registry_scanning_configuration)
            out["scan_type"] = ((got or {}).get("scanningConfiguration") or {}).get("scanType", "")
            scans = {}
            names = [r["repositoryName"] for r in repositories]
            for i in range(0, len(names), 25):   # 25 is the most Amazon takes in one call
                got = ask("when the images are scanned", lambda i=i: ecr.batch_get_repository_scanning_configuration(
                    repositoryNames=names[i:i + 25]))
                scans |= {s["repositoryName"]: s.get("scanFrequency", "") for s in (got or {}).get("scanningConfigurations", [])}
            for r in repositories:
                name = r["repositoryName"]
                got = ask(f"the policy of {name}", lambda name=name: ecr.get_repository_policy(repositoryName=name),
                          "RepositoryPolicyNotFoundException")
                out["repositories"].append({
                    "name": name, "arn": r.get("repositoryArn", ""), "uri": r.get("repositoryUri", ""),
                    "tags": r.get("imageTagMutability", ""),
                    "tag_exceptions": [f.get("filter", "") for f in r.get("imageTagMutabilityExclusionFilters") or []],
                    "scan": scans.get(name, ""), "policy": _statements(got["policyText"]) if got else [],
                    "newest_image": ask(f"the images of {name}", lambda name=name: self._newest_image(ecr, name))})
        # Amazon ECR Public is one registry per account, asked in us-east-1 whatever the region of the inventory
        kw = {"region_name": "us-east-1", **({"endpoint_url": self.endpoint} if self.endpoint else {})}
        public = ask("the public repositories", lambda: self._pages(
            self.session.client("ecr-public", **kw), "describe_repositories", "repositories"))
        if public is not None:
            out["public_repositories"] = [{"name": r["repositoryName"], "uri": r.get("repositoryUri", "")} for r in public]
        return out

    @staticmethod
    def _newest_image(ecr, name: str) -> dict | None:
        """The image with a tag that was pushed last, and whether something in the repository signs it."""
        images, token = [], None
        for _ in range(MAX_IMAGE_PAGES):
            page = ecr.describe_images(repositoryName=name, maxResults=1000, **({"nextToken": token} if token else {}))
            images += page.get("imageDetails", [])
            token = page.get("nextToken")
            if not token:
                break
        signs = [i for i in images if SIGNATURE.search(i.get("artifactMediaType", ""))
                 or any(t.endswith(".sig") for t in i.get("imageTags") or [])]
        plain = [i for i in images if i.get("imageTags") and i not in signs and not i.get("subjectManifestDigest")
                 and not all(t.startswith("sha256-") for t in i["imageTags"])]
        if not plain or token:   # nothing to sign, or too many images to say which one is the newest
            return {"in_part": True} if token else None
        newest = max(plain, key=lambda i: i["imagePushedAt"])
        digest = newest.get("imageDigest", "")
        tag = digest.replace(":", "-") + ".sig"   # where cosign writes a signature that is not attached to the image
        return {"tags": sorted(newest["imageTags"])[:5], "digest": digest, "scan": (newest.get("imageScanStatus") or {}).get("status", ""),
                "signed": any(i.get("subjectManifestDigest") == digest or tag in (i.get("imageTags") or []) for i in signs)}

    def _eks_clusters(self) -> list[dict]:
        """EKS clusters: API endpoint and OIDC issuer (to match `aisec recon k8s`), Pod Identity associations."""
        from botocore.exceptions import BotoCoreError, ClientError  # the aws extra

        out = []
        try:
            eks = self.client("eks")
            names = self._pages(eks, "list_clusters", "clusters")
        except (BotoCoreError, ClientError) as exc:
            log.info("EKS not listed: %s", exc)
            return out
        for name in names:
            cluster = eks.describe_cluster(name=name)["cluster"]
            associations = []
            try:
                for a in self._pages(eks, "list_pod_identity_associations", "associations", clusterName=name):
                    d = eks.describe_pod_identity_association(clusterName=name,
                                                              associationId=a["associationId"])["association"]
                    associations.append({"namespace": d["namespace"], "service_account": d["serviceAccount"],
                                         "role_arn": d["roleArn"]})
            except (BotoCoreError, ClientError) as exc:  # older API / not allowed: IRSA still works
                log.info("EKS Pod Identity associations of %s not listed: %s", name, exc)
            out.append({"name": name, "endpoint": cluster.get("endpoint", ""),
                        "oidc_issuer": ((cluster.get("identity") or {}).get("oidc") or {}).get("issuer", ""),
                        "pod_identity": associations})
        return out

    @staticmethod
    def _access_keys(iam, user: str) -> list[dict]:
        """Active access keys: age and days since last use (key ids are not kept)."""
        now = datetime.now(timezone.utc)
        out = []
        for key in iam.list_access_keys(UserName=user).get("AccessKeyMetadata", []):
            if key.get("Status") != "Active":
                continue
            last = None
            try:
                used = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])["AccessKeyLastUsed"].get("LastUsedDate")
                last = (now - used).days if used else None
            except Exception:  # noqa: BLE001
                pass
            out.append({"age_days": (now - key["CreateDate"]).days, "last_used_days": last})
        return out

    @staticmethod
    def _user_data_secrets(ec2, instance_id: str) -> list[str]:
        """Kinds of credentials found in the instance user data (kinds only, never the values)."""
        try:
            raw = ec2.describe_instance_attribute(InstanceId=instance_id, Attribute="userData")
            text = base64.b64decode((raw.get("UserData") or {}).get("Value") or "").decode("utf-8", "replace")
        except Exception:  # noqa: BLE001 - no permission, no user data, or binary (gzip) user data
            return []
        return sorted({kind for kind, rx in USER_DATA_SECRETS.items() if rx.search(text)})

    def _functions(self, lam) -> list[dict]:
        out = []
        for f in self._pages(lam, "list_functions", "Functions"):
            name = f["FunctionName"]
            auth = ""
            try:
                auth = lam.get_function_url_config(FunctionName=name).get("AuthType", "")
            except Exception:  # noqa: BLE001 - no function URL
                pass
            try:
                policy = _statements(lam.get_policy(FunctionName=name)["Policy"])
            except Exception:  # noqa: BLE001 - no resource policy
                policy = []
            out.append({"name": name, "arn": f.get("FunctionArn", ""), "role": f.get("Role", "").rsplit("/", 1)[-1],
                        "url_auth": auth, "public": auth == "NONE" and _public_invoke(policy),
                        "secret_env": secret_env_names((f.get("Environment") or {}).get("Variables") or {})})
        return out

    def _services(self, ecs) -> list[dict]:
        """ECS services: task role, public IP and security groups of their tasks (awsvpc network mode)."""
        out = []
        for cluster in self._pages(ecs, "list_clusters", "clusterArns"):
            arns = self._pages(ecs, "list_services", "serviceArns", cluster=cluster)
            for i in range(0, len(arns), 10):
                for svc in ecs.describe_services(cluster=cluster, services=arns[i:i + 10]).get("services", []):
                    net = (svc.get("networkConfiguration") or {}).get("awsvpcConfiguration") or {}
                    task_def = ecs.describe_task_definition(taskDefinition=svc["taskDefinition"])["taskDefinition"]
                    env = {e.get("name", ""): e.get("value", "") for c in task_def.get("containerDefinitions", [])
                           for e in c.get("environment", [])}
                    out.append({"name": svc["serviceName"], "cluster": cluster.rsplit("/", 1)[-1],
                                "arn": svc.get("serviceArn", ""),
                                "role": (task_def.get("taskRoleArn") or "").rsplit("/", 1)[-1],
                                "public_ip": net.get("assignPublicIp") == "ENABLED",
                                "security_groups": net.get("securityGroups", []),
                                "secret_env": secret_env_names(env),
                                "images": sorted({c.get("image", "") for c in task_def.get("containerDefinitions", [])
                                                  if c.get("image")}),
                                "target_groups": [lb["targetGroupArn"] for lb in svc.get("loadBalancers") or []
                                                  if lb.get("targetGroupArn")]})
        return out

    def _load_balancers(self, elb) -> list[dict]:
        """ALB / NLB: scheme, listener ports, security groups, and the targets of their target groups."""
        out = []
        for lb in self._pages(elb, "describe_load_balancers", "LoadBalancers"):
            arn = lb["LoadBalancerArn"]
            groups = []
            for tg in elb.describe_target_groups(LoadBalancerArn=arn).get("TargetGroups", []):
                health = elb.describe_target_health(TargetGroupArn=tg["TargetGroupArn"])
                groups.append({"arn": tg["TargetGroupArn"], "type": tg.get("TargetType", ""),
                               "targets": [d["Target"]["Id"] for d in health.get("TargetHealthDescriptions", [])]})
            out.append({"name": lb["LoadBalancerName"], "arn": arn, "scheme": lb.get("Scheme", ""),
                        "dns": lb.get("DNSName", ""),
                        "type": lb.get("Type", ""), "security_groups": lb.get("SecurityGroups", []),
                        "ports": sorted({ls["Port"] for ls in self._pages(elb, "describe_listeners", "Listeners",
                                                                         LoadBalancerArn=arn)}),
                        "target_groups": groups})
        return out

    def _rest_apis(self, gw) -> list[dict]:
        """API Gateway REST APIs: endpoint type, and per method its authorization and the Lambda it invokes."""
        out = []
        for api in self._pages(gw, "get_rest_apis", "items"):
            methods = []
            for res in self._pages(gw, "get_resources", "items", restApiId=api["id"], embed=["methods"]):
                for verb, m in (res.get("resourceMethods") or {}).items():
                    uri = (m.get("methodIntegration") or {}).get("uri", "")
                    fn = re.search(r":function:([A-Za-z0-9_-]+)", uri)
                    methods.append({"path": res.get("path", ""), "method": verb,
                                    "auth": m.get("authorizationType", "NONE"), "api_key": bool(m.get("apiKeyRequired")),
                                    "function": fn.group(1) if fn else ""})
            out.append({"id": api["id"], "name": api.get("name", ""), "methods": methods,
                        "private": "PRIVATE" in ((api.get("endpointConfiguration") or {}).get("types") or [])})
        return out

    def _http_apis(self, gw) -> list[dict]:
        """API Gateway v2 HTTP APIs: routes with their authorization type and the Lambda they integrate with."""
        out = []
        for api in self._pages(gw, "get_apis", "Items"):
            if api.get("ProtocolType") != "HTTP":
                continue
            functions = {}
            for integ in self._pages(gw, "get_integrations", "Items", ApiId=api["ApiId"]):
                fn = re.search(r":function:([A-Za-z0-9_-]+)", integ.get("IntegrationUri", ""))
                functions[integ["IntegrationId"]] = fn.group(1) if fn else ""
            methods = []
            for route in self._pages(gw, "get_routes", "Items", ApiId=api["ApiId"]):
                verb, _, path = route.get("RouteKey", "").partition(" ")
                target = route.get("Target", "").removeprefix("integrations/")
                methods.append({"path": path or verb, "method": verb if path else "ANY",
                                "auth": route.get("AuthorizationType", "NONE"), "api_key": False,
                                "function": functions.get(target, "")})
            out.append({"id": api["ApiId"], "name": api.get("Name", ""), "kind": "http", "methods": methods,
                        "private": False})  # custom domains can still publish an API whose default endpoint is off
        return out

    def _distributions(self) -> list[dict]:
        """CloudFront (global service): origins, whether they use origin access control, and the origins whose every
        cache behavior requires signed URLs / cookies."""
        import boto3

        kw = {"region_name": "us-east-1"}
        if self.endpoint:
            kw["endpoint_url"] = self.endpoint
        cf = self.session.client("cloudfront", **kw) if hasattr(self.session, "client") else boto3.client("cloudfront", **kw)
        out = []
        marker = None
        while True:
            page = cf.list_distributions(**({"Marker": marker} if marker else {}))["DistributionList"]
            for d in page.get("Items", []) or []:
                behaviors = [d.get("DefaultCacheBehavior") or {}] + list((d.get("CacheBehaviors") or {}).get("Items") or [])
                signed: dict[str, list[bool]] = {}
                for b in behaviors:
                    restricted = bool((b.get("TrustedSigners") or {}).get("Enabled")) or \
                        bool((b.get("TrustedKeyGroups") or {}).get("Enabled"))
                    signed.setdefault(b.get("TargetOriginId", ""), []).append(restricted)
                origins = [{"id": o["Id"], "domain": o.get("DomainName", ""), "s3": "S3OriginConfig" in o,
                            "access_control": bool(o.get("OriginAccessControlId")) or
                            bool((o.get("S3OriginConfig") or {}).get("OriginAccessIdentity"))}
                           for o in (d.get("Origins") or {}).get("Items", [])]
                out.append({"id": d["Id"], "domain": d.get("DomainName", ""), "enabled": d.get("Enabled", True),
                            "web_acl": bool(d.get("WebACLId")), "origins": origins,
                            "restricted_origins": sorted(o for o, flags in signed.items() if flags and all(flags))})
            if not page.get("IsTruncated"):
                return out
            marker = page.get("NextMarker")

    @staticmethod
    def _bucket_policy(s3, name: str) -> list[dict]:
        try:
            return _statements(s3.get_bucket_policy(Bucket=name)["Policy"])
        except Exception:  # noqa: BLE001 - NoSuchBucketPolicy, or no permission to read it
            return []

    @staticmethod
    def _blocks_public_policy(s3, name: str) -> bool:
        try:
            return bool(s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"].get(
                "RestrictPublicBuckets"))
        except Exception:  # noqa: BLE001 - no public access block configured
            return False

    @staticmethod
    def _bucket_public(s3, name: str) -> bool:
        try:
            block = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            if block.get("IgnorePublicAcls") and block.get("RestrictPublicBuckets"):
                return False
        except Exception:  # noqa: BLE001 - no public access block configured
            pass
        try:
            if any(g.get("Grantee", {}).get("URI") in PUBLIC_GRANTEES for g in s3.get_bucket_acl(Bucket=name)["Grants"]):
                return True
        except Exception as exc:  # noqa: BLE001
            log.warning("bucket acl %s: %s", name, exc)
        try:
            return bool(s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"])
        except Exception:  # noqa: BLE001 - no bucket policy
            return False


@register("recon-aws", keys={"region", "endpoint", "scps"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``recon-aws``: read-only AWS inventory -> attack paths (``endpoint`` for the moto lab, ``scps`` files)."""
    inv = AwsRecon(region=spec.get("region", "eu-west-1"), endpoint=spec.get("endpoint"),
                   scps=[json.loads(Path(f).read_text(encoding="utf-8")) for f in as_list(spec.get("scps"))]).collect()
    write_inventory(ctx.out, inv)
    return ctx.out
