"""Image registries of a cloud inventory: Amazon ECR, Azure Container Registry and Google Artifact Registry.

Whoever can write an image where your workloads take theirs runs code in them; whoever can read them has your code and
what was left in it. Read from the inventories of ``aisec recon aws``, ``azure`` and ``gcp``.
"""
from __future__ import annotations

from aisec.core.models import Finding, Severity
from aisec.paths.aws import EXTERNAL_CONTEXT, _applies, _as_list, _condition
from aisec.paths.gcp import READ_IMAGE, WRITE_IMAGE, Project
from aisec.paths.graph import INTERNET

SHOWN = 8


def _part(inv: dict, cloud: str) -> dict | None:
    """The inventory of one cloud: the inventory itself, or its part of a combined one."""
    return next((i for i in [inv, *inv.get("parts", [])] if (i.get("cloud") or "aws") == cloud and "parts" not in i), None)


def _listed(names: list[str]) -> str:
    return ", ".join(names[:SHOWN]) + (f" and {len(names) - SHOWN} more" if len(names) > SHOWN else "")


def _anyone(st: dict) -> bool:
    return st.get("Principal") == "*" or "*" in _as_list((st.get("Principal") or {}).get("AWS"))


def _open_to_anyone(policy: list[dict], action: str, arn: str) -> bool:
    """Allowed to every AWS account: a condition that is not known to hold for a stranger narrows the grant."""
    about = [st for st in policy if _applies(st, action, arn) and _anyone(st) and _condition(st, EXTERNAL_CONTEXT) is True]
    return any(st.get("Effect") == "Allow" for st in about) and not any(st.get("Effect") == "Deny" for st in about)


def _other_accounts(policy: list[dict], action: str, arn: str, account: str) -> list[str]:
    """The other AWS accounts a policy names and lets do ``action``."""
    found = set()
    for st in policy:
        if st.get("Effect") == "Allow" and _applies(st, action, arn) and isinstance(st.get("Principal"), dict):
            for who in _as_list(st["Principal"].get("AWS")):
                number = str(who).split(":")[4] if str(who).startswith("arn:") and str(who).count(":") >= 5 else str(who)
                if number.isdigit() and number != account:
                    found.add(number)
    return sorted(found)


def _ecr(inv: dict) -> list[Finding]:
    ecr, account, region = inv.get("ecr") or {}, inv.get("account", ""), inv.get("region", "")
    out: list[Finding] = []

    def add(rule, sev, title, text, res, fix, category="iam", public=False, tags=("aws",)):
        out.append(Finding(source="recon-aws", rule_id=rule, title=title, severity=sev, resource=res, public=public,
                           location=f"{account}/{region}", category=category, description=text, remediation=fix,
                           cloud="aws", account=account, tags=list(tags)))

    repositories = ecr.get("repositories") or []
    images = [i for s in inv.get("services", []) for i in s.get("images") or [] if "@sha256:" not in i]
    for r in repositories:
        name, arn, policy = r["name"], r.get("arn", ""), [*r.get("policy", []), *(ecr.get("registry_policy") or [])]
        if _open_to_anyone(policy, "ecr:PutImage", arn):
            add("aws-ecr-open-push", Severity.CRITICAL, f"Any AWS account can push images to {name}",
                "The policy allows ecr:PutImage to every principal, without a condition that narrows it. Whoever has an AWS "
                "account replaces the image your workloads pull, and runs code in them.", arn or name,
                "Name the accounts or the roles that push, and add aws:PrincipalOrgID when they are in your organization.",
                public=True)
        elif _open_to_anyone(policy, "ecr:BatchGetImage", arn):
            add("aws-ecr-open-pull", Severity.HIGH, f"Any AWS account can pull the images of {name}",
                "The policy allows ecr:BatchGetImage to every principal, without a condition that narrows it: your code, "
                "and any key left in a layer, is readable by whoever has an AWS account.", arn or name,
                "Name the accounts that pull, or add aws:PrincipalOrgID. For images meant for everybody, use Amazon ECR "
                "Public.", public=True)
        others = _other_accounts(policy, "ecr:PutImage", arn, account)
        if others:
            add("aws-ecr-other-account-push", Severity.MEDIUM, f"{len(others)} other AWS account(s) can push images to {name}",
                f"Allowed by its policy: {_listed(others)}. An intruder in one of these accounts replaces the images your "
                "workloads pull.", arn or name, "Check that each of these accounts is yours and still builds these images; "
                "name the role that pushes, not the whole account.")
    if ecr.get("public_repositories"):
        names = [r["name"] for r in ecr["public_repositories"]]
        add("aws-ecr-public", Severity.LOW, f"{len(names)} repository(ies) of Amazon ECR Public",
            f"Anyone pulls their images without an account: {_listed(names)}. Nothing is wrong when these images are meant "
            "to be published.", f"ecr-public {account}", "Check the list; delete what was published by mistake, and "
            "replace the keys its images held.", category="data", public=True)

    def pulled(r: dict) -> bool:   # by an ECS service, by its tag
        return any(i.partition(":")[0] == r.get("uri") for i in images)

    loose = [r for r in repositories if r.get("tags", "").startswith("MUTABLE")]
    if loose:
        used = [r["name"] for r in loose if pulled(r)]
        add("aws-ecr-tags-mutable", Severity.MEDIUM if used else Severity.LOW,
            f"The tags of {len(loose)} repository(ies) can be overwritten",
            f"{_listed([r['name'] for r in loose])}. Whoever can push puts another image behind a tag that is already "
            "deployed, and the next start of the workload takes it."
            + (f" Pulled by tag by an ECS service of this inventory: {_listed(used)}." if used else ""),
            f"ecr {account}/{region}", "Turn on tag immutability (aws ecr put-image-tag-mutability --image-tag-mutability "
            "IMMUTABLE), or deploy images by digest.", category="sca")
    idle = [r["name"] for r in repositories if r.get("scan") == "MANUAL"]
    if idle:
        add("aws-ecr-not-scanned", Severity.MEDIUM, f"The images of {len(idle)} repository(ies) are not scanned when they are pushed",
            f"{_listed(idle)}. No rule of the registry's scanning configuration covers them, so nobody is told about the "
            "known vulnerabilities of these images unless a scan is started by hand.", f"ecr {account}/{region}",
            "Add a scan-on-push filter that covers every repository, or turn on enhanced scanning (Amazon Inspector), "
            "which also looks again when a new vulnerability is published.", category="sca")
    bare = [r["name"] for r in repositories if (r.get("newest_image") or {}).get("signed") is False]
    if bare:
        add("aws-ecr-unsigned", Severity.LOW, f"The newest image of {len(bare)} repository(ies) is not signed",
            f"{_listed(bare)}. No signature is attached to it in the repository (Notation, AWS Signer or cosign): a cluster "
            "cannot tell it from an image somebody else pushed.", f"ecr {account}/{region}",
            "Sign the images as they are built, or turn on managed signing in Amazon ECR, and have the cluster refuse "
            "what is not signed.", category="sca")
    missing = [*(ecr.get("not_read") or []), *(f"the images of {r['name']}: too many to say which one is the newest"
                                               for r in repositories if (r.get("newest_image") or {}).get("in_part"))]
    if missing:
        add("aws-ecr-unreadable", Severity.INFO, f"{len(missing)} part(s) of Amazon ECR could not be read",
            "; ".join(missing[:SHOWN]) + ("; ..." if len(missing) > SHOWN else "") + ". Nothing is concluded from them.",
            f"ecr {account}/{region}", "Run the inventory with the AWS managed policy SecurityAudit.", category="sca",
            tags=("aws", "coverage"))
    return out


def _artifact_registry(inv: dict) -> list[Finding]:
    project, repositories = inv.get("project", ""), inv.get("repositories") or []
    who = Project(inv) if repositories else None
    out: list[Finding] = []

    def add(rule, sev, title, text, res, fix, category="sca", public=False):
        out.append(Finding(source="recon-gcp", rule_id=rule, title=title, severity=sev, resource=res, public=public,
                           location=project, category=category, description=text, remediation=fix, cloud="gcp",
                           account=project, tags=["gcp"]))

    for r in repositories:
        name, where = r["name"], ("repository", r["name"])
        if who.can(INTERNET, WRITE_IMAGE, where):
            add("gcp-registry-public-write", Severity.CRITICAL, f"Anyone can write to the repository {name}",
                "Its IAM policy gives allUsers or allAuthenticatedUsers a role that uploads artifacts. Whoever has a Google "
                "account replaces what your workloads take from it, and runs code in them.", f"repository {name}",
                "Remove allUsers and allAuthenticatedUsers from the policy; give the role to the service account that "
                "builds.", category="iam", public=True)
        elif who.can(INTERNET, READ_IMAGE, where):
            add("gcp-registry-public", Severity.HIGH, f"Anyone can read the repository {name}",
                "Its IAM policy gives allUsers or allAuthenticatedUsers a role that downloads artifacts: your code, and any "
                "key left in a layer, is readable by everyone. Nothing is wrong when it is meant to be published.",
                f"repository {name}", "Remove the public members; for what is meant to be published, keep a project of its "
                "own for it.", category="data", public=True)
    # a virtual repository holds nothing itself, and a remote one is a copy of somebody else's
    images = [r for r in repositories if r.get("format") == "DOCKER" and r.get("mode") in ("STANDARD", "")]
    loose = [r["name"] for r in images if not r.get("immutable_tags")]
    if loose:
        add("gcp-registry-tags-mutable", Severity.LOW, f"The image tags of {len(loose)} repository(ies) can be moved",
            f"{_listed(loose)}. Whoever can push puts another image behind a tag that is already deployed, and the next "
            "start of the workload takes it.", f"artifact registry {project}", "Turn on immutable tags (gcloud artifacts "
            "repositories update --immutable-tags), or deploy images by digest.")
    idle = [r["name"] for r in repositories if r.get("format") == "DOCKER" and r.get("scan") == "SCANNING_DISABLED"]
    if idle:
        add("gcp-registry-not-scanned", Severity.MEDIUM, f"The images of {len(idle)} repository(ies) are not scanned",
            f"{_listed(idle)}. Google does not look for known vulnerabilities in what is pushed there: scanning is off for "
            "the repository, or its API is not turned on in the project.", f"artifact registry {project}",
            "Turn on the Container Scanning API and vulnerability scanning on the repository, or scan the images in the "
            "pipeline that builds them.")
    return out


def _acr(inv: dict) -> list[Finding]:
    subscription, registries = inv.get("subscription", ""), inv.get("registries") or []
    out: list[Finding] = []

    def add(rule, sev, title, text, res, fix, category="iam", public=False):
        out.append(Finding(source="recon-azure", rule_id=rule, title=title, severity=sev, resource=res, public=public,
                           location=subscription, category=category, description=text, remediation=fix, cloud="azure",
                           account=subscription, tags=["azure"]))

    for r in registries:
        res = f"container registry {r['name']}"
        shut = r.get("public_network_access") == "Disabled" or r.get("default_action") == "Deny"
        if r.get("anonymous_pull"):
            add("azure-acr-anonymous-pull", Severity.MEDIUM if shut else Severity.HIGH,
                f"The {res} lets anyone pull" + (" from the networks it accepts" if shut else ""),
                "Anonymous pull holds for every repository of the registry: your code, and any key left in a layer, is "
                "readable without an account" + (" by whoever is on a network the registry accepts." if shut else
                                                 ". Nothing is wrong when all of it is meant to be published."),
                res, "Turn anonymous pull off (az acr update --anonymous-pull-enabled false); for what is meant to be "
                "published, keep a registry of its own for it.", category="data", public=not shut)
        if r.get("admin_user"):
            add("azure-acr-admin-user", Severity.MEDIUM, f"The admin account of the {res} is on",
                "One name and two passwords that everyone shares, with the right to push and pull everything: nothing says "
                "who used them, and Microsoft Entra ID does not govern them. Microsoft means this account mainly for tests.", res,
                "Turn it off (az acr update --admin-enabled false) and give AcrPull and AcrPush to the identities of the "
                "workloads and of the pipeline.")
    if registries and inv.get("image_scan") is False:
        add("azure-acr-not-scanned", Severity.MEDIUM, f"The images of {len(registries)} registry(ies) are not scanned",
            f"{_listed([r['name'] for r in registries])}. No Defender for Cloud plan of the subscription looks for known "
            "vulnerabilities in registry images.", f"subscription {subscription}",
            "Turn on the vulnerability assessment of registry images in the Defender for Containers or Defender CSPM plan, "
            "or scan the images in the pipeline that builds them.", category="sca")
    return out


def parse(inv: dict) -> list[Finding]:
    aws, azure, gcp = _part(inv, "aws"), _part(inv, "azure"), _part(inv, "gcp")
    return [*(_ecr(aws) if aws else []), *(_acr(azure) if azure else []), *(_artifact_registry(gcp) if gcp else [])]
