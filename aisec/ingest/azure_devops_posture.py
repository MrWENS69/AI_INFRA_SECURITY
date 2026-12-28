"""``aisec recon azure-devops`` inventory -> findings: which policies hold the default branch, what the pipelines of the
project can reach, which secrets they can use and who can make them run, and what is sent in clear.

Azure DevOps protects a branch by policies: "You can't delete a branch with required policies configured, and all changes
must go through pull requests". A policy that is optional (not blocking), or turned off, holds nothing.
"""
from __future__ import annotations

from typing import Any

from aisec.core.inventory import names_a_secret
from aisec.core.models import Finding, Severity

FORMAT = "aisec-azure-devops-posture"
SOURCE = "azure-devops-posture"
MIN_REVIEWERS, NAMED_REVIEWERS = "fa4e907d-c16b-4a4c-9dfa-4906e5d171dd", "fd2167ab-b0be-447a-8ec8-39368250530e"
CHECKS = ("0609b952-1397-4640-95ec-e00a01b2c241", "cbdc66da-9728-4af8-aada-9a5a32e4a226")       # a build, a status
AFTER_A_PUSH = ("resetOnSourcePush", "requireVoteOnLastIteration", "requireVoteOnEachIteration")
LEARN = "https://learn.microsoft.com/azure/devops"


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def holds_secrets(group: dict) -> bool:
    return group.get("type") == "AzureKeyVault" or any(v.get("secret") for v in group.get("variables") or [])


def applies(policy: dict, repository: str, branch: str) -> bool:
    """Whether a policy holds the default ``branch`` of the repository: that branch by its name or by the start of its
    name, or "the default branch of each repository". One that names no branch (the size of a file, the length of a path)
    looks at what is pushed, and asks for no pull request."""
    for s in policy.get("scope") or []:
        kind, ref = str(s.get("matchKind") or "Exact").lower(), str(s.get("refName") or "")
        if s.get("repositoryId") not in (None, repository):
            continue
        if kind == "defaultbranch" or (ref and (branch.startswith(ref) if kind == "prefix" else ref == branch)):
            return True
    return False


def parse(inv: dict) -> list[Finding]:
    server = str(inv.get("server") or "")
    out: list[Finding] = []
    for project in inv.get("projects") or []:
        out += _Project(project, server).findings([h for h in inv.get("hooks") or [] if h.get("project") == project.get("id")])
    if inv.get("unreadable"):
        missing = inv["unreadable"]
        out.append(Finding(
            source=SOURCE, rule_id="azure-devops-posture-unreadable", severity=Severity.INFO, cloud="azure-devops",
            title=f"{len(missing)} part(s) of {server} could not be read", resource=f"azure-devops {server}", location=server,
            category="scm", description="Not checked with this token: " + "; ".join(missing[:40])
            + (f"; and {len(missing) - 40} more" if len(missing) > 40 else "") + ".",
            remediation="Use a personal access token that has not expired, with the scopes Code (read), Build (read), Variable "
                        "Groups (read), Service Connections (read) and Project and Team (read), of someone who can see the "
                        "settings of the project. To anyone else Azure DevOps sends its sign-in page.",
            tags=["azure-devops", "coverage"]))
    return out


class _Project:
    def __init__(self, data: dict, server: str):
        self.data, self.where = data, f"{server}/{data.get('name') or ''}"
        self.settings = data.get("pipeline_settings") or {}
        self.out: list[Finding] = []

    def add(self, rule: str, title: str, sev: Severity, description: str, remediation: str, at: str = "", category: str = "scm") -> None:
        self.out.append(Finding(
            source=SOURCE, rule_id=f"azure-devops-{rule}", title=title, severity=sev, description=description,
            remediation=remediation, resource=f"azure-devops project {self.where}", location=f"{self.where} {at}".strip(),
            category=category, cloud="azure-devops", tags=["azure-devops"]))

    def findings(self, hooks: list[dict]) -> list[Finding]:
        if self.data.get("visibility") == "public":
            self.add("project-public", "The project is public", Severity.LOW,
                     "Its code, its pipelines and their logs can be read without an account. Microsoft has retired public "
                     "projects, and turns those that exist into private ones from 2027.",
                     f"Project settings > Overview > Visibility: private, unless it is meant to be read by all "
                     f"({LEARN}/organizations/projects/make-project-public).")
        for r in self.data.get("repositories") or []:
            if not r.get("isDisabled") and r.get("defaultBranch"):       # an empty repository has none
                self.branch(r)
        self.token()
        for p in self.data.get("pipelines") or []:
            self.forks(p)
            self.clear(p, f"pipeline {p.get('name')}", "Edit the pipeline > Variables")
        for g in self.data.get("variable_groups") or []:
            self.group(g)
        for c in self.data.get("connections") or []:
            self.connection(c)
        for h in hooks:
            if h.get("clear") and not str(h.get("status") or "").lower().startswith("disabled"):
                self.add("webhook-http", f"A service hook sends over plain HTTP to {h['clear'][0]}", Severity.HIGH,
                         f"Each {h.get('eventType') or 'event'} of the project, and the password of the hook if it has one, go to "
                         f"{', '.join(h['clear'])} in clear.", "Project settings > Service hooks: use the https:// address of the "
                         "receiver, and change the password.", at=f"service hook {h.get('id')}", category="network")
        return self.out

    def branch(self, repository: dict) -> None:
        if self.data.get("policies") is None:
            return
        ref, name = str(repository["defaultBranch"]), repository.get("name")
        short = ref.removeprefix("refs/heads/")
        at, page = f"{name} branch {short}", f"Project settings > Repositories > {name} > Policies > {short}"
        docs = f"{LEARN}/repos/git/branch-policies"
        held = [p for p in self.data["policies"] if p.get("enabled") and p.get("blocking") and applies(p, str(repository.get("id")), ref)]
        if not held:
            self.add("branch-unprotected", f"Default branch {short} of {name} has no required policy", Severity.HIGH,
                     f"Whoever can contribute to the repository can push to {short} without a pull request: a stolen token, or an "
                     "AI agent that can write, is enough.",
                     f"{page}: require a minimum number of reviewers, and a build ({docs}).", at=at)
            return
        self.bypass(repository.get("bypass") or {}, short, str(name), at)
        reviewers = [p.get("settings") or {} for p in held if p.get("type") == MIN_REVIEWERS]
        if not reviewers and not any(p.get("type") == NAMED_REVIEWERS and not p.get("some_files") for p in held):
            self.add("merge-no-approval", f"A pull request into {short} of {name} needs no approval", Severity.LOW,
                     "Whoever can contribute to the repository can open a pull request and complete it alone.",
                     f"{page}: require a minimum number of reviewers ({docs}).", at=at)
        if reviewers and all(r.get("creatorVoteCounts") and (r.get("minimumApproverCount") or 0) < 2 for r in reviewers):
            self.add("self-approval", f"The author of a pull request into {short} of {name} can approve it", Severity.MEDIUM,
                     "One approval is required, and the vote of the author counts: one account, or one stolen token, is enough "
                     "to change the branch.", f"{page}: turn off \"Allow requestors to approve their own changes\" ({docs}).", at=at)
        elif reviewers and not any(r.get(k) for r in reviewers for k in AFTER_A_PUSH):
            self.add("approval-kept", f"An approval still counts after a new push, for {short} of {name}", Severity.LOW,
                     "Commits added to a pull request once it is approved are merged without anyone reading them.",
                     f"{page}, \"When new changes are pushed\": require an approval on the last iteration, or reset the votes ({docs}).",
                     at=at)
        built = any((p.get("repository") or {}).get("id") == repository.get("id") for p in self.data.get("pipelines") or [])
        if built and not any(p.get("type") in CHECKS for p in held):
            self.add("merge-no-checks", f"A pull request can be merged into {short} of {name} with a failed build", Severity.MEDIUM,
                     "The repository has a pipeline, and no policy requires it to pass: the tests and the security scans do not "
                     "hold a merge back.", f"{page}: add a required build validation ({docs}#build-validation).", at=at)

    def bypass(self, found: dict, short: str, name: str, at: str) -> None:
        """Who the required policies do not hold. Azure DevOps gives neither permission to any group by itself."""
        way = next((w for w in ("push", "merge") if found.get(w)), None)
        if way is None:
            return
        words = {"groups": ("group", "groups"), "accounts": ("account", "accounts"), "others": ("other identity", "other identities")}
        who = ", ".join(f"{n} {words[k][n != 1]}" for k in words if (n := found[way].get(k)))
        where = (f"Project settings > Repositories > {name} > Security: set \"Bypass policies when {'pushing' if way == 'push' else 'completing pull requests'}\" "
                 f"back to \"Not set\" for each of them, on the branch, the repository and the project ({LEARN}/repos/git/"
                 "set-git-repository-permissions#configure-policy-bypass-permissions).")
        if way == "push":
            self.add("policy-bypass", f"The policies of {short} of {name} do not hold {who}: a push goes past them", Severity.MEDIUM,
                     f"\"Bypass policies when pushing\" is allowed to {who}: with one of those accounts, or its token, a commit "
                     f"reaches {short} without a pull request, an approval or a build. A group counts for each of its members.",
                     where, at=at)
        else:
            self.add("policy-bypass", f"The policies of {short} of {name} do not hold {who} when a pull request is completed",
                     Severity.LOW, f"\"Bypass policies when completing pull requests\" is allowed to {who}: each can merge a pull "
                     "request without its approvals or its build. A group counts for each of its members.", where, at=at)

    def token(self) -> None:
        """What the access token of a job reaches. A setting that is not in the answer is not reported."""
        page = "Project settings > Pipelines > Settings"
        docs = f"{LEARN}/pipelines/process/access-tokens"
        wide = [label for key, label in (("enforceJobAuthScope", "non-release"), ("enforceJobAuthScopeForReleases", "release"))
                if self.settings.get(key) is False]
        if wide:
            self.add("job-token-organization", "The token of a pipeline can reach the other projects", Severity.MEDIUM,
                     f"The scope of the {' and '.join(wide)} pipelines is not limited to the project. A step that someone else "
                     "wrote, or a dependency it installs, can read what the build account can read in the whole organization.",
                     f"{page}: limit job authorization scope to current project, for {' and '.join(wide)} pipelines ({docs}).",
                     at="pipeline settings", category="iam")
        if self.settings.get("enforceReferencedRepoScopedToken") is False:
            self.add("job-token-all-repositories", "The token of a pipeline can reach every repository", Severity.MEDIUM,
                     "A pipeline can access any Azure DevOps repository in the projects it is authorized for, not only those it "
                     "checks out.", f"{page}: protect access to repositories in YAML pipelines ({docs}).",
                     at="pipeline settings", category="iam")
        if self.settings.get("enforceSettableVar") is False:
            self.add("queue-variables", "Any variable can be set by who starts a pipeline", Severity.LOW,
                     "Whoever can start a pipeline can create variables its author did not define, and override those of the "
                     "system: a value that a script uses as it is becomes a command.",
                     f"{page}: limit variables that can be set at queue time ({LEARN}/pipelines/security/inputs).",
                     at="pipeline settings", category="iam")

    def forks(self, pipeline: dict) -> None:
        s = self.settings
        refused = s.get("forkProtectionEnabled") and (s.get("buildsEnabledForForks") is False or s.get("enforceNoAccessToSecretsFromForks"))
        if refused or not any(f.get("enabled") and f.get("allowSecrets") for f in pipeline.get("forks") or []):
            return
        public = (pipeline.get("repository") or {}).get("private") is False
        self.add("fork-secrets", f"Pipeline {pipeline.get('name')} gives its secrets to pull requests from forks",
                 Severity.CRITICAL if public else Severity.HIGH,
                 ("The repository is public: anybody" if public else "Whoever can fork the repository") + " can open a pull request "
                 "whose code runs with the secret variables and the service connections of the pipeline, and send them away.",
                 "Edit the pipeline > Triggers > Pull request validation: turn off \"Make secrets available to builds of forks\", "
                 f"then change the secrets it had ({LEARN}/pipelines/repos/github#contributions-from-forks).",
                 at=f"pipeline {pipeline.get('name')}", category="secrets")

    def clear(self, item: dict, at: str, page: str) -> None:
        for v in item.get("variables") or []:
            if not v.get("secret") and names_a_secret(str(v.get("name") or "").replace(".", "_").replace("-", "_")):
                self.add("variable-secret", f"Variable {v['name']} looks like a secret, and is not kept as one", Severity.MEDIUM,
                         "The value of a variable that is not marked secret is shown to whoever can read the pipeline, and "
                         "returned by the API to a token that only reads. (aisec read the name, not the value.)",
                         f"{page}: mark {v['name']} as secret, and change its value.",
                         at=f"{at} variable {v['name']}", category="secrets")

    def group(self, group: dict) -> None:
        at = f"variable group {group.get('name')}"
        if group.get("type") != "AzureKeyVault":
            self.clear(group, at, f"Pipelines > Library > {group.get('name')}")
        if group.get("open"):
            self.add("variable-group-open", f"Every pipeline can use the secrets of {group.get('name')}", Severity.MEDIUM,
                     "The variable group holds secrets and is open to all the pipelines of the project: whoever can add a "
                     "pipeline, or change one, can read them.",
                     f"Pipelines > Library > {group.get('name')} > Pipeline permissions: restrict permission, and name the "
                     f"pipelines that need it ({LEARN}/pipelines/library/variable-groups).", at=at, category="iam")

    def connection(self, c: dict) -> None:
        name, at = c.get("name"), f"service connection {c.get('name')}"
        if c.get("open"):
            self.add("connection-open", f"Every pipeline can use the service connection {name}", Severity.MEDIUM,
                     f"The connection ({c.get('type')}) is open to all the pipelines of the project: whoever can add a pipeline, or "
                     "change one, acts with its account.",
                     f"Project settings > Service connections > {name} > Security: restrict permission, and name the pipelines "
                     f"that need it ({LEARN}/pipelines/library/service-endpoints).", at=at, category="iam")
        if str(c.get("url") or "").startswith("http://") and str(c.get("scheme") or "None") != "None":
            self.add("connection-http", f"The account of {name} is sent over plain HTTP", Severity.HIGH,
                     f"The pipelines sign in to {c['url']} in clear: its account can be read on the way.",
                     f"Project settings > Service connections > {name}: use the https:// address, and change the password.",
                     at=at, category="network")
        if str(c.get("type") or "").lower() == "azurerm" and c.get("scheme") == "ServicePrincipal":
            self.add("connection-long-lived", f"The service connection {name} signs in to Azure with a stored credential", Severity.LOW,
                     "A secret or a certificate of a service principal works from anywhere until it expires. With workload "
                     "identity federation there is none to steal.",
                     f"Project settings > Service connections > {name}: convert it to workload identity federation "
                     f"({LEARN}/pipelines/library/connect-to-azure).", at=at, category="iam")
