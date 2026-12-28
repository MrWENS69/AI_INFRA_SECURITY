"""``aisec recon bitbucket`` inventory -> findings: what the branch restrictions really hold back, which variables should be
secured, what is sent in clear.

Two things differ from the other forges, and no finding is made of them: "Pull requests from a forked repository don't
trigger the pipeline", and an access key grants "read-only access".
"""
from __future__ import annotations

import re
from typing import Any

from aisec.core.inventory import names_a_secret
from aisec.core.models import Finding, Severity

FORMAT = "aisec-bitbucket-posture"
SOURCE = "bitbucket-posture"
PERMISSIONS = "https://support.atlassian.com/bitbucket-cloud/docs/use-branch-permissions/"
CHECKS = "https://support.atlassian.com/bitbucket-cloud/docs/suggest-or-require-checks-before-a-merge/"
VARIABLES = "https://support.atlassian.com/bitbucket-cloud/docs/variables-and-secrets/"
WEBHOOKS = "https://support.atlassian.com/bitbucket-cloud/docs/manage-webhooks/"
FORKING = "https://support.atlassian.com/bitbucket-cloud/docs/set-repository-privacy-and-forking-options/"

APPROVALS = ("require_approvals_to_merge", "require_default_reviewer_approvals_to_merge", "require_review_group_approvals_to_merge")
CONDITIONS = APPROVALS + ("require_passing_builds_to_merge", "require_tasks_to_be_completed", "require_no_changes_requested",
                          "require_commits_behind", "require_all_dependencies_merged", "require_all_comments_resolved")


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def covers(restriction: dict, branch: str, model: dict | None) -> bool:
    """Whether a restriction is for this branch: by its name, where ``*`` is any text, or by its type."""
    if restriction.get("branch_match_kind") != "branching_model":
        pattern = str(restriction.get("pattern") or "")
        return re.fullmatch(".*".join(re.escape(p) for p in pattern.split("*")), branch, re.S) is not None
    kind = restriction.get("branch_type")
    if model is None:           # not read, which is said: nothing is claimed on it
        return True
    if kind in ("development", "production"):
        named = model.get(kind) or {}
        return bool(named) and (named.get("use_mainbranch") is True or named.get("name") == branch)
    return any(t.get("kind") == kind and t.get("prefix") and branch.startswith(str(t["prefix"])) for t in model.get("types") or [])


def parse(inv: dict) -> list[Finding]:
    server, workspace = str(inv.get("server") or ""), inv.get("workspace") or {}
    out = _Part("workspace", f"{server}/{workspace.get('name') or ''}", workspace).shared()
    for repository in inv.get("repositories") or []:
        out += _Part("repository", f"{server}/{repository.get('full_name') or ''}", repository).repository()
    if inv.get("unreadable"):
        missing = inv["unreadable"]
        out.append(Finding(
            source=SOURCE, rule_id="bitbucket-posture-unreadable", severity=Severity.INFO, cloud="bitbucket",
            title=f"{len(missing)} part(s) of the workspace {workspace.get('name')} could not be read",
            resource=f"bitbucket {server}/{workspace.get('name')}", location=f"{server}/{workspace.get('name')}", category="scm",
            description="Not checked with this token: " + "; ".join(missing[:40])
            + (f"; and {len(missing) - 40} more" if len(missing) > 40 else "") + ".",
            remediation="Use a token of an administrator of the repositories, with the scopes read:repository:bitbucket, "
                        "admin:repository:bitbucket (Bitbucket shows the branch restrictions with no other), "
                        "read:pipeline:bitbucket and read:webhook:bitbucket.",
            tags=["bitbucket", "coverage"]))
    return out


class _Part:
    """The findings of the workspace, or of one repository."""

    def __init__(self, kind: str, where: str, data: dict):
        self.kind, self.where, self.data = kind, where, data
        self.out: list[Finding] = []

    def add(self, rule: str, title: str, sev: Severity, description: str, remediation: str, at: str = "",
            category: str = "scm") -> None:
        self.out.append(Finding(
            source=SOURCE, rule_id=rule, title=title, severity=sev, description=description, remediation=remediation,
            resource=f"bitbucket {self.kind} {self.where}", location=f"{self.where} {at}".strip(), category=category,
            cloud="bitbucket", tags=["bitbucket"]))

    def shared(self) -> list[Finding]:
        """What the workspace and a repository both have."""
        for h in self.data.get("hooks") or []:
            at = f"webhook {h.get('uuid')}"
            if not h.get("active"):
                continue
            if str(h.get("url") or "").startswith("http://"):
                self.add("bitbucket-webhook-http", f"A webhook of the {self.kind} sends over plain HTTP", Severity.HIGH,
                         f"What happens in the {self.kind} goes to {h['url']} in clear.",
                         f"Settings > Webhooks: use the https:// address of the receiver ({WEBHOOKS}).", at=at, category="network")
            elif h.get("secret_set") is False:
                self.add("bitbucket-webhook-no-secret", f"A webhook of the {self.kind} has no secret", Severity.LOW,
                         f"{h.get('url')} cannot tell an event of Bitbucket from one that somebody else sends to the same "
                         "address: if it starts a build or an AI agent, whoever knows the address can start it.",
                         f"Settings > Webhooks: set a secret, and check it on the receiver ({WEBHOOKS}).", at=at)
        self.variables(self.data.get("variables"))
        return self.out

    def variables(self, found: list[dict] | None, of: str = "") -> None:
        for v in found or []:
            if not v.get("secured") and names_a_secret(str(v.get("name") or "")):
                self.add("bitbucket-variable-secret", f"Variable {v['name']} looks like a secret, and is not secured", Severity.MEDIUM,
                         "The API returns its value to a token that only reads, and nothing masks it in the logs of the "
                         "pipelines. (aisec read the name, not the value.)",
                         f"Add it again with 'Secured' checked, delete this one, and change the value ({VARIABLES}).",
                         at=f"{of}variable {v['name']}", category="secrets")

    def repository(self) -> list[Finding]:
        self.branch()
        for e in self.data.get("environments") or []:
            self.variables(e.get("variables"), of=f"environment {e.get('name')} ")
        if self.data.get("is_private") and self.data.get("fork_policy") == "allow_forks":
            self.add("bitbucket-public-forks", "A copy of this private repository can be made public", Severity.LOW,
                     "Its forks are not restricted: whoever can read it can fork it, and the fork can be public.",
                     f"Repository settings > Repository details > Forking: 'Allow only private forks', or 'No forks' ({FORKING}).",
                     at="forking")
        return self.shared()

    def branch(self) -> None:
        found, branch = self.data.get("restrictions"), str(self.data.get("main_branch") or "")
        if found is None or not branch:         # not read; or a repository without a commit
            return
        mine = [r for r in found if covers(r, branch, self.data.get("branching_model"))]
        kinds = {r.get("kind") for r in mine}
        at, page = f"branch {branch}", "Repository settings > Branch restrictions"
        project = (" The restrictions of the project hold its repositories too, and Bitbucket documents no request that lists "
                   "them: look there first.")
        if "push" not in kinds:
            self.add("bitbucket-branch-unprotected", f"The repository lets every writer push to {branch}", Severity.MEDIUM,
                     f"No restriction of the repository says who can write to {branch}: a change lands there without a pull "
                     "request, before a review and before a build. A stolen token, or an AI agent that can write, is enough."
                     + ("" if "force" in kinds else " Nor does one prevent rewriting its history.") + project,
                     f"{page}: add one for {branch}, with write access to nobody, or to specific people ({PERMISSIONS}).", at=at)
            return
        if "force" not in kinds:
            self.add("bitbucket-branch-force-push", f"The history of {branch} can be rewritten", Severity.LOW,
                     "Those who can write to it can also force a push, which can hide a malicious commit." + project,
                     f"{page} > {branch}: do not allow rewriting the branch history ({PERMISSIONS}).", at=at)
        required = kinds & set(CONDITIONS)
        if required and "enforce_merge_checks" not in kinds:
            self.add("bitbucket-merge-checks-advisory", f"The merge checks of {branch} only warn", Severity.MEDIUM,
                     f"{len(required)} condition(s) are set ({', '.join(sorted(required))}), and a pull request that does not "
                     "meet them can still be merged." + project,
                     f"{page} > {branch} > Merge settings: 'Prevent a merge with unresolved merge checks', which needs the "
                     f"Premium plan ({CHECKS}).", at=at)
        approved = any(r.get("kind") in APPROVALS and r.get("value") != 0 for r in mine)
        if not approved and "restrict_merges" not in kinds:
            self.add("bitbucket-merge-no-approval", f"A pull request into {branch} needs no approval", Severity.LOW,
                     "Whoever can write to the repository can open a pull request and merge it alone." + project,
                     f"{page} > {branch} > Merge settings: a minimum number of approvals ({CHECKS}).", at=at)
        if approved and not kinds & {"reset_pullrequest_approvals_on_change", "smart_reset_pullrequest_approvals"}:
            self.add("bitbucket-approval-kept", "An approval survives the commits pushed after it", Severity.LOW,
                     f"What is merged into {branch} may not be what was reviewed." + project,
                     f"{page} > {branch} > Merge settings: 'Reset approvals when the source branch is modified' ({CHECKS}).", at=at)
        if self.data.get("pipelines") and "require_passing_builds_to_merge" not in kinds:
            self.add("bitbucket-merge-no-checks", f"A pull request can be merged into {branch} with a failed build", Severity.MEDIUM,
                     "The tests and the security scans of the pipelines do not hold a merge back." + project,
                     f"{page} > {branch} > Merge settings: a minimum number of successful builds ({CHECKS}).", at=at)
