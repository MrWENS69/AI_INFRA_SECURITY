"""``aisec recon gitlab`` inventory -> findings: who can push, what a job may do, who gets the secrets of the CI, and
which keys, tokens and webhooks exist.

How GitLab decides, as its documentation writes it: when several rules match a branch the most permissive one applies,
and a variable that is not protected is given to the pipeline of any branch, so to whoever can push one.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from aisec.core.inventory import names_a_secret
from aisec.core.models import Finding, Severity

FORMAT = "aisec-gitlab-posture"
DOCS = "https://docs.gitlab.com"
STALE_DAYS = 90
DEVELOPER, MAINTAINER, OWNER = 30, 40, 50
ROLES = {5: "Minimal access", 10: "Guest", 15: "Planner", 20: "Reporter", 25: "Security Manager", 30: "Developer",
         40: "Maintainer", 50: "Owner", 60: "administrator"}
WRITE_SCOPES = ("api", "write_repository", "write_registry", "write_package_registry", "write_virtual_registry")


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def _when(stamp: Any) -> datetime | None:
    try:
        when = datetime.fromisoformat(str(stamp or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def _unused(created: Any, used: Any, read: datetime) -> str | None:
    """How long a key or a token had not been used when it was read, in words, when that is long enough to say so."""
    since = _when(used or created)
    if since is None or (read - since).days <= STALE_DAYS:
        return None
    return f"was last used {(read - since).days} days ago" if used else f"was never used in {(read - since).days} days"


def matches(pattern: str, branch: str) -> bool:
    """GitLab's wildcards: ``*`` stands for any text, slashes included; nothing else is special."""
    return re.fullmatch(".*".join(re.escape(part) for part in (pattern or "").split("*")), branch, re.S) is not None


def _roles(levels: list[dict]) -> set[int]:
    """The roles a rule opens to, without the rights given to one user, one group or one deploy key."""
    named = ("user_id", "group_id", "deploy_key_id", "member_role_id")
    return {a["access_level"] for a in levels or []
            if isinstance(a.get("access_level"), int) and a["access_level"] > 0 and not any(a.get(k) for k in named)}


def _anyone_named(levels: list[dict]) -> bool:
    return any(a.get(k) for a in levels or [] for k in ("user_id", "group_id", "deploy_key_id", "member_role_id"))


def secret(variable: dict) -> bool:
    """Whether a variable holds a secret: its owner hid it from the logs, or its name says so."""
    if variable.get("masked") or variable.get("hidden"):
        return True
    return names_a_secret(str(variable.get("key") or ""))


def parse(inv: dict) -> list[Finding]:
    server = str(inv.get("server") or "")
    read = _when(inv.get("collected_at")) or datetime.now(timezone.utc)
    out: list[Finding] = []
    for project in inv.get("projects") or []:
        out += _Part("project", project, server, read).project()
    for group in inv.get("groups") or []:
        out += _Part("group", group, server, read).group()
    if inv.get("unreadable"):
        missing = inv["unreadable"]
        out.append(Finding(
            source="gitlab-posture", rule_id="gl-posture-unreadable", severity=Severity.INFO, cloud="gitlab",
            title=f"{len(missing)} part(s) of {server} could not be read", resource=f"gitlab {server}", location=server,
            category="scm", description="Not checked: " + "; ".join(missing[:40])
            + (f"; and {len(missing) - 40} more" if len(missing) > 40 else "") + ".",
            remediation="Use a token with the read_api scope and the Maintainer role on what must be checked: with a "
                        "lower role GitLab refuses the variables, the runners, the webhooks and the tokens. What an older "
                        "server does not know is answered 404, or is said to be missing from this version.",
            tags=["gitlab", "coverage"]))
    unique: dict[str, Finding] = {}
    for f in out:                 # a runner of a group is listed by each of its projects
        unique.setdefault(f.fingerprint, f)
    return list(unique.values())


class _Part:
    """The findings of one project or of one group."""

    def __init__(self, kind: str, data: dict, server: str, read: datetime):
        self.kind, self.data, self.path, self.read = kind, data, str(data.get("path") or ""), read
        self.server = server
        self.where = self.path if server in ("gitlab.com", "") else f"{server}/{self.path}"
        self.settings = data.get("settings") or {}
        self.out: list[Finding] = []
        self.public = self.settings.get("visibility") == "public"

    def add(self, rule: str, title: str, sev: Severity, description: str, remediation: str, at: str = "", **kw) -> None:
        self.out.append(Finding(
            source="gitlab-posture", rule_id=rule, title=title, severity=sev, description=description,
            remediation=remediation, resource=kw.pop("resource", f"gitlab {self.kind} {self.where}"),
            location=kw.pop("location", f"{self.where} {at}".strip()), category=kw.pop("category", "scm"), cloud="gitlab",
            tags=["gitlab"] + kw.pop("tags", []), **kw))

    def project(self) -> list[Finding]:
        if self.settings.get("archived"):       # read-only: nothing can be pushed and no pipeline runs
            return self.credentials()
        self.branch()
        self.tags()
        self.jobs()
        self.variables()
        self.runners()
        self.webhooks()
        return self.credentials()

    def group(self) -> list[Finding]:
        if self.settings.get("require_two_factor_authentication") is False:
            self.add("gl-group-no-2fa", f"Group {self.path} does not require two-factor authentication", Severity.MEDIUM,
                     "A stolen password is enough to enter as one of its members. (The server can require it for "
                     "everyone, which the settings of a group do not show.)",
                     "Settings > General > Permissions and group features: require all users in this group to set up "
                     "two-factor authentication.", category="iam")
        default = self.data.get("default_branch_protection")
        if default is not None:
            weak = [w for w, on in (("Developers may push to it", DEVELOPER in _roles(default.get("allowed_to_push") or [])),
                                    ("its history can be rewritten by a force push", default.get("allow_force_push"))) if on]
            if weak:
                self.add("gl-group-default-branch", f"New projects of {self.path} start with a weakly protected default branch",
                         Severity.MEDIUM, "In a new project of this group, " + " and ".join(weak) + ".",
                         "Settings > Repository > Default branch: let Maintainers alone push, and forbid force pushes.")
        self.variables()
        self.runners()
        self.webhooks()
        return self.credentials()

    # ---- who can change the code ------------------------------------------------------------------------------------
    def branch(self) -> None:
        rules, branch = self.data.get("protected_branches"), self.settings.get("default_branch")
        if rules is None or not branch or self.settings.get("empty_repo"):
            return
        mine = [r for r in rules if matches(str(r.get("name") or ""), branch)]
        if not mine:
            self.add("gl-branch-unprotected", f"Default branch {branch} is not protected", Severity.HIGH,
                     f"Every Developer can push to {branch} without a merge request, and rewrite its history with a "
                     "force push.",
                     f"Settings > Repository > Protected branches: protect {branch}, let no one push and Maintainers "
                     f"merge ({DOCS}/user/project/repository/branches/protected/).", at=f"branch {branch}")
            return
        push = [a for r in mine for a in r.get("push_access_levels") or []]
        roles = _roles(push)
        names = ", ".join(sorted({str(r.get("name")) for r in mine}))
        several = f" {len(mine)} rules match it ({names}): the most permissive one applies." if len(mine) > 1 else ""
        if (roles or _anyone_named(push)) and any(r.get("allow_force_push") for r in mine):
            self.add("gl-branch-force-push", f"Force pushes allowed on {branch}", Severity.HIGH,
                     "A force push rewrites the history of the default branch and can hide a malicious commit." + several,
                     f"Settings > Repository > Protected branches: turn off 'Allowed to force push' in the rules that "
                     f"match {branch} ({names}).", at=f"branch {branch}")
        if roles:
            developers = min(roles) <= DEVELOPER
            self.add("gl-branch-direct-push",
                     f"{'Developers' if developers else 'Maintainers'} can push to {branch} without a merge request",
                     Severity.MEDIUM if developers else Severity.LOW,
                     "A change can land on the default branch without a merge request, so without a review and before "
                     "its pipeline ran: a stolen token, or an AI agent with that role, is enough." + several,
                     f"Settings > Repository > Protected branches: set 'Allowed to push and merge' to 'No one' in the "
                     f"rules that match {branch} ({names}).", at=f"branch {branch}")
        if self.settings.get("only_allow_merge_if_pipeline_succeeds") is False \
                and self.settings.get("builds_access_level") != "disabled":
            self.add("gl-merge-without-pipeline", f"A merge request can be merged into {branch} with a failed pipeline",
                     Severity.MEDIUM, "The tests and the security scans of the pipeline do not hold a merge back.",
                     "Settings > Merge requests > Merge checks: turn on 'Pipelines must succeed'.", at=f"branch {branch}")

    def tags(self) -> None:
        if self.data.get("protected_tags") == [] and self.data.get("has_tags"):
            self.add("gl-tag-unprotected", "Tags are not protected", Severity.LOW,
                     "Every Developer can create a tag, and delete one to put it on another commit: a release made from "
                     "a tag is then not always what was released.",
                     f"Settings > Repository > Protected tags: protect the names your releases use ({DOCS}/user/project/protected_tags/).")

    # ---- what a pipeline may do -------------------------------------------------------------------------------------
    def jobs(self) -> None:
        s = self.settings
        if s.get("builds_access_level") == "disabled":
            return
        if (self.data.get("job_token") or {}).get("inbound_enabled") is False:
            self.add("gl-job-token-open", "The job token of any project can reach this one", Severity.MEDIUM,
                     "The allowlist of CI/CD job tokens is off. When someone who can read this project runs a pipeline "
                     "elsewhere, the token of that job reaches this project with their rights: a malicious job in "
                     "another project is enough.",
                     "Settings > CI/CD > Job token permissions: choose 'Only this project and any groups and projects "
                     f"in the allowlist' ({DOCS}/ci/jobs/ci_job_token/).", category="iam")
        if s.get("ci_push_repository_for_job_token_allowed"):
            self.add("gl-job-token-push", "The jobs of this project can push to its repository", Severity.MEDIUM,
                     "Anything a job runs, a dependency included, can push commits with the rights of the person who "
                     "started it.",
                     "Settings > CI/CD > Job token permissions: turn off 'Allow Git push requests to the repository'.",
                     category="iam")
        role = s.get("ci_pipeline_variables_minimum_override_role")         # since 17.1; before, a setting of the API alone
        if role == "developer" or s.get("restrict_user_defined_variables") is False:
            self.add("gl-pipeline-variables-open", "Developers can set the variables of a pipeline they start", Severity.LOW,
                     "A variable given when a pipeline is started replaces the one of the project: a job can be sent to "
                     "another server, or made to run something else, without a change in the code.",
                     "Settings > CI/CD > Variables: raise the minimum role to use pipeline variables, or choose 'No one "
                     f"allowed' and use inputs ({DOCS}/ci/variables/)." if role == "developer" else
                     "Set restrict_user_defined_variables to true on the project, with the API (PUT /projects/:id): "
                     f"Maintainers alone can then set them ({DOCS}/ci/variables/).")
        if self.public and s.get("public_jobs") and s.get("builds_access_level") == "enabled":
            self.add("gl-public-pipelines", "The job logs and artifacts are readable by everyone", Severity.LOW,
                     "The project is public and its pipelines are too: whatever a job prints or keeps as an artifact is "
                     "published.",
                     "Settings > CI/CD > General pipelines: turn off 'Project-based pipeline visibility' unless the "
                     "logs are meant to be read by all.", category="data")
        if self.public and s.get("ci_allow_fork_pipelines_to_run_in_parent_project"):
            self.add("gl-fork-pipelines", "A pipeline of a fork can be run in this project", Severity.LOW,
                     "A member who runs the pipeline of a merge request sent from a fork runs its code here, with the "
                     "variables that are not protected and the runners of the project.",
                     "If no one needs it, turn it off with the API (ci_allow_fork_pipelines_to_run_in_parent_project); "
                     "otherwise read the change, its .gitlab-ci.yml included, before the pipeline is started.")

    def variables(self) -> None:
        open_logs = self.public and self.settings.get("public_jobs") and self.settings.get("builds_access_level") == "enabled"
        for v in self.data.get("variables") or []:
            if not secret(v):
                continue
            scope = v.get("environment_scope") or "*"
            at = f"variable {v.get('key')}" + ("" if scope == "*" else f" ({scope})")
            if v.get("protected") is False:
                self.add("gl-variable-unprotected", f"CI/CD variable {v.get('key')} is given to every branch", Severity.MEDIUM,
                         "It looks like a secret and it is not protected: whoever can push a branch, or run the pipeline "
                         "of a merge request, can have a job send it out.",
                         "Settings > CI/CD > Variables: turn on 'Protect variable', so that only protected branches and "
                         "tags receive it; rotate it if people who should not have it could push.", at=at)
            if v.get("masked") is False and not v.get("hidden") and v.get("variable_type") != "file":
                self.add("gl-variable-unmasked", f"CI/CD variable {v.get('key')} is not masked in the job logs",
                         Severity.HIGH if open_logs else Severity.MEDIUM,
                         "It looks like a secret, and a job that prints it leaves it in its log"
                         + (", which everyone can read in this project." if open_logs else "."),
                         "Settings > CI/CD > Variables: set its visibility to 'Masked', or 'Masked and hidden'.",
                         at=at)

    def runners(self) -> None:
        for r in self.data.get("runners") or []:
            if r.get("runner_type") == "instance_type" or r.get("paused"):
                continue
            name = f"runner {r.get('id')}"
            # a runner of a group is listed by each of its projects: it is one runner, with one finding
            place = {"location": f"{self.server} {name}"} if r.get("runner_type") == "group_type" else {}
            if r.get("access_level") == "not_protected":
                self.add("gl-runner-any-branch", f"Runner {r.get('id')} takes the jobs of every branch", Severity.LOW,
                         "Whoever can push a branch runs commands on that machine. If it also deploys, or if it runs its "
                         "containers as privileged (the API does not say), that is a way into what it reaches.",
                         "Settings > CI/CD > Runners: turn on 'Protected' on the runners that deploy or that hold "
                         "credentials, and keep another one for the other branches.", at=name,
                         resource=f"gitlab {name}", **place)
            if r.get("runner_type") == "project_type" and isinstance(r.get("projects"), int) and r["projects"] > 1:
                self.add("gl-runner-shared", f"Runner {r.get('id')} is shared by {r['projects']} projects", Severity.LOW,
                         "A job of one project can leave something behind for the jobs of the others, unless the runner "
                         "starts from a clean machine each time.",
                         "Register one runner per project, or use an executor that starts afresh for each job.", at=name,
                         resource=f"gitlab {name}")

    # ---- webhooks, keys and tokens ----------------------------------------------------------------------------------
    def webhooks(self) -> None:
        for h in self.data.get("hooks") or []:
            url, at = str(h.get("url") or ""), f"webhook {h.get('id')}"
            if url.startswith("http://"):
                self.add("gl-webhook-http", f"Webhook {h.get('id')} sends over plain HTTP", Severity.HIGH,
                         f"What happens in the project, and the token of the webhook, go to {url} in clear.",
                         "Use the https:// address of the receiver.", at=at, category="network")
            elif h.get("enable_ssl_verification") is False:
                self.add("gl-webhook-insecure-ssl", f"Webhook {h.get('id')} does not check the certificate", Severity.HIGH,
                         f"Anyone on the way to {url} can pass for it and read what is sent.",
                         "Turn on 'Enable SSL verification' on the webhook.", at=at, category="network")
            if h.get("token_present") is False and not h.get("signing_token_present"):
                self.add("gl-webhook-no-secret", f"Webhook {h.get('id')} has no secret token", Severity.MEDIUM,
                         f"The receiver ({url}) cannot tell a message of GitLab from one anybody sends.",
                         "Set a signing token (or a secret token) on the webhook, and check it in the receiver.",
                         at=at, category="api")

    def credentials(self) -> list[Finding]:
        for k in self.data.get("deploy_keys") or []:
            at, title = f"deploy key {k.get('id')}", k.get("title")
            if k.get("can_push"):
                self.add("gl-deploy-key-write", f"Deploy key '{title}' can push", Severity.HIGH,
                         "Whoever holds its private half can push to the repository, without an account.",
                         "Make it read-only, or replace it with a token that expires.", at=at, category="iam")
            self.stale("gl-deploy-key-stale", f"Deploy key '{title}'", k.get("created_at"), k.get("last_used_at"), at)
        for t in self.data.get("deploy_tokens") or []:
            if t.get("revoked") or t.get("expired") or t.get("expires_at"):
                continue
            writes = [s for s in t.get("scopes") or [] if s in WRITE_SCOPES]
            self.add("gl-deploy-token-no-expiry", f"Deploy token '{t.get('name')}' never expires",
                     Severity.MEDIUM if writes else Severity.LOW,
                     f"Its scopes: {', '.join(t.get('scopes') or []) or 'not said'}. If it leaks it works until someone "
                     "notices.", "Settings > Repository > Deploy tokens: replace it with one that has an expiry date.",
                     at=f"deploy token {t.get('id')}", category="iam")
        for t in self.data.get("access_tokens") or []:
            if t.get("revoked") or t.get("active") is False:
                continue
            at, name, level = f"access token {t.get('id')}", t.get("name"), t.get("access_level") or 0
            if "expires_at" in t and not t["expires_at"]:
                self.add("gl-access-token-no-expiry", f"Access token '{name}' never expires", Severity.MEDIUM,
                         "If it leaks it works until someone notices.", "Rotate it, with an expiry date.", at=at, category="iam")
            if "api" in (t.get("scopes") or []) and level >= MAINTAINER:
                self.add("gl-access-token-admin", f"Access token '{name}' can change the settings of the {self.kind}",
                         Severity.MEDIUM if level >= OWNER else Severity.LOW,
                         f"It has the api scope with the role {ROLES.get(level, level)}: it can remove the protections "
                         "this report is about, and read the variables of the CI.",
                         "Give it the lowest role and the narrowest scopes its use needs (read_repository, "
                         "write_repository, read_registry).", at=at, category="iam")
            self.stale("gl-access-token-stale", f"Access token '{name}'", t.get("created_at"), t.get("last_used_at"), at)
        for t in self.data.get("triggers") or []:
            self.stale("gl-trigger-stale", f"Pipeline trigger token '{t.get('description')}'", t.get("created_at"),
                       t.get("last_used"), f"trigger {t.get('id')}")
        for m in self.data.get("mirrors") or []:
            if m.get("enabled") and str(m.get("url") or "").startswith("http://"):
                self.add("gl-mirror-http", f"Mirror {m.get('id')} pushes over plain HTTP", Severity.HIGH,
                         f"The code, and the password of the mirror, go to {m.get('url')} in clear.",
                         "Use https:// or ssh:// for the mirror, and change its password.", at=f"mirror {m.get('id')}",
                         category="network")
        return self.out

    def stale(self, rule: str, what: str, created: str | None, used: str | None, at: str) -> None:
        unused = _unused(created, used, self.read)
        if unused:
            self.add(rule, f"{what} {unused}", Severity.LOW, "A credential nobody uses is one nobody watches.",
                     "Revoke it if nothing needs it.", at=at, category="iam")
