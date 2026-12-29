"""``aisec recon gitea`` inventory -> findings: what a branch rule really holds back, who can move a tag, which Actions
variables should be secrets, which keys can push and what is sent in clear.

One rule applies to a branch, and the two servers do not choose it the same way when several match. Gitea: "Only the
first match applies", in the order of the settings page. Forgejo: "the one that has no glob takes precedence".
"""
from __future__ import annotations

import re
from typing import Any

from aisec.core.inventory import names_a_secret
from aisec.core.models import Finding, Severity

FORMAT = "aisec-gitea-posture"
SOURCE = "gitea-posture"
GITEA_DOCS = "https://docs.gitea.com/usage/access-control/protected-branches"
FORGEJO_DOCS = "https://forgejo.org/docs/latest/user/protection/"


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def is_glob(name: str) -> bool:
    return any(c in name for c in "*?[]{}\\")


def matches(pattern: str, branch: str) -> bool:
    """The globs of a rule: ``*`` stops at a slash, ``**`` does not; ``?``, ``[a-z]``, ``[!a-z]`` and ``{a,b}``. A name
    without any of them ignores the case."""
    if not is_glob(pattern):
        return pattern.lower() == branch.lower()
    out, i, depth = "", 0, 0
    while i < len(pattern):
        c = pattern[i]
        end = pattern.find("]", i + 2) if c == "[" else -1
        if pattern.startswith("**", i):
            out, i = out + ".*", i + 1
        elif c == "*":
            out += "[^/]*"
        elif c == "?":
            out += "[^/]"
        elif end > 0:
            inside = pattern[i + 1:end]
            out += "[" + ("^" if inside[0] == "!" else "") + re.sub(r"([\\\[\]^&~|])", r"\\\1", inside.lstrip("!")) + "]"
            i = end
        elif c == "{":
            out, depth = out + "(?:", depth + 1
        elif c == "}" and depth:
            out, depth = out + ")", depth - 1
        elif c == "," and depth:
            out += "|"
        else:
            i += c == "\\"
            out += re.escape(pattern[i:i + 1])
        i += 1
    try:
        return re.fullmatch(out, branch, re.S) is not None
    except re.error:        # a pattern the server would not take either
        return False


def applied(rules: list[dict], branch: str) -> dict | None:
    """The rule the server applies to the branch: the first of the page on a Gitea (``priority``), the one without a
    glob on a Forgejo or an older Gitea, then the oldest."""
    mine = [r for r in rules if matches(str(r.get("rule_name") or ""), branch)]
    return min(mine, key=lambda r: (r.get("priority") or 0, is_glob(str(r.get("rule_name"))), str(r.get("created_at") or "")),
               default=None)


def parse(inv: dict) -> list[Finding]:
    server = str(inv.get("server") or "")
    software = (inv.get("instance") or {}).get("software") or "gitea"
    out: list[Finding] = []
    for repository in inv.get("repositories") or []:
        out += _Part("repository", repository, server, software).repository()
    for organization in inv.get("organizations") or []:
        out += _Part("organization", organization, server, software).shared()
    if inv.get("unreadable"):
        missing = inv["unreadable"]
        out.append(Finding(
            source=SOURCE, rule_id="gitea-posture-unreadable", severity=Severity.INFO, cloud=software,
            title=f"{len(missing)} part(s) of {server} could not be read", resource=f"{software} {server}", location=server,
            category="scm", description="Not checked with this token: " + "; ".join(missing[:40])
            + (f"; and {len(missing) - 40} more" if len(missing) > 40 else "") + ".",
            remediation="Use a token with the scopes read:repository and read:organization, of an administrator of what "
                        "must be checked: the server refuses the rules, the webhooks, the keys and the variables to "
                        "anyone else.",
            tags=[software, "coverage"]))
    return out


class _Part:
    """The findings of one repository or of one organization."""

    def __init__(self, kind: str, data: dict, server: str, software: str):
        self.kind, self.data, self.software = kind, data, software
        self.where = f"{server}/{data.get('path') or ''}"
        self.settings = data.get("settings") or {}
        self.out: list[Finding] = []

    def add(self, rule: str, title: str, sev: Severity, description: str, remediation: str, at: str = "",
            category: str = "scm") -> None:
        self.out.append(Finding(
            source=SOURCE, rule_id=rule, title=title, severity=sev, description=description, remediation=remediation,
            resource=f"{self.software} {self.kind} {self.where}", location=f"{self.where} {at}".strip(), category=category,
            cloud=self.software, tags=[self.software]))

    def repository(self) -> list[Finding]:
        if not self.settings.get("archived"):       # read-only: nothing can be pushed
            self.branch()
            self.tags()
        for k in self.data.get("deploy_keys") or []:
            if k.get("read_only") is False:
                self.add("gitea-deploy-key-write", f"Deploy key '{k.get('title')}' can push", Severity.HIGH,
                         "Whoever holds its private half can push to the repository, without an account.",
                         "Settings > Deploy keys: remove it, and add it again without write access.",
                         at=f"deploy key {k.get('id')}", category="iam")
        for m in self.data.get("mirrors") or []:
            if str(m.get("url") or "").startswith("http://"):
                self.add("gitea-mirror-http", "The repository is mirrored over plain HTTP", Severity.HIGH,
                         f"The code, and the password of the mirror, go to {m['url']} in clear.",
                         "Use the https:// address of the mirror, and change its password.", at=f"mirror {m.get('name')}",
                         category="network")
        return self.shared()

    def shared(self) -> list[Finding]:
        """What a repository and an organization both have."""
        for h in self.data.get("hooks") or []:
            if h.get("active") and str(h.get("url") or "").startswith("http://"):
                self.add("gitea-webhook-http", f"Webhook {h.get('id')} sends over plain HTTP", Severity.HIGH,
                         f"What happens in the {self.kind}, and the Authorization header if the webhook has one, go to "
                         f"{h['url']} in clear.", "Use the https:// address of the receiver.", at=f"webhook {h.get('id')}",
                         category="network")
        for v in self.data.get("variables") or []:
            if names_a_secret(str(v.get("name") or "")):
                self.add("gitea-variable-secret", f"Actions variable {v['name']} looks like a secret", Severity.MEDIUM,
                         "A variable is kept and shown in clear: the API returns its value to an administrator's token "
                         "that only reads. A secret can be used by a workflow, and never read back. (aisec read the name, "
                         "not the value.)",
                         "Settings > Actions: add it to the secrets, use ${{ secrets." + str(v["name"]) + " }} in the "
                         "workflows, delete the variable, and change the value.", at=f"variable {v['name']}")
        return self.out

    def branch(self) -> None:
        rules, branch = self.data.get("protected_branches"), str(self.settings.get("default_branch") or "")
        if rules is None or not branch or self.settings.get("empty"):
            return
        at, page = f"branch {branch}", "Settings > Branches"
        docs = FORGEJO_DOCS if self.software == "forgejo" else GITEA_DOCS
        rule = applied(rules, branch)
        if rule is None:
            self.add("gitea-branch-unprotected", f"Default branch {branch} is not protected", Severity.HIGH,
                     f"Whoever can write to the repository can push to {branch} without a pull request, and rewrite its "
                     "history with a force push.",
                     f"{page}: add a rule for {branch}, with push disabled and at least one approval ({docs}).", at=at)
            return
        name = str(rule.get("rule_name"))
        own = next((r for r in rules if not is_glob(str(r.get("rule_name"))) and matches(str(r.get("rule_name")), branch)), None)
        if own is not None and own is not rule:
            self.add("gitea-branch-rule-ignored", f"The rule for {branch} is not the one that applies", Severity.MEDIUM,
                     f"The rule '{name}' comes first and matches {branch} too. Only the first one applies, so nothing of "
                     f"the rule '{own.get('rule_name')}' is enforced.",
                     f"{page}: drag the rule '{own.get('rule_name')}' above '{name}' ({docs}).", at=at)
        in_rule = f" The rule that applies is '{name}'."
        pushed = rule.get("enable_push") and not rule.get("enable_push_whitelist")
        if pushed and rule.get("enable_force_push") and not rule.get("enable_force_push_allowlist"):
            self.add("gitea-branch-force-push", f"Force pushes allowed on {branch}", Severity.HIGH,
                     "A force push rewrites the history of the default branch and can hide a malicious commit." + in_rule,
                     f"{page} > {name}: disable force push.", at=at)
        if pushed:
            self.add("gitea-branch-direct-push", f"Every writer can push to {branch} without a pull request", Severity.MEDIUM,
                     "A change can land on the default branch without a review and before any check ran: a stolen token, or "
                     "an AI agent that can write, is enough." + in_rule,
                     f"{page} > {name}: disable push, or restrict it to an allow list.", at=at)
        elif not rule.get("required_approvals") and not rule.get("enable_merge_whitelist"):
            self.add("gitea-merge-no-approval", f"A pull request into {branch} needs no approval", Severity.LOW,
                     "Whoever can write to the repository can open a pull request and merge it alone." + in_rule,
                     f"{page} > {name}: require at least one approval.", at=at)
        if self.settings.get("has_actions") and rule.get("enable_status_check") is False:
            self.add("gitea-merge-no-checks", f"A pull request can be merged into {branch} with failed checks", Severity.MEDIUM,
                     "The tests and the security scans of the workflows do not hold a merge back." + in_rule,
                     f"{page} > {name}: enable the status check, and name the checks that must pass.", at=at)
        held = rule.get("required_approvals") or rule.get("enable_status_check")
        settable = {"apply_to_admins", "block_admin_merge_override"} & set(rule)
        if held and not any(rule.get(option) for option in settable):
            option = "apply the rule to repository administrators" if "apply_to_admins" in rule else \
                "block administrators from bypassing the protection"
            if not settable:                    # before Gitea 1.23, nothing holds an administrator back
                option = f"this version has no setting for it. Update {self.software.capitalize()}, then {option}"
            self.add("gitea-branch-admin-bypass", f"An administrator can merge into {branch} against the rule", Severity.LOW,
                     "The token or the session of one administrator of the repository is enough to merge without the "
                     "approvals and the checks." + in_rule, f"{page} > {name}: {option}.", at=at)

    def tags(self) -> None:
        if self.data.get("protected_tags") == [] and self.data.get("has_tags"):
            self.add("gitea-tag-unprotected", "Tags are not protected", Severity.LOW,
                     "Whoever can write to the repository can move a tag to another commit: what is built, or installed, "
                     "from a version is then no longer what was released.",
                     "Settings > Tags: protect the pattern of the versions (v*), for those who release.", at="tags")
