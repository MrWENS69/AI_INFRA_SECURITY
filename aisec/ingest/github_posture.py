"""``aisec recon github`` inventory -> findings: branch rules, Actions token, deploy keys, webhooks, open alerts."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from aisec.core.models import Finding, Severity

FORMAT = "aisec-github-posture"
DOCS = "https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository"
STALE_DAYS = 90
SEVERITY = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM,
            "moderate": Severity.MEDIUM, "low": Severity.LOW, "warning": Severity.MEDIUM, "error": Severity.HIGH,
            "note": Severity.LOW}


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def _days_since(stamp: str | None) -> int | None:
    if not stamp:
        return None
    try:
        when = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (datetime.now(timezone.utc) - when).days


def parse(inv: dict) -> list[Finding]:
    repo = inv.get("repo", "")
    resource = f"github repo {repo}"
    branch = (inv.get("repository") or {}).get("default_branch") or "main"
    out: list[Finding] = []

    def add(rule: str, title: str, sev: Severity, description: str, remediation: str, **kw) -> None:
        out.append(Finding(source="github-posture", rule_id=rule, title=title, severity=sev, resource=resource,
                           location=kw.pop("location", repo), category=kw.pop("category", "scm"), cloud="github",
                           description=description, remediation=remediation, tags=["github"] + kw.pop("tags", []),
                           **kw))

    rules = inv.get("branch_rules")
    if rules is not None:
        types = {r.get("type"): r.get("parameters") or {} for r in rules}
        if not types:
            add("gh-branch-unprotected", f"Default branch {branch} has no rules", Severity.HIGH,
                f"Anyone with write access can push, force-push or delete {branch}, and merge without review or CI.",
                f"Add a branch ruleset on {branch}: block deletion and force pushes, require pull requests and the CI "
                f"checks ({DOCS}/managing-rulesets).")
        else:
            if "non_fast_forward" not in types:
                add("gh-branch-force-push", f"Force pushes allowed on {branch}", Severity.HIGH,
                    "A force push rewrites the history of the default branch and can hide a malicious commit.",
                    f"Add the 'Block force pushes' rule to the ruleset on {branch}.")
            if "deletion" not in types:
                add("gh-branch-deletion", f"{branch} can be deleted", Severity.MEDIUM,
                    "Deleting the default branch breaks every consumer and drops its rules with it.",
                    f"Add the 'Restrict deletions' rule to the ruleset on {branch}.")
            pr = types.get("pull_request")
            if pr is None:
                add("gh-branch-no-pull-request", f"Direct pushes allowed on {branch}", Severity.MEDIUM,
                    "Changes can land on the default branch without a pull request, so without review or CI.",
                    f"Add the 'Require a pull request before merging' rule on {branch}.")
            elif int(pr.get("required_approving_review_count") or 0) == 0:
                add("gh-branch-no-review", f"Pull requests on {branch} need no approval", Severity.LOW,
                    "A single account (or a stolen token, or an AI agent with write access) can merge its own change.",
                    "Require at least one approving review, and 'Require approval of the most recent push' so the "
                    "last pusher cannot approve their own code.", tags=["scorecard"])
            if "required_status_checks" not in types:
                add("gh-branch-no-required-checks", f"CI is not required on {branch}", Severity.MEDIUM,
                    "A pull request can merge while its tests or security scans fail.",
                    f"Add 'Require status checks to pass' on {branch} with the CI jobs that must pass.")
    for rs in inv.get("rulesets") or []:
        if rs.get("enforcement") != "active":
            add("gh-ruleset-not-enforced", f"Ruleset {rs.get('name')} is {rs.get('enforcement')}", Severity.MEDIUM,
                "Rules in 'evaluate' or 'disabled' mode are reported but do not block anything.",
                "Set the ruleset's enforcement to 'Active'.")
        always = [b for b in rs.get("bypass_actors") or [] if b.get("bypass_mode") == "always"]
        if always:
            who = ", ".join(f"{b.get('actor_type')} {b.get('actor_id')}" for b in always)
            add("gh-ruleset-bypass", f"Ruleset {rs.get('name')} can always be bypassed ({who})", Severity.LOW,
                "The listed actors can push past every rule of the ruleset, without a pull request. A stolen admin "
                "token then skips review and CI.",
                "Remove the bypass, or limit it to 'For pull requests only' so a bypass is at least visible.",
                tags=["scorecard"])

    wf = inv.get("workflow_permissions")
    if wf:
        if wf.get("default_workflow_permissions") == "write":
            add("gh-actions-token-write", "GITHUB_TOKEN has write access by default", Severity.HIGH,
                "Every workflow gets a token that can push code, create releases and change issues, even when it "
                "runs a third-party action or code from a pull request.",
                "Settings > Actions > General > Workflow permissions: 'Read repository contents'; grant more per job "
                "with a `permissions:` block.", category="ci")
        if wf.get("can_approve_pull_request_reviews"):
            add("gh-actions-can-approve", "GitHub Actions can approve pull requests", Severity.HIGH,
                "A workflow (or an injected step in one) can approve its own pull request and get past the review rule.",
                "Settings > Actions > General: untick 'Allow GitHub Actions to create and approve pull requests'.",
                category="ci")
    ap = inv.get("actions_permissions")
    if ap and ap.get("enabled"):
        if ap.get("allowed_actions") == "all":
            add("gh-actions-all-allowed", "Any GitHub Action may run", Severity.MEDIUM,
                "Workflows can use any action from any author; a typo-squatted or hijacked action runs with the "
                "workflow's token and secrets.",
                "Allow only actions from GitHub, verified creators and a list you review ('selected').", category="ci")
        if ap.get("sha_pinning_required") is False:
            add("gh-actions-sha-pinning-off", "Actions may be referenced by tag instead of commit SHA", Severity.LOW,
                "A moved tag (as in the tj-actions/changed-files compromise) changes the code that runs.",
                "Turn on 'Require actions to be pinned to a full-length commit SHA'.", category="ci")

    for k in inv.get("deploy_keys") or []:
        if not k.get("read_only"):
            add("gh-deploy-key-write", f"Deploy key '{k.get('title')}' can push", Severity.HIGH,
                "A deploy key with write access pushes to every branch the rules do not protect; it is not tied to "
                "a person and is rarely rotated.",
                "Replace it with a read-only key, or a GitHub App / fine-grained token limited to what it needs.",
                location=f"{repo} deploy key {k.get('id')}", category="secrets")
        age = _days_since(k.get("last_used")) if k.get("last_used") else _days_since(k.get("created_at"))
        if age is not None and age > STALE_DAYS:
            add("gh-deploy-key-stale", f"Deploy key '{k.get('title')}' not used for {age} days", Severity.LOW,
                "An unused key is a credential nobody watches.", "Delete it.",
                location=f"{repo} deploy key {k.get('id')}", category="secrets")

    for h in inv.get("hooks") or []:
        where = f"{repo} webhook {h.get('id')}"
        if h.get("url", "").startswith("http://"):
            add("gh-webhook-http", f"Webhook to {h.get('url')} uses plain HTTP", Severity.HIGH,
                "Payloads (code, issue text, sometimes secrets) travel in clear and can be changed on the way.",
                "Use an https:// URL.", location=where, category="network")
        if h.get("insecure_ssl") == "1":
            add("gh-webhook-insecure-ssl", f"Webhook to {h.get('url')} skips TLS verification", Severity.HIGH,
                "GitHub sends the payload to whoever answers for that host.",
                "Enable SSL verification on the webhook.", location=where, category="network")
        if not h.get("has_secret"):
            add("gh-webhook-no-secret", f"Webhook to {h.get('url')} has no secret", Severity.MEDIUM,
                "The receiver cannot check that a delivery comes from GitHub, so anyone can trigger it.",
                "Set a webhook secret and verify X-Hub-Signature-256 on the receiver.", location=where)

    pvr = inv.get("private_vulnerability_reporting")
    public = (inv.get("repository") or {}).get("visibility") == "public"
    if public and pvr is not None and not pvr.get("enabled"):
        add("gh-no-private-vuln-reporting", "Private vulnerability reporting is off", Severity.LOW,
            "Researchers have no private channel and may open a public issue with the exploit.",
            "Settings > Code security: enable private vulnerability reporting.")
    sa = (inv.get("repository") or {}).get("security_and_analysis") or {}
    for key, rule, sev, label in (("secret_scanning", "gh-secret-scanning-off", Severity.HIGH, "Secret scanning"),
                                  ("secret_scanning_push_protection", "gh-push-protection-off", Severity.MEDIUM,
                                   "Push protection"),
                                  ("dependabot_security_updates", "gh-dependabot-updates-off", Severity.LOW,
                                   "Dependabot security updates")):
        if key in sa and (sa[key] or {}).get("status") != "enabled":
            add(rule, f"{label} is off", sev, f"{label} is disabled on this repository.",
                f"Settings > Code security: enable {label.lower()}.", category="secrets" if "secret" in key else "sca")

    for a in inv.get("secret_scanning_alerts") or []:
        live = a.get("validity") == "active"
        add("gh-secret-alert", f"Open secret-scanning alert: {a.get('secret_type')}"
            + (" (still valid)" if live else ""), Severity.CRITICAL if live else Severity.HIGH,
            "GitHub found a credential in the repository and the alert is still open"
            + (", and the provider says it works." if live else "."),
            "Revoke and rotate the credential, then close the alert; removing the commit does not make it safe.",
            location=f"{repo} secret alert {a.get('number')}", category="secrets",
            validated=live, tags=["secret"])
    for a in inv.get("dependabot_alerts") or []:
        add(f"gh-dependabot-{a.get('ghsa') or a.get('number')}",
            f"Open Dependabot alert: {a.get('package')} ({a.get('ghsa')})", SEVERITY.get(a.get("severity") or "", Severity.MEDIUM),
            f"A vulnerable dependency is declared in {a.get('manifest')}.",
            "Merge the Dependabot pull request or update the dependency.", location=a.get("manifest") or repo,
            category="sca", cves=[a["cve"]] if a.get("cve") else [], fix_available=True)
    for a in inv.get("code_scanning_alerts") or []:
        add(f"gh-code-scanning-{a.get('rule')}", f"Open code-scanning alert {a.get('rule')} in {a.get('path')}",
            SEVERITY.get(a.get("severity") or "", Severity.MEDIUM),
            "A code-scanning alert (CodeQL or an uploaded SARIF) is still open.",
            "Fix it, or dismiss it with a reason if it is a false positive.", location=a.get("path") or repo,
            category="sast")

    if inv.get("unreadable"):
        add("gh-posture-unreadable", f"{len(inv['unreadable'])} part(s) of {repo} could not be read", Severity.INFO,
            "Not checked with this token: " + "; ".join(inv["unreadable"]) + ".",
            "Use a fine-grained token with read access to Administration, Webhooks, Secret scanning alerts, "
            "Dependabot alerts and Code scanning alerts to check them; for the container images, a classic token with "
            "read:packages (GitHub does not answer that part to a fine-grained one).", tags=["coverage"])
    private = (inv.get("repository") or {}).get("visibility") in ("private", "internal")
    for image in inv.get("images") or []:
        name, newest = f"ghcr.io/{image.get('name', '')}", image.get("newest") or {}
        if image.get("visibility") == "public" and image.get("repository") and private:
            add("ghcr-public-from-private", f"The image {name} of a private repository is public", Severity.HIGH,
                "Anyone pulls it without an account: the code built into it, and any key left in a layer, is readable by "
                "everyone although the repository is not.",
                "GitHub does not let a public package become private again: delete it, publish it anew as private, and "
                "replace the keys the image held.", location=name, category="data", public=True)
        elif image.get("visibility") == "public" and not image.get("repository"):
            add("ghcr-public-no-repository", f"The public image {name} belongs to no repository", Severity.LOW,
                "Nothing says which code it is built from nor who keeps it up to date.",
                "Connect the package to its repository (label org.opencontainers.image.source), or delete it.",
                location=name, category="sca", public=True)
        if image.get("repository") and newest and not newest.get("attached"):
            add("ghcr-unsigned", f"The newest version of the image {name} is not signed", Severity.LOW,
                f"Tagged {', '.join(newest.get('tags') or [])}: no signature nor attestation is attached to it in the registry, so "
                "whoever pulls it cannot tell it from an image pushed with a stolen token. An attestation kept only on "
                "GitHub is not seen here.", "Sign the image in the workflow that builds it (cosign sign, or "
                "actions/attest-build-provenance with push-to-registry), and check the signature where it is deployed.",
                location=name, category="sca")
    return out
