"""aisec recon azure-devops: answers in the shape of Microsoft's REST reference (7.1) and of a pipeline of a public project,
for a project set wrong on purpose and one set right, the rules, and what the collector keeps of an answer. No account was
at hand: the command was not run on a real organization."""
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from aisec.cli import main
from aisec.collectors.azure_devops import posture
from aisec.ingest import azure_devops_posture as rules
from aisec.ingest import detect_format

API = "https://dev.azure.com/example"
HIDDEN = "s3cr3t-value"
WRONG, RIGHT = "00000000-0000-0000-0000-00000000000a", "00000000-0000-0000-0000-00000000000b"
MAIN = "refs/heads/main"
BUILD = rules.CHECKS[0]


def policy(kind, scope=None, enabled=True, blocking=True, **settings):
    return {"id": 1, "type": {"id": kind, "displayName": "a policy"}, "isEnabled": enabled, "isBlocking": blocking, "isDeleted": False,
            "createdBy": {"uniqueName": HIDDEN}, "settings": settings | {
                "scope": [{"refName": MAIN, "matchKind": "Exact", "repositoryId": None}] if scope is None else scope}}


TEAM, OTHER = "Microsoft.TeamFoundation.Identity;S-1-9-1-1", "Microsoft.TeamFoundation.Identity;S-1-9-1-2"
PERSON = f"Microsoft.IdentityModel.Claims.ClaimsIdentity;00000000-0000-0000-0000-000000000001\\\\{HIDDEN}"
PUSH, MERGE, CONTRIBUTE = 128, 32768, 4


def acl(token, inherit=True, **aces):
    """``aces``: for each identity, what is allowed and what is denied."""
    names = {"team": TEAM, "other": OTHER, "person": PERSON, "robot": "Example.ServiceIdentity;1:Build:2"}
    return {"token": token, "inheritPermissions": inherit, "acesDictionary": {
        names[n]: {"descriptor": names[n], "allow": allow, "deny": deny} for n, (allow, deny) in aces.items()}}


def answers():
    """What each path answers, without its query; the permissions, by the token they are asked for."""
    wrong, right = f"/{WRONG}/_apis", f"/{RIGHT}/_apis"
    link = "pipelines/pipelinepermissions"
    return {
        "repoV2": [acl("repoV2/", team=(CONTRIBUTE, 0))],
        f"repoV2/{RIGHT}": [acl(f"repoV2/{RIGHT}/", team=(CONTRIBUTE, PUSH | MERGE), person=(CONTRIBUTE, 0))],
        "/_apis/projects": [{"id": WRONG, "name": "wrong", "visibility": "public"}, {"id": RIGHT, "name": "right", "visibility": "private"}],
        "/_apis/projects/right": {"id": RIGHT, "name": "right", "visibility": "private"},
        "/_apis/hooks/subscriptions": [
            {"id": "h1", "eventType": "git.push", "consumerId": "webHooks", "publisherInputs": {"projectId": WRONG},
             "consumerInputs": {"url": f"http://hooks.example.com/{HIDDEN}", "basicAuthPassword": "********"}},
            {"id": "h2", "eventType": "git.push", "status": "disabledByUser", "publisherInputs": {"projectId": WRONG},
             "consumerInputs": {"url": "http://hooks.example.com/"}},
            {"id": "h3", "eventType": "git.push", "status": "enabled", "publisherInputs": {"projectId": RIGHT},
             "consumerInputs": {"url": "https://hooks.example.com/"}}],
        f"{wrong}/git/repositories": [{"id": "r1", "name": "app", "defaultBranch": MAIN}, {"id": "r2", "name": "empty"},
                                      {"id": "r3", "name": "old", "defaultBranch": MAIN, "isDisabled": True}],
        f"{wrong}/policy/configurations": [policy(rules.MIN_REVIEWERS, blocking=False, minimumApproverCount=2)],
        f"{wrong}/build/generalsettings": {"enforceJobAuthScope": False, "enforceJobAuthScopeForReleases": True,
                                           "enforceReferencedRepoScopedToken": False, "enforceSettableVar": False},
        f"{wrong}/build/definitions": [{
            "id": 7, "name": "ci", "repository": {"id": "example/app", "type": "GitHub", "name": "example/app", "properties": {"isPrivate": "False"}},
            "triggers": [{"triggerType": "continuousIntegration"},
                         {"triggerType": "pullRequest", "forks": {"enabled": True, "allowSecrets": True, "allowFullAccessToken": False}}],
            "variables": {"registry.password": {"value": HIDDEN}, "API_TOKEN": {"value": None, "isSecret": True}, "TOKEN_URL": {"value": "x"}}}],
        f"{wrong}/distributedtask/variablegroups": [
            {"id": 3, "name": "deploy", "type": "Vsts", "variables": {"DB_PASSWORD": {"value": HIDDEN}, "KEY": {"value": None, "isSecret": True}}},
            {"id": 4, "name": "plain", "type": "Vsts", "variables": {"REGION": {"value": "westeurope"}}}],
        f"{wrong}/{link}/variablegroup/3": {"allPipelines": {"authorized": True}, "pipelines": []},
        f"{wrong}/serviceendpoint/endpoints": [
            {"id": "c1", "name": "azure", "type": "azurerm", "url": "https://management.azure.com/", "isShared": False,
             "authorization": {"scheme": "ServicePrincipal", "parameters": {"serviceprincipalid": HIDDEN}}},
            {"id": "c2", "name": "nexus", "type": "Generic", "url": "http://nexus.example.com:8081/repository",
             "authorization": {"scheme": "UsernamePassword", "parameters": {"username": HIDDEN}}}],
        f"{wrong}/{link}/endpoint/c1": {"allPipelines": {"authorized": True}},
        f"{wrong}/{link}/endpoint/c2": {"pipelines": [{"id": 7, "authorized": True}]},
        f"{right}/git/repositories": [{"id": "r9", "name": "app", "defaultBranch": MAIN}],
        f"{right}/policy/configurations": [policy(rules.MIN_REVIEWERS, minimumApproverCount=1, creatorVoteCounts=False, resetOnSourcePush=True),
                                           policy(BUILD, buildDefinitionId=1)],
        f"{right}/build/generalsettings": {"enforceJobAuthScope": True, "enforceJobAuthScopeForReleases": True,
                                           "enforceReferencedRepoScopedToken": True, "enforceSettableVar": True},
        f"{right}/build/definitions": [{"id": 1, "name": "ci", "repository": {"id": "r9", "type": "TfsGit", "properties": {}}, "triggers": [],
                                        "variables": {"API_TOKEN": {"value": None, "isSecret": True}}}],
        f"{right}/distributedtask/variablegroups": [{"id": 5, "name": "vault", "type": "AzureKeyVault", "variables": {"DB-PASSWORD": {"enabled": True}}}],
        f"{right}/{link}/variablegroup/5": {"allPipelines": None, "pipelines": []},
        f"{right}/serviceendpoint/endpoints": [{"id": "c9", "name": "azure", "type": "azurerm", "url": "https://management.azure.com/",
                                                "authorization": {"scheme": "WorkloadIdentityFederation"}}],
        f"{right}/{link}/endpoint/c9": {"pipelines": []}}


def server(found, asked=None):
    def fetch(url):
        assert url.startswith(API + "/")
        path = urlsplit(url[len(API):]).path
        if "/accesscontrollists/" in path:                  # one address: what is asked is in the query
            query = parse_qs(urlsplit(url).query)
            assert path.endswith("/" + posture.GIT) and query["recurse"] == ["true" if "/" in query["token"][0] else "false"]
            path = query["token"][0]
        if asked is not None:
            asked.append(url[len(API):])
        if path not in found:
            return 200, None, None                      # its sign-in page, after a redirection
        body = found[path]
        return (body, None, None) if isinstance(body, int) else \
            (200, {"count": len(body), "value": body} if isinstance(body, list) else body, None)
    return fetch


def collect(found=None, projects=(), asked=None):
    return posture.collect(list(projects), api=API, fetch=server(found or answers(), asked))


def of(inv, project):
    base = f"dev.azure.com/example/{project}"
    return {(f.rule_id.removeprefix("azure-devops-"), f.location.removeprefix(base).strip()): f.severity.label
            for f in rules.parse(inv) if f.location.startswith(base)}


def test_a_project_set_wrong_and_one_set_right():
    inv = collect()
    assert detect_format(inv) == "azure-devops-posture" and inv["unreadable"] == []
    assert of(inv, "right") == {}
    assert of(inv, "wrong") == {
        ("project-public", ""): "low", ("branch-unprotected", "app branch main"): "high",
        ("job-token-organization", "pipeline settings"): "medium", ("job-token-all-repositories", "pipeline settings"): "medium",
        ("queue-variables", "pipeline settings"): "low", ("fork-secrets", "pipeline ci"): "critical",
        ("variable-secret", "pipeline ci variable registry.password"): "medium",
        ("variable-secret", "variable group deploy variable DB_PASSWORD"): "medium", ("variable-group-open", "variable group deploy"): "medium",
        ("connection-open", "service connection azure"): "medium", ("connection-long-lived", "service connection azure"): "low",
        ("connection-http", "service connection nexus"): "high", ("webhook-http", "service hook h1"): "high"}


def test_nothing_secret_is_kept_and_only_reads_are_asked():
    asked = []
    inv = collect(asked=asked)
    assert HIDDEN not in json.dumps(inv) and "westeurope" not in json.dumps(inv)
    assert all(parse_qs(urlsplit(u).query)["api-version"][0].startswith("7.1") for u in asked)
    assert not any("/variablegroup/4" in u for u in asked)          # nothing secret in it: who can use it is not asked


@pytest.mark.parametrize("ref,kind,repository,held", [
    (MAIN, "Exact", None, True), (MAIN, "Exact", "r9", True), (MAIN, "Exact", "another", False), ("refs/heads/dev", "Exact", None, False),
    ("refs/heads/", "Prefix", None, True), ("refs/heads/rel", "Prefix", None, False), (None, "DefaultBranch", None, True),
    (None, None, None, False)])      # the size of a file, for the whole repository: no pull request is asked
def test_which_policies_hold_the_default_branch(ref, kind, repository, held):
    found = answers()
    found[f"/{RIGHT}/_apis/policy/configurations"] = [policy("any", [{"refName": ref, "matchKind": kind, "repositoryId": repository}])]
    assert (("branch-unprotected", "app branch main") not in of(collect(found), "right")) is held


def branch(*policies, pipelines=True):
    found = answers()
    found[f"/{RIGHT}/_apis/policy/configurations"] = list(policies)
    if not pipelines:
        found[f"/{RIGHT}/_apis/build/definitions"] = []
    return {rule: severity for (rule, _), severity in of(collect(found), "right").items()}


def test_what_a_policy_holds_back():
    build = policy(BUILD)
    assert branch() == {"branch-unprotected": "high"} == branch(policy(BUILD, enabled=False)) == branch(policy(BUILD, blocking=False))
    assert branch(build) == {"merge-no-approval": "low"}
    assert branch(build, policy(rules.NAMED_REVIEWERS, requiredReviewerIds=["x"])) == {}
    assert branch(build, policy(rules.NAMED_REVIEWERS, requiredReviewerIds=["x"], filenamePatterns=["*.sql"])) == {"merge-no-approval": "low"}
    alone = policy(rules.MIN_REVIEWERS, minimumApproverCount=1, creatorVoteCounts=True, resetOnSourcePush=True)
    assert branch(build, alone) == {"self-approval": "medium"}
    assert branch(build, policy(rules.MIN_REVIEWERS, minimumApproverCount=2, creatorVoteCounts=True, resetOnSourcePush=True)) == {}
    assert branch(build, policy(rules.MIN_REVIEWERS, minimumApproverCount=1)) == {"approval-kept": "low"}
    assert branch(build, policy(rules.MIN_REVIEWERS, minimumApproverCount=1, requireVoteOnLastIteration=True)) == {}
    reviewed = policy(rules.MIN_REVIEWERS, minimumApproverCount=1, resetOnSourcePush=True)
    assert branch(reviewed) == {"merge-no-checks": "medium"} and branch(reviewed, pipelines=False) == {}
    assert branch(reviewed, policy(rules.CHECKS[1])) == {}


@pytest.mark.parametrize("settings,severity", [
    ({}, "critical"), ({"forkProtectionEnabled": True, "buildsEnabledForForks": False}, None),
    ({"forkProtectionEnabled": True, "buildsEnabledForForks": True, "enforceNoAccessToSecretsFromForks": True}, None),
    ({"forkProtectionEnabled": True, "buildsEnabledForForks": True, "enforceNoAccessToSecretsFromForks": False}, "critical"),
    ({"forkProtectionEnabled": False, "enforceNoAccessToSecretsFromForks": True}, "critical")])
def test_the_setting_of_the_project_decides_for_the_forks(settings, severity):
    found = answers()
    found[f"/{WRONG}/_apis/build/generalsettings"] = settings
    assert of(collect(found), "wrong").get(("fork-secrets", "pipeline ci")) == severity


def test_the_forks_of_a_private_repository():
    found = answers()
    found[f"/{WRONG}/_apis/build/definitions"][0]["repository"]["properties"]["isPrivate"] = "True"
    assert of(collect(found), "wrong")[("fork-secrets", "pipeline ci")] == "high"


def test_what_is_not_shown_is_said_and_not_reported_as_wrong():
    found = {k: v for k, v in answers().items() if k.startswith("/_apis/projects") or k.endswith("/git/repositories")}
    found[f"/{RIGHT}/_apis/policy/configurations"] = 403
    inv = collect(found, ["right"])
    findings = rules.parse(inv)
    assert [f.rule_id for f in findings] == ["azure-devops-posture-unreadable"] and findings[0].severity.label == "info"
    assert f"/{RIGHT}/_apis/policy/configurations: HTTP 403" in inv["unreadable"]
    assert f"/{RIGHT}/_apis/build/definitions: HTTP 200, but its sign-in page" in inv["unreadable"]


def test_a_list_is_read_to_its_end():
    pages = {None: (["a", "b"], "2"), "2": (["c"], None)}

    def fetch(url):
        names, more = pages[parse_qs(urlsplit(url).query).get("continuationToken", [None])[0]]
        return 200, {"value": [{"id": n} for n in names]}, more
    assert [i["id"] for i in posture.AzureDevOpsPosture(fetch, API).listed("/_apis/projects?api-version=7.1")] == ["a", "b", "c"]


def test_nothing_read_is_not_a_pass(monkeypatch, tmp_path, capsys):
    with pytest.raises(ValueError, match="nothing could be read on dev.azure.com/example.*AZURE_DEVOPS_TOKEN"):
        collect({"/_apis/none": []})
    for api, words in (("https://dev.azure.com", "ends with the organization"), ("http://ado.example.com/tfs", "must be https"),
                       (API + "?token=x", "without a user")):
        with pytest.raises(ValueError, match=words):
            posture.collect([], api=api, fetch=server(answers()))
    for name in ("../x", "a/b", "a?b", ""):
        with pytest.raises(ValueError, match="not the name"):
            collect(projects=[name])
    monkeypatch.setattr(posture, "http_fetch", lambda *a, **k: server(answers()))
    out = tmp_path / "ado.json"
    assert main(["recon", "azure-devops", "--api", API, "--project", "right", "--out", str(out)]) == 0
    assert "dev.azure.com/example: 1 project(s) read, 0 finding(s)" in capsys.readouterr().out
    assert main(["recon", "azure-devops", "--api", "https://dev.azure.com", "--out", str(out)]) == 2
    assert main(["run", "-i", str(out), "--kb", str(tmp_path / "kb.db"), "--out", str(tmp_path / "run")]) == 0


def test_how_a_branch_is_written_in_a_permission():
    """The example of Microsoft's "Git repo tokens for the security service"."""
    assert posture.tokens("P", "R", "refs/heads/master")[-1] == "repov2/p/r/refs/heads/6d0061007300740065007200"
    assert posture.tokens("P", "R", "refs/heads/a/b") == ["repov2", "repov2/p", "repov2/p/r", "repov2/p/r/refs", "repov2/p/r/refs/heads",
                                                         "repov2/p/r/refs/heads/6100", "repov2/p/r/refs/heads/6100/6200"]


BRANCH = "repoV2/P/R/refs/heads/6D00610069006E00/"


@pytest.mark.parametrize("lists, push, merge", [
    ([acl("repoV2", team=(PUSH, 0))], {"groups": 1}, {}),
    ([acl("repoV2/p", team=(PUSH | MERGE, 0), person=(PUSH, 0)), acl("repoV2/p/r", robot=(PUSH, 0))],
     {"groups": 1, "accounts": 1, "others": 1}, {"groups": 1}),
    ([acl(BRANCH, person=(MERGE, 0))], {}, {"accounts": 1}),
    ([acl("repoV2/p", team=(PUSH, 0)), acl(BRANCH, team=(0, PUSH))], {}, {}),                   # denied lower down
    ([acl("repoV2/p", team=(0, PUSH)), acl(BRANCH, team=(PUSH, 0))], {"groups": 1}, {}),        # allowed lower down
    ([acl("repoV2/p", team=(PUSH, 0)), acl("repoV2/p/r", inherit=False, other=(PUSH, 0))], {"groups": 1}, {}),
    ([acl("repoV2/p", team=(PUSH, 0)), acl("repoV2/p/r", inherit=False)], {}, {}),
    ([acl("repoV2/p", team=(PUSH, PUSH))], {}, {}),
    ([acl("repoV2/p", team=(CONTRIBUTE, 0)), acl("repoV2/p/other", team=(PUSH, 0)),
      acl("repoV2/p/r/refs/heads/6400/", team=(PUSH, 0))], {}, {}),                             # another repository, another branch
], ids=["organization", "each-level", "branch", "denied-below", "allowed-below", "not-inherited", "none-inherited", "both", "elsewhere"])
def test_who_may_pass_over_the_policies_of_a_branch(lists, push, merge):
    found = posture.bypasses(lists, "P", "R", MAIN)
    assert found == {"push": push, "merge": merge} and HIDDEN not in json.dumps(found)


def test_the_policies_that_do_not_hold_everybody_are_reported():
    found = answers()
    found[f"repoV2/{RIGHT}"] = [acl(f"repoV2/{RIGHT}/r9", team=(PUSH, 0), other=(PUSH, 0), person=(PUSH | MERGE, 0), robot=(PUSH, 0))]
    asked = []
    inv = collect(found, asked=asked)
    assert of(inv, "right") == {("policy-bypass", "app branch main"): "medium"} and HIDDEN not in json.dumps(inv)
    (finding,) = [f for f in rules.parse(inv) if f.rule_id == "azure-devops-policy-bypass"]
    assert "2 groups, 1 account, 1 other identity" in finding.title and "when pushing" in finding.remediation
    # only for the project whose policies hold something, and what is set for every project is asked once
    assert [parse_qs(urlsplit(u).query)["token"][0] for u in asked if "accesscontrollists" in u] == ["repoV2", f"repoV2/{RIGHT}"]
    found[f"repoV2/{RIGHT}"] = [acl(f"repoV2/{RIGHT}/r9", team=(MERGE, 0))]
    inv = collect(found)
    assert of(inv, "right") == {("policy-bypass", "app branch main"): "low"}


@pytest.mark.parametrize("status, says", [(403, "HTTP 403"), (None, "its sign-in page")])
def test_permissions_that_are_not_shown_are_said_once(status, says):
    found = answers()
    del found["repoV2"]
    if status:
        found["repoV2"] = status
    found[f"/{WRONG}/_apis/policy/configurations"] = [policy(rules.MIN_REVIEWERS, minimumApproverCount=2, resetOnSourcePush=True)]
    inv = collect(found)
    assert of(inv, "right") == {} and len(inv["unreadable"]) == 1
    assert inv["unreadable"][0].endswith(says) and "Security (manage)" in inv["unreadable"][0]
