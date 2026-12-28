"""Azure DevOps project posture (``aisec recon azure-devops``, collector kind ``azure-devops-posture``).

Read-only REST calls (GET, api-version 7.1) to your organization, or to your Azure DevOps Server, with the personal access
token of ``AZURE_DEVOPS_TOKEN``: scopes Code (read), Build (read), Variable Groups (read), Service Connections (read) and
Project and Team (read). To anyone else Azure DevOps does not answer "refused", it sends its sign-in page: each part
that was not read is listed under ``unreadable``.

Nothing secret is kept, and that needs care here: to a token that only reads, the API returns the VALUE of every
variable that is not marked secret, and the parameters of the service connections and of the webhooks. Only the fields
named in this module are copied from an answer.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from aisec.collectors.base import Context, as_list, register
from aisec.core import forge
from aisec.core.forge import Fetch, pick
from aisec.core.inventory import write_inventory
from aisec.ingest import azure_devops_posture as posture_parser

FORMAT = posture_parser.FORMAT
TOKEN_ENV = "AZURE_DEVOPS_TOKEN"
VERSION = "api-version=7.1"
PREVIEW = "api-version=7.1-preview.1"
MAX_PROJECTS = 50           # when none is named
PROJECT = re.compile(r"\A[^\x00-\x1f/\\:*?\"<>|;#${},+=\[\]]{1,64}\Z")       # what Microsoft lets a project be called

PIPELINES = ("enforceJobAuthScope", "enforceJobAuthScopeForReleases", "enforceReferencedRepoScopedToken", "enforceSettableVar",
             "forkProtectionEnabled", "buildsEnabledForForks", "enforceNoAccessToSecretsFromForks")
POLICY = ("minimumApproverCount", "creatorVoteCounts", "resetOnSourcePush", "requireVoteOnLastIteration",
          "requireVoteOnEachIteration", "blockLastPusherVote")
FORKS = ("enabled", "allowSecrets", "allowFullAccessToken")
GIT = "2e9eb7ed-3c0a-47d4-87c1-0ffdd275fd87"             # the security namespace "Git Repositories"
BYPASS = {"push": 128, "merge": 32768}                   # PolicyExempt, PullRequestBypassPolicy
KINDS = {"microsoft.teamfoundation.identity": "groups", "microsoft.identitymodel.claims.claimsidentity": "accounts"}


def api_url(url: str) -> str:
    return forge.api_url(url, "", "Azure DevOps")


def http_fetch(token: str | None, ca_cert: str | None = None, timeout: int = 30, sleep=time.sleep) -> Fetch:
    return forge.http_fetch(token, "aisec-azure-devops-posture", "x-ms-continuationtoken", ca_cert, timeout, sleep, user="")


def origin(url: Any) -> str:
    """Scheme and host only: the path of a webhook is often what lets one post to it."""
    parts = urlsplit(url if isinstance(url, str) else "")
    return f"{parts.scheme}://{parts.hostname}" if parts.scheme and parts.hostname else ""


def _variables(item: dict) -> list[dict]:
    """The names, and whether each is kept as a secret. Never the values."""
    found = item.get("variables")
    return [{"name": name, "secret": isinstance(v, dict) and v.get("isSecret") is True}
            for name, v in found.items()] if isinstance(found, dict) else []


def tokens(project: str, repository: str, ref: str) -> list[str]:
    """Where a permission on a branch can be set, from the organization down to the branch. In a token each part of the
    name of the branch is written as the hexadecimal of its UTF-16 characters, and case does not count."""
    head, _, branch = ref.removeprefix("refs/").partition("/")
    parts = ["repoV2", project, repository, "refs", head] + [p.encode("utf-16-le").hex() for p in branch.split("/") if p]
    return ["/".join(parts[:n]).lower() for n in range(1, len(parts) + 1)]


def bypasses(lists: list[dict], project: str, repository: str, ref: str) -> dict:
    """How many groups, accounts and other identities may pass over the policies of a branch, when pushing and when
    completing a pull request. What is set for an identity lower down replaces what it had from above. Numbers only: the
    descriptor of an account holds its e-mail address."""
    at = {str(a.get("token") or "").strip("/").lower(): a for a in lists}
    held: dict[str, dict[str, bool]] = {way: {} for way in BYPASS}
    for token in tokens(project, repository, ref):
        found = at.get(token) or {}
        if found.get("inheritPermissions") is False:
            held = {way: {} for way in BYPASS}
        for who, ace in (found.get("acesDictionary") or {}).items():
            for way, bit in BYPASS.items():
                if (ace.get("deny") or 0) & bit:
                    held[way][who] = False
                elif (ace.get("allow") or 0) & bit:
                    held[way][who] = True
    out: dict[str, dict[str, int]] = {}
    for way, identities in held.items():
        kinds = [KINDS.get(who.split(";")[0].lower(), "others") for who, allowed in identities.items() if allowed]
        out[way] = {kind: kinds.count(kind) for kind in sorted(set(kinds))}
    return out


class AzureDevOpsPosture(forge.Reader):
    organization: list[dict] | None = None               # the permissions set for every project, once they were asked
    refused = False

    def _refused(self, path: str, status: int) -> None:
        what = "HTTP 200, but its sign-in page" if status in (200, 203) else f"HTTP {status}"
        self.unreadable.append(f"{path.split('?')[0]}: {what}")

    def one(self, path: str) -> dict | None:
        status, body, _ = self.fetch(self.api + path)
        if status == 200 and isinstance(body, dict):
            return body
        self._refused(path, status)
        return None

    def listed(self, path: str) -> list[dict] | None:
        """Every item of a list, which Azure DevOps gives under ``value``, page after page."""
        items: list[dict] = []
        token: str | None = None
        for _ in range(forge.MAX_PAGES):
            status, body, more = self.fetch(self.api + path + (f"&continuationToken={quote(token)}" if token else ""))
            page = body.get("value") if status == 200 and isinstance(body, dict) else None
            if not isinstance(page, list):
                self._refused(path, status)
                return None
            items += [i for i in page if isinstance(i, dict)]
            if not more or more == token:
                return items
            token = more
        self.unreadable.append(f"{path.split('?')[0]}: only the first {len(items)} were read")
        return items

    def _open(self, base: str, kind: str, item: Any) -> bool | None:
        """Whether every pipeline of the project may use it ("Open access")."""
        found = self.one(f"{base}/pipelines/pipelinepermissions/{kind}/{quote(str(item), safe='')}?{PREVIEW}")
        return None if found is None else (found.get("allPipelines") or {}).get("authorized") is True

    def _permissions(self, token: str) -> list[dict] | None:
        """The permissions set on ``token`` and under it. One refusal is said once: every project would get the same."""
        if self.refused:
            return None
        status, body, _ = self.fetch(f"{self.api}/_apis/accesscontrollists/{GIT}?token={quote(token)}"
                                     f"&recurse={'true' if '/' in token else 'false'}&{VERSION}")
        found = body.get("value") if status == 200 and isinstance(body, dict) else None
        if isinstance(found, list):
            return [a for a in found if isinstance(a, dict)]
        self.refused = True
        self.unreadable.append("who may bypass the policies of a branch (Azure DevOps shows it with the scope Security "
                               f"(manage) only): {'its sign-in page' if status in (200, 203) else f'HTTP {status}'}")
        return None

    def _bypasses(self, project: str, repositories: list[dict]) -> None:
        if self.organization is None:
            self.organization = self._permissions("repoV2")
        under = None if self.organization is None else self._permissions(f"repoV2/{project}")
        for r in repositories:
            if r.get("id") and r.get("defaultBranch") and not r.get("isDisabled"):
                r["bypass"] = None if under is None else bypasses((self.organization or []) + under, project, str(r["id"]),
                                                                  str(r["defaultBranch"]))

    def _policies(self, base: str) -> list[dict] | None:
        found = self.listed(f"{base}/policy/configurations?{VERSION}")
        return None if found is None else [{
            "id": p.get("id"), "type": (p.get("type") or {}).get("id"), "name": (p.get("type") or {}).get("displayName"),
            "enabled": p.get("isEnabled") is True and not p.get("isDeleted"), "blocking": p.get("isBlocking") is True,
            "scope": [pick(s, ("repositoryId", "refName", "matchKind")) for s in (p.get("settings") or {}).get("scope") or []],
            "settings": pick(p.get("settings"), POLICY),
            "some_files": bool((p.get("settings") or {}).get("filenamePatterns"))} for p in found]

    def _pipelines(self, base: str) -> list[dict] | None:
        found = self.listed(f"{base}/build/definitions?includeAllProperties=true&{VERSION}")
        if found is None:
            return None
        out = []
        for d in found:
            repository = d.get("repository") or {}
            out.append(pick(d, ("id", "name")) | {
                "repository": pick(repository, ("id", "type", "name")) | {
                    "private": str((repository.get("properties") or {}).get("isPrivate")).lower() != "false"},
                "forks": [pick(t.get("forks"), FORKS) for t in d.get("triggers") or [] if isinstance(t, dict) and t.get("forks")],
                "variables": _variables(d)})
        return out

    def project(self, found: dict) -> dict:
        base = f"/{quote(str(found['id']))}/_apis"
        repositories = self.listed(f"{base}/git/repositories?{VERSION}")
        groups = self.listed(f"{base}/distributedtask/variablegroups?{VERSION}")
        connections = self.listed(f"{base}/serviceendpoint/endpoints?{VERSION}")
        out: dict[str, Any] = pick(found, ("id", "name", "visibility")) | {
            "pipeline_settings": pick(self.one(f"{base}/build/generalsettings?{VERSION}"), PIPELINES),
            "repositories": None if repositories is None else [
                pick(r, ("id", "name", "defaultBranch", "isDisabled")) for r in repositories],
            "policies": self._policies(base),
            "pipelines": self._pipelines(base),
            "variable_groups": None if groups is None else [
                pick(g, ("id", "name", "type")) | {"variables": _variables(g)} for g in groups],
            "connections": None if connections is None else [
                pick(c, ("id", "name", "type", "isShared")) | {
                    "url": origin(c.get("url")), "scheme": (c.get("authorization") or {}).get("scheme")} for c in connections],
        }
        if any(p["enabled"] and p["blocking"] for p in out["policies"] or []):       # nothing to bypass otherwise
            self._bypasses(str(found["id"]), out["repositories"] or [])
        for g in out["variable_groups"] or []:
            if posture_parser.holds_secrets(g):
                g["open"] = self._open(base, "variablegroup", g.get("id"))
        for c in out["connections"] or []:
            c["open"] = self._open(base, "endpoint", c.get("id"))
        return out

    def _hooks(self) -> list[dict] | None:
        found = self.listed(f"/_apis/hooks/subscriptions?{VERSION}")
        return None if found is None else [pick(h, ("id", "eventType", "consumerId", "status")) | {
            "project": (h.get("publisherInputs") or {}).get("projectId"),
            "clear": sorted({origin(v) for v in (h.get("consumerInputs") or {}).values() if origin(v).startswith("http://")})}
            for h in found]

    def collect(self, projects: list[str]) -> dict:
        for name in projects:
            if not PROJECT.match(name) or name.startswith("."):
                raise ValueError(f"not the name of an Azure DevOps project ({name!r})")
        if projects:
            found = [p for p in (self.one(f"/_apis/projects/{quote(n)}?{VERSION}") for n in dict.fromkeys(projects)) if p]
        else:
            found = self.listed(f"/_apis/projects?{VERSION}") or []
            if len(found) > MAX_PROJECTS:
                self.unreadable.append(f"{len(found)} projects, only the first {MAX_PROJECTS} were read: name the others")
        found = [p for p in found[:MAX_PROJECTS if not projects else None] if p.get("id")]
        parts = urlsplit(self.api)
        return {
            "format": FORMAT,
            "server": (parts.netloc + parts.path).rstrip("/"),
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "projects": [self.project(p) for p in found],
            "hooks": self._hooks() if found else None,
            "unreadable": self.unreadable,
        }


def collect(projects: list[str] | None = None, api: str = "", token_env: str = TOKEN_ENV, ca_cert: str | None = None,
            fetch: Fetch | None = None) -> dict:
    """The inventory. ValueError when nothing could be read: that is not an organization with nothing to report."""
    api = api_url(api)
    if not urlsplit(api).path.strip("/"):
        raise ValueError("the address ends with the organization: https://dev.azure.com/<organization> (on your own server, "
                         "with the collection)")
    token, ca_cert = forge.token_from_env(token_env, example=TOKEN_ENV), forge.certificate(ca_cert)
    fetch = fetch or http_fetch(token, ca_cert)
    inv = forge.reading(urlsplit(api).netloc, lambda: AzureDevOpsPosture(fetch, api).collect(list(projects or [])))
    if not inv["projects"]:
        raise ValueError(f"nothing could be read on {inv['server']}: " + "; ".join(inv["unreadable"][:5])
                         + f" (is {token_env} set, not expired, with the scope Project and Team (read)?)")
    return inv


@register("azure-devops-posture", keys={"projects", "api", "ca_cert", "token_env"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``azure-devops-posture``: settings of each project of ``projects`` (none named: all those the token sees) of the
    organization of ``api``; token from AZURE_DEVOPS_TOKEN, or from the variable ``token_env`` names."""
    inv: dict[str, Any] = collect(as_list(spec.get("projects")), spec.get("api") or "", spec.get("token_env") or TOKEN_ENV,
                                  spec.get("ca_cert"))
    return write_inventory(ctx.out, inv)
