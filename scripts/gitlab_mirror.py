"""Copy the GitHub releases to the GitLab mirror, and tag the component of the CI/CD catalog for the latest version.

    python3 scripts/gitlab_mirror.py

Run by ``.github/workflows/gitlab-mirror.yml``, that sets what it reads: ``GITLAB_TOKEN``, ``GH_TOKEN``, ``EVENT_NAME``,
``RELEASE_TAG``, ``GITLAB_API``, ``GITLAB_MIRROR_PROJECT_ID``, ``GITLAB_CATALOG_PROJECT_ID`` and ``GITHUB_REPOSITORY``.

GitLab limits the requests of an account: what the mirror holds is listed once, only what differs is written, and a
GitLab that answers 429 is waited for as long as it says. The token is sent in a header, and never printed.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SEMVER = re.compile(r"^v?[0-9]+\.[0-9]+\.[0-9]+$")


def request(url, method="GET", headers=None, body=None, ok=(200, 201)):
    data = None if body is None else json.dumps(body).encode("utf-8")
    last_error = None
    if not url.startswith("https://"):   # never a file:// address, nor a token sent in clear
        raise SystemExit(f"not an https address: {url}")
    for attempt in range(1, 4):
        wait = 5
        req = urllib.request.Request(url, data=data, method=method)
        for key, value in (headers or {}).items():
            req.add_header(key, value)
        if body is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:  # nosec B310  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected -- https only, checked above
                raw = resp.read()
                payload = json.loads(raw.decode("utf-8")) if raw else None
                return resp.status, payload
        except urllib.error.HTTPError as err:
            raw = err.read()
            try:
                payload = json.loads(raw.decode("utf-8")) if raw else None
            except json.JSONDecodeError:
                payload = {"message": raw.decode("utf-8", "replace")}
            if err.code in ok or err.code == 404:
                return err.code, payload
            last_error = f"{method} {url} -> HTTP {err.code}: {payload}"
            if err.code not in (429, 500, 502, 503, 504) or attempt == 3:
                raise SystemExit(last_error) from err
            if err.code == 429:  # GitLab says how long; one minute when it does not
                said = err.headers.get("Retry-After") or ""
                wait = min(int(said) if said.isdigit() else 60, 180)
        except urllib.error.URLError as err:
            last_error = f"{method} {url} failed: {err.reason}"
            if attempt == 3:
                raise SystemExit(last_error) from err
        time.sleep(wait)
    raise SystemExit(last_error)


def github(path, allow_404=False):
    status, payload = request(
        "https://api.github.com" + path,
        headers={
            "Authorization": f"Bearer {os.environ['GH_TOKEN']}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "AI_INFRA_SECURITY-gitlab-mirror",
        },
    )
    if status == 404 and allow_404:
        return None
    if status != 200:
        raise SystemExit(f"GitHub API {path} -> HTTP {status}")
    return payload


def gitlab(method, path, body=None, ok=(200, 201)):
    return request(
        os.environ["GITLAB_API"].rstrip("/") + path,
        method=method,
        headers={"PRIVATE-TOKEN": os.environ["GITLAB_TOKEN"]},
        body=body,
        ok=ok,
    )


def github_releases(repo):
    release_tag = os.environ.get("RELEASE_TAG") or ""
    if os.environ["EVENT_NAME"] == "release":
        if not release_tag:
            raise SystemExit("release event has no tag_name")
        tag = urllib.parse.quote(release_tag, safe="")
        release = github(f"/repos/{repo}/releases/tags/{tag}", allow_404=True)
        return [] if release is None else [release]
    releases = []
    page = 1
    while True:
        batch = github(f"/repos/{repo}/releases?per_page=100&page={page}")
        if not batch:
            break
        releases.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    return [item for item in releases if not item.get("draft")]


def gitlab_releases(mirror_id):
    """What the mirror holds, by tag: read once, so that only what differs is written."""
    found = {}
    page = 1
    while True:
        status, batch = gitlab("GET", f"/projects/{mirror_id}/releases?per_page=100&page={page}")
        if status != 200:
            raise SystemExit(f"could not list the GitLab releases: HTTP {status}")
        found.update({item["tag_name"]: item for item in batch or []})
        if len(batch or []) < 100:
            return found
        page += 1


def moment(date):
    """2026-01-31T10:00:00Z at GitHub is 2026-01-31T10:00:00.000Z at GitLab."""
    return re.sub(r"\.0+(?=Z$)", "", date or "")


def asset_links(release):
    links = []
    for asset in release.get("assets") or []:
        name = asset.get("name")
        url = asset.get("browser_download_url")
        if name and url:
            links.append({"name": name, "url": url, "link_type": "package"})
    return links


def sync_links(mirror_id, tag, links, existing):
    encoded = urllib.parse.quote(tag, safe="")
    by_name = {item.get("name"): item for item in existing}
    for link in links:
        current = by_name.get(link["name"])
        if current is None:
            status, _ = gitlab(
                "POST",
                f"/projects/{mirror_id}/releases/{encoded}/assets/links",
                body=link,
            )
            if status not in (200, 201):
                raise SystemExit(f"could not add GitLab asset link {link['name']} on {tag}")
            print(f"added asset link {link['name']} on {tag}")
        elif current.get("url") != link["url"]:
            status, _ = gitlab(
                "PUT",
                f"/projects/{mirror_id}/releases/{encoded}/assets/links/{current['id']}",
                body=link,
            )
            if status != 200:
                raise SystemExit(f"could not update GitLab asset link {link['name']} on {tag}")
            print(f"updated asset link {link['name']} on {tag}")


def sync_release(mirror_id, release, mirrored):
    if release.get("draft"):
        print(f"skipping draft release {release.get('tag_name')}")
        return
    tag = release["tag_name"]
    encoded = urllib.parse.quote(tag, safe="")
    body = {
        "name": release.get("name") or tag,
        "tag_name": tag,
        "description": release.get("body") or "",
        "released_at": release.get("published_at"),
        "assets": {"links": asset_links(release)},
    }
    if mirrored is None:
        status, payload = gitlab("POST", f"/projects/{mirror_id}/releases", body=body)
        if status not in (200, 201):
            raise SystemExit(f"could not create GitLab release {tag}: HTTP {status} {payload}")
        print(f"created GitLab release {tag}")
        return
    update = {
        "name": body["name"],
        "description": body["description"],
        "released_at": body["released_at"],
    }
    there = {key: mirrored.get(key) or "" for key in update}
    if {**there, "released_at": moment(there["released_at"])} != {
        **update, "released_at": moment(update["released_at"])
    }:
        status, payload = gitlab(
            "PUT", f"/projects/{mirror_id}/releases/{encoded}", body=update
        )
        if status != 200:
            raise SystemExit(f"could not update GitLab release {tag}: HTTP {status} {payload}")
        print(f"updated GitLab release {tag}")
    sync_links(mirror_id, tag, body["assets"]["links"], (mirrored.get("assets") or {}).get("links") or [])


def sync_catalog(catalog_id, release):
    if release.get("draft") or release.get("prerelease"):
        return
    tag = release.get("tag_name") or ""
    if not SEMVER.match(tag):
        return
    version = tag[1:] if tag.startswith("v") else tag
    encoded = urllib.parse.quote(version, safe="")
    status, _ = gitlab("GET", f"/projects/{catalog_id}/repository/tags/{encoded}")
    if status == 200:
        print(f"catalog component already has tag {version}")
        return
    if status != 404:
        raise SystemExit(f"could not read catalog tag {version}: HTTP {status}")
    status, payload = gitlab(
        "POST",
        f"/projects/{catalog_id}/repository/tags",
        body={"tag_name": version, "ref": "main"},
    )
    if status not in (200, 201):
        raise SystemExit(f"could not create catalog tag {version}: HTTP {status} {payload}")
    print(f"created catalog component tag {version} on main")


def main() -> int:
    repo, mirror_id = os.environ["GITHUB_REPOSITORY"], os.environ["GITLAB_MIRROR_PROJECT_ID"]
    latest = (github(f"/repos/{repo}/releases/latest", allow_404=True) or {}).get("tag_name")
    synced = 0
    mirrored = gitlab_releases(mirror_id)
    for release in github_releases(repo):
        sync_release(mirror_id, release, mirrored.get(release.get("tag_name")))
        if release.get("tag_name") == latest:
            sync_catalog(os.environ["GITLAB_CATALOG_PROJECT_ID"], release)
        synced += 1
    print(f"synced {synced} GitHub release(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
