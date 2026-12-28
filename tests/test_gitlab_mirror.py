"""The script of the GitLab mirror (scripts/gitlab_mirror.py), run against a GitHub and a GitLab that answer from
memory: a version is copied, what is there already is not written again, and a busy GitLab is waited for."""
import io
import json
import re
import sys
import urllib.error
import urllib.parse

import pytest
import yaml
from conftest import ROOT

sys.path.insert(0, str(ROOT / "scripts"))
import gitlab_mirror  # noqa: E402

WORKFLOW = yaml.safe_load((ROOT / ".github" / "workflows" / "gitlab-mirror.yml").read_text(encoding="utf-8"))
GITLAB = "https://gitlab.example.com/api/v4"


def release(version, body="Notes"):
    url = f"https://github.com/o/r/releases/download/v{version}/a.whl"
    return {"tag_name": f"v{version}", "name": f"v{version}", "body": body, "published_at": "2026-12-28T02:50:21Z", "draft": False,
            "prerelease": False, "assets": [{"name": "a.whl", "browser_download_url": url}]}


def copy(rel):
    """The same release as GitLab gives it back."""
    return {"tag_name": rel["tag_name"], "name": rel["name"], "description": rel["body"], "released_at": "2026-12-28T02:50:21.000Z",
            "assets": {"links": [{"id": 7, "name": a["name"], "url": a["browser_download_url"]} for a in rel["assets"]]}}


@pytest.fixture
def run(monkeypatch):
    def page_of(items, url):
        page = int(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["page"][0])
        return items[(page - 1) * 100:page * 100]

    def go(releases, mirrored, catalog=(), busy=0, retry_after="30", event="workflow_dispatch", tag=""):
        written, waited, refused = [], [], [busy]

        def answer(status, body, headers=None):
            if status >= 400:
                raise urllib.error.HTTPError("https://example.com", status, "", headers or {}, io.BytesIO(json.dumps(body).encode()))
            reply = io.BytesIO(json.dumps(body).encode())
            reply.status = status
            return reply

        def urlopen(req, timeout=0):
            method, url = req.get_method(), req.full_url
            if url.startswith("https://api.github.com/repos/o/r/releases"):
                assert method == "GET" and "PRIVATE-TOKEN" not in {k.upper() for k in req.headers}
                if url.endswith("/latest"):
                    return answer(200, releases[0])
                if "/tags/" in url:
                    return answer(200, next(r for r in releases if url.endswith(r["tag_name"])))
                return answer(200, page_of(releases, url))
            assert url.startswith(GITLAB) and "Authorization" not in req.headers
            if refused[0]:
                refused[0] -= 1
                return answer(429, {"message": "Rate limit exceeded"}, {"Retry-After": retry_after} if retry_after else {})
            path = url.removeprefix(GITLAB)
            if method != "GET":
                written.append((method, path, json.loads(req.data)))
                return answer(201 if method == "POST" else 200, {})
            if "/repository/tags/" in path:
                return answer(200, {}) if path.rsplit("/", 1)[1] in catalog else answer(404, {})
            return answer(200, page_of(mirrored, url))

        monkeypatch.setattr("urllib.request.urlopen", urlopen)
        monkeypatch.setattr("time.sleep", waited.append)
        for name, value in {"GITLAB_TOKEN": "t", "GH_TOKEN": "g", "EVENT_NAME": event, "RELEASE_TAG": tag, "GITLAB_MIRROR_PROJECT_ID": "1",
                            "GITLAB_CATALOG_PROJECT_ID": "2", "GITLAB_API": GITLAB, "GITHUB_REPOSITORY": "o/r"}.items():
            monkeypatch.setenv(name, value)
        assert gitlab_mirror.main() == 0
        return written, waited
    return go


OLD = [release(f"0.{n}.0") for n in range(130, 0, -1)]


def test_a_new_version_is_copied_and_the_others_are_not_written_again(run):
    new = release("1.0.0")
    written, waited = run([new, *OLD], [copy(r) for r in OLD])
    assert [(m, p) for m, p, _ in written] == [("POST", "/projects/1/releases"), ("POST", "/projects/2/repository/tags")]
    assert written[0][2]["assets"]["links"][0]["name"] == "a.whl" and written[1][2] == {"tag_name": "1.0.0", "ref": "main"}
    assert waited == []


def test_nothing_is_written_when_nothing_changed(run):
    assert run(OLD, [copy(r) for r in OLD], catalog=["0.130.0"]) == ([], [])


def test_what_changed_is_written(run):
    first, second = release("2.0.0", body="Corrected notes"), release("1.0.0")
    held = [copy(release("2.0.0")), copy(second)]
    held[1]["assets"]["links"] = []
    written, _ = run([first, second], held, catalog=["2.0.0"])
    assert [(m, p) for m, p, _ in written] == [("PUT", "/projects/1/releases/v2.0.0"), ("POST", "/projects/1/releases/v1.0.0/assets/links")]
    assert written[0][2]["description"] == "Corrected notes"


@pytest.mark.parametrize("retry_after, wait", [("30", 30), ("86400", 180), (None, 60)])
def test_a_busy_gitlab_is_waited_for_as_long_as_it_says(run, retry_after, wait):
    written, waited = run([release("1.0.0")], [], busy=1, retry_after=retry_after)
    assert waited == [wait] and len(written) == 2


def test_a_gitlab_that_stays_busy_fails(run):
    with pytest.raises(SystemExit, match="HTTP 429"):
        run([release("1.0.0")], [], busy=3)


def test_one_release_by_its_event(run):
    written, _ = run([release("2.0.0"), release("1.0.0")], [], event="release", tag="v1.0.0")
    assert [(p, b["tag_name"]) for _, p, b in written] == [("/projects/1/releases", "v1.0.0")]      # an old one is no catalog version


@pytest.mark.parametrize("url", ["file:///etc/hostname", "http://gitlab.example.com/api/v4/projects"])
def test_an_address_that_is_not_https_is_refused(url):
    with pytest.raises(SystemExit, match="not an https address"):
        gitlab_mirror.request(url, headers={"PRIVATE-TOKEN": "t"})


def test_the_workflow_runs_the_script_with_all_that_it_reads():
    steps = WORKFLOW["jobs"]["sync-releases-and-catalog"]["steps"]
    [step] = [s for s in steps if "gitlab_mirror.py" in s.get("run", "")]
    given = {*WORKFLOW["env"], *step["env"], "GITHUB_REPOSITORY"}
    script = (ROOT / "scripts" / "gitlab_mirror.py").read_text(encoding="utf-8")
    assert set(re.findall(r"""os\.environ(?:\.get\(|\[)['"](\w+)""", script)) <= given
    assert any(s.get("uses", "").startswith("actions/checkout@") for s in steps[:steps.index(step)])
