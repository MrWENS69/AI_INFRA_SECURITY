"""Go modules in OSV (aisec.core.osv): a record of the Go database without the version of the fix matches every later
release, and the GitHub advisory of the same flaw has it."""
import json

import pytest
import requests
from conftest import FIXTURES

from aisec.collectors.intel import versions
from aisec.core.advisories import osv_advisories
from aisec.core.osv import OsvClient, _is_fixed, osv_findings

RECORDED = json.loads((FIXTURES / "correlate" / "osv-go-recorded.json").read_text(encoding="utf-8"))
GRAFANA, RANCHER = "pkg:golang/github.com/grafana/grafana@v13.0.0", "pkg:golang/github.com/rancher/rancher@v2.9.0"


class _Resp:
    def __init__(self, data, status=200):
        self.data, self.status_code = data, status

    def raise_for_status(self):
        if self.status_code != 200:
            raise requests.HTTPError(str(self.status_code), response=self)

    def json(self):
        return self.data


class Recorded:
    """What api.osv.dev answered; ``missing``: an advisory it does not have, ``status``: how it says so."""

    def __init__(self, missing="", status=404):
        self.missing, self.status = missing, status

    def post(self, url, json=None, timeout=None):
        return _Resp({"results": [{"vulns": [{"id": i} for i in RECORDED["querybatch"].get(q["package"]["purl"], [])]}
                                  for q in json["queries"]]})

    def get(self, url, timeout=None):
        vid = url.rsplit("/", 1)[1]
        return _Resp({}, self.status) if vid == self.missing else _Resp(RECORDED["vulns"][vid])


def ids(purl, **kw):
    return {f.rule_id: f for f in osv_findings([purl], OsvClient(session=Recorded(**kw)))}


def test_a_flaw_fixed_years_ago_is_not_counted():
    found = ids(GRAFANA)
    # out: GO-2024-2513 (fixed in 7.2.1, in its custom_ranges) and GO-2024-2697 (in 9.5.18 to 10.3.5)
    assert set(found) == {"GHSA-46m5-8hpj-p5p5",      # the fix is only known as a commit: it says nothing of 13.0.0
                          "GHSA-66c4-2g2v-54qw",      # "last known affected: 10.4.0" is not a fix
                          "GHSA-9g84-39mm-q4p3"}      # GitHub itself says that 13.0.0 is affected
    assert found["GHSA-46m5-8hpj-p5p5"].remediation == (
        "Upgrade github.com/grafana/grafana to a release that has the fix: commit 04111e9f2afd of 2025-05-14. Its "
        "advisory does not name the release")
    assert found["GHSA-46m5-8hpj-p5p5"].fix_available and not found["GHSA-66c4-2g2v-54qw"].fix_available
    # Rancher 2.9.0 is before the branches the first advisory lists (2.10 to 2.13): nobody said that it is fixed
    assert set(ids(RANCHER)) == {"GHSA-mc24-7m59-4q5p"}


def test_a_range_without_an_end_is_closed_by_the_github_advisory():
    harbor = "pkg:golang/github.com/goharbor/harbor@v{}"
    # GO-2025-3825 has a range that starts at 2.4.0-rc1.1 and never ends; GitHub: until 2.11.2, then fixed in 2.12.4 and 2.13.1
    found = ids(harbor.format("2.15.5"))
    assert set(found) == {"GHSA-hj7x-hmf2-hc2p"} and not found["GHSA-hj7x-hmf2-hc2p"].fix_available
    assert found["GHSA-hj7x-hmf2-hc2p"].remediation == (
        "No fix is named. The last version known to be affected is 2.15.0: check whether v2.15.5 still is")
    assert set(ids(harbor.format("2.12.1"))) == {"GHSA-f9vc-vf3r-pqqq"}
    # MinIO names its releases by a date: the Go database only has them in custom_ranges, GitHub has the commits
    assert ids("pkg:golang/github.com/minio/minio@v0.0.0-20250907161309-07c3a429bfed") == {}
    finding, = versions.correlate([{"format": "aisec-harbor-posture", "server": "harbor.example.com", "instance": {
        "software": "harbor", "version": "2.15.5"}}], OsvClient(session=Recorded()))["findings"]
    assert "1 advisory names no fixed version" in finding["remediation"]


def test_an_advisory_that_github_does_not_have_or_cannot_give():
    gitea, only_there = "pkg:golang/code.gitea.io/gitea@v28.5.0", "GHSA-263q-5cv3-xq9g"
    assert ids(gitea) == {} and set(ids(gitea, missing=only_there)) == {only_there}
    with pytest.raises(requests.HTTPError):           # no answer is not "affected", nor "fixed"
        ids(gitea, missing=only_there, status=503)


def test_gitea_has_two_module_names():
    client = OsvClient(session=Recorded())
    code, dev = "pkg:golang/code.gitea.io/gitea@v{}", "pkg:golang/gitea.dev@v{}"
    old, = osv_advisories(code.format("1.27.0"), client, dev.format("1.27.0"))      # under both names: counted once
    assert old["id"] == "GHSA-rcr6-4jqh-j84m" and old["fixed"] == "1.27.1"
    assert [a["id"] for a in osv_advisories("pkg:golang/x@v1", client, dev.format("1.27.0"))] == ["GHSA-rcr6-4jqh-j84m"]
    # the release of the day was critical, "exploited in the wild", without a fix
    assert osv_advisories(code.format("28.5.0"), client, dev.format("28.5.0")) == []
    inv = {"format": "aisec-gitea-posture", "server": "git.example.com", "instance": {"software": "gitea", "version": "1.27.0"}}
    finding, = versions.correlate([inv], client)["findings"]
    assert finding["resource"] == "gitea@1.27.0" and "Update Gitea to 1.27.1" in finding["remediation"]
    inv["instance"] = {"software": "forgejo", "version": "17.0.5+gitea-1.22.0"}       # it is not the Gitea 1.22.0 it names
    doc = versions.correlate([inv], client)
    assert not doc["findings"] and [(u["name"], u["version"]) for u in doc["not_looked_up"]] == [("forgejo", "17.0.5")]


@pytest.mark.parametrize("events,version,fixed", [
    ([[("introduced", "0"), ("fixed", "1.23.0-rc0")]], "1.23.0-rc1", True),
    ([[("introduced", "0"), ("fixed", "1.23.0")]], "1.23.0-rc1", False),
    ([[("introduced", "2.0.0"), ("fixed", "2.0.3")], [("introduced", "2.1.0"), ("fixed", "2.1.2")]], "2.0.4", True),
    ([[("introduced", "2.0.0"), ("fixed", "2.0.3")], [("introduced", "2.1.0"), ("fixed", "2.1.2")]], "2.1.1", False),
    ([[("introduced", "2.0.0"), ("fixed", "2.0.3")]], "1.9.0", False),
    ([[("fixed", "2.0.3"), ("introduced", "0"), ("introduced", "3.0.0")]], "3.1.0", False),       # in any order
    ([[("introduced", "0"), ("fixed", "0.0.0-20250101000000-0123456789ab")]], "1.0.0", False),
    ([[("introduced", "0"), ("fixed", "0.0.0-20250101000000-0123456789ab")]], "0.0.0-20250201000000-0123456789ab", True),
    ([[("introduced", "0"), ("fixed", "2025-01")]], "3.0", False), ([], "1.0.0", False),
    ([[("introduced", "1.0"), ("last_affected", "1.5")], [("introduced", "2.0"), ("fixed", "2.1")]], "2.2", True),
    ([[("introduced", "1.0"), ("last_affected", "1.5")], [("introduced", "2.0"), ("fixed", "2.1")]], "1.5", False),
    ([[("introduced", "1.0"), ("last_affected", "1.5")], [("introduced", "2.0"), ("fixed", "2.1")]], "1.6", False),
    ([[("introduced", "2.0"), ("last_affected", "2.5")], [("introduced", "1.0"), ("fixed", "1.9")]], "3.0", False),
])
def test_when_a_version_is_fixed(events, version, fixed):
    assert _is_fixed([[{k: v} for k, v in r] for r in events], version) is fixed
