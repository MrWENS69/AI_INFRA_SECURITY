"""Image registries of the clouds: who can write or read an image, tags that move, scanning, signatures."""
import json
import runpy
import threading
from pathlib import Path

import pytest

from aisec.collectors.cloud.aws import AwsRecon
from aisec.collectors.cloud.gcp import GcpRecon
from aisec.ingest import image_registries

ACCOUNT, ARN = "123456789012", "arn:aws:ecr:eu-west-1:123456789012:repository/"
PULL = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
ROOT = Path(__file__).resolve().parents[1]
LAB = json.loads((ROOT / "tests/fixtures/aws-ecr-moto.json").read_text(encoding="utf-8"))


def _inv(*repositories, **more) -> dict:
    base = {"tags": "IMMUTABLE", "scan": "SCAN_ON_PUSH", "policy": [], "newest_image": None}
    return {"format": "aisec-inventory", "cloud": "aws", "account": ACCOUNT, "region": "eu-west-1", "services": more.pop("services", []),
            "ecr": {"repositories": [{**base, "name": r["name"], "arn": ARN + r["name"],
                                      "uri": f"{ACCOUNT}.dkr.ecr.eu-west-1.amazonaws.com/{r['name']}", **r} for r in repositories],
                    "registry_policy": [], "public_repositories": [], "not_read": [], **more}}


def _rules(inv: dict) -> dict:
    return {f.rule_id: f for f in image_registries.parse(inv)}


def test_the_lab_of_the_aws_emulator():
    """Fixture: what `aisec recon aws` read of lab/aws/seed_moto.py on moto."""
    found = _rules(LAB)
    assert {k: v.severity.name for k, v in found.items()} == {
        "aws-ecr-open-push": "CRITICAL", "aws-ecr-open-pull": "HIGH", "aws-ecr-other-account-push": "MEDIUM",
        "aws-ecr-tags-mutable": "LOW", "aws-ecr-not-scanned": "MEDIUM", "aws-ecr-unsigned": "LOW", "aws-ecr-unreadable": "INFO"}
    assert found["aws-ecr-open-push"].resource == ARN + "shop-api" and found["aws-ecr-open-push"].public
    assert found["aws-ecr-open-pull"].resource == ARN + "base-images"
    assert "111122223333" in found["aws-ecr-other-account-push"].description
    # the repository that is set as it should be is in none of them
    assert not any("churn" in f.description + f.resource for f in found.values())
    assert "the public repositories" in found["aws-ecr-unreadable"].description


@pytest.mark.parametrize("statement, rule", [
    ({"Effect": "Allow", "Principal": "*", "Action": "ecr:*"}, "aws-ecr-open-push"),
    ({"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": PULL}, "aws-ecr-open-pull"),
    ({"Effect": "Allow", "Principal": "*", "Action": PULL, "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}}}, None),
    ({"Effect": "Allow", "Principal": "*", "Action": "ecr:DescribeImages"}, None),
    ({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, "Action": "ecr:*"}, None),
    ({"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"}, "Action": "ecr:PutImage"}, None),
    ({"Effect": "Allow", "Principal": {"AWS": "111122223333"}, "Action": "ecr:PutImage"}, "aws-ecr-other-account-push"),
    ({"Effect": "Allow", "Principal": {"AWS": "111122223333"}, "Action": PULL}, None)])
def test_who_a_policy_lets_in(statement, rule):
    assert list(_rules(_inv({"name": "app", "policy": [statement]}))) == ([rule] if rule else [])


def test_a_deny_or_the_policy_of_the_registry_counts():
    allow, deny = ({"Effect": e, "Principal": "*", "Action": "ecr:*"} for e in ("Allow", "Deny"))
    assert not _rules(_inv({"name": "app", "policy": [allow]}, registry_policy=[deny]))
    assert "aws-ecr-open-push" in _rules(_inv({"name": "app"}, registry_policy=[{**allow, "Resource": ARN + "*"}]))


def test_a_tag_that_moves_matters_more_when_a_service_pulls_it():
    app = {"name": "app", "tags": "MUTABLE_WITH_EXCLUSION"}
    image = f"{ACCOUNT}.dkr.ecr.eu-west-1.amazonaws.com/app"
    assert _rules(_inv(app))["aws-ecr-tags-mutable"].severity.name == "LOW"
    used = _rules(_inv(app, services=[{"name": "web", "images": [image + ":1"]}]))["aws-ecr-tags-mutable"]
    assert used.severity.name == "MEDIUM" and "Pulled by tag by an ECS service of this inventory: app." in used.description
    pinned = _inv(app, services=[{"name": "web", "images": [image + "@sha256:" + "0" * 64]}])
    assert _rules(pinned)["aws-ecr-tags-mutable"].severity.name == "LOW"


def test_public_repositories_and_what_was_not_read():
    found = _rules(_inv({"name": "big", "newest_image": {"in_part": True}}, public_repositories=[{"name": "demo", "uri": ""}],
                        not_read=["the policy of big: AccessDeniedException"]))
    assert set(found) == {"aws-ecr-public", "aws-ecr-unreadable"}
    assert found["aws-ecr-unreadable"].title.startswith("2 part(s)")


class _Images:
    def __init__(self, *pages):
        self.pages = list(pages)

    def describe_images(self, **kw):
        i = int(kw.get("nextToken", 0))
        return {"imageDetails": self.pages[i], **({"nextToken": str(i + 1)} if i + 1 < len(self.pages) else {})}


def _image(digest: str, when: int, *tags: str, **more) -> dict:
    return {"imageDigest": f"sha256:{digest}", "imagePushedAt": when, "imageTags": list(tags), **more}


@pytest.mark.parametrize("signature, signed", [
    ({"artifactMediaType": "application/vnd.cncf.notary.signature", "subjectManifestDigest": "sha256:b"}, True),
    ({"artifactMediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "subjectManifestDigest": "sha256:b"}, True),
    ({"imageTags": ["sha256-b.sig"]}, True),
    ({"artifactMediaType": "application/vnd.cncf.notary.signature", "subjectManifestDigest": "sha256:a"}, False),   # of the older one
    ({"artifactMediaType": "application/spdx+json", "subjectManifestDigest": "sha256:b"}, False)])                 # an SBOM
def test_the_newest_image_and_its_signature(signature, signed):
    images = [_image("a", 1, "1"), _image("b", 2, "2", "latest"), {**_image("c", 3), "imageTags": [], **signature}]
    got = AwsRecon._newest_image(_Images(images[:2], images[2:]), "app")
    assert got["tags"] == ["2", "latest"] and got["signed"] is signed


def test_too_many_images_or_none():
    assert AwsRecon._newest_image(_Images([]), "app") is None
    assert AwsRecon._newest_image(_Images(*[[_image("a", i, str(i))] for i in range(9)]), "app") == {"in_part": True}


@pytest.fixture(scope="module")
def google():
    server = runpy.run_path(str(ROOT / "lab/gcp/api_lab.py"))["serve"]()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()


def test_artifact_registry(google):
    recon = GcpRecon("example-project", endpoint=f"http://127.0.0.1:{google.server_address[1]}")
    inv = recon.collect()
    assert [r["name"] for r in inv["repositories"]] == ["europe-west1/apps", "europe-west1/models", "europe-west1/drop",
                                                         "us/samples", "us/hub-mirror"]
    found = _rules(inv)
    assert {k: (v.severity.name, v.resource) for k, v in found.items()} == {
        "gcp-registry-public-write": ("CRITICAL", "repository europe-west1/drop"),
        "gcp-registry-public": ("HIGH", "repository us/samples"),
        "gcp-registry-tags-mutable": ("LOW", "artifact registry example-project"),
        "gcp-registry-not-scanned": ("MEDIUM", "artifact registry example-project")}
    # a mirror of somebody else's images and a repository without images are not told to freeze their tags
    assert found["gcp-registry-tags-mutable"].description.startswith("europe-west1/apps. ")
    assert found["gcp-registry-not-scanned"].description.startswith("europe-west1/apps. ")
    # the role cannot be read: Google's documentation says what it holds
    inv["roles"] = {k: v for k, v in inv["roles"].items() if "artifactregistry" not in k}
    assert set(_rules(inv)) == set(found)


def test_artifact_registry_is_not_asked_when_it_is_off():
    recon = GcpRecon("example-project", endpoint="http://127.0.0.1:1")
    recon._call = lambda method, *a, **k: {"state": "DISABLED"} if method == "serviceusage.services.get" else pytest.fail(method)
    assert recon._repositories() == []


def _azure(*registries: dict, **inventory) -> list:
    return image_registries.parse({"cloud": "azure", "subscription": "00000000-0000-0000-0000-000000000000",
                                   "registries": list(registries), **inventory})


def _registry(name: str = "crshop", **settings) -> dict:
    return {"name": name, "admin_user": False, "anonymous_pull": False, "public_network_access": "Enabled",
            "default_action": "Allow", **settings}


@pytest.mark.parametrize("settings, severity, public", [
    ({}, "high", True), ({"public_network_access": "Disabled"}, "medium", False), ({"default_action": "Deny"}, "medium", False)])
def test_azure_anonymous_pull(settings, severity, public):
    (f,) = _azure(_registry(anonymous_pull=True, **settings), image_scan=True)
    assert (f.rule_id, f.severity.label, f.public) == ("azure-acr-anonymous-pull", severity, public)


def test_azure_admin_account_and_scan():
    found = _azure(_registry(admin_user=True), _registry("crclean"), image_scan=False)
    assert [(f.rule_id, f.resource) for f in found] == [
        ("azure-acr-admin-user", "container registry crshop"),
        ("azure-acr-not-scanned", "subscription 00000000-0000-0000-0000-000000000000")]
    assert "2 registry(ies)" in found[1].title
    assert _azure(_registry(), image_scan=None) == []      # the plans could not be read: nothing is said of the scan
    assert _azure(image_scan=False) == []                  # no registry


@pytest.mark.parametrize("plan, scans", [
    ({"pricingTier": "Standard", "extensions": [{"name": "ContainerRegistriesVulnerabilityAssessments", "isEnabled": "True"}]}, True),
    ({"pricingTier": "Standard", "extensions": [{"name": "ContainerRegistriesVulnerabilityAssessments", "isEnabled": "False"}]}, False),
    ({"pricingTier": "Standard", "extensions": [{"name": "AgentlessDiscoveryForKubernetes", "isEnabled": "True"}]}, False),
    ({"pricingTier": "Free", "extensions": [{"name": "ContainerRegistriesVulnerabilityAssessments", "isEnabled": "True"}]}, False),
    ({"pricingTier": "Free"}, False)])
def test_which_defender_plan_scans_images(plan, scans):
    from aisec.collectors.cloud.azure import scans_images

    assert scans_images({"name": "Containers", "properties": plan}) is scans
