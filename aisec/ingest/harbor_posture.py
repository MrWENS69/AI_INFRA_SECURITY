"""``aisec recon harbor`` inventory -> findings: who can pull without an account, who can replace an image under the same
tag, whether anything looks at the images, and which robot accounts can do more than they need."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from aisec.core.models import Finding, Severity

FORMAT = "aisec-harbor-posture"
SOURCE = "harbor-posture"
NO_SCANNER = "No scanner"           # in the place of the schedule
DOCS = "https://goharbor.io/docs/latest/working-with-projects"
# what changes an image, or who and what may change it
CHANGES = {"repository:push", "repository:delete", "repository:update", "artifact:create", "artifact:delete", "tag:create",
           "tag:delete", "project:update", "project:delete", "metadata:create", "metadata:update", "metadata:delete",
           "immutable-tag:update", "immutable-tag:delete", "member:create", "member:update", "robot:create"}


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(inv: dict) -> list[Finding]:
    return _Server(inv).findings()


class _Server:
    def __init__(self, inv: dict):
        self.inv, self.server = inv, str(inv.get("server") or "")
        try:
            self.now = datetime.fromisoformat(str(inv.get("collected_at"))).timestamp()
        except ValueError:
            self.now = 0.0
        self.out: list[Finding] = []

    def add(self, rule: str, title: str, sev: Severity, description: str, remediation: str, project: str = "", at: str = "",
            category: str = "container") -> None:
        where = f"{self.server}/{project}" if project else self.server
        self.out.append(Finding(
            source=SOURCE, rule_id=rule, title=title, severity=sev, description=description, remediation=remediation,
            resource=f"harbor project {where}" if project else f"harbor {where}", location=f"{where} {at}".strip(),
            category=category, cloud="harbor", tags=["harbor"]))

    def findings(self) -> list[Finding]:
        self.accounts()
        for registry in self.inv.get("registries") or []:
            self.registry(registry)
        for robot in self.inv.get("robots") or []:
            self.robot(robot)
        for project in self.inv.get("projects") or []:
            self.project(project)
        missing = self.inv.get("unreadable") or []
        if missing:
            self.add("harbor-posture-unreadable", f"{len(missing)} part(s) of {self.server} could not be read", Severity.INFO,
                     "Not checked with this account: " + "; ".join(missing[:40])
                     + (f"; and {len(missing) - 40} more" if len(missing) > 40 else "") + ".",
                     "Use a robot account of the system with the rights to list and read (Administration > Robot Accounts): "
                     "the server refuses these parts to the account of one project.")
            self.out[-1].tags.append("coverage")
        return self.out

    def accounts(self) -> None:
        settings = self.inv.get("settings") or {}
        if not settings.get("self_registration") or settings.get("auth_mode") != "db_auth":
            return
        projects = settings.get("project_creation_restriction") == "everyone"
        self.add("harbor-self-registration", "Anyone who reaches the server can create an account",
                 Severity.HIGH if projects else Severity.MEDIUM,
                 "The sign-up page is open." + (" Every account can then create a project, make it public and push images to "
                                                "it: the registry distributes what strangers put in it." if projects else ""),
                 "Administration > Configuration > Authentication: untick Allow Self-Registration."
                 + (" System Settings > Project Creation: Admin Only." if projects else ""), category="iam")

    def registry(self, registry: dict) -> None:
        """Another registry this one replicates with, or keeps a cache of."""
        name, url, at = registry.get("name"), str(registry.get("url") or ""), f"registry {registry.get('name')}"
        if url.startswith("http://"):
            secret = registry.get("has_credential")
            self.add("harbor-registry-http", f"Images are exchanged with registry {name} over plain HTTP",
                     Severity.HIGH if secret else Severity.MEDIUM,
                     f"Whoever is on the way to {url} can replace an image" + (", and reads the account that is sent." if secret else "."),
                     "Use the https:// address of the registry" + (", and change the password of the account." if secret else "."),
                     at=at, category="network")
        elif registry.get("insecure"):
            self.add("harbor-registry-unverified", f"The certificate of registry {name} is not verified", Severity.MEDIUM,
                     f"Whoever is on the way to {url} can answer in its place, and replace an image.",
                     f"Administration > Registries > {name}: tick Verify Remote Cert, with the certificate of its authority "
                     "if it is a private one.", at=at, category="network")

    def robot(self, robot: dict, project: str = "") -> None:
        if robot.get("disable") or 0 < (robot.get("expires_at") or 0) < self.now:
            return
        name, at = robot.get("name"), f"robot account {robot.get('name')}"
        rights = [(p.get("kind"), p.get("namespace"), sorted(CHANGES & set(p.get("access") or []))) for p in robot.get("permissions") or []]
        everywhere = next((r for kind, space, r in rights if kind == "project" and space == "*" and r), None)
        if everywhere:
            self.add("harbor-robot-all-projects", f"Robot account {name} can change every project", Severity.HIGH,
                     f"It has {', '.join(everywhere)} on all projects, those created later included. Whoever reads its secret "
                     "in one pipeline can replace the images of all the others.",
                     "Give each pipeline a robot account of its own project, with the rights it uses.", project, at, "iam")
        if robot.get("duration") == -1:
            writes = any(r for _, _, r in rights)
            self.add("harbor-robot-no-expiry", f"Robot account {name} never expires", Severity.MEDIUM if writes else Severity.LOW,
                     "Its secret works until somebody thinks of removing it"
                     + (", and it can change images." if writes else "."),
                     "Give it an expiration time, and renew its secret before that date.", project, at, "iam")

    def project(self, project: dict) -> None:
        name = str(project.get("name"))
        for robot in project.get("robots") or []:
            self.robot(robot, name)
        for hook in project.get("webhooks") or []:
            self.webhook(hook, name)
        count = project.get("repositories") or 0
        if not count:           # as Harbor creates "library": public, and empty
            return
        settings = {k: v for k, v in (project.get("settings") or {}).items()}
        page = f"Projects > {name} > Configuration"
        if settings.get("public") == "true":
            self.add("harbor-project-public", f"Anybody can pull the images of project {name}", Severity.MEDIUM,
                     f"The project is public: whoever reaches the server lists its {count} repositor{'y' if count == 1 else 'ies'} "
                     "and pulls the images, without an account. An image often holds more than the program: internal names, "
                     "configuration, sometimes a key.",
                     f"{page}: untick Public, unless the project is meant for everybody.", name, category="exposure")
        self.images(project, name, settings, page)

    def images(self, project: dict, name: str, settings: dict, page: str) -> None:
        rules = project.get("immutable_tags")
        if not project.get("proxy_cache"):          # nobody can push to a cache
            if rules is not None and all(r.get("disabled") for r in rules):
                self.add("harbor-tag-mutable", f"An image of project {name} can be replaced under the same tag", Severity.LOW,
                         "Whoever can push, a developer or a robot account, can put another image under a tag that is "
                         "already deployed. What runs is then no longer what was tested.",
                         f"Projects > {name} > Policy > Tag Immutability: add a rule for the tags that are deployed "
                         f"({DOCS}/working-with-images/create-tag-immutability-rules/), or deploy by digest.", name)
            if "true" not in (settings.get("enable_content_trust"), settings.get("enable_content_trust_cosign")):
                self.add("harbor-unsigned-allowed", f"Unsigned images can be pulled from project {name}", Severity.LOW,
                         "Nothing tells an image that your pipeline built from one that was pushed with a stolen account.",
                         f"Sign the images in the pipeline, then {page}: tick Cosign or Notation, so that only verified images are pulled.", name)
        gate = settings.get("prevent_vul") == "true"          # refuses an image that was never scanned, too
        if gate:
            return
        schedule = self.inv.get("scan_schedule")
        if schedule == NO_SCANNER:
            self.add("harbor-scan-off", f"The images of project {name} are not scanned", Severity.MEDIUM,
                     "The server has no scanner: a known vulnerability in an image is not seen, whatever the project asks for.",
                     "Install Harbor with Trivy (install.sh --with-trivy), or connect a scanner in Administration > Interrogation "
                     f"Services. Then {page}: tick Automatically scan images on push.", name)
        elif settings.get("auto_scan") == "true" or schedule not in (None, "None"):
            self.add("harbor-vulnerable-allowed", f"Images with known vulnerabilities can be pulled from project {name}",
                     Severity.LOW, "The images are scanned, and nothing is done with the result.",
                     f"{page}: tick Prevent vulnerable images from running, from the severity you do not accept.", name)
        elif schedule is not None:
            self.add("harbor-scan-off", f"The images of project {name} are not scanned", Severity.MEDIUM,
                     "Neither when they are pushed nor on a schedule: a known vulnerability in an image is not seen.",
                     f"{page}: tick Automatically scan images on push. Administration > Interrogation Services > "
                     "Vulnerability: schedule a scan of all images, for the vulnerabilities published after the push.", name)

    def webhook(self, hook: dict, project: str) -> None:
        if not hook.get("enabled"):
            return
        for target in hook.get("targets") or []:
            url, at = str(target.get("url") or ""), f"webhook {hook.get('name')}"
            if url.startswith("http://"):
                self.add("harbor-webhook-http", f"Webhook {hook.get('name')} sends over plain HTTP", Severity.HIGH,
                         f"What happens in the project, and the Authorization header if the webhook has one, go to {url} in "
                         "clear.", "Use the https:// address of the receiver, and change the secret it checks.", project, at, "network")
            elif target.get("skip_cert_verify"):
                self.add("harbor-webhook-unverified", f"Webhook {hook.get('name')} does not verify its receiver", Severity.MEDIUM,
                         f"The certificate of {url} is not checked: whoever answers in its place receives the Authorization "
                         "header of the webhook.", f"Projects > {project} > Webhooks > {hook.get('name')}: tick Verify Remote "
                         "Certificate.", project, at, "network")
