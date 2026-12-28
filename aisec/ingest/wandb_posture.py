"""``aisec recon wandb`` inventory -> findings: the projects the world can open, the teams that can open more of them, and the
webhooks that send in clear."""
from __future__ import annotations

from typing import Any

from aisec.core.models import Finding, Severity

FORMAT = "aisec-wandb-posture"
SOURCE = "wandb-posture"
SCOPES = "https://docs.wandb.ai/platform/hosting/iam/access-management/restricted-projects"
ARTIFACTS = "https://docs.wandb.ai/support/models/articles/who-has-access-to-my-artifacts"
PRIVACY = "https://docs.wandb.ai/platform/hosting/privacy-settings"


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(inv: dict) -> list[Finding]:
    server, out = str(inv.get("server") or ""), []

    def add(rule: str, title: str, sev: Severity, description: str, remediation: str, where: str, category: str = "exposure") -> None:
        out.append(Finding(source=SOURCE, rule_id=rule, title=title, severity=sev, description=description, remediation=remediation,
                           resource=f"wandb {server}/{where.split(' ')[0]}".rstrip("/"), location=f"{server}/{where}".rstrip("/"),
                           category=category, cloud="wandb", tags=["wandb"]))

    for e in inv.get("entities") or []:
        name = str(e.get("name") or "")
        for p in e.get("projects") or []:
            if p.get("world"):
                add("wandb-project-public", f"Anybody can open the project {p.get('name')}", Severity.MEDIUM,
                    "aisec asked for it without a key, and the server showed it: its visibility is Public or Open. Its runs "
                    "and its artifacts, the models and the datasets among them, can be read by everybody. If it is Open, "
                    f"everybody can also write artifacts, a new version of a model for instance ({ARTIFACTS}). aisec cannot "
                    "tell the two apart.",
                    f"If it is not meant for the world, edit the project and set its visibility to Team or Restricted ({SCOPES}). "
                    "Then look for a key or personal data in the settings and the logs of its runs: they may have been copied.",
                    f"{name}/{p.get('name')}")
        if e.get("team") and e.get("private_only") is False:
            add("wandb-team-public-allowed", f"The team {name} can make a project public", Severity.LOW,
                "Nothing prevents a new project of the team from being opened to the world, by a choice in one menu.",
                "Team settings > Privacy: 'Make all future team projects private (public sharing not allowed)'. An "
                f"administrator of the organization can enforce it for every team ({PRIVACY}). The projects that are "
                "already public stay so.", f"{name} privacy")
        for h in e.get("webhooks") or []:
            if str(h.get("url") or "").startswith("http://"):
                add("wandb-webhook-http", f"Webhook {h.get('name')} sends over plain HTTP", Severity.HIGH,
                    f"What happens to the models and the runs goes to {h['url']} in clear, with the access token of the "
                    "webhook when it has one: W&B sends it in the Authorization header. Whoever is on the way can use it.",
                    "Team settings > Webhooks: use the https:// address of the receiver, then change the token.",
                    f"{name} webhook {h.get('name')}", "network")
    missing = inv.get("unreadable") or []
    if missing:
        add("wandb-posture-unreadable", f"{len(missing)} part(s) of {server} could not be read", Severity.INFO,
            "Not checked: " + "; ".join(missing[:40]) + (f"; and {len(missing) - 40} more" if len(missing) > 40 else "") + ".",
            "Use the key of a member of the team, or of a service account of the team.", "", "coverage")
        out[-1].tags.append("coverage")
    return out
