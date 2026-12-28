"""The known vulnerabilities of a Jenkins server and of its plugins, from the inventory of ``aisec recon jenkins``.

Jenkins publishes, with the list of its plugins, the warnings its own page Manage Jenkins shows: for each, the versions it
is about, as a pattern. That list decides what is affected. It has neither a severity nor a CVE: those come from OSV, for
the warnings it knows. It does not know them all: measured in December 2026 on eight plugins, OSV had none of the recent
ones (11 of the 22 warnings of script-security 1.70), so a lookup in OSV alone would miss them.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Callable

import requests

from aisec.core.advisories import component_finding, mark_kev, osv_advisories
from aisec.core.models import Finding, Severity
from aisec.core.osv import OsvClient

URL = "https://updates.jenkins.io/current/update-center.actual.json"
RULE = "component-vulnerable-version"
CORE = "org.jenkins-ci.main:jenkins-core"
NUMBER = re.compile(r"SECURITY-(\d+)")
A_DAY = 24 * 3600
LONGEST = 80            # characters of a version: it is matched against patterns that were downloaded
UNRATED = Severity.MEDIUM


def _fetch() -> dict:
    from aisec.core.feeds import fetch

    return fetch(URL, 120).json()


class UpdateCenter:
    """The warnings and the Maven names of the plugins, kept one day in ``cache_dir``."""

    def __init__(self, cache_dir: str | Path | None = None, get: Callable[[], dict] = _fetch, now: Callable[[], float] = time.time):
        self.path = Path(cache_dir) / "jenkins-warnings.json" if cache_dir else None
        self._get, self._now = get, now
        self._read: dict | None = None

    def read(self) -> dict:
        if self._read is None:
            self._read = self._kept() or self._download()
        return self._read

    def _kept(self) -> dict | None:
        if self.path is None or not self.path.is_file() or self._now() - self.path.stat().st_mtime > A_DAY:
            return None
        try:
            kept = json.loads(self.path.read_text(encoding="utf-8"))
        except ValueError:
            return None
        return kept if isinstance(kept, dict) and kept.get("warnings") else None

    def _download(self) -> dict:
        doc = self._get()
        if not isinstance(doc, dict) or not doc.get("warnings") or not doc.get("plugins"):
            raise ValueError("not the list Jenkins publishes")
        read = {"warnings": [{"id": str(w.get("id")), "name": str(w.get("name")), "title": str(w.get("message") or ""),
                              "url": str(w.get("url") or ""), "patterns": [str(v.get("pattern")) for v in w.get("versions") or []]}
                             for w in doc["warnings"]],
                "packages": {name: ":".join(str(p.get("gav") or "").split(":")[:2]) for name, p in doc["plugins"].items()}}
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(read), encoding="utf-8")
        return read

    def warnings(self, name: str, version: str) -> list[dict]:
        """Those about this version of a plugin, or of the server (``core``)."""
        if not version or len(version) > LONGEST:
            return []
        return [w for w in self.read()["warnings"] if w["name"] == name and any(re.fullmatch(p, version) for p in w["patterns"])]


def _advisories(name: str, version: str, warnings: list[dict], center: UpdateCenter, osv: OsvClient) -> list[dict]:
    """What OSV says of this version, then the warnings it does not know."""
    package = CORE if name == "core" else center.read()["packages"].get(name) or ""
    known: list[dict] = []
    named: set[str] = set()
    if package:
        purl = f"pkg:maven/{package.replace(':', '/')}@{version}"
        known = osv_advisories(purl, osv)
        for vid in osv.querybatch([purl]).get(purl) or [] if known else []:
            for ref in osv.vuln(vid).get("references") or []:
                named |= set(NUMBER.findall(str(ref.get("url"))))
    # the warnings of the server are one for each release, and name their flaws on their page only
    more = [w for w in warnings if name != "core" and not set(NUMBER.findall(w["id"])) & named]
    if name == "core" and not known:
        more = warnings
    return known + [{"id": w["id"], "title": w["title"][:160], "severity": UNRATED, "score": None, "cves": [], "cwes": [],
                     "kev": False, "epss": None, "fixed": "", "unfixed": False, "links": [w["url"]] if w["url"] else [],
                     "unrated": True} for w in more]


def server_findings(part: dict, center: UpdateCenter, osv: OsvClient, kev: set[str] | None = None) -> tuple[list[Finding], dict]:
    """(findings, summary) for the inventory of a Jenkins server: one finding for the server, one for each plugin."""
    server = str(part.get("server") or "jenkins")
    version = str((part.get("instance") or {}).get("version") or "")
    plugins = part.get("plugins")
    installed = ([("core", version)] if version else []) + [
        (str(p.get("name")), str(p.get("version"))) for p in plugins or [] if p.get("active")]
    summary = {"server": server, "version": version, "plugins": None if plugins is None else len(plugins), "looked_up": False}
    findings = []
    try:
        for name, at in installed:
            warnings = center.warnings(name, at)
            advisories = mark_kev(_advisories(name, at, warnings, center, osv), kev) if warnings else []
            if not advisories:
                continue
            label = "Jenkins" if name == "core" else f"Jenkins plugin {name}"
            f = component_finding(label, at, f"jenkins {server}", advisories, "jenkins-warnings",
                                  ["version-correlation", "jenkins"], RULE, public=False,
                                  resource=f"{'jenkins' if name == 'core' else name}@{at} on {server}", context="you")
            unrated = sum(1 for a in advisories if a.get("unrated"))
            if unrated:
                f.description += (f" {unrated} of them come from the list Jenkins publishes, which gives no severity: medium is "
                                  "written for want of one. Their page says more.")
            f.remediation = ("Update Jenkins to the latest release of its line, LTS or weekly." if name == "core" else
                             f"Manage Jenkins > Plugins > Updates: update {name}. If no update is offered, its warning says "
                             "whether one exists: without one, remove the plugin.")
            findings.append(f)
    except (requests.RequestException, ValueError, re.error) as exc:
        return [], {**summary, "failed": True, "reason": f"the warnings of Jenkins could not be read: {type(exc).__name__}: "
                                                         f"{' '.join(str(exc).split())[:200]}"}
    return findings, {**summary, "looked_up": True, "affected": len(findings)}
