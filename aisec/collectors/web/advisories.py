"""Known vulnerabilities of the CMS versions ``aisec recon web`` detected (``--advisories``, collector key
``advisories``).

Sources, both public and without a key:

- WPVulnerability (wpvulnerability.net) for WordPress core, plugins and themes: it merges CVE records with the
  WPScan, Wordfence and Patchstack databases, with CVSS, CWE, EPSS and CISA KEV when known.
- OSV.dev for Drupal core (the Drupal security team's DRUPAL-CORE advisories) and Joomla (Packagist).

Only the CMS name, component slugs and versions are sent, never the site's address. Answers are cached for a day
(``cache_dir``). The results are stored in the web inventory as finding dicts (``cms.advisories``), so reading an
inventory stays offline.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

import requests

from aisec.core.models import Finding, Severity
from aisec.core.osv import OsvClient, osv_findings

WPV = "https://www.wpvulnerability.net"
OSV_PURL = {"Drupal": "pkg:composer/drupal/core@{v}", "Joomla": "pkg:composer/joomla/joomla-cms@{v}"}
SLUG = re.compile(r"^[a-z0-9][a-z0-9_-]{0,80}$")
VERSION = re.compile(r"^\d+(\.\d+){0,3}$")
LETTER = {"c": Severity.CRITICAL, "h": Severity.HIGH, "m": Severity.MEDIUM, "l": Severity.LOW,
          "critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}


class WpVulnerability:
    """GET /core/<version>/, /plugin/<slug>/, /theme/<slug>/ with a one-day file cache."""

    def __init__(self, session: requests.Session | None = None, cache_dir: str | Path | None = None,
                 timeout: float = 30, max_age: float = 86400):
        self.session = session or requests.Session()
        self.cache = Path(cache_dir) if cache_dir else None
        self.timeout, self.max_age = timeout, max_age

    def vulnerabilities(self, kind: str, key: str) -> list[dict]:
        if kind not in ("core", "plugin", "theme") or not (VERSION if kind == "core" else SLUG).match(key or ""):
            return []
        path = self.cache / f"wpv-{kind}-{key}.json" if self.cache else None
        if path and path.is_file() and time.time() - path.stat().st_mtime < self.max_age:
            doc = json.loads(path.read_text())
        else:
            resp = self.session.get(f"{WPV}/{kind}/{key}/", timeout=self.timeout,
                                    headers={"User-Agent": "aisec-cms-advisories"})
            resp.raise_for_status()
            doc = resp.json()
            if path:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(doc))
        return list(((doc or {}).get("data") or {}).get("vulnerability") or [])


def _vkey(v: str) -> tuple:
    parts = [int(x) if x.isdigit() else 0 for x in re.split(r"[.\-+]", str(v or ""))[:4]]
    return tuple(parts + [0] * (4 - len(parts)))


def affects(op: dict | None, version: str) -> bool:
    """WPVulnerability's range (min / max version with ge, gt, le, lt) against the installed version."""
    if not op:
        return True                      # core answers are already for this version
    v = _vkey(version)
    lo, lo_op, hi, hi_op = op.get("min_version"), op.get("min_operator"), op.get("max_version"), op.get("max_operator")
    if lo and not (v > _vkey(lo) if lo_op == "gt" else v >= _vkey(lo)):
        return False
    if hi and not (v <= _vkey(hi) if hi_op == "le" else v < _vkey(hi)):
        return False
    return bool(lo or hi or str(op.get("unfixed")) == "1")


def _severity(impact) -> tuple[Severity, float | None]:
    impact = impact if isinstance(impact, dict) else {}
    c3 = impact.get("cvss3") or impact.get("cvss") or {}
    try:
        score = float(c3.get("score")) if c3.get("score") not in (None, "") else None
    except (TypeError, ValueError):
        score = None
    if score is not None:
        return Severity.from_score(score), score
    return LETTER.get(str(c3.get("severity") or "").lower(), Severity.MEDIUM), None


ID = re.compile(r"^(CVE|EUVD|GHSA)-[\w-]+$")


def _wp_advisory(v: dict) -> dict:
    """One WPVulnerability record -> id, title, severity, CVEs, CWEs, KEV, fixed version, links."""
    sources = v.get("source") or []
    cves = sorted({s["id"] for s in sources if str(s.get("id", "")).startswith("CVE-")})
    named = [str(s["name"]) for s in sources if s.get("name") and not ID.match(str(s["name"]))]
    impact = v.get("impact") if isinstance(v.get("impact"), dict) else {}
    severity, score = _severity(impact)
    op = v.get("operator") or {}
    return {"id": cves[0] if cves else f"WPV-{str(v.get('uuid', ''))[:16]}",
            "title": (named[0] if named else (cves[0] if cves else "known vulnerability"))[:160],
            "severity": severity, "score": score, "cves": cves,
            "cwes": sorted({c["cwe"] for c in impact.get("cwe") or [] if c.get("cwe")}),
            "kev": bool((impact.get("ssvc") or {}).get("kev")), "epss": impact.get("epss"),
            "fixed": op.get("max_version") if op.get("max_operator") == "lt" else "",
            "unfixed": str(op.get("unfixed")) == "1", "links": [s["link"] for s in sources if s.get("link")][:2]}


def _component_finding(what: str, version: str, site: str, advisories: list[dict], source: str,
                       tags: list[str], rule: str = "cms-vulnerable-component") -> Finding:
    """One finding per vulnerable component: the worst severity, every CVE, the version that fixes them all."""
    # exploited in the wild first: a component on a public site with a CISA KEV vulnerability is critical
    advisories = sorted(advisories, key=lambda a: (not a["kev"], -int(a["severity"]), -(a["score"] or 0)))
    kev = [a["id"] for a in advisories if a["kev"]]
    worst = Severity.CRITICAL if kev else max(a["severity"] for a in advisories)
    fixed = [a["fixed"] for a in advisories if a["fixed"]]
    unfixed = [a for a in advisories if a["unfixed"]]
    counts = ", ".join(f"{n} {label}" for label, n in (
        (s.label, sum(a["severity"] == s for a in advisories)) for s in sorted(Severity, reverse=True)) if n)
    shown = "; ".join(f"{a['id']} ({a['severity'].label}): {a['title']}" for a in advisories[:8])
    target = max(fixed, key=_vkey) if fixed else ""
    return Finding(
        source=source, rule_id=rule,
        title=f"{what} {version}: {len(advisories)} known vulnerabilit{'y' if len(advisories) == 1 else 'ies'} "
              f"({counts})" + (f", {len(kev)} exploited in the wild (CISA KEV)" if kev else ""), severity=worst,
        resource=f"{site.rstrip('/')} {what}@{version}", location=site, category="sca",
        description=(f"{what} {version} is affected by {len(advisories)} published advisories"
                     + (f", {len(kev)} exploited in the wild (CISA KEV: {', '.join(kev[:5])})" if kev else "")
                     + f". Worst first: {shown}" + ("; ..." if len(advisories) > 8 else "") + "."),
        remediation=(f"Update {what} to {target} or later" if target else f"Update {what} to the latest release")
                    + (f"; {len(unfixed)} advisor{'y has' if len(unfixed) == 1 else 'ies have'} no fix yet: "
                       "disable or replace it if they matter for this site." if unfixed else "."),
        cves=sorted({c for a in advisories for c in a["cves"]}), cwes=sorted({c for a in advisories for c in a["cwes"]}),
        references=[link for a in advisories[:3] for link in a["links"]][:4], public=True,
        fix_available=bool(target) or not unfixed, exploit_maturity="mature" if kev else "",
        tags=["cms", *tags] + (["kev"] if kev else []),
        raw={"advisories": [{"id": a["id"], "severity": a["severity"].label, "kev": a["kev"], "epss": a["epss"]}
                            for a in advisories]})


def _mark_kev(advisories: list[dict], kev: set[str] | None) -> list[dict]:
    """Flag the advisories with a CVE in the local CISA KEV catalog (``aisec intel update``)."""
    for a in advisories:
        a["kev"] = bool(a.get("kev")) or bool(kev and set(a.get("cves") or []) & kev)
    return advisories


def wordpress(cms: dict, site: str, client: WpVulnerability, kev: set[str] | None = None) -> list[Finding]:
    out: list[Finding] = []
    if cms.get("version"):
        found = [_wp_advisory(v) for v in client.vulnerabilities("core", cms["version"])]
        if found:
            out.append(_component_finding("WordPress", cms["version"], site, _mark_kev(found, kev), "wpvulnerability",
                                          ["wordpress", "core"]))
    for c in cms.get("components") or []:
        kind, slug, version = c.get("kind"), c.get("slug", ""), c.get("version") or ""
        vulns = client.vulnerabilities(kind, slug)
        if not vulns:
            continue
        what = f"WordPress {kind} {slug}"
        if not version:
            out.append(Finding(
                source="wpvulnerability", rule_id="cms-component-version-hidden",
                title=f"{what}: {len(vulns)} published advisories, installed version not visible",
                severity=Severity.LOW, resource=f"{site.rstrip('/')} {what}", location=site, category="sca",
                description=f"The site loads {what}, which has {len(vulns)} advisories on record, but the installed "
                            "version could not be read from outside: check it from the admin.",
                remediation=f"Update {slug} to its latest release.", public=True, tags=["cms", "wordpress", kind]))
            continue
        found = [_wp_advisory(v) for v in vulns if affects(v.get("operator"), version)]
        if found:
            out.append(_component_finding(what, version, site, _mark_kev(found, kev), "wpvulnerability",
                                          ["wordpress", kind]))
    return out


def lookup(cms: dict | None, site: str, wpv: WpVulnerability | None = None, osv: OsvClient | None = None,
           cache_dir: str | Path | None = None, kev: set[str] | None = None) -> list[Finding]:
    """Findings for the vulnerabilities of what ``WebRecon`` found in ``cms``."""
    if not cms or not cms.get("name"):
        return []
    if cms["name"] == "WordPress":
        return wordpress(cms, site, wpv or WpVulnerability(cache_dir=cache_dir), kev)
    if cms["name"] in OSV_PURL and cms.get("version") and VERSION.match(cms["version"]):
        return osv_component(cms["name"], cms["version"], OSV_PURL[cms["name"]].format(v=cms["version"]), site,
                             [cms["name"].lower(), "core"], osv, cache_dir, kev=kev)
    return []


def osv_component(what: str, version: str, purl: str, site: str, tags: list[str], osv: OsvClient | None = None,
                  cache_dir: str | Path | None = None, rule: str = "cms-vulnerable-component",
                  kev: set[str] | None = None) -> list[Finding]:
    """One grouped finding for the OSV advisories of a component seen on a site (CMS core, AI service)."""
    client = osv or OsvClient(cache_dir=Path(cache_dir) / "osv" if cache_dir else None)
    found = osv_findings([purl], client, location=site)
    if not found:
        return []
    advisories = [{"id": f.rule_id, "title": f.title.rsplit(" (", 1)[0][:160], "severity": f.severity,
                   "score": None, "cves": f.cves, "cwes": f.cwes, "kev": False, "epss": None,
                   "fixed": (re.match(r"Upgrade \S+ to (\S+)$", f.remediation) or [None, ""])[1],
                   "unfixed": not f.fix_available, "links": f.references[:2]} for f in found]
    return [_component_finding(what, version, site, _mark_kev(advisories, kev), "osv", tags, rule)]


# AI service -> its package in OSV (PyPI, npm for n8n, Go for Weaviate)
AI_SERVICE_PACKAGES = {"jupyter": "pkg:pypi/jupyter-server", "ray": "pkg:pypi/ray", "mlflow": "pkg:pypi/mlflow",
                       "gradio": "pkg:pypi/gradio", "litellm": "pkg:pypi/litellm", "langflow": "pkg:pypi/langflow",
                       "weaviate": "pkg:golang/github.com/weaviate/weaviate", "open-webui": "pkg:pypi/open-webui",
                       "n8n": "pkg:npm/n8n", "vllm": "pkg:pypi/vllm", "flowise": "pkg:npm/flowise"}


def ai_services(endpoints: list[dict], site: str, osv: OsvClient | None = None,
                cache_dir: str | Path | None = None, kev: set[str] | None = None) -> list[Finding]:
    """Advisories of the AI services ``aisec recon web`` recognized with a version (their PyPI, npm or Go package in
    OSV)."""
    out: list[Finding] = []
    for e in endpoints or []:
        purl, version = AI_SERVICE_PACKAGES.get(e.get("service", "")), str(e.get("version") or "")
        if e.get("kind") == "ai-service" and purl and VERSION.match(version):
            name = purl.split("/", 1)[1]
            out += osv_component(f"{e['service']} ({name})", version, f"{purl}@{version}", site,
                                 ["ai-service", e["service"]], osv, cache_dir, rule="ai-service-vulnerable-version",
                                 kev=kev)
        manager = str(e.get("manager_version") or "")
        if e.get("kind") == "ai-service" and e.get("service") == "comfyui" and VERSION.match(manager):
            out += osv_component("ComfyUI-Manager (comfyui-manager)", manager, f"pkg:pypi/comfyui-manager@{manager}",
                                 site, ["ai-service", "comfyui"], osv, cache_dir, rule="ai-service-vulnerable-version",
                                 kev=kev)
    return out
