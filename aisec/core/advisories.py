"""Advisories grouped per component: one finding for a product at a version, with every advisory that affects it,
the worst severity, what is exploited in the wild and the version that fixes them all.

An advisory here is a dict: ``id``, ``title``, ``severity``, ``score``, ``cves``, ``cwes``, ``kev``, ``epss``,
``fixed`` (version, or empty), ``unfixed`` (no fix published) and ``links``.
"""
from __future__ import annotations

import re
from typing import Callable

from aisec.core.models import Finding, Severity
from aisec.core.osv import OsvClient, osv_findings


def version_key(v: str) -> tuple:
    parts = [int(x) if x.isdigit() else 0 for x in re.split(r"[.\-+]", str(v or ""))[:4]]
    return tuple(parts + [0] * (4 - len(parts)))


def mark_kev(advisories: list[dict], kev: set[str] | None) -> list[dict]:
    """Flag the advisories with a CVE in the local CISA KEV catalog (``aisec intel update``)."""
    for a in advisories:
        a["kev"] = bool(a.get("kev")) or bool(kev and set(a.get("cves") or []) & kev)
    return advisories


def osv_advisories(purl: str, client: OsvClient, also: str = "") -> list[dict]:
    """The OSV advisories of one package version, aliases merged (GHSA, CVE, PYSEC... are one vulnerability). ``also``:
    the same version under another name of the package."""
    found = osv_findings([purl], client)
    seen = {i for f in found for i in f.raw["ids"]}
    found += [f for f in (osv_findings([also], client) if also else []) if not seen & set(f.raw["ids"])]
    return [{"id": f.rule_id, "title": f.title.rsplit(" (", 1)[0][:160], "severity": f.severity, "score": None,
             "cves": f.cves, "cwes": f.cwes, "kev": False, "epss": None,
             "fixed": (re.match(r"Upgrade \S+ to (\S+)$", f.remediation) or [None, ""])[1],
             "unfixed": not f.fix_available, "links": f.references[:2]} for f in found]


def component_finding(what: str, version: str, where: str, advisories: list[dict], source: str, tags: list[str],
                      rule: str, public: bool = True, resource: str | None = None, context: str = "this site",
                      newest: Callable[[list[str]], str] | None = None) -> Finding:
    """One finding per vulnerable component: the worst severity, every CVE, the version that fixes them all.
    ``newest``: how the highest of several fixed versions is chosen, for versions a package manager orders in its
    own way (``aisec.core.package_versions``)."""
    # exploited in the wild first: a component with a CISA KEV vulnerability is critical
    advisories = sorted(advisories, key=lambda a: (not a["kev"], -int(a["severity"]), -(a["score"] or 0)))
    kev = [a["id"] for a in advisories if a["kev"]]
    worst = Severity.CRITICAL if kev else max(a["severity"] for a in advisories)
    fixed = [a["fixed"] for a in advisories if a["fixed"]]
    unfixed = [a for a in advisories if a["unfixed"]]
    counts = ", ".join(f"{n} {label}" for label, n in (
        (s.label, sum(a["severity"] == s for a in advisories)) for s in sorted(Severity, reverse=True)) if n)
    shown = "; ".join(f"{a['id']} ({a['severity'].label}): {a['title']}" for a in advisories[:8])
    target = (newest(fixed) if newest else max(fixed, key=version_key)) if fixed else ""
    return Finding(
        source=source, rule_id=rule,
        title=f"{what} {version}: {len(advisories)} known vulnerabilit{'y' if len(advisories) == 1 else 'ies'} "
              f"({counts})" + (f", {len(kev)} exploited in the wild (CISA KEV)" if kev else ""), severity=worst,
        resource=resource or f"{where.rstrip('/')} {what}@{version}", location=where, category="sca",
        description=(f"{what} {version} is affected by {len(advisories)} published advisories"
                     + (f", {len(kev)} exploited in the wild (CISA KEV: {', '.join(kev[:5])})" if kev else "")
                     + f". Worst first: {shown}" + ("; ..." if len(advisories) > 8 else "") + "."),
        remediation=(f"Update {what} to {target} or later" if target else f"Update {what} to the latest release")
                    + (f"; {len(unfixed)} advisor{'y names' if len(unfixed) == 1 else 'ies name'} no fixed version: "
                       f"disable or replace it if they matter for {context}." if unfixed else "."),
        cves=sorted({c for a in advisories for c in a["cves"]}), cwes=sorted({c for a in advisories for c in a["cwes"]}),
        references=[link for a in advisories[:3] for link in a["links"]][:4], public=public,
        fix_available=bool(target) or not unfixed, exploit_maturity="mature" if kev else "",
        tags=[*tags] + (["kev"] if kev else []),
        raw={"advisories": [{"id": a["id"], "severity": a["severity"].label, "kev": a["kev"], "epss": a["epss"]}
                            for a in advisories]})
