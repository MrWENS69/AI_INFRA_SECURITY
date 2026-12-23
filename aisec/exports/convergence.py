"""Where the risks meet: the things that run a version with known vulnerabilities, seen together with what the
other findings of the run say about the same place.

Four signals, each from findings that already exist (nothing is collected or guessed here):

- **vulnerable**: a finding for a product or package version with published advisories (``aisec research
  versions``, the CMS and AI-service advisories of ``aisec recon web``, an image or SBOM scan);
- **exploited**: one of those advisories is in CISA KEV;
- **exposed**: the place was seen from outside (a site, a public address), another finding marks it public, or it
  is the first workload behind an internet-facing endpoint on an attack path;
- **on a path**: the place is a step of an attack path from the internet, and to what.

One row per place and component, the most signals first. A signal that could not be worked out for a place (a
host that no attack graph covers) is simply absent: it does not count against it, and it is not asserted either.
"""
from __future__ import annotations

from aisec.core.models import Finding, Severity
from aisec.paths import ADMIN, INTERNET, K8S_ADMIN, names

VERSION_RULES = {"component-vulnerable-version", "host-package-vulnerable", "ai-service-vulnerable-version",
                 "cms-vulnerable-component"}
FRONT = ("k8s-svc:", "lb:", "api:", "cdn:")   # internet-facing endpoints: the workload behind one is what is exposed
SIGNALS = ("vulnerable", "exploited", "exposed", "on_path")


def _is_version(f: Finding) -> bool:
    return f.rule_id in VERSION_RULES or (f.category == "sca" and bool(f.cves) and f.source != "attack-path")


def _places(f: Finding) -> list[str]:
    where = f.raw.get("where")
    return [str(w) for w in where] if isinstance(where, list) and where else [f.location or f.resource]


def _component(f: Finding) -> str:
    """``weaviate@1.24.0``, ``openssl@3.0.13-0ubuntu3.16``: the last word of the resource when it is one."""
    last = f.resource.rsplit(" ", 1)[-1]
    return last if "@" in last else f.title.split(":", 1)[0][:80]


def _seen_from_outside(place: str) -> bool:
    return place.startswith(("http://", "https://"))


def _entry(path: list[str]) -> str | None:
    """The first workload of a path: what answers behind the internet-facing endpoint."""
    return next((n for n in path[1:] if not n.startswith(FRONT)), None)


def converge(findings: list[Finding], kev: set[str] | None = None) -> list[dict]:
    """Rows of the convergence view, most signals first (then exploited, severity, place)."""
    paths = [f for f in findings if f.source == "attack-path" and f.raw.get("path")]
    others = [f for f in findings if f.public and not _is_version(f) and f.source != "attack-path"]
    rows: dict[tuple[str, str], dict] = {}
    for f in findings:
        if not _is_version(f):
            continue
        advisories = f.raw.get("advisories") if isinstance(f.raw.get("advisories"), list) else []
        exploited = sorted({a["id"] for a in advisories if a.get("kev")} | (set(f.cves) & (kev or set())))
        if not exploited and "kev" in f.tags:
            exploited = ["CISA KEV"]
        for place in _places(f):
            on, entry = [], False
            for p in paths:
                # every node the place names: a Service and its pod often share a name, and only the pod is a workload
                hit = [node for node, keys in (p.raw.get("keys") or {}).items()
                       if node not in (INTERNET, ADMIN, K8S_ADMIN) and any(names(k, place) for k in keys)]
                if hit:
                    on.append(p.resource)
                    entry = entry or _entry(p.raw["path"]) in hit
            public = [o for o in others if any(names(k, o.resource, o.location) for k in _keys_of(place))]
            exposed = entry or _seen_from_outside(place) or bool(public) or (f.public and len(_places(f)) == 1)
            why = ("first workload behind an internet-facing endpoint" if entry else
                   "seen from outside" if _seen_from_outside(place) or (f.public and len(_places(f)) == 1) else
                   f"public: {public[0].title[:80]}" if public else "")
            row = rows.setdefault((place, _component(f)), {
                "place": place, "component": _component(f), "severity": f.severity.label, "advisories": 0,
                "exploited": [], "exposed": False, "exposed_why": "", "paths": [], "fix": f.remediation,
                "fingerprint": f.fingerprint})
            row["advisories"] = max(row["advisories"], len(advisories) or len(f.cves))
            row["exploited"] = sorted(set(row["exploited"]) | set(exploited))
            row["exposed"], row["exposed_why"] = row["exposed"] or exposed, row["exposed_why"] or why
            row["paths"] = sorted(set(row["paths"]) | set(on))
            if Severity.parse(f.severity.label) > Severity.parse(row["severity"]):
                row["severity"] = f.severity.label
    out = []
    for row in rows.values():
        row["signals"] = ["vulnerable"] + [s for s, hit in (("exploited", row["exploited"]), ("exposed", row["exposed"]),
                                                            ("on_path", row["paths"])) if hit]
        out.append(row)
    return sorted(out, key=lambda r: (-len(r["signals"]), not r["exploited"], -int(Severity.parse(r["severity"])),
                                      r["place"], r["component"]))


def _keys_of(place: str) -> list[str]:
    """Keys under which other findings may name the same place: ``<cluster>: pod ns/name`` -> ``k8s:ns/name``,
    ``host web-1: docker x`` -> ``web-1``, a site or an address as it is."""
    text = place.split(": ", 1)[-1] if ": " in place and not place.startswith(("http://", "https://")) else place
    if text.startswith("pod "):
        return [f"k8s:{text[4:]}"]
    if place.startswith("host "):
        return [place[5:].split(":", 1)[0].strip()]
    return [place.rstrip("/")]


def markdown(rows: list[dict], top: int = 15, w=None) -> list[str]:
    """The report section: rows where at least two signals meet. ``w`` gives the words of the report in its
    language (``aisec.exports.i18n.Words``)."""
    from aisec.exports.i18n import Words

    w = w or Words()
    rows = [r for r in rows if len(r["signals"]) >= 2][:top]
    if not rows:
        return []
    lines = ["", "## " + w("Where the risks meet"), "",
             w("What runs a version with known vulnerabilities, with what the rest of this run says about the same "
               "place. The more columns filled, the sooner."), "",
             "| " + " | ".join((w("Where"), w("Runs"), w("Known vulnerabilities"), w("Exploited in the wild"),
                                w("Exposed"), w("On an attack path to"))) + " |",
             "|---|---|---|---|---|---|"]
    for r in rows:
        lines.append("| {place} | {component} | {n} ({sev}) | {kev} | {exposed} | {paths} |".format(
            place=_cell(r["place"]), component=_cell(r["component"]), n=r["advisories"] or w("yes"),
            sev=w.severity(r["severity"]), kev=_cell(", ".join(r["exploited"][:3])) or "-",
            exposed=_cell(r["exposed_why"]) if r["exposed"] else "-", paths=_cell("; ".join(r["paths"][:3])) or "-"))
    first = rows[0]
    lines += ["", w("Start with **{component}** at {place}: {fix}", component=_cell(first["component"]),
                    place=_cell(first["place"]), fix=_cell(first["fix"], 300))]
    return lines


def _cell(text: str, limit: int = 120) -> str:
    return str(text or "").replace("|", "\\|").replace("\n", " ")[:limit]
