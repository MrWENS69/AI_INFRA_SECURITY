"""Known vulnerabilities of the packages installed on a host (part of ``aisec research versions``).

``aisec recon host`` lists the installed packages as source package and version. Each one is looked up in OSV.dev
under the distribution's own ecosystem (``Debian:12``, ``Ubuntu:24.04:LTS``, ``Alpine:v3.19``, ``Rocky Linux:9``,
``AlmaLinux:9``, ``openSUSE:Leap 15.6``): the answers are the distribution's security tracker for that exact
version, so a backported fix counts as fixed.

rpm distributions: Rocky Linux files most advisories under the source package and AlmaLinux under the binary
packages, so each source is asked under its own name and under the names of the binaries built from it, with the
epoch in the version (``1:3.0.7-24.el9``): without it every older advisory would match.

What comes out, to stay readable on a real host (hundreds of packages, most of their advisories without a fix):

- one finding per package with a fix to install whose worst vulnerability is high or critical for the
  distribution, or that has a vulnerability exploited in the wild (CISA KEV);
- one finding for the other packages with a fix to install;
- one finding for the vulnerabilities the distribution has not fixed yet, as a count.

Severity is the distribution's own (Ubuntu's priority, Debian's urgency, Red Hat's rating repeated by Rocky Linux
and AlmaLinux), CVSS when it gives none.

openSUSE Leap files its advisories under the source package and gives them no severity in OSV: its findings
default to medium and say so.

Only package names and versions are sent. Not covered, and reported as not looked up with the reason
(``NOT_COVERED``): Amazon Linux, Oracle Linux, CentOS and Fedora (OSV has no advisories for them), Red Hat
Enterprise Linux and SUSE Linux Enterprise (advisories split by repository or module); packages installed
outside the package manager.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

from aisec.core.advisories import component_finding, mark_kev
from aisec.core.models import Finding, Severity
from aisec.core.osv import OsvClient, osv_severity

RULE = "host-package-vulnerable"
RULE_UPDATES = "host-packages-updates"
RULE_NO_FIX = "host-packages-no-fix"
MAX_DETAILS = 150   # advisories read per package (the kernel has more than a thousand): the most recent ones
_CVE = re.compile(r"CVE-\d{4}-\d+")


def ecosystem(os_: dict | None) -> str | None:
    """The OSV ecosystem of a distribution release, from /etc/os-release (ID and VERSION_ID)."""
    name, version = str((os_ or {}).get("id") or "").lower(), str((os_ or {}).get("version") or "")
    major, _, minor = version.partition(".")
    if name == "debian" and major.isdigit():
        return f"Debian:{major}"
    if name == "ubuntu" and major.isdigit() and minor[:2].isdigit():
        lts = minor[:2] == "04" and int(major) % 2 == 0
        return f"Ubuntu:{major}.{minor[:2]}" + (":LTS" if lts else "")
    if name == "alpine" and major.isdigit() and minor.split(".")[0].isdigit():
        return f"Alpine:v{major}.{minor.split('.')[0]}"
    if name in RPM_ECOSYSTEMS and major.isdigit():
        return f"{RPM_ECOSYSTEMS[name]}:{major}"
    if name == "opensuse-leap" and major.isdigit() and minor.isdigit():
        return f"openSUSE:Leap {major}.{minor}"
    return None


# distributions whose advisories carry no severity in OSV (no rating, no CVSS): their findings default to medium,
# and the summary says the severity is not known instead of "none above medium"
UNRATED = {"openSUSE"}
# why a distribution's packages are not looked up, by the ID of its os-release (checked against api.osv.dev)
NOT_COVERED = {
    **dict.fromkeys(("amzn", "ol", "centos", "fedora"), "OSV has no advisories for this distribution"),
    "rhel": "Red Hat's advisories in OSV are split by product and repository, which the package list does not give",
    **dict.fromkeys(("sles", "sled", "sle-micro", "opensuse-tumbleweed"),
                    "SUSE's advisories in OSV are filed per module or for a rolling release: not checked on a real "
                    "package set yet"),
}


# rpm distributions whose advisories were checked against a real package set. Red Hat Enterprise Linux itself
# (its OSV ecosystem is split by product and repository), CentOS Stream, Fedora, Amazon Linux, Oracle Linux and
# SUSE are not here: their package list is reported as not looked up, not guessed.
RPM_ECOSYSTEMS = {"rocky": "Rocky Linux", "almalinux": "AlmaLinux"}
# Red Hat's rating, which these distributions repeat as the first word of an advisory's summary
RATING = {"low": Severity.LOW, "moderate": Severity.MEDIUM, "important": Severity.HIGH, "critical": Severity.CRITICAL}


# what the distribution itself says of a vulnerability in its package: Ubuntu's priority, Debian's urgency.
# It is a better guide than the CVSS base score, which is the worst case for the software in general.
PRIORITY = {"negligible": Severity.INFO, "unimportant": Severity.INFO, "low": Severity.LOW, "medium": Severity.MEDIUM,
            "high": Severity.HIGH, "critical": Severity.CRITICAL}
_PER_CVE = re.compile(r"^[A-Z]+-CVE-\d{4}-\d+$")   # UBUNTU-CVE-..., DEBIAN-CVE-..., ALPINE-CVE-...


def _cves(advisory_id: str, detail: dict | None = None) -> list[str]:
    """CVE ids of a distribution advisory: its ``upstream`` / ``aliases`` / ``related``, or the id itself
    (UBUNTU-CVE-2024-2511)."""
    found = set(_CVE.findall(advisory_id))
    for key in ("upstream", "aliases", "related"):
        for value in (detail or {}).get(key) or []:
            found |= set(_CVE.findall(str(value)))
    return sorted(found)


def _severity(detail: dict, eco: str, name: str) -> Severity:
    rating = str(detail.get("summary") or "").partition(":")[0].strip().lower()
    if eco.split(":")[0] in RPM_ECOSYSTEMS.values() and rating in RATING:
        return RATING[rating]
    for s in detail.get("severity") or []:
        if s.get("type") == "Ubuntu" and str(s.get("score", "")).lower() in PRIORITY:
            return PRIORITY[str(s["score"]).lower()]
    for a in detail.get("affected") or []:
        pkg = a.get("package") or {}
        urgency = str((a.get("ecosystem_specific") or {}).get("urgency") or "").lower()
        if pkg.get("name") == name and pkg.get("ecosystem") == eco and urgency in PRIORITY:
            return PRIORITY[urgency]
    return osv_severity([detail])[0]


def _recent(advisory_id: str) -> tuple:
    m = re.search(r"(\d{4})[-:](\d+)", advisory_id)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def _fixed(detail: dict, eco: str, name: str, also: frozenset[str] = frozenset()) -> str:
    """The version that fixes the advisory in this release, or "" when the distribution has no fix yet. ``also``:
    the binary packages built from the source package, for the distributions whose advisories name those."""
    entries = sorted(detail.get("affected") or [], key=lambda a: (a.get("package") or {}).get("name") != name)
    for a in entries:
        pkg = a.get("package") or {}
        if (pkg.get("name") != name and pkg.get("name") not in also) or pkg.get("ecosystem") != eco:
            continue
        for r in a.get("ranges") or []:
            for event in r.get("events") or []:
                if event.get("fixed"):
                    return str(event["fixed"]).removeprefix("0:")   # rpm: an epoch of 0 is not written
    return ""


def _advisory(detail: dict, eco: str, name: str, also: frozenset[str] = frozenset()) -> dict:
    severity = _severity(detail, eco, name)
    text = " ".join((detail.get("summary") or detail.get("details") or "").split())
    text = "no description yet" if not text or text.startswith("[Unknown") else text
    fixed = _fixed(detail, eco, name, also)
    return {"id": detail["id"], "title": text[:140], "severity": severity, "score": None, "cves": _cves(detail["id"], detail),
            "cwes": [], "kev": False, "epss": None, "fixed": fixed, "unfixed": not fixed,
            "links": [f"https://osv.dev/vulnerability/{detail['id']}"]}


def host_findings(inv: dict, client: OsvClient, kev: set[str] | None = None) -> tuple[list[Finding], dict | None]:
    """(findings, summary) for the packages of a host inventory; (no findings, None) when there is nothing to
    look up (no package list, or a distribution OSV has no ecosystem for here)."""
    sources = [tuple(p) for p in (inv.get("packages") or {}).get("sources") or [] if len(p) == 2]
    eco = ecosystem(inv.get("os"))
    host = inv.get("host", "host")
    if not sources or not eco:
        why = NOT_COVERED.get(str((inv.get("os") or {}).get("id") or "").lower(), "distribution not covered")
        return [], ({"host": host, "ecosystem": None, "packages": len(sources), "reason": why} if sources else None)
    # rpm: an advisory names the source package (Rocky Linux, mostly) or the binary ones (AlmaLinux), so both
    # are asked and what the binaries of a source return is counted with that source
    built = {src: [tuple(b) for b in made] for src, made in ((inv.get("packages") or {}).get("binaries") or {}).items()}
    asked = list(dict.fromkeys(sources + [b for name, _ in sources for b in built.get(name, [])]))
    answers = client.querybatch_packages(eco, asked)
    hits: dict[tuple[str, str], list[str]] = {}
    for src in sources:
        ids = [i for pkg in [src, *built.get(src[0], [])] for i in answers.get(pkg, [])]
        if ids:
            hits[src] = list(dict.fromkeys(ids))
    wanted: dict[tuple[str, str], list[str]] = {}
    skipped = 0
    for pkg, ids in hits.items():
        ids = sorted(set(ids), key=_recent, reverse=True)
        known_exploited = [i for i in ids if kev and set(_cves(i)) & kev]
        keep = list(dict.fromkeys(known_exploited + ids[:MAX_DETAILS]))
        skipped += len(ids) - len(keep)
        wanted[pkg] = keep
    every = sorted({i for ids in wanted.values() for i in ids})
    with ThreadPoolExecutor(max_workers=8) as pool:   # one small GET per advisory, cached on disk
        details = dict(zip(every, pool.map(client.vuln, every)))

    findings: list[Finding] = []
    no_fix: list[tuple[str, str, int]] = []
    routine: list[dict] = []   # packages with a fix to install whose worst vulnerability is below high
    for (name, version), ids in sorted(wanted.items()):
        also = frozenset(b for b, _ in built.get(name, []))
        advisories = mark_kev([_advisory(details[i], eco, name, also) for i in ids], kev)
        # a security notice (USN, DSA) repeats the per-CVE entries of the same package: count each CVE once
        per_cve = {c for a in advisories if _PER_CVE.match(a["id"]) for c in a["cves"]}
        advisories = [a for a in advisories if _PER_CVE.match(a["id"]) or not a["cves"] or not set(a["cves"]) <= per_cve]
        act = [a for a in advisories if a["fixed"] or a["kev"]]
        waiting = [a for a in advisories if not a["fixed"] and not a["kev"]]
        if waiting:
            no_fix.append((name, version, len(waiting)))
        if not act:
            continue
        f = component_finding(name, version, f"host {host}", act, "osv", ["host-package", eco], RULE, public=False,
                              resource=f"host {host} {name}@{version}", context="this host")
        if f.severity < Severity.HIGH and "kev" not in f.tags:
            routine.append({"name": name, "version": version, "advisories": len(act), "cves": f.cves,
                            "severity": f.severity,
                            "fixed": (re.search(r"Update \S+ to (\S+) or later", f.remediation) or [None, ""])[1]})
            continue
        if waiting:
            f.description += f" {len(waiting)} more ha{'s' if len(waiting) == 1 else 've'} no fix in {eco} yet."
        if len(hits[(name, version)]) > len(ids):
            f.description += (f" Only the {len(ids)} most recent of {len(set(hits[(name, version)]))} advisories of "
                              "this package were examined.")
        f.raw = {**f.raw, "ecosystem": eco, "package": name, "version": version}
        findings.append(f)
    if routine:
        total = sum(r["advisories"] for r in routine)
        shown = ", ".join(f"{r['name']} {r['version']}" + (f" -> {r['fixed']}" if r["fixed"] else "") for r in routine[:12])
        findings.append(Finding(
            source="osv", rule_id=RULE_UPDATES,
            title=f"Host {host}: {len(routine)} more package{'s' if len(routine) > 1 else ''} with a security fix to "
                  f"install ({total} vulnerabilit{'y' if total == 1 else 'ies'}, "
                  + ("not rated by the distribution in OSV)" if eco.split(":")[0] in UNRATED else "none above medium)"),
            severity=max(r["severity"] for r in routine), resource=f"host {host}", location=f"host {host}",
            category="sca", description=f"A fixed version is published in {eco} for each of these: {shown}"
                                        + (", ..." if len(routine) > 12 else "") + ".",
            remediation="Install the pending security updates (apt-get upgrade / apk upgrade / dnf upgrade "
                        "--security), and turn unattended security upgrades on so they do not pile up.",
            cves=sorted({c for r in routine for c in r["cves"]})[:100], fix_available=True,
            tags=["host-package", eco],
            raw={"ecosystem": eco, "packages": [{k: (v.label if k == "severity" else v) for k, v in r.items()
                                                 if k != "cves"} for r in routine]}))
    if no_fix:
        total = sum(n for _, _, n in no_fix)
        worst = sorted(no_fix, key=lambda x: -x[2])[:10]
        findings.append(Finding(
            source="osv", rule_id=RULE_NO_FIX,
            title=f"Host {host}: {total} known vulnerabilit{'y' if total == 1 else 'ies'} in {len(no_fix)} installed "
                  f"package{'s' if len(no_fix) > 1 else ''} with no fix yet in {eco}",
            severity=Severity.LOW, resource=f"host {host}", location=f"host {host}", category="sca",
            description=f"The distribution has published no fixed version for these in {eco}; nothing can be "
                        "installed today. Most: " + ", ".join(f"{n} {v} ({c})" for n, v, c in worst) + ".",
            remediation="Keep applying security updates as they are published; for a package that matters here "
                        "(exposed service, parser of untrusted input), check the distribution's tracker for a "
                        "mitigation or remove the package.",
            fix_available=False, tags=["host-package", eco, "no-fix"],
            raw={"ecosystem": eco, "packages": [{"name": n, "version": v, "advisories": c} for n, v, c in sorted(no_fix)]}))
    return findings, {"host": host, "ecosystem": eco, "packages": len(sources), "with_advisories": len(hits),
                      "to_update": len(routine) + len([f for f in findings if f.rule_id == RULE]),
                      "no_fix": len(no_fix), "not_examined": skipped}
