"""The security updates a Windows host is missing, told from its build (#398).

A host inventory gives the product (``os.name``, ``os.installation_type``) and the full build
(``os.build``, the registry's ``CurrentBuild.UBR``). Microsoft's monthly documents give, for each vulnerability and
each product, the KB article that fixes it and the build that has the fix (``aisec.core.msrc``). On two real hosts
the build of the host is the fixed build of its newest update, so: a vulnerability whose KB for the host's product
has a fixed build above the host's build is not fixed on that host.

What the build alone does not tell is said, not guessed:

* **hotpatch**: some products have two lines of updates for the same vulnerability, "Security Update" and
  "Security Hotpatch Update", whose builds interleave. A host below the regular fixed build and at or above the
  hotpatch one may be on the hotpatch line: the vulnerability is reported as not decided;
* a host whose name matches no product of the documents (an installation type not seen, a client Windows that
  does not say its version) is reported as not looked up;
* the other Microsoft products of the host (.NET, Office...) have their own products and builds: not looked at.
"""
from __future__ import annotations

import re

import requests

from aisec.core.advisories import component_finding, mark_kev
from aisec.core.models import Finding, Severity
from aisec.core.msrc import MsrcClient

RULE = "windows-missing-security-updates"
MAX_MONTHS = 36
PROBE = 3       # a system with no update in the newest documents is not one Microsoft's documents hold (#406)
# Microsoft's ratings -> the severities of the findings. The mapping is ours: "Important" is read as high.
RATINGS = {"critical": Severity.CRITICAL, "important": Severity.HIGH, "moderate": Severity.MEDIUM, "low": Severity.LOW}


# The architecture as the registry has it (PROCESSOR_ARCHITECTURE of the machine) -> the wording of the documents.
PROCESSORS = {"arm64": "ARM64-based", "amd64": "x64-based", "x86": "32-bit"}
# For an inventory without it, OsArchitecture. Its text comes from cimwin32.dll.mui, in the language of the system: the
# English one of a Windows 10 holds "32-bit", "64-bit" and "ARM 64-bit Processor" (#414). A translation keeps the number.
ARCHITECTURES = ((r"arm", "ARM64-based"), (r"(?<![a-z0-9])64", "x64-based"), (r"(?<![a-z0-9])32", "32-bit"))


def _architecture(os_: dict) -> str | None:
    known = PROCESSORS.get(str(os_.get("processor_architecture") or "").lower())
    text = str(os_.get("architecture") or "").lower()
    return known or next((words for mark, words in ARCHITECTURES if re.search(mark, text)), None)


def product_name(os_: dict | None) -> str | None:
    """The name Microsoft's documents give to this host's system, or None when it is not one the lookup matches.
    Seen on real hosts: a server says "Windows Server 2022 Datacenter" with the installation type "Server", and the
    documents say "Windows Server 2022" and "Windows Server 2022 (Server Core installation)"; Microsoft's Server Core
    container image says the same name with the installation type "Server Core". A client says
    "Windows 11 Enterprise", version "25H2", "ARM 64-bit Processor", installation type "Client", and the documents
    say "Windows 11 Version 25H2 for ARM64-based Systems"."""
    os_ = os_ or {}
    name, kind = str(os_.get("name") or ""), str(os_.get("installation_type") or "")
    server = re.match(r"^(Windows Server \d{4}(?: R2)?)\b", name)
    if server:
        if kind == "Server":
            return server.group(1)
        if "core" in kind.lower():      # "Server Core": read in Microsoft's Server Core image of 2022 and 2025 (#414)
            return f"{server.group(1)} (Server Core installation)"
        return None
    client = re.match(r"^Windows (1[01])\b", name)
    version, wording = str(os_.get("version") or ""), _architecture(os_)
    if client and kind == "Client" and version and wording:
        return f"Windows {client.group(1)} Version {version} for {wording} Systems"
    return None


def extended_updates_only(os_: dict) -> bool:
    """Whether the updates of this host come from the Extended Security Updates program alone: a Windows 10 whose edition
    is not a long-term one (EnterpriseS, IoTEnterpriseS), since the end of its support on 14 October 2025. The
    documents go on listing its updates, and Windows Update does not offer them to a host outside the program: seen on
    a real Windows 10 whose last update was of November 2025 (#414)."""
    edition = str(os_.get("edition") or "")
    return bool(re.match(r"^Windows 10\b", str(os_.get("name") or "")) and edition and "EnterpriseS" not in edition)


def build(text) -> tuple[int, int] | None:
    """("20348", "6019") of "20348.6019" (a host) or of "10.0.20348.6019" (a fixed build): its last two numbers."""
    parts = str(text or "").split(".")
    if len(parts) < 2 or not all(p.isdigit() for p in parts[-2:]):
        return None
    return int(parts[-2]), int(parts[-1])


def missing(os_: dict | None, client: MsrcClient, max_months: int = MAX_MONTHS) -> dict:
    """What Microsoft's documents say the host's build does not have. ``looked_up`` False with the reason when the
    comparison cannot be made at all."""
    name, host = product_name(os_), build((os_ or {}).get("build"))
    if not name:
        said = {key: (os_ or {}).get(key) for key in ("installation_type", "version", "architecture")}
        return {"looked_up": False, "reason": f"no product of Microsoft's documents is matched for "
                f"{(os_ or {}).get('name')!r} ({', '.join(f'{k} {v!r}' for k, v in said.items())})"}
    if not host:
        return {"looked_up": False, "reason": "the full build of the host (CurrentBuild.UBR) is not in its inventory"}
    months, not_fixed, undecided, newest = [], {}, {}, None
    index = client.index()
    named = stopped = False
    for read, entry in enumerate(index[:max_months], 1):
        month = client.month(entry)
        # the documents do not always write a name the same way ("Windows 11 version 26H1"): the case is left out
        pids = {pid for pid, product in month["products"].items() if product.lower() == name.lower()}
        named = named or bool(pids)
        rows = [(r, fixed) for r in month["rows"] if pids & set(r["products"])
                if (fixed := build(r["build"])) and fixed[0] == host[0]]
        if not rows:
            if not months and read >= PROBE:
                break       # nothing for this system in the newest documents: older ones are not read to say so
            continue                    # a month with nothing for this product and this build line
        months.append(entry["id"])
        pid = sorted(pids)[0]
        regular = [(r, fixed) for r, fixed in rows if "hotpatch" not in r["subtype"].lower()]
        hotpatch = {r["cve"]: fixed for r, fixed in rows if "hotpatch" in r["subtype"].lower()}
        if newest is None and regular:      # the newest update of the newest month: what to install
            latest, fixed = max(regular, key=lambda pair: pair[1])
            newest = (latest["kb"], fixed)
        for r, fixed in regular:
            if fixed[1] <= host[1]:
                continue
            on_hotpatch_line = r["cve"] in hotpatch and hotpatch[r["cve"]][1] <= host[1]
            (undecided if on_hotpatch_line else not_fixed).setdefault(r["cve"], {
                "cve": r["cve"], "title": r["title"], "kb": r["kb"], "build": f"{fixed[0]}.{fixed[1]}", "month": entry["id"],
                "url": r["url"], "rating": r["severity"].get(pid, ""), "impact": r["impact"].get(pid, ""),
                "score": r["score"].get(pid), "cwes": r["cwes"],
                **({"hotpatch_build": f"{hotpatch[r['cve']][0]}.{hotpatch[r['cve']][1]}"} if on_hotpatch_line else {})})
        if regular and max(fixed for _, fixed in regular)[1] <= host[1]:
            stopped = True      # the host is at or above every fixed build of this month, so of every older month too
            break
    if not months:
        # nothing was compared: that is not a host with nothing missing (#406)
        what = (f"an update for the build line {host[0]} of {name}" if named else f"a product named {name!r}")
        return {"looked_up": False, "reason": f"none of Microsoft's {min(PROBE, len(index))} newest documents lists {what}: "
                "a system Microsoft no longer publishes updates for, or one this lookup does not match"}
    return {"looked_up": True, "product": name, "build": f"{host[0]}.{host[1]}", "months": months,
            # the lookup reads max_months documents at most: when it ends there, older vulnerabilities are not counted
            "truncated": not stopped and len(index) > max_months,
            "missing": list(not_fixed.values()), "undecided": list(undecided.values()),
            "newest": {"kb": newest[0], "build": f"{newest[1][0]}.{newest[1][1]}"} if newest else None}


def host_findings(inv: dict, client: MsrcClient | None, kev: set[str] | None = None) -> tuple[list[Finding], dict]:
    """(findings, summary) for a Windows host inventory."""
    host, os_ = inv.get("host", "host"), inv.get("os") or {}
    if client is None:
        return [], {"host": host, "windows": True, "looked_up": False,
                    "reason": "Microsoft's security updates were not asked for"}
    try:
        result = missing(os_, client)
    except (requests.RequestException, ValueError) as exc:
        # Microsoft's API did not answer, or not with a document: the host is not looked up, and that is said. The
        # other inventories of the same lookup are not lost with it, and nothing reads as "no update missing" (#404)
        return [], {"host": host, "windows": True, "looked_up": False, "failed": True,
                    "reason": "Microsoft's security updates could not be read: "
                              f"{type(exc).__name__}: {' '.join(str(exc).split())[:200]}"}
    summary = {"host": host, "windows": True, **{k: v for k, v in result.items() if k not in ("missing", "undecided")},
               "missing": len(result.get("missing") or []), "undecided": len(result.get("undecided") or [])}
    if not result["looked_up"]:
        return [], summary
    findings: list[Finding] = []
    label = f"{result['product']} build"
    if result["missing"]:
        fixes = {f"KB{m['kb']} (build {m['build']})": build(m["build"]) for m in result["missing"]}
        advisories = mark_kev([{
            "id": m["cve"], "title": m["title"][:160], "severity": RATINGS.get(m["rating"].lower(), Severity.MEDIUM),
            "score": m["score"], "cves": [m["cve"]], "cwes": m["cwes"], "kev": False, "epss": None,
            "fixed": f"KB{m['kb']} (build {m['build']})", "unfixed": False, "links": [m["url"]] if m["url"] else [],
        } for m in result["missing"]], kev)
        f = component_finding(label, result["build"], f"host {host}", advisories, "msrc", ["host", "windows"], RULE,
                              public=False, resource=f"host {host}", context="this host",
                              newest=lambda fixed: max(fixed, key=lambda text: fixes[text]))
        f.category = "host"
        if result["newest"]:
            f.remediation = (f"Install KB{result['newest']['kb']} (build {result['newest']['build']}), the newest update "
                             f"Microsoft's documents list for {result['product']}, or a later one.")
            if extended_updates_only(os_):
                f.remediation += (" The support of Windows 10 ended on October 14, 2025: this update only comes with "
                                  "Microsoft's Extended Security Updates program. Enrol the host in it, or move it to "
                                  "Windows 11.")
        f.description += (f" Told from the build of the host against the fixed build Microsoft publishes for each "
                          f"vulnerability, over {len(result['months'])} monthly document(s) "
                          f"({', '.join(result['months'][:6])}{', ...' if len(result['months']) > 6 else ''}).")
        if result["truncated"]:
            f.title = f.title.replace(": ", ": at least ", 1)
            f.description += (f" The lookup stops at {MAX_MONTHS} documents and this host is older than all of them: "
                              "vulnerabilities fixed before are not counted.")
        f.raw = {**f.raw, "product": result["product"], "build": result["build"], "months": result["months"],
                 "updates": sorted({(m["kb"], m["build"]) for m in result["missing"]}, key=lambda kb: build(kb[1]))}
        findings.append(f)
    if result["undecided"]:
        some = ", ".join(u["cve"] for u in result["undecided"][:5]) + (", ..." if len(result["undecided"]) > 5 else "")
        findings.append(Finding(
            source="msrc", rule_id="not-tested:windows-hotpatch",
            title=f"{result['product']} build {result['build']}: {len(result['undecided'])} vulnerabilities not decided "
                  "(the host may follow the hotpatch updates)",
            severity=Severity.INFO, resource=f"host {host}", location=f"host {host}", category="host",
            description=(f"For {len(result['undecided'])} vulnerabilities ({some}) Microsoft publishes two updates, a "
                         "Security Update and a Security Hotpatch Update, whose builds interleave. The build of this "
                         "host is below the first and at or above the second: its build alone does not say which "
                         "line it follows, so these vulnerabilities are neither reported as fixed nor as missing."),
            tags=["host", "windows", "not-tested"], raw={"undecided": result["undecided"][:200]}))
    return findings, summary
