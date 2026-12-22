"""Known vulnerabilities of the packages installed on a host (part of ``aisec research versions``).

``aisec recon host`` lists the installed packages as source package and version. Each one is looked up in OSV.dev
under the distribution's own ecosystem (``Debian:12``, ``Ubuntu:24.04:LTS``, ``Alpine:v3.19``, ``Rocky Linux:9``,
``AlmaLinux:9``, ``openSUSE:Leap 15.6``): the answers are the distribution's security tracker for that exact
version, so a backported fix counts as fixed. Red Hat Enterprise Linux 8 and 9 and SUSE Linux Enterprise Server 15
are filed per repository and per module: every one of the release is asked (``repositories``).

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

openSUSE Leap and SUSE Linux Enterprise file their advisories under the source package and give them no severity
in OSV: their findings default to medium and say so. Once the general support of a SLES service pack has ended,
its fixes are filed for the long-term support only: counted apart, and the finding says so.

Red Hat's advisories are read for the standard stream of a release; a host held on an Extended Update Support
minor release is not what they describe, and every finding says which stream was assumed.

Only package names and versions are sent. Not covered, and reported as not looked up with the reason
(``NOT_COVERED``): Amazon Linux, Oracle Linux, CentOS and Fedora (OSV has no advisories for them), Red Hat
Enterprise Linux 10, SLES 12 and 16, SLED, SLE Micro and Tumbleweed (filed under other names: not checked on a
real package set); packages installed outside the package manager.
"""
from __future__ import annotations

import calendar
import re
import time
from concurrent.futures import ThreadPoolExecutor

from aisec.collectors.intel import updateinfo
from aisec.collectors.intel.updateinfo import Repositories
from aisec.core import package_versions
from aisec.core.advisories import component_finding, mark_kev
from aisec.core.models import Finding, Severity
from aisec.core.osv import OsvClient, osv_severity

RULE = "host-package-vulnerable"
RULE_UPDATES = "host-packages-updates"
RULE_NO_FIX = "host-packages-no-fix"
RULE_STOPPED = "host-advisories-stopped"
# a repository whose latest security advisory is older than this is reported: "nothing pending" then only means
# nothing was published. The number of days is a choice made here, not a vendor's rule: the repositories that are
# fed publish a security advisory every few days.
STOPPED_AFTER_DAYS = 180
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
    if name == "rhel" and major in RHEL_RELEASES | RHEL_PER_MINOR:
        held = _held(os_)
        if held:        # a host declared on an extended support stream: that stream of its own minor release
            return f"Red Hat:{held}:{major}.{minor}" if minor.isdigit() else None
        if (os_ or {}).get("stream"):
            return None
        return f"Red Hat:enterprise_linux:{major}"            # a label: asked per repository or per minor release
    if name == "sl-micro" and version in SL_MICRO_RELEASES:
        return f"SUSE:Linux Micro {version}"                  # one ecosystem: the product at its minor release
    if name in SLE_MICRO and major == "5" and minor.isdigit():
        return f"SUSE:Linux Enterprise Micro {major}.{minor}"  # one ecosystem, for the flavours of the product
    if name == "sles" and major == "15" and minor.isdigit() and int(minor) >= 1:
        return f"SUSE:Linux Enterprise 15 SP{minor}"          # a label: asked per module
    if name == "sles" and major == "12" and minor in SLES12_SERVICE_PACKS:
        return f"SUSE:Linux Enterprise 12 SP{minor}"          # a label: asked per product and extension
    if name == "sles" and major in SLES_PER_MINOR and minor.isdigit():
        return f"SUSE:Linux Enterprise Server {major}.{minor}"   # one ecosystem: the product, at its minor release
    return None


def repositories(os_: dict | None) -> list[str]:
    """The OSV ecosystems asked for a release. One for most distributions. Red Hat files its advisories per
    repository and SUSE per module, and a package list does not say where a package came from: every repository
    or module of the release is asked, and the answers are counted together."""
    label = ecosystem(os_)
    if not label:
        return []
    if label.startswith("Red Hat:enterprise_linux_eus:"):      # release 10, held on a minor release: one name
        return [label]
    if label.startswith("Red Hat:rhel_"):                      # releases 8 and 9, held on a minor release
        return [f"{label}::{repo}" for repo in RHEL_REPOSITORIES]
    if label.startswith("Red Hat:") and label.rsplit(":", 1)[1] in RHEL_PER_MINOR:
        return [f"{label}.{minor}" for minor in RHEL_MINORS]
    if label.startswith("Red Hat:"):
        return [f"{label}::{repo}" for repo in RHEL_REPOSITORIES]
    if label.startswith("SUSE:Linux Enterprise 12 "):
        sp = label.removeprefix("SUSE:Linux Enterprise ")
        return [f"SUSE:{product.format(sp=sp)}" for product in SLES12_PRODUCTS + SLES12_EXTENDED]
    if label.startswith("SUSE:Linux Enterprise 15 "):
        sp = label.removeprefix("SUSE:Linux Enterprise ")
        return [f"SUSE:{product.format(sp=sp)}" for product in SUSE_PRODUCTS + SUSE_EXTENDED]
    if label.startswith("Ubuntu:") and label.endswith(":LTS"):
        # an LTS release has a second name, for what Canonical publishes for Ubuntu Pro (Expanded Security
        # Maintenance): the fixes of a release past its standard support, and of the packages of universe
        return [label, label.replace("Ubuntu:", UBUNTU_PRO, 1)]
    return [label]


# distributions whose advisories carry no severity in OSV (no rating, no CVSS): their findings default to medium,
# and the summary says the severity is not known instead of "none above medium"
UNRATED = {"openSUSE", "SUSE"}
# why a distribution's packages are not looked up, by the ID of its os-release (checked against api.osv.dev)
# SUSE Linux Micro: the releases whose os-release was seen on a public image (ID=sl-micro). The public image of 6.2
# says it is SLES 16.0, and is looked up as that.
SL_MICRO_RELEASES = {"6.0", "6.1"}
# SUSE Linux Enterprise Micro 5: the os-release ids seen on SUSE's public images (the "for Rancher" flavour is what
# the registry has; the id of the plain product was not seen)
SLE_MICRO = {"sle-micro-rancher"}
NOT_COVERED = {
    "centos": "OSV has no advisories for this distribution, and the repositories of CentOS Stream publish none "
              "(their index names no updateinfo)",
    **dict.fromkeys(("amzn", "ol", "fedora"),
                    "OSV has no advisories for this distribution; the advisories of its own repository are read for "
                    "Amazon Linux 2 and 2023, Oracle Linux 7 to 10 and Fedora, with aisec research versions"),
    "rhel": "of Red Hat Enterprise Linux, releases 8, 9 and 10 are looked up: this one was not checked on a real "
            "package set",
    "sles": "of SUSE Linux Enterprise Server, 12 SP5, 15 with a service pack and 16 are looked up: this release "
            "was not checked on a real package set",
    **dict.fromkeys(("sled", "opensuse-tumbleweed"),
                    "SUSE's advisories for this product are filed under other names or for a rolling release: not "
                    "checked on a real package set yet"),
    "sl-micro": "of SUSE Linux Micro, 6.0 and 6.1 are looked up: the os-release of this release was not seen on a "
                "real image",
    **dict.fromkeys(("sle-micro", "sle-micro-rancher"),
                    "of SUSE Linux Enterprise Micro, 5.x images that say they are sle-micro-rancher are looked up: "
                    "this os-release was not seen on a real image"),
}
# Red Hat Enterprise Linux: one ecosystem per repository of a release (Red Hat:enterprise_linux:9::baseos). The
# repository names are the ones of OSV's own export of Red Hat's advisories (read on 2026-12-22) for releases 8
# and 9. An advisory names the source package and the binary packages built from it, and carries a CVSS vector.
# Release 10 is filed per minor release instead, without a repository (Red Hat:enterprise_linux:10.2): the
# standard stream of a host is every minor release, the ones after its own included (it moves forward to get
# their fixes). The export has 10.0 to 10.3 today; the minor releases asked are 0 to 10, as releases 8 and 9 had,
# and a name that does not exist yet answers nothing.
# SUSE Linux Enterprise Server 16: filed under the product at its minor release (SUSE:Linux Enterprise Server
# 16.0), without modules, by source package and without a severity. A fix of 16.1 carries a release number of its
# own (160100 against 160000): only the host's own minor release is asked, as for the service packs of 15.
SLES_PER_MINOR = {"16"}
# SUSE Linux Enterprise Server 12 SP5: filed under the product and its extensions, not per module (names from
# OSV's export, read on 2026-12-22, for SP5 only: the earlier service packs were not read). Its general support
# has ended: the later fixes are filed under the three names of SLES12_EXTENDED.
SLES12_SERVICE_PACKS = {"5"}
SLES12_PRODUCTS = ("Linux Enterprise Server {sp}", "Linux Enterprise Software Development Kit {sp}",
                   "Linux Enterprise Workstation Extension {sp}", "Linux Enterprise High Availability Extension {sp}",
                   "Linux Enterprise Live Patching {sp}", "Linux Enterprise Real Time {sp}")
SLES12_EXTENDED = ("Linux Enterprise Server {sp}-LTSS", "Linux Enterprise Server LTSS Extended Security {sp}",
                   "Linux Enterprise Server for SAP Applications {sp}")
RHEL_RELEASES = {"8", "9"}
RHEL_PER_MINOR = {"10"}
RHEL_MINORS = range(11)
RHEL_REPOSITORIES = ("baseos", "appstream", "crb", "highavailability", "resilientstorage", "nfv", "realtime",
                     "fastdatapath", "extensions", "supplementary", "sap", "sap_hana")
RHEL_STREAM = ("Red Hat's advisories are read for the standard stream of the release, every {parts} together: a "
               "host held on an Extended Update Support minor release gets other package versions.")


# an extended support stream a host is held on, as it is declared (the stream of its os in the host inventory, or
# --stream) -> the name OSV's export of Red Hat's advisories files it under. Releases 8 and 9 per repository
# (Red Hat:rhel_eus:9.4::baseos), release 10 as one name (Red Hat:enterprise_linux_eus:10.0). A package list does
# not say a host is held: without a declaration the standard stream is read.
RHEL_STREAMS = {"eus": "rhel_eus", "e4s": "rhel_e4s", "aus": "rhel_aus", "tus": "rhel_tus",
                "eus-long-life": "rhel_eus_long_life"}
RHEL10_STREAMS = {"eus": "enterprise_linux_eus"}
RHEL_HELD = ("Red Hat's advisories are read for the extended support stream declared for this host ({stream}, "
             "release {release}): the fixes of the standard stream are not proposed, since a host held on a minor "
             "release does not get them.")


def _held(os_: dict | None) -> str | None:
    """The name of the extended stream a Red Hat host is declared on, for its release. None without one, or when
    the stream declared is not one the release has."""
    stream = str((os_ or {}).get("stream") or "").lower()
    major = str((os_ or {}).get("version") or "").partition(".")[0]
    return (RHEL10_STREAMS if major in RHEL_PER_MINOR else RHEL_STREAMS).get(stream) if stream else None


def _stream(eco: str) -> str:
    """What was assumed of a Red Hat host, or declared for it, said in its findings."""
    kind, _, release = eco.removeprefix("Red Hat:").partition(":")
    if kind != "enterprise_linux":
        declared = next(key for names in (RHEL10_STREAMS, RHEL_STREAMS) for key, name in names.items() if name == kind)
        return RHEL_HELD.format(stream=declared, release=release)
    return RHEL_STREAM.format(parts="minor release" if eco.rsplit(":", 1)[1] in RHEL_PER_MINOR else "repository")
# SUSE Linux Enterprise 15: one ecosystem per module of a service pack (SUSE:Linux Enterprise Module for
# Basesystem 15 SP6), by source package, without a severity. The names are the ones of OSV's export of SUSE's
# advisories (2026-12-22) for 15 SP6 and SP7; a name that does not exist for a service pack answers nothing.
SUSE_PRODUCTS = (
    "Linux Enterprise Module for Basesystem {sp}", "Linux Enterprise Module for Server Applications {sp}",
    "Linux Enterprise Module for Development Tools {sp}", "Linux Enterprise Module for Desktop Applications {sp}",
    "Linux Enterprise Module for Containers {sp}", "Linux Enterprise Module for Python 3 {sp}",
    "Linux Enterprise Module for Public Cloud {sp}", "Linux Enterprise Module for Legacy {sp}",
    "Linux Enterprise Module for Web and Scripting {sp}", "Linux Enterprise Module for HPC {sp}",
    "Linux Enterprise Module for Package Hub {sp}", "Package Hub {sp}",
    "Linux Enterprise Module for Systems Management {sp}", "Linux Enterprise Module for Certifications {sp}",
    "Linux Enterprise Module for Transactional Server {sp}", "Linux Enterprise Module for SAP Applications {sp}",
    "Linux Enterprise Module for Confidential Computing Technical Preview {sp}",
    "Linux Enterprise Workstation Extension {sp}", "Linux Enterprise High Availability Extension {sp}",
    "Linux Enterprise Live Patching {sp}", "Real Time Module {sp}", "Linux Enterprise Installer Updates {sp}")
# where the fixes of a service pack are filed once its general support has ended: a host gets them only with
# that subscription (observed on a real SLES 15 SP6 package set: 12 of its 13 pending advisories)
SUSE_EXTENDED = ("Linux Enterprise Server {sp}-LTSS", "Linux Enterprise Server for SAP Applications {sp}")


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
UBUNTU_PRO = "Ubuntu:Pro:"
_LATE = ("are published for the long-term support of this service pack only (LTSS, or SLES for SAP): its general "
         "support has ended, and a host without that subscription gets them by moving to a service pack or a "
         "release that is still in general support.")
_LATE_UBUNTU = ("are published for Ubuntu Pro only (Expanded Security Maintenance): a host gets them with an Ubuntu "
                "Pro subscription attached, or by moving to a release that still has them in its standard security "
                "maintenance. Whether this host has Ubuntu Pro is not read.")


ESM_SERVICES = ("esm-infra", "esm-apps")     # the two services Ubuntu Pro delivers those fixes through


def pro_state(pro: dict | None) -> str:
    """What the host inventory says of Ubuntu Pro (``os.ubuntu_pro``, read from Canonical's client), in a word:
    "" when it was not read, ``delivered`` when a subscription is attached, valid, with both Expanded Security
    Maintenance services enabled."""
    if not isinstance(pro, dict):
        return ""
    if not pro.get("attached"):
        return "not attached"
    if not pro.get("contract_valid"):
        return "contract not valid"
    if pro.get("services") is None:
        return "services not read"
    missing = [s for s in ESM_SERVICES if s not in pro["services"]]
    return "delivered" if not missing else "without " + " and ".join(missing)


def _late(eco: str, pro: dict | None = None) -> str:
    """What is said of the fixes that are published for an extended support only, for a distribution. ``pro``: what
    the host says of Ubuntu Pro, when it was read."""
    if not eco.startswith("Ubuntu:"):
        return _LATE
    state, start = pro_state(pro), "are published for Ubuntu Pro only (Expanded Security Maintenance): "
    other = "or by moving to a release that still has them in its standard security maintenance."
    if state == "not attached":
        return start + f"this host has no Ubuntu Pro subscription attached. It gets them by attaching one (pro attach), {other}"
    if state == "contract not valid":
        return (start + "this host is attached to Ubuntu Pro and its contract is no longer valid, so they are not "
                f"delivered. It gets them by renewing it, {other}")
    if state == "services not read":
        return start + ("this host has Ubuntu Pro attached; which of its services are enabled was not read, so whether "
                        "it gets them is not known.")
    if state.startswith("without "):
        missing = state.removeprefix("without ")
        return start + (f"this host has Ubuntu Pro attached, without {missing} enabled. A fix published through a service "
                        f"that is not enabled is not delivered (pro enable {missing.split(' and ')[0]}); which service a "
                        "fix comes through is not in the advisory.")
    return _LATE_UBUNTU


def _cves(advisory_id: str, detail: dict | None = None) -> list[str]:
    """CVE ids of a distribution advisory: its ``upstream`` / ``aliases`` / ``related``, or the id itself
    (UBUNTU-CVE-2024-2511)."""
    found = set(_CVE.findall(advisory_id))
    for key in ("upstream", "aliases", "related"):
        for value in (detail or {}).get(key) or []:
            found |= set(_CVE.findall(str(value)))
    return sorted(found)


def _severity(detail: dict, ecos: tuple[str, ...], name: str) -> Severity:
    rating = str(detail.get("summary") or "").partition(":")[0].strip().lower()
    if ecos[0].split(":")[0] in RPM_ECOSYSTEMS.values() and rating in RATING:
        return RATING[rating]
    for s in detail.get("severity") or []:
        if s.get("type") == "Ubuntu" and str(s.get("score", "")).lower() in PRIORITY:
            return PRIORITY[str(s["score"]).lower()]
    for a in detail.get("affected") or []:
        pkg = a.get("package") or {}
        urgency = str((a.get("ecosystem_specific") or {}).get("urgency") or "").lower()
        if pkg.get("name") == name and pkg.get("ecosystem") in ecos and urgency in PRIORITY:
            return PRIORITY[urgency]
    return osv_severity([detail])[0]


def _recent(advisory_id: str) -> tuple:
    m = re.search(r"(\d{4})[-:](\d+)", advisory_id)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def _extended(eco: str) -> bool:
    """An ecosystem whose fixes take a subscription the release does not come with: the long-term support of a
    SUSE service pack (or SLES for SAP, which keeps it too), Ubuntu Pro."""
    return eco.startswith(UBUNTU_PRO) or eco.startswith("SUSE:") and (
        eco.endswith("-LTSS") or " for SAP Applications " in eco or " LTSS Extended Security " in eco)


def _fixed(detail: dict, ecos: tuple[str, ...], name: str, also: frozenset[str] = frozenset()) -> tuple[str, bool]:
    """(the version that fixes the advisory in this release, is it published for the extended support only?). ""
    when the distribution has no fix yet. ``also``: the binary packages built from the source package, for the
    distributions whose advisories name those."""
    found: list[tuple[bool, bool, str]] = []
    for a in detail.get("affected") or []:
        pkg = a.get("package") or {}
        if (pkg.get("name") != name and pkg.get("name") not in also) or pkg.get("ecosystem") not in ecos:
            continue
        for r in a.get("ranges") or []:
            for event in r.get("events") or []:
                if event.get("fixed"):   # rpm: an epoch of 0 is not written
                    found.append((_extended(pkg["ecosystem"]), pkg.get("name") != name, str(event["fixed"]).removeprefix("0:")))
    if not found:
        return "", False
    found.sort()      # the general stream before the extended one, the package itself before what is built from it
    return found[0][2], found[0][0]


def _advisory(detail: dict, ecos: tuple[str, ...], name: str, also: frozenset[str] = frozenset()) -> dict:
    severity = _severity(detail, ecos, name)
    text = " ".join((detail.get("summary") or detail.get("details") or "").split())
    text = "no description yet" if not text or text.startswith("[Unknown") else text
    fixed, extended = _fixed(detail, ecos, name, also)
    return {"id": detail["id"], "title": text[:140], "severity": severity, "score": None, "cves": _cves(detail["id"], detail),
            "cwes": [], "kev": False, "epss": None, "fixed": fixed, "unfixed": not fixed, "extended": extended,
            "links": [f"https://osv.dev/vulnerability/{detail['id']}"]}


def _report(host: str, eco: str, packages: int, per_package: dict[tuple[str, str], tuple[list[dict], int]],
            with_advisories: int, skipped: int, kev: set[str] | None, source: str = "osv",
            note: str = "", manager: str = "", pro: dict | None = None) -> tuple[list[Finding], dict]:
    """The findings and the summary of a host, from the advisories found for each source package:
    (name, version) -> (the advisories examined, how many there were). ``note``: what is said of where they came
    from, in each finding. ``manager``: the host's package manager (rpm, dpkg): the version proposed for a package
    is the highest of its fixes as that package manager orders versions."""
    newest = (lambda fixes: package_versions.highest(fixes, manager)) if manager in package_versions.COMPARE else None
    findings: list[Finding] = []
    no_fix: list[tuple[str, str, int]] = []
    routine: list[dict] = []   # packages with a fix to install whose worst vulnerability is below high
    extended = 0               # fixes that are published for the extended support of the release only
    state = pro_state(pro) if eco.startswith("Ubuntu:") else ""
    delivered = state == "delivered"
    for (name, version), (found, total) in sorted(per_package.items()):
        advisories = mark_kev(found, kev)
        # a security notice (USN, DSA) repeats the per-CVE entries of the same package: count each CVE once
        per_cve = {c for a in advisories if _PER_CVE.match(a["id"]) for c in a["cves"]}
        advisories = [a for a in advisories if _PER_CVE.match(a["id"]) or not a["cves"] or not set(a["cves"]) <= per_cve]
        act = [a for a in advisories if a["fixed"] or a["kev"]]
        waiting = [a for a in advisories if not a["fixed"] and not a["kev"]]
        if waiting:
            no_fix.append((name, version, len(waiting)))
        if not act:
            continue
        f = component_finding(name, version, f"host {host}", act, source, ["host-package", eco], RULE, public=False,
                              resource=f"host {host} {name}@{version}", context="this host", newest=newest)
        # fixes filed for the extended support of the release only. On an Ubuntu host with Ubuntu Pro attached and
        # both services enabled they are delivered as any other: ordinary fixes to install
        late = 0 if delivered else sum(1 for a in act if a["extended"])
        extended += late
        if f.severity < Severity.HIGH and "kev" not in f.tags:
            routine.append({"name": name, "version": version, "advisories": len(act), "cves": f.cves,
                            "severity": f.severity, **({"extended": late} if late else {}),
                            "fixed": (re.search(r"Update \S+ to (\S+) or later", f.remediation) or [None, ""])[1]})
            continue
        if late:
            f.description += f" {late} of the fixes {_late(eco, pro)}"
        if eco.startswith("Red Hat:"):
            f.description += " " + _stream(eco)
        if waiting:
            f.description += f" {len(waiting)} more ha{'s' if len(waiting) == 1 else 've'} no fix in {eco} yet."
        if total > len(found):
            f.description += f" Only the {len(found)} most recent of {total} advisories of this package were examined."
        f.description += note
        f.raw = {**f.raw, "ecosystem": eco, "package": name, "version": version}
        findings.append(f)
    if routine:
        total = sum(r["advisories"] for r in routine)
        shown = ", ".join(f"{r['name']} {r['version']}" + (f" -> {r['fixed']}" if r["fixed"] else "") for r in routine[:12])
        findings.append(Finding(
            source=source, rule_id=RULE_UPDATES,
            title=f"Host {host}: {len(routine)} more package{'s' if len(routine) > 1 else ''} with a security fix to "
                  f"install ({total} vulnerabilit{'y' if total == 1 else 'ies'}, "
                  + ("not rated by the distribution in OSV)" if eco.split(":")[0] in UNRATED else "none above medium)"),
            severity=max(r["severity"] for r in routine), resource=f"host {host}", location=f"host {host}",
            category="sca", description=f"A fixed version is published in {eco} for each of these: {shown}"
                                        + (", ..." if len(routine) > 12 else "") + "."
                                        + (f" {late_routine} of the fixes {_late(eco, pro)}" if (late_routine := sum(
                                            r.get("extended", 0) for r in routine)) else "")
                                        + (" " + _stream(eco) if eco.startswith("Red Hat:") else "") + note,
            remediation="Install the pending security updates (apt-get upgrade / apk upgrade / dnf upgrade "
                        "--security / zypper patch), and turn unattended security upgrades on so they do not pile up.",
            cves=sorted({c for r in routine for c in r["cves"]})[:100], fix_available=True,
            tags=["host-package", eco],
            raw={"ecosystem": eco, "packages": [{k: (v.label if k == "severity" else v) for k, v in r.items()
                                                 if k != "cves"} for r in routine]}))
    if no_fix:
        total = sum(n for _, _, n in no_fix)
        worst = sorted(no_fix, key=lambda x: -x[2])[:10]
        findings.append(Finding(
            source=source, rule_id=RULE_NO_FIX,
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
    return findings, {"host": host, "ecosystem": eco, "packages": packages, "with_advisories": with_advisories,
                      "to_update": len(routine) + len([f for f in findings if f.rule_id == RULE]),
                      "no_fix": len(no_fix), "not_examined": skipped,
                      **({"extended_support_only": extended} if extended else {}),
                      **({"ubuntu_pro": state} if state else {})}


# "nodejs:22" in "Important: nodejs:22 security update": a module and its stream, as the title of an advisory names them
_STREAM_NAMED = re.compile(r"(?<![\w.+-])([A-Za-z0-9][\w.+-]*:[A-Za-z0-9][\w.+-]*)(?![\w+-])")


def _module_streams(name: str, version: str, built: dict[str, list[tuple]], modules: dict[str, str]) -> set[str] | None:
    """None for a source package that was not built for a module; otherwise the module streams rpm gives for its
    installed packages ("nodejs:20"), which is empty on a host that does not say them."""
    made = built.get(name, [])
    if not updateinfo.modular(version) and not any(updateinfo.modular(v) for _, v in made):
        return None
    return {modules[b] for b, v in made if updateinfo.modular(v) and b in modules}


def _fix_streams(detail: dict, names: set[str], builds: dict[str, set[str]] | None) -> set[str] | None:
    """The module stream the fixes of an advisory were built for, for these package names: the build tag of each
    fixed version (".module_el8.10.0+3871+342e2c2f") is looked up in the module builds of the distribution's
    repository, which list each build with its stream. Nothing is read from the version number.

    None, which is "not decided", when the module builds were not read, when the advisory fixes none of these names
    with a module build, when one of its builds is not in the repository's metadata (an older build), or when the
    builds are of more than one stream (the same package shipped by two modules)."""
    if not builds:
        return None
    tags = {tag.group(0) for a in detail.get("affected") or [] if (a.get("package") or {}).get("name") in names
            for r in a.get("ranges") or [] for e in r.get("events") or []
            if (tag := updateinfo.BUILD_TAG.search(str(e.get("fixed") or "")))}
    if not tags or any(tag not in builds for tag in tags):
        return None
    found = set().union(*(builds[tag] for tag in tags))
    return found if len(found) == 1 else None


def _epoch_unknown(sources: list[tuple], built: dict[str, list[tuple]]) -> set[str]:
    """The source packages whose epoch a package list does not give. rpm records, for each installed binary, its
    own epoch and the source rpm it was built from (``lvm2-2.03.14-15.el8_10.3.src.rpm``): the version and release
    of the source, not its epoch. The inventory takes it from an installed binary that has the version of the
    source; when none has (``device-mapper-libs`` 1.02 is built from ``lvm2`` 2.03, epoch 8), the source is written
    without an epoch. Comparing it as 0 would put every fix above it: it is not compared by its own name."""
    def bare(version: str) -> str:
        return version.rpartition(":")[2]
    return {name for name, version in sources
            if built.get(name) and not any(bare(v) == bare(version) for _, v in built[name])}


def _from_repository(inv: dict, repos: Repositories, kev: set[str] | None) -> tuple[list[Finding], dict]:
    """The same, for a distribution whose advisories are read from its own repository: an installed package older
    than the one an advisory ships has that fix to install. What has no fix yet is not in that source."""
    os_, host = inv.get("os") or {}, inv.get("host", "host")
    eco = updateinfo.label(os_) or ""
    sources = [tuple(p) for p in (inv.get("packages") or {}).get("sources") or [] if len(p) == 2]
    built = {src: [tuple(b) for b in made] for src, made in ((inv.get("packages") or {}).get("binaries") or {}).items()}
    # the module stream of each installed package that was built for one, as rpm records it ("nodejs:20")
    modules = {str(k): str(v) for k, v in ((inv.get("packages") or {}).get("modules") or {}).items()}
    before = len(repos.errors)
    listed = repos.advisories(os_, {n for n, _ in sources} | {b for made in built.values() for b, _ in made},
                              streams=frozenset(modules.values()))
    unread = list(dict.fromkeys(repos.errors[before:]))        # what this lookup could not read
    if listed is None:
        return [], {"host": host, "ecosystem": None, "packages": len(sources),
                    "reason": f"the advisories of {eco} could not be read from its repository"
                              + (f" ({'; '.join(unread)})" if unread else "")}
    per_package: dict[tuple[str, str], tuple[list[dict], int]] = {}
    unknown = _epoch_unknown(sources, built)
    streams = 0     # source packages built for a module stream on a host that does not say which: not compared
    compared = 0    # ... and those compared with the advisories of their own stream
    for name, version in sources:
        found: dict[str, dict] = {}
        made = built.get(name, [])
        if updateinfo.modular(version) or any(updateinfo.modular(v) for _, v in made):
            if not any(b in modules for b, v in made if updateinfo.modular(v)):
                streams += 1
                continue
            compared += 1
        # the installed binary packages with the binary packages an advisory ships, the source with the sources
        for key, installed in [*([((name, True), version)] if name not in unknown else []),
                               *(((b, False), v) for b, v in made)]:
            # a package of a module stream: only with what an advisory ships for that stream, and only as a binary
            # package (its source is not listed with a stream); any other package: only with what has no stream
            stream = modules.get(key[0]) if updateinfo.modular(installed) and not key[1] else None
            if updateinfo.modular(installed) and stream is None:
                continue
            have = package_versions.evr(installed)
            for entry in listed.get(key, []):
                if entry.get("module") == stream and package_versions.rpm_newer(entry["evr"], have) and (
                        entry["id"] not in found or package_versions.rpm_newer(entry["evr"], found[entry["id"]]["evr"])):
                    found[entry["id"]] = entry
        if found:
            per_package[(name, version)] = ([
                {"id": e["id"], "severity": e["severity"] or Severity.MEDIUM,
                 "title": (e["title"] or "no description")[:140] + (
                     "" if e["severity"] else " (not rated by the distribution: counted as medium)"),
                 "score": None, "cves": e["cves"], "cwes": [], "kev": False, "epss": None,
                 "fixed": package_versions.shown(e["evr"]), "unfixed": False, "extended": False, "links": []}
                for e in sorted(found.values(), key=lambda e: e["id"], reverse=True)], len(found))
    findings, summary = _report(
        host, eco, len(sources), per_package, len(per_package), 0, kev, "updateinfo",
        " Read from the security advisories of the distribution's own repository and compared on this machine; a "
        "vulnerability that has no fix yet is not in that source.", manager="rpm")
    until = repos.until(os_)
    now = inv.get("collected_at") or time.time()
    if until and (now - calendar.timegm(time.strptime(until, "%Y-%m-%d"))) / 86400 > STOPPED_AFTER_DAYS:
        findings.append(Finding(
            source="updateinfo", rule_id=RULE_STOPPED, severity=Severity.MEDIUM, category="sca",
            title=f"Host {host}: the repository of {eco} has had no security advisory since {until}",
            resource=f"host {host}", location=f"host {host}",
            description=f"The latest security advisory in the public repository of {eco} is dated {until}. What "
                        "is reported for this host stops there: a package with nothing pending is one for which "
                        "nothing was published, not one without a known vulnerability. Whether the release still "
                        "gets fixes somewhere else (an extended support channel) is not read.",
            remediation="Check the support status of this release with its vendor, and move the host to a release "
                        "that still gets security updates, or to its extended support channel.",
            fix_available=False, tags=["host-package", eco, "end-of-updates"],
            raw={"ecosystem": eco, "advisories_until": until}))
    left = len(unknown & {name for name, _ in sources})
    return findings, {**summary, **({"advisories_until": until} if until else {}),
                      **({"sources_epoch_unknown": left} if left else {}),
                      **({"checksum": "sha1"} if repos.sha1_only(os_) else {}),
                      **({"module_streams_not_compared": streams} if streams else {}),
                      **({"module_streams_compared": compared} if compared else {}),
                      **({"repositories_not_read": unread} if unread else {})}


def host_findings(inv: dict, client: OsvClient, kev: set[str] | None = None,
                  repos: Repositories | None = None) -> tuple[list[Finding], dict | None]:
    """(findings, summary) for the packages of a host inventory; (no findings, None) when there is nothing to
    look up (no package list, or a distribution OSV has no ecosystem for here). ``repos``: where the advisories of
    the distributions OSV does not have are read from, their own repositories; without it those are not looked up."""
    sources = [tuple(p) for p in (inv.get("packages") or {}).get("sources") or [] if len(p) == 2]
    eco = ecosystem(inv.get("os"))
    host = inv.get("host", "host")
    if sources and not eco and repos is not None and updateinfo.label(inv.get("os")):
        return _from_repository(inv, repos, kev)
    if not sources or not eco:
        why = NOT_COVERED.get(str((inv.get("os") or {}).get("id") or "").lower(), "distribution not covered")
        if (inv.get("os") or {}).get("stream") and ecosystem({**inv["os"], "stream": ""}):
            why = (f"the stream declared for this host ({inv['os']['stream']}) is not one Red Hat's advisories are "
                   "filed under for this release, or the release has no minor number")
        return [], ({"host": host, "ecosystem": None, "packages": len(sources), "reason": why} if sources else None)
    # rpm: an advisory names the source package (Rocky Linux, mostly) or the binary ones (AlmaLinux), so both
    # are asked and what the binaries of a source return is counted with that source
    built = {src: [tuple(b) for b in made] for src, made in ((inv.get("packages") or {}).get("binaries") or {}).items()}
    # a source whose epoch is not known (no installed binary has its version) is not asked by its own name, as if
    # its epoch were 0: its installed binaries are, with their exact version
    unknown = _epoch_unknown(sources, built)
    # packages built for a module stream (AppStream modules of release 8 and 9). A stream gets the advisories of
    # that stream only, and OSV answers with those of every stream of the module (asked for a nodejs of the stream
    # 20, it returns the advisories fixed by a nodejs 22, 24 and 26 too). So: on a host that does not say the
    # stream of such a package, it is not asked at all; where rpm gave it, its advisories are sorted below.
    modules = {str(k): str(v) for k, v in ((inv.get("packages") or {}).get("modules") or {}).items()}
    streams = {src: found for src in sources if (found := _module_streams(*src, built, modules)) is not None}
    silent = {src for src, found in streams.items() if not found}
    by_name = [src for src in sources if src[0] not in unknown and src not in silent]
    asked = list(dict.fromkeys(by_name + [b for src in sources if src not in silent for b in built.get(src[0], [])]))
    ecos = tuple(repositories(inv.get("os")))   # one ecosystem, or every repository / module of the release
    answers: dict[tuple[str, str], list[str]] = {}
    for one in ecos:
        for pkg, ids in client.querybatch_packages(one, asked).items():
            answers.setdefault(pkg, []).extend(ids)
    hits: dict[tuple[str, str], list[str]] = {}
    for src in sources:
        if src in silent:
            continue
        ids = [i for pkg in [*([src] if src[0] not in unknown else []), *built.get(src[0], [])] for i in answers.get(pkg, [])]
        if ids:
            hits[src] = list(dict.fromkeys(ids))
    # the only place an advisory of these distributions says its stream is its title ("nodejs:22 security
    # update"): an advisory is kept for a package of a module when its title names the stream of that package.
    # One whose title names no stream ("ruby security update") is given the stream its fix was built for, read in
    # the module builds of the distribution's repository; when that does not decide, it is counted, not reported.
    unnamed: set[str] = set()
    from_build: set[str] = set()
    labelled = {src: found for src, found in streams.items() if found and src in hits}
    if labelled:
        every_id = sorted({i for src in labelled for i in hits[src]})
        with ThreadPoolExecutor(max_workers=8) as pool:
            records = dict(zip(every_id, pool.map(client.vuln, every_id)))
        titles = {i: _STREAM_NAMED.findall(str(d.get("summary") or "")) for i, d in records.items()}
        builds = repos.module_builds(inv.get("os")) if repos is not None and not all(titles.values()) else None
        for src, found in labelled.items():
            names = {src[0], *(b for b, _ in built.get(src[0], []))}
            kept = []
            for i in hits[src]:
                if titles[i]:
                    if found & set(titles[i]):
                        kept.append(i)
                    continue
                built_for = _fix_streams(records[i], names, builds)
                if built_for is None:
                    unnamed.add(i)
                    continue
                from_build.add(i)
                if found & built_for:
                    kept.append(i)
            hits[src] = kept
            if not hits[src]:
                del hits[src]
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

    per_package = {}
    for (name, version), ids in sorted(wanted.items()):
        also = frozenset(b for b, _ in built.get(name, []))
        per_package[(name, version)] = ([_advisory(details[i], ecos, name, also) for i in ids], len(hits[(name, version)]))
    findings, summary = _report(host, eco, len(sources), per_package, len(hits), skipped, kev,
                                manager=str((inv.get("packages") or {}).get("manager") or ""),
                                pro=(inv.get("os") or {}).get("ubuntu_pro"))
    undecided = (inv.get("os") or {}).get("streams_enabled")
    if undecided and eco.startswith("Red Hat:"):      # repositories of several streams enabled together on the host
        summary["streams_enabled"] = list(undecided)
    if unknown & {name for name, _ in sources}:
        summary["sources_epoch_unknown"] = len(unknown & {name for name, _ in sources})
    if silent:
        summary["module_streams_not_compared"] = len(silent)
    if len(streams) > len(silent):
        summary["module_streams_compared"] = len(streams) - len(silent)
    if unnamed:
        summary["module_advisories_without_stream"] = len(unnamed)
    if from_build:
        summary["module_advisories_stream_from_build"] = len(from_build)
    return findings, summary
