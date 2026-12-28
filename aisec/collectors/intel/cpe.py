"""Server software that has no package in OSV, looked up in the NVD by CPE name (``aisec research versions --nvd``).

nginx, Redis, PostgreSQL, Apache httpd and the like are not packages of a language ecosystem: OSV has nothing
reliable for an upstream version of them, the NVD has. Each product below names the vendor and product of its
CPE, checked against the NVD API with an old version.

Where the version comes from: the tag of an official image, which runs the upstream build (``nginx:1.25.3``,
``postgres:13.2-alpine``), or what a service states itself: the banner of an SSH server
(``SSH-2.0-OpenSSH_9.6p1``), the ``Server`` and ``X-Powered-By`` headers of a web server. A version reported by
a distribution package is not looked up this way, because the distribution backports fixes: a banner that names
a distribution (``OpenSSH_9.6p1 Ubuntu-3ubuntu13.5``, ``nginx/1.18.0 (Ubuntu)``) is left to the host package
lookup, and the output says so.

The NVD's score is the CVSS base score, the worst case for the software in general. A CVE filed against every
version of a product without any bound (old, generic or disputed entries) is left out and counted.
"""
from __future__ import annotations

import re

from aisec.core.advisories import component_finding, mark_kev
from aisec.core.models import Finding
from aisec.core.nvd import NvdClient, advisories

RULE = "component-vulnerable-version"
# image repository -> (label, CPE vendor, CPE product, numeric parts of an exact version)
PRODUCTS: dict[str, tuple[str, str, str, int]] = {
    "nginx": ("nginx", "f5", "nginx", 3),
    "httpd": ("Apache HTTP Server", "apache", "http_server", 3),
    "haproxy": ("HAProxy", "haproxy", "haproxy", 3),
    "redis": ("Redis", "redis", "redis", 3),
    "memcached": ("Memcached", "memcached", "memcached", 3),
    "postgres": ("PostgreSQL", "postgresql", "postgresql", 2),   # 13.2 is exact since PostgreSQL 10
    "mariadb": ("MariaDB", "mariadb", "mariadb", 3),
    "mysql": ("MySQL", "oracle", "mysql", 3),
    "mongo": ("MongoDB", "mongodb", "mongodb", 3),
    "busybox": ("BusyBox", "busybox", "busybox", 3),
    "python": ("Python", "python", "python", 3),
    "php": ("PHP", "php", "php", 3),
    "openssh": ("OpenSSH", "openbsd", "openssh", 2),   # 9.6p1: version 9.6, update p1 in the NVD's dictionary
    "gitlab": ("GitLab", "gitlab", "gitlab", 3),
    "sonatype/nexus3": ("Nexus Repository", "sonatype", "nexus_repository_manager", 3),
    "jfrog/artifactory": ("Artifactory", "jfrog", "artifactory", 3),
}

# ---------------------------------------------------------------- versions a service states itself
# The banner of an SSH server, the Server and X-Powered-By headers of a web server. A distribution's package keeps
# the upstream version in them while its fixes are backported, so a banner that names a distribution is not
# looked up: the host package lookup is the source for that host. A banner that names none is looked up, and the
# finding says the version comes from a banner (some distributions do not mark their builds).
_SSH = re.compile(r"^SSH-\d\.\d+-OpenSSH_(\d+\.\d+(?:\.\d+)?(?:p\d+)?)(?:[ _-]+(\S.*))?$")
_TOKEN = re.compile(r"^(nginx|Apache|PHP)/(\d+(?:\.\d+){1,3})([^\s(]*)\s*(?:\(([^)]*)\))?", re.IGNORECASE)
_TOKENS = {"nginx": "nginx", "apache": "httpd", "php": "php"}
_DISTRIBUTION = re.compile(r"ubuntu|debian|\bdeb\d|raspbian|red ?hat|rhel|\bel\d|centos|rocky|alma|fedora|amazon|amzn|suse|"
                           r"oracle|alpine|freebsd|openbsd|netbsd|gentoo|arch linux|photon|mariner", re.IGNORECASE)


def from_banner(text: str) -> tuple[str, str, str] | None:
    """(product, version, the distribution marker of the build or '') read from an SSH banner or from the value of
    a Server / X-Powered-By header; None for anything else."""
    text = str(text or "").strip()
    ssh = _SSH.match(text)
    if ssh:
        return "openssh", ssh.group(1), (ssh.group(2) or "").strip()
    token = _TOKEN.match(text)
    if token:
        name, version, suffix, comment = token.groups()
        marker = next((part for part in (suffix or "", comment or "") if _DISTRIBUTION.search(part)), "")
        return _TOKENS[name.lower()], version, marker.strip("-+~ ")
    return None


def exact(name: str, version: str) -> bool:
    """Is this tag an exact version of the product? (``nginx:1.27`` follows the latest 1.27.x)"""
    return name in PRODUCTS and version.count(".") + 1 >= PRODUCTS[name][3]


def lookup(name: str, version: str, places: list[str], client: NvdClient, kev: set[str] | None = None,
           banner: bool = False, edition: str = "") -> Finding | None:
    """One finding for a product version (None when the NVD has nothing bounded for it). ``banner``: the version
    was stated by the service itself, not read from an image tag. ``edition``: the software edition in the CPE, for
    a product whose editions do not share all their CVEs (GitLab)."""
    label, vendor, product, _ = PRODUCTS[name]
    number, _, portable = version.partition("p")   # OpenSSH 9.6p1: the "p1" is the CPE's update field
    update = f"p{portable}" if portable.isdigit() else "*"
    found, unbounded = advisories(client.cves(vendor, product, number, update), vendor, product, number, edition)
    if not found:
        return None
    label += f" {edition.capitalize()} Edition" if edition else ""
    where = places[0] + (f" (+{len(places) - 1} more)" if len(places) > 1 else "")
    f = component_finding(label, version, where, mark_kev(found, kev), "nvd", ["version-correlation", name, "nvd"], RULE,
                          public=False, resource=f"{name}@{version}", context="you")
    f.description += " Seen at: " + "; ".join(places[:12]) + ("; ..." if len(places) > 12 else "") + "."
    f.description += " Scores are the NVD's CVSS base scores (the worst case for the software in general)."
    if f.fix_available:
        f.remediation += " When several branches are maintained, take the latest patch release of the one you move to."
    if banner:
        f.description += (" The version is the one the service states in its banner: a distribution that backports "
                          "fixes without marking its builds (the Red Hat family, Alpine) shows the same one, so "
                          "confirm on the host (aisec recon host, then aisec research versions) before acting.")
        f.tags = [*f.tags, "banner"]
    if unbounded:
        f.description += (f" {unbounded} more CVE{'s are' if unbounded > 1 else ' is'} filed against every version "
                          "without a bound and left out.")
    f.raw = {**f.raw, "cpe": f"cpe:2.3:a:{vendor}:{product}:{version}", "where": places, "unbounded": unbounded}
    return f
