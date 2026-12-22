"""Server software that has no package in OSV, looked up in the NVD by CPE name (``aisec research versions --nvd``).

nginx, Redis, PostgreSQL, Apache httpd and the like are not packages of a language ecosystem: OSV has nothing
reliable for an upstream version of them, the NVD has. Each product below names the vendor and product of its
CPE, checked against the NVD API with an old version.

Where the version comes from: the tag of an official image, which runs the upstream build (``nginx:1.25.3``,
``postgres:13.2-alpine``). A version reported by a distribution package (an nginx installed with apt) is not
looked up this way: the distribution backports fixes, and the host package lookup is the right source for it.

The NVD's score is the CVSS base score, the worst case for the software in general. A CVE filed against every
version of a product without any bound (old, generic or disputed entries) is left out and counted.
"""
from __future__ import annotations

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
}


def exact(name: str, version: str) -> bool:
    """Is this tag an exact version of the product? (``nginx:1.27`` follows the latest 1.27.x)"""
    return name in PRODUCTS and version.count(".") + 1 >= PRODUCTS[name][3]


def lookup(name: str, version: str, places: list[str], client: NvdClient, kev: set[str] | None = None) -> Finding | None:
    """One finding for a product version (None when the NVD has nothing bounded for it)."""
    label, vendor, product, _ = PRODUCTS[name]
    found, unbounded = advisories(client.cves(vendor, product, version), vendor, product, version)
    if not found:
        return None
    where = places[0] + (f" (+{len(places) - 1} more)" if len(places) > 1 else "")
    f = component_finding(label, version, where, mark_kev(found, kev), "nvd", ["version-correlation", name, "nvd"], RULE,
                          public=False, resource=f"{name}@{version}", context="you")
    f.description += " Seen at: " + "; ".join(places[:12]) + ("; ..." if len(places) > 12 else "") + "."
    f.description += " Scores are the NVD's CVSS base scores (the worst case for the software in general)."
    if unbounded:
        f.description += (f" {unbounded} more CVE{'s are' if unbounded > 1 else ' is'} filed against every version "
                          "without a bound and left out.")
    f.raw = {**f.raw, "cpe": f"cpe:2.3:a:{vendor}:{product}:{version}", "where": places, "unbounded": unbounded}
    return f
