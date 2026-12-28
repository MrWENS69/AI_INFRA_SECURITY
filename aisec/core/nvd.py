"""NVD lookups by CPE name: the CVEs the National Vulnerability Database files against a product version.

For software that has no package in OSV (nginx, Redis, PostgreSQL, OpenSSH...): the NVD API matches a CPE name
against the version ranges of each CVE. One request per product version, cached for a day; without an API key
the NVD allows 5 requests per 30 seconds, so calls are spaced (``NVD_API_KEY`` raises the limit).

Only a vendor, a product and a version are sent.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

import requests

from aisec.core import net
from aisec.core.advisories import version_key
from aisec.core.feeds import NVD_URL, parse_nvd
from aisec.core.models import Severity

CACHE_SECONDS = 24 * 3600
PAGE = 2000
_BOUNDS = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")


class NvdClient:
    def __init__(self, session: requests.Session | None = None, cache_dir: str | Path | None = None,
                 api_key: str | None = None, timeout: float = 90, sleep=time.sleep, now=time.time):
        self.session = session or net.Session()
        self.cache = Path(cache_dir) if cache_dir else None
        self.api_key = api_key if api_key is not None else os.environ.get("NVD_API_KEY", "")
        self.timeout, self.sleep, self.now = timeout, sleep, now
        self.pause = 0.7 if self.api_key else 6.5
        self._last = 0.0

    def _get(self, params: dict) -> dict:
        wait = self.pause - (self.now() - self._last)
        if self._last and wait > 0:
            self.sleep(wait)
        resp = self.session.get(NVD_URL, params=params, headers={"apiKey": self.api_key} if self.api_key else {},
                                timeout=self.timeout)
        self._last = self.now()
        resp.raise_for_status()
        return resp.json()

    def cves(self, vendor: str, product: str, version: str, update: str = "*") -> list[dict]:
        """The ``cve`` objects of every CVE the NVD matches with ``cpe:2.3:a:<vendor>:<product>:<version>``;
        ``update`` is the CPE's update field, for the products that have one (OpenSSH 9.6 ``p1``)."""
        name = f"cpe:2.3:a:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*"
        key = f"{vendor}_{product}_{version}" + ("" if update == "*" else f"_{update}")
        path = self.cache / (re.sub(r"[^A-Za-z0-9._-]", "_", key) + ".json") if self.cache else None
        if path and path.exists():
            cached = json.loads(path.read_text(encoding="utf-8"))
            if self.now() - cached.get("fetched", 0) < CACHE_SECONDS:
                return cached["cves"]
        found, start = [], 0
        while True:
            page = self._get({"cpeName": name, "resultsPerPage": PAGE, "startIndex": start})
            found += [v["cve"] for v in page.get("vulnerabilities") or [] if v.get("cve")]
            start += PAGE
            if start >= int(page.get("totalResults") or 0):
                break
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"fetched": self.now(), "cpe": name, "cves": found}), encoding="utf-8")
        return found


def _matches(cve: dict, vendor: str, product: str, edition: str = "") -> list[dict]:
    found = [m for conf in cve.get("configurations") or [] for node in conf.get("nodes") or []
             for m in node.get("cpeMatch") or []
             if m.get("vulnerable") and m.get("criteria", "").split(":")[3:5] == [vendor, product]]
    return [m for m in found if not edition or m["criteria"].split(":")[9] in (edition, "*", "-")]


def _in_range(m: dict, version: str) -> bool:
    v = version_key(version)
    exact = m.get("criteria", "").split(":")[5]
    if exact not in ("*", "-"):
        return version_key(exact) == v
    return not ((m.get("versionStartIncluding") and v < version_key(m["versionStartIncluding"]))
                or (m.get("versionStartExcluding") and v <= version_key(m["versionStartExcluding"]))
                or (m.get("versionEndIncluding") and v > version_key(m["versionEndIncluding"]))
                or (m.get("versionEndExcluding") and v >= version_key(m["versionEndExcluding"])))


def advisories(cves: list[dict], vendor: str, product: str, version: str, edition: str = "") -> tuple[list[dict], int]:
    """(advisories for this version, CVEs left out). A CVE is kept when the NVD names this product with this
    version or a version range; one filed against every version of the product without any bound (old, generic
    or disputed entries) is left out and counted. ``edition`` (the CPE's software edition, such as ``community``)
    leaves out what is filed against another edition only."""
    kept, unbounded = [], 0
    for cve in cves:
        ours = _matches(cve, vendor, product, edition)
        if edition and not any(_in_range(m, version) for m in ours):
            continue                                   # another edition, or this one at other versions
        bounded = [m for m in ours
                   if m.get("criteria", "").split(":")[5] not in ("*", "-") or any(k in m for k in _BOUNDS)]
        if not bounded:
            unbounded += 1
            continue
        record = parse_nvd(cve)
        ours = [m for m in bounded if _in_range(m, version)]
        fixed = next((m["versionEndExcluding"] for m in ours if m.get("versionEndExcluding")), "")
        text = next((d.get("value", "") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
        kept.append({"id": cve["id"], "title": " ".join(text.split())[:140] or cve["id"],
                     "severity": Severity.from_score(record["cvss"]) if record["cvss"] is not None else Severity.MEDIUM,
                     "score": record["cvss"], "cves": [cve["id"]], "cwes": record["cwes"], "kev": False, "epss": None,
                     "fixed": fixed, "unfixed": False, "links": [f"https://nvd.nist.gov/vuln/detail/{cve['id']}"]})
    return kept, unbounded
