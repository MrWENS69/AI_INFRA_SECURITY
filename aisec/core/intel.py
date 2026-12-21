"""Threat intelligence used for prioritization: CISA KEV and FIRST EPSS.

Both are optional. ``aisec intel update`` downloads them into the cache
directory; triage then works offline from the cached files.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import requests

log = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"


@dataclass
class ThreatIntel:
    kev: set[str] = field(default_factory=set)          # CVE ids known to be exploited in the wild
    epss: dict[str, float] = field(default_factory=dict)  # CVE id -> probability of exploitation (30 days)

    @classmethod
    def load(cls, cache_dir: str | Path) -> "ThreatIntel":
        cache = Path(cache_dir)
        intel = cls()
        kev_file = cache / "kev.json"
        if kev_file.exists():
            data = json.loads(kev_file.read_text())
            intel.kev = {v["cveID"] for v in data.get("vulnerabilities", []) if "cveID" in v}
        epss_file = cache / "epss.json"
        if epss_file.exists():
            intel.epss = {k: float(v) for k, v in json.loads(epss_file.read_text()).items()}
        return intel

    def is_kev(self, cves: Iterable[str]) -> bool:
        return any(c in self.kev for c in cves)

    def max_epss(self, cves: Iterable[str]) -> float:
        return max((self.epss.get(c, 0.0) for c in cves), default=0.0)


def update_kev(cache_dir: str | Path, timeout: float = 60) -> int:
    resp = requests.get(KEV_URL, timeout=timeout)
    resp.raise_for_status()
    path = Path(cache_dir) / "kev.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(resp.text)
    return len(resp.json().get("vulnerabilities", []))


def update_epss(cache_dir: str | Path, cves: Iterable[str], timeout: float = 60) -> int:
    """Fetch EPSS scores for the given CVEs (batched) and merge them into the cache."""
    path = Path(cache_dir) / "epss.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    scores: dict[str, float] = json.loads(path.read_text()) if path.exists() else {}
    todo = sorted({c for c in cves if c.startswith("CVE-")})
    for i in range(0, len(todo), 100):
        batch = todo[i:i + 100]
        resp = requests.get(EPSS_URL, params={"cve": ",".join(batch)}, timeout=timeout)
        resp.raise_for_status()
        for row in resp.json().get("data", []):
            scores[row["cve"]] = float(row["epss"])
    path.write_text(json.dumps(scores, indent=1, sort_keys=True))
    return len(todo)
