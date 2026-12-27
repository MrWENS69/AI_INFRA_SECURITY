"""Threat intelligence used for prioritization: CISA KEV, FIRST EPSS, public exploits, CVE records.

All optional. ``aisec intel update`` downloads them into the cache directory (KEV and EPSS here, the other feeds in
``aisec.core.feeds``); triage then works offline from the cached files.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from aisec.core.feeds import fetch

log = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"


MATURITY_RANK = {"": 0, "none": 0, "poc": 1, "mature": 2}


@dataclass
class ThreatIntel:
    kev: set[str] = field(default_factory=set)          # CVE ids known to be exploited in the wild
    epss: dict[str, float] = field(default_factory=dict)  # CVE id -> probability of exploitation (30 days)
    ransomware: set[str] = field(default_factory=set)   # KEV entries known to be used in ransomware campaigns
    exploits: dict[str, dict] = field(default_factory=dict)  # CVE -> {metasploit|exploitdb|nuclei: [refs]}
    records: dict[str, dict] = field(default_factory=dict)   # CVE -> CVSS, vector, CWE (NVD, else GitHub advisory)

    @classmethod
    def load(cls, cache_dir: str | Path) -> "ThreatIntel":
        cache = Path(cache_dir)
        intel = cls()
        kev_file = cache / "kev.json"
        if kev_file.exists():
            data = json.loads(kev_file.read_text(encoding="utf-8"))
            intel.kev = {v["cveID"] for v in data.get("vulnerabilities", []) if "cveID" in v}
            intel.ransomware = {v["cveID"] for v in data.get("vulnerabilities", [])
                                if str(v.get("knownRansomwareCampaignUse", "")).lower() == "known" and "cveID" in v}
        epss_file = cache / "epss.json"
        if epss_file.exists():
            intel.epss = {k: float(v) for k, v in json.loads(epss_file.read_text(encoding="utf-8")).items()}
        exploits_file = cache / "exploits.json"
        if exploits_file.exists():
            intel.exploits = json.loads(exploits_file.read_text(encoding="utf-8"))
        ghsa_file = cache / "ghsa.json"
        if ghsa_file.exists():
            intel.records.update({c: {**r, "source": "ghsa"} for c, r in json.loads(ghsa_file.read_text(encoding="utf-8"))
                                  .get("cves", {}).items()})
        nvd_file = cache / "nvd.json"
        if nvd_file.exists():   # the NVD record wins over the advisory: it covers every product, not only packages
            intel.records.update({c: {**r, "source": "nvd"} for c, r in json.loads(nvd_file.read_text(encoding="utf-8")).items()})
        return intel

    def is_kev(self, cves: Iterable[str]) -> bool:
        return any(c in self.kev for c in cves)

    def max_epss(self, cves: Iterable[str]) -> float:
        return max((self.epss.get(c, 0.0) for c in cves), default=0.0)

    def is_ransomware(self, cves: Iterable[str]) -> bool:
        return any(c in self.ransomware for c in cves)

    def exploit(self, cves: Iterable[str]) -> tuple[str, str]:
        """(maturity, evidence) of the best public exploit for these CVEs: ``mature`` for a Metasploit exploit
        module, ``poc`` for an Exploit-DB entry, a nuclei template or a Metasploit auxiliary module, else ``("", "")``."""
        best = ("", "")
        for cve in cves:
            refs = self.exploits.get(cve) or {}
            modules = refs.get("metasploit") or []
            weaponized = [m for m in modules if m.startswith("exploit/")]
            if weaponized:
                return "mature", f"Metasploit module {weaponized[0]} ({cve})"
            for source, label in (("exploitdb", "Exploit-DB"), ("nuclei", "nuclei template"), ("metasploit", "Metasploit")):
                if refs.get(source) and MATURITY_RANK["poc"] > MATURITY_RANK[best[0]]:
                    best = ("poc", f"{label} {refs[source][0]} ({cve})")
        return best

    def record(self, cves: Iterable[str]) -> dict:
        """The CVE record with the highest CVSS among these CVEs (``{}`` when none is cached)."""
        found = [self.records[c] | {"cve": c} for c in cves if c in self.records]
        return max(found, key=lambda r: r.get("cvss") or 0, default={})


def update_kev(cache_dir: str | Path, timeout: float = 60) -> int:
    resp = fetch(KEV_URL, timeout)       # one more try on a passing error: without KEV the update stops (#384)
    path = Path(cache_dir) / "kev.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(resp.text, encoding="utf-8")
    return len(resp.json().get("vulnerabilities", []))


def update_epss(cache_dir: str | Path, cves: Iterable[str], timeout: float = 60) -> int:
    """Fetch EPSS scores for the given CVEs (batched) and merge them into the cache."""
    path = Path(cache_dir) / "epss.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    scores: dict[str, float] = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    todo = sorted({c for c in cves if c.startswith("CVE-")})
    for i in range(0, len(todo), 100):
        batch = todo[i:i + 100]
        resp = fetch(EPSS_URL, timeout, params={"cve": ",".join(batch)})
        for row in resp.json().get("data", []):
            scores[row["cve"]] = float(row["epss"])
    path.write_text(json.dumps(scores, indent=1, sort_keys=True), encoding="utf-8")
    return len(todo)
