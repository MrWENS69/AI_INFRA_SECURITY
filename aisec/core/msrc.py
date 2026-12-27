"""Microsoft's security updates, as Microsoft publishes them for machines to read (#398).

The source is the API of the Microsoft Security Response Center, described in Microsoft's repository
``microsoft/MSRC-Microsoft-Security-Updates-API``: "an API for programmatic access to security update details using
Common Vulnerability Reporting Format". It answers without a key:

* ``/updates``: one document per month (and, some months, an "Early Security Updates" one);
* ``/cvrf/<id>`` with ``Accept: application/json``: the month. Its ``ProductTree`` names the products, and each
  ``Vulnerability`` lists its ``Remediations``: the products, the KB number (``Description.Value``), the kind of
  update (``SubType``), the build that has the fix (``FixedBuild``) and the KB it replaces (``Supercedence``).

What the numbers of ``Type`` mean is not in the API's own definition. It is in Microsoft's module of that
repository (``Get-MsrcCvrfAffectedSoftware.ps1``): a remediation of type 2 is a KB article, a threat of type 3 is
the maximum severity and a threat of type 0 the impact. No other number is used here.

Checked on two real hosts (#397): the build a host shows in its registry (``CurrentBuild.UBR``) is the
``FixedBuild`` of the newest update it has installed. A month is about 25 MB: ``reduce`` keeps what the lookup of
a Windows Server host uses, and that is what is cached.

What is asked of Microsoft (#402). No terms of use of this API are published where its repository points: the
address it gives now answers with the API's own definition, which has no terms field and no key. The API sends no
request limit in its headers. So the client keeps to little: the index once per lookup, and a month only the first
time or when Microsoft has revised it; it says what it is (``User-Agent``); a ``Retry-After`` is listened to
(``aisec.core.feeds``). Each document carries Microsoft's notice that its information is provided "as is".
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Callable

API = "https://api.msrc.microsoft.com/cvrf/v3.0"
USER_AGENT = "aisec-msrc"       # the client says what it is, as the other collectors do
KB_ARTICLE = 2      # $RemediationsKBType = 2
SEVERITY = 3        # $MaximumSeverityType = 3
IMPACT = 0          # $ThreatsImpactType = 0
# the operating systems the lookup knows how to match with a host (the names of the documents themselves)
SERVER = re.compile(r"^Windows Server \d{4}(?: R2)?(?: \(Server Core installation\))?$")
# "Windows 11 Version 25H2 for ARM64-based Systems"; one name of December 2026 is written "version"
CLIENT = re.compile(r"^Windows 1[01] Version \S+ for (?:32-bit|x64-based|ARM64-based) Systems$", re.IGNORECASE)
SCHEMA = 2      # of a reduced month in the cache: one kept by an older reduction is read again from Microsoft


def _value(node) -> str:
    return str((node or {}).get("Value") or "") if isinstance(node, dict) else str(node or "")


def reduce(doc: dict) -> dict:
    """A month -> the Windows products the lookup matches (servers, and client Windows 10 and 11) and, for each
    vulnerability, the KB articles that fix it on them."""
    tracking = doc.get("DocumentTracking") or {}
    products = {str(p.get("ProductID")): str(p.get("Value")) for p in (doc.get("ProductTree") or {}).get("FullProductName") or []
                if SERVER.match(str(p.get("Value") or "")) or CLIENT.match(str(p.get("Value") or ""))}
    rows = []
    for v in doc.get("Vulnerability") or []:
        def per_product(entries, kind):
            return {pid: _value(t.get("Description")) for t in entries or [] if t.get("Type") == kind
                    for pid in t.get("ProductID") or [] if pid in products}

        severity = per_product(v.get("Threats"), SEVERITY)
        impact = per_product(v.get("Threats"), IMPACT)
        scores = {pid: s.get("BaseScore") for s in v.get("CVSSScoreSets") or [] for pid in s.get("ProductID") or []
                  if pid in products}
        for r in v.get("Remediations") or []:
            pids = [pid for pid in r.get("ProductID") or [] if pid in products]
            if r.get("Type") != KB_ARTICLE or not r.get("FixedBuild") or not pids:
                continue
            rows.append({"cve": str(v.get("CVE") or ""), "title": _value(v.get("Title")), "kb": _value(r.get("Description")),
                         "build": str(r["FixedBuild"]), "subtype": str(r.get("SubType") or ""),
                         "supersedes": str(r.get("Supercedence") or ""), "url": str(r.get("URL") or ""), "products": pids,
                         "severity": {pid: severity.get(pid, "") for pid in pids},
                         "impact": {pid: impact.get(pid, "") for pid in pids},
                         "score": {pid: scores.get(pid) for pid in pids},
                         "cwes": [str(c.get("ID")) for c in v.get("CWE") or [] if isinstance(c, dict) and c.get("ID")]})
    return {"id": _value(((tracking.get("Identification") or {}).get("ID"))), "title": _value(doc.get("DocumentTitle")),
            "updated": str(tracking.get("CurrentReleaseDate") or ""), "products": products, "rows": rows}


def _fetch(url: str, timeout: float) -> dict:
    from aisec.core.feeds import fetch

    resp = fetch(url, timeout, headers={"Accept": "application/json", "User-Agent": USER_AGENT})
    return json.loads(resp.content.decode("utf-8-sig"))


class MsrcClient:
    """The months, newest first, and each month reduced. A reduced month is kept in ``cache_dir`` and read again
    from Microsoft only when its ``CurrentReleaseDate`` in the index has changed: Microsoft revises its documents."""

    def __init__(self, cache_dir: str | Path | None = None, timeout: float = 300,
                 get: Callable[[str], dict] | None = None):
        self.cache = Path(cache_dir) if cache_dir else None
        self._get = get or (lambda url: _fetch(url, timeout))
        self._index: list[dict] | None = None

    def index(self) -> list[dict]:
        if self._index is None:
            entries = (self._get(f"{API}/updates").get("value") or [])
            self._index = sorted(({"id": str(e.get("ID")), "title": str(e.get("DocumentTitle") or ""),
                                   "released": str(e.get("InitialReleaseDate") or ""),
                                   "updated": str(e.get("CurrentReleaseDate") or "")} for e in entries if e.get("ID")),
                                 key=lambda e: e["released"], reverse=True)
        return self._index

    def month(self, entry: dict) -> dict:
        path = self.cache / f"msrc-{re.sub(r'[^A-Za-z0-9-]', '_', entry['id'])}.json" if self.cache else None
        if path is not None and path.is_file():
            try:
                kept = json.loads(path.read_text(encoding="utf-8"))
                if kept.get("fetched_for") == entry["updated"] and kept.get("schema") == SCHEMA:
                    return kept
            except ValueError:
                pass
        month = {**reduce(self._get(f"{API}/cvrf/{entry['id']}")), "fetched_for": entry["updated"], "schema": SCHEMA}
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(month), encoding="utf-8")
        return month
