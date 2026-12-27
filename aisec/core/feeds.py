"""Vulnerability feeds beyond CISA KEV and EPSS: public exploits, CVE records, GitHub security advisories.

Downloaded by ``aisec intel update`` into the intel cache, then read offline by ``aisec.core.intel.ThreatIntel``:

- ``exploits.json``  CVE -> public exploit code: Metasploit modules (weaponized: ``mature``), Exploit-DB entries and
  nuclei templates (public proof of concept: ``poc``). Rebuilt from the three sources at every update.
- ``nvd.json``       CVE -> CVSS (v4.0, v3.1, v3.0 or v2, the newest present), vector, CWE ids, publication date, from
  the NVD CVE API 2.0. Only CVEs of open findings are fetched, once each; ``NVD_API_KEY`` raises the rate limit.
- ``ghsa.json``      CVE -> reviewed GitHub security advisory (id, severity, CVSS, CWE ids, ecosystems), refreshed
  incrementally (advisories updated since the last run); ``GITHUB_TOKEN`` raises the rate limit.
- ``atlas.json``     MITRE ATLAS techniques (id -> name, maturity, platforms) of the latest published release, so the
  attack corpus and the detections can be checked against it (``aisec.redteam.llm.coverage``).

Each source is optional: a source that fails keeps its previous cache and the others still update. Nothing here
runs exploit code: only metadata (module names, entry ids, template ids) is kept.
"""
from __future__ import annotations

import csv
import io
import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

import requests
import yaml

from aisec.core import net
from aisec.core.targets import yaml_of

log = logging.getLogger(__name__)

METASPLOIT_URL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
NUCLEI_CVES_URL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GHSA_URL = "https://api.github.com/advisories"
# the latest ATLAS data in its current format (a link in the repository to the dated release file)
ATLAS_URL = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-latest.yaml"
MODELS_DEV_URL = "https://models.dev/api.json"     # the open database of model providers (MIT)

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
NVD_MAX_PER_RUN = 200        # bounded: without a key the NVD allows 5 requests per 30 seconds
GHSA_MAX_PAGES = 20          # 100 advisories per page


def _cves(text: str) -> set[str]:
    return {c.upper() for c in CVE_RE.findall(text or "")}


# ---------------------------------------------------------------- public exploits
def parse_metasploit(data: dict) -> dict[str, list[str]]:
    """modules_metadata_base.json -> CVE -> exploit module names (auxiliary modules count as proof of concept)."""
    out: dict[str, list[str]] = {}
    for module in (data or {}).values():
        if not isinstance(module, dict) or module.get("type") not in ("exploit", "auxiliary"):
            continue
        name = module.get("fullname") or f"{module.get('type')}/{module.get('ref_name', '')}"
        for ref in module.get("references") or []:
            for cve in _cves(str(ref)):
                out.setdefault(cve, []).append(name)
    return {k: sorted(set(v)) for k, v in out.items()}


def parse_exploitdb(text: str) -> dict[str, list[str]]:
    """files_exploits.csv -> CVE -> Exploit-DB ids (``EDB-<id>``)."""
    out: dict[str, list[str]] = {}
    for row in csv.DictReader(io.StringIO(text or "")):
        for cve in _cves(row.get("codes", "")):
            out.setdefault(cve, []).append(f"EDB-{row.get('id', '').strip()}")
    return {k: sorted(set(v)) for k, v in out.items()}


def parse_nuclei_cves(text: str) -> dict[str, list[str]]:
    """cves.json (one JSON object per line: ID, Info, file_path) -> CVE -> nuclei template paths."""
    out: dict[str, list[str]] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        for cve in _cves(entry.get("ID", "")):
            out.setdefault(cve, []).append(entry.get("file_path") or entry.get("ID"))
    return {k: sorted(set(v)) for k, v in out.items()}


def merge_exploits(metasploit: dict, exploitdb: dict, nuclei: dict) -> dict[str, dict[str, list[str]]]:
    merged: dict[str, dict[str, list[str]]] = {}
    for source, table in (("metasploit", metasploit), ("exploitdb", exploitdb), ("nuclei", nuclei)):
        for cve, refs in table.items():
            merged.setdefault(cve, {})[source] = refs
    return dict(sorted(merged.items()))


RETRIES = 1                                 # one more try before a source is reported as not updated (#384)
RETRY_PAUSE = 3.0                           # seconds between the two
TRANSIENT = {429, 500, 502, 503, 504}       # statuses worth another try; any other (404, 403...) is an answer
RETRY_AFTER_MAX = 60.0                      # the longest pause a server may ask for with Retry-After (our choice)


def pause_before_retry(resp: requests.Response | None) -> float:
    """How long to wait before the other try: what the server asks with ``Retry-After`` when it gives a number of
    seconds (RFC 9110, section 10.2.3), no longer than ``RETRY_AFTER_MAX``; the usual pause otherwise."""
    asked = str(resp.headers.get("Retry-After") or "").strip() if resp is not None else ""
    if asked.isdigit():
        return min(float(asked), RETRY_AFTER_MAX)
    return RETRY_PAUSE


def fetch(url: str, timeout: float, **kw) -> requests.Response:
    """GET with one more try after a connection error, a timeout or a transient status. Since #382 a source that
    could not be downloaded fails the update: a passing network error must not be enough for that."""
    for attempt in range(RETRIES + 1):
        last = attempt == RETRIES
        resp = None
        try:
            resp = net.get(url, timeout=timeout, **kw)
        except (requests.ConnectionError, requests.Timeout):
            if last:
                raise
        else:
            if last or resp.status_code not in TRANSIENT:
                resp.raise_for_status()
                return resp
        time.sleep(pause_before_retry(resp))        # a server that says when to come back is listened to (#402)
    raise AssertionError("unreachable")     # the last attempt returns or raises


_get = fetch


def update_exploits(cache_dir: str | Path, timeout: float = 120) -> dict[str, int]:
    """Rebuild exploits.json from Metasploit, Exploit-DB and nuclei. A failing source keeps its previous entries."""
    cache = Path(cache_dir)
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / "exploits.json"
    previous = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    tables: dict[str, dict] = {}
    counts: dict[str, int] = {}
    sources = (("metasploit", METASPLOIT_URL, lambda r: parse_metasploit(r.json())),
               ("exploitdb", EXPLOITDB_URL, lambda r: parse_exploitdb(r.text)),
               ("nuclei", NUCLEI_CVES_URL, lambda r: parse_nuclei_cves(r.text)))
    for name, url, parse in sources:
        try:
            tables[name] = parse(_get(url, timeout))
            counts[name] = len(tables[name])
        except (requests.RequestException, ValueError) as exc:
            log.warning("exploit feed %s not updated: %s", name, exc)
            tables[name] = {cve: refs[name] for cve, refs in previous.items() if name in refs}
            counts[name] = -1
    path.write_text(json.dumps(merge_exploits(tables["metasploit"], tables["exploitdb"], tables["nuclei"]),
                               indent=0, sort_keys=True), encoding="utf-8")
    return counts


# ---------------------------------------------------------------- CVE records (NVD)
def parse_nvd(item: dict) -> dict:
    """One ``vulnerabilities[].cve`` object of the NVD API 2.0 -> the fields triage and reports use."""
    metrics = item.get("metrics") or {}
    score, vector, version = None, "", ""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        primary = next((m for m in entries if m.get("type") == "Primary"), entries[0] if entries else None)
        if primary:
            data = primary.get("cvssData") or {}
            score, vector, version = data.get("baseScore"), data.get("vectorString", ""), data.get("version", "")
            break
    cwes = sorted({d.get("value") for w in item.get("weaknesses") or [] for d in w.get("description") or []
                   if str(d.get("value", "")).startswith("CWE-")})
    return {"cvss": score, "cvss_version": version, "vector": vector, "cwes": cwes,
            "published": (item.get("published") or "")[:10], "status": item.get("vulnStatus", "")}


def update_nvd(cache_dir: str | Path, cves: Iterable[str], api_key: str | None = None, timeout: float = 60,
               max_per_run: int = NVD_MAX_PER_RUN, sleep=time.sleep, failed: list | None = None) -> int:
    """Fetch the CVE records not cached yet (at most ``max_per_run``), respecting the NVD rate limits. The CVEs
    whose request failed are added to ``failed`` when given: they are not "records the NVD does not have"."""
    path = Path(cache_dir) / "nvd.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    cache: dict[str, dict] = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    api_key = api_key if api_key is not None else os.environ.get("NVD_API_KEY")
    headers = {"apiKey": api_key} if api_key else {}
    pause = 0.7 if api_key else 6.5
    todo = sorted({c.upper() for c in cves if CVE_RE.fullmatch(c or "")} - set(cache))[:max_per_run]
    fetched = 0
    for i, cve in enumerate(todo):
        if i:
            sleep(pause)
        try:
            data = _get(NVD_URL, timeout, params={"cveId": cve}, headers=headers).json()
        except (requests.RequestException, ValueError) as exc:
            log.warning("NVD: %s not fetched: %s", cve, exc)
            if failed is not None:
                failed.append(cve)
            continue
        for v in data.get("vulnerabilities") or []:
            item = v.get("cve") or {}
            if item.get("id", "").upper() == cve:
                cache[cve] = parse_nvd(item)
                fetched += 1
    path.write_text(json.dumps(cache, indent=0, sort_keys=True), encoding="utf-8")
    return fetched


# ---------------------------------------------------------------- GitHub security advisories
def parse_ghsa(advisory: dict) -> tuple[list[str], dict]:
    cves = sorted(_cves(advisory.get("cve_id") or "") | {i.get("value", "").upper() for i in
                                                         advisory.get("identifiers") or [] if i.get("type") == "CVE"})
    cvss = (advisory.get("cvss_severities") or {}).get("cvss_v4") or {}
    if not cvss.get("score"):
        cvss = (advisory.get("cvss_severities") or {}).get("cvss_v3") or advisory.get("cvss") or {}
    info = {"ghsa": advisory.get("ghsa_id"), "severity": advisory.get("severity"), "cvss": cvss.get("score"),
            "vector": cvss.get("vector_string") or "",
            "cwes": sorted({c.get("cwe_id") for c in advisory.get("cwes") or [] if c.get("cwe_id")}),
            "ecosystems": sorted({(v.get("package") or {}).get("ecosystem") for v in advisory.get("vulnerabilities")
                                  or [] if (v.get("package") or {}).get("ecosystem")}),
            "updated": advisory.get("updated_at", ""), "summary": (advisory.get("summary") or "")[:200]}
    return cves, info


def _next_link(resp: requests.Response) -> str | None:
    return (resp.links.get("next") or {}).get("url")


def update_ghsa(cache_dir: str | Path, token: str | None = None, timeout: float = 60,
                max_pages: int = GHSA_MAX_PAGES) -> int:
    """Reviewed advisories updated since the last run (the first run reads the newest ``max_pages`` pages)."""
    path = Path(cache_dir) / "ghsa.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    state = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {"since": "", "cves": {}}
    token = token if token is not None else os.environ.get("GITHUB_TOKEN")
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    params = {"type": "reviewed", "per_page": 100, "sort": "updated", "direction": "desc"}
    if state.get("since"):
        params["updated"] = f">={state['since']}"
    url, newest, seen = GHSA_URL, state.get("since", ""), 0
    for _ in range(max_pages):
        resp = _get(url, timeout, params=params, headers=headers)
        params = None                     # the next link carries them
        for advisory in resp.json() or []:
            cves, info = parse_ghsa(advisory)
            for cve in cves:
                state["cves"][cve] = info
            newest = max(newest, info["updated"][:10])
            seen += 1
        url = _next_link(resp)
        if not url:
            break
    state["since"] = newest
    path.write_text(json.dumps(state, indent=0, sort_keys=True), encoding="utf-8")
    return seen


# ---------------------------------------------------------------- MITRE ATLAS techniques
def parse_atlas(doc: dict) -> dict:
    """{"version", "techniques": {id: {"name", "maturity", "platforms", "tactics"}}} from ATLAS data: the current
    format (``techniques`` keyed by id, ``collection.version``) or the legacy one (``matrices[0].techniques`` list).
    Sub-techniques are named with their parent: "LLM Prompt Injection: Indirect". ``tactics`` are the names of the
    tactics a technique achieves (``relationships``, a sub-technique without its own takes its parent's); the
    legacy format does not say them."""
    if isinstance(doc.get("techniques"), dict):
        raw, version = list(doc["techniques"].values()), str((doc.get("collection") or {}).get("version", ""))
    else:
        matrix = (doc.get("matrices") or [{}])[0]
        raw, version = matrix.get("techniques") or doc.get("techniques") or [], str(doc.get("version", ""))
    by_id = {str(t["id"]): t for t in raw if isinstance(t, dict) and t.get("id")}
    tactic_names = {str(k): str(v.get("name", "")) for k, v in doc["tactics"].items()
                    if isinstance(v, dict)} if isinstance(doc.get("tactics"), dict) else {}
    links = doc.get("relationships") if isinstance(doc.get("relationships"), dict) else {}

    def achieves(tid: str) -> list[str]:
        entry = links.get(tid) if isinstance(links.get(tid), dict) else {}
        rows = entry.get("achieves") if isinstance(entry.get("achieves"), list) else []
        found = sorted({tactic_names[r["target"]] for r in rows if isinstance(r, dict) and r.get("target") in tactic_names})
        return found or (achieves(tid.rsplit(".", 1)[0]) if tid.count(".") == 2 else [])

    techniques = {}
    for tid, t in by_id.items():
        parent = by_id.get(tid.rsplit(".", 1)[0]) if tid.count(".") == 2 else None
        name = f"{parent['name']}: {t['name']}" if parent else str(t.get("name", ""))
        techniques[tid] = {"name": name, "maturity": str(t.get("maturity", "")),
                           "platforms": sorted(str(p) for p in t.get("platforms") or []), "tactics": achieves(tid)}
    if not techniques:
        raise ValueError("no ATLAS technique found")
    return {"version": version, "techniques": techniques}


def _atlas_document(url: str, timeout: float) -> dict:
    text = _get(url, timeout).text
    line = text.strip()
    if "\n" not in line and line.endswith(".yaml") and len(line) < 200:  # a git link: fetch the file it names
        text = _get(url.rsplit("/", 1)[0] + "/" + line.rsplit("/", 1)[-1], timeout).text
    return yaml_of(text)


def update_atlas(cache_dir: str | Path, timeout: float = 120, url: str = ATLAS_URL) -> dict:
    """Refresh atlas.json; returns {"version", "techniques": n, "new": [ids not in the previous cache],
    "first_time": bool}. A failed download keeps the previous cache (``techniques`` is then -1)."""
    path = Path(cache_dir) / "atlas.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    previous = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
    try:
        atlas = parse_atlas(_atlas_document(url, timeout))
    except (requests.RequestException, yaml.YAMLError, ValueError, KeyError, TypeError) as exc:
        log.warning("MITRE ATLAS not updated: %s", exc)
        return {"version": (previous or {}).get("version", ""), "techniques": -1, "new": [], "first_time": False}
    path.write_text(json.dumps(atlas, indent=0, sort_keys=True), encoding="utf-8")
    new = sorted(set(atlas["techniques"]) - set((previous or {}).get("techniques", {}))) if previous else []
    return {"version": atlas["version"], "techniques": len(atlas["techniques"]), "new": new,
            "first_time": previous is None}


def load_atlas(cache_dir: str | Path) -> dict | None:
    path = Path(cache_dir) / "atlas.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.[a-z][a-z0-9-]*[a-z0-9]")
AI_PROVIDERS_MAX = 5000      # a list that large is not the database it is supposed to be


def parse_models_dev(doc: dict) -> dict[str, str]:
    """{API host: provider name} from the models.dev database (``{provider id: {"name", "api": base URL, ...}}``).

    Left out: a provider without a base URL (the largest ones, whose own SDK knows the address: they are in the list
    aisec ships), one whose URL holds a placeholder (``${ACCOUNT}``: the host is the customer's own, or a general API
    that other uses share), and a local address."""
    hosts: dict[str, str] = {}
    for pid, provider in sorted(doc.items()) if isinstance(doc, dict) else []:
        url = provider.get("api") if isinstance(provider, dict) else None
        if not isinstance(url, str) or "${" in url:
            continue
        host = (urlsplit(url if "//" in url else "//" + url).hostname or "").lower().rstrip(".")
        if _HOST.fullmatch(host) and host != "localhost":
            hosts.setdefault(host, str(provider.get("name") or pid)[:80])
    if not hosts:
        raise ValueError("no model provider with an API address found")
    if len(hosts) > AI_PROVIDERS_MAX:
        raise ValueError(f"{len(hosts)} model providers: more than {AI_PROVIDERS_MAX}")
    return hosts


def update_ai_providers(cache_dir: str | Path, timeout: float = 120, url: str = MODELS_DEV_URL) -> dict:
    """Refresh ai_providers.json; returns {"hosts": n, "new": [hosts not in the previous cache], "first_time": bool}.
    A failed download keeps the previous cache (``hosts`` is then -1)."""
    path = Path(cache_dir) / "ai_providers.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    previous = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
    try:
        hosts = parse_models_dev(_get(url, timeout).json())
    except (requests.RequestException, ValueError, TypeError, AttributeError) as exc:
        log.warning("model providers (models.dev) not updated: %s", exc)
        return {"hosts": -1, "new": [], "first_time": False}
    path.write_text(json.dumps({"source": url, "hosts": hosts}, indent=0, sort_keys=True), encoding="utf-8")
    new = sorted(set(hosts) - set((previous or {}).get("hosts", {}))) if previous else []
    return {"hosts": len(hosts), "new": new, "first_time": previous is None}


def load_ai_providers(cache_dir: str | Path) -> dict[str, str] | None:
    path = Path(cache_dir) / "ai_providers.json"
    try:
        hosts = json.loads(path.read_text(encoding="utf-8")).get("hosts") if path.is_file() else None
    except (ValueError, OSError, AttributeError):
        return None
    return {str(h): str(n) for h, n in hosts.items()} if isinstance(hosts, dict) and hosts else None
