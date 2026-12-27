"""LLM-drafted detections for detection gaps, kept only when they pass on lab targets (``aisec intel draft``).

A detection gap (``aisec.collectors.intel.gaps``) is a CVE in CISA KEV for a product aisec cannot check yet. When a
model is configured (``AISEC_LLM``), it drafts a *version check* from the KEV entry and the references: one GET
request, where the product's version is in the answer, and the vulnerable range. The draft is aisec's own
declarative format, never code: a path, a status, a JSON field or a regex, versions. It is then run against two lab
targets built for it, one with a vulnerable version (it must report vulnerable) and one with a fixed version (it must
recognize the product and report not vulnerable); only a draft that passes both is written out, with a nuclei
template of the same check, for a person to review. Targets go through the scope guard: lab hosts only, so the
validation never reaches a third-party host. Without a model nothing is drafted.
"""
from __future__ import annotations

import json
import re
from typing import Any

import requests

from aisec.core import net
from aisec.core.llm import LLM, extract_json
from aisec.core.scope import check_target

SYSTEM = """You write version checks for an exposure scanner. Answer with one JSON object and nothing else:
{"cve": "CVE-...", "product": "...", "title": "...", "request": {"path": "/..."},
 "match": {"status": 200, "json_field": "dotted.path.to.version"} or {"status": 200, "version_regex": "...(group 1 = version)..."},
 "identify": {"json_field": "...", "equals": "..."} (optional: a field whose value proves it is this product),
 "vulnerable": {"introduced": "x.y.z" or "", "fixed": "x.y.z"}}
Rules: one GET request to an endpoint that answers without authentication and shows the version; never an exploit,
never a payload, never the vulnerable endpoint itself; versions as dotted numbers."""
VERSION = re.compile(r"^\d+(\.\d+){0,3}$")
PATH = re.compile(r"^/[A-Za-z0-9._~/-]{0,200}$")


def _vkey(v: str) -> tuple:
    parts = [int(x) for x in re.findall(r"\d+", v)[:4]]
    return tuple(parts + [0] * (4 - len(parts)))


def facts_prompt(kev: dict, references: list[str] | None = None, hint: str = "") -> str:
    keep = {k: kev.get(k) for k in ("cveID", "vendorProject", "product", "vulnerabilityName", "shortDescription",
                                    "notes", "cwes") if kev.get(k)}
    return json.dumps({"kev": keep, "references": references or [], "fingerprint_hint": hint}, indent=1)


def check_spec(spec: Any) -> dict:
    """The draft as a safe check, or ValueError: what the model wrote is data, checked field by field."""
    if not isinstance(spec, dict):
        raise ValueError("the draft is not a JSON object")
    path = str((spec.get("request") or {}).get("path") or "")
    if not PATH.match(path) or ".." in path:
        raise ValueError(f"unsafe or invalid path: {path!r}")
    match = spec.get("match") or {}
    status = int(match.get("status") or 200)
    field, regex = match.get("json_field"), match.get("version_regex")
    if bool(field) == bool(regex):
        raise ValueError("match needs exactly one of json_field and version_regex")
    if regex:
        try:
            if re.compile(regex).groups < 1:
                raise ValueError("version_regex needs a group for the version")
        except re.error as exc:
            raise ValueError(f"invalid version_regex: {exc}") from exc
    vuln = spec.get("vulnerable") or {}
    fixed, introduced = str(vuln.get("fixed") or ""), str(vuln.get("introduced") or "")
    if not VERSION.match(fixed) or (introduced and not VERSION.match(introduced)):
        raise ValueError("vulnerable.fixed (and introduced, when given) must be dotted versions")
    identify = spec.get("identify") or {}
    return {"cve": str(spec.get("cve") or ""), "product": str(spec.get("product") or "")[:80],
            "title": str(spec.get("title") or "")[:160], "request": {"method": "GET", "path": path},
            "match": {"status": status, **({"json_field": str(field)} if field else {"version_regex": regex})},
            "identify": {"json_field": str(identify["json_field"]), "equals": str(identify.get("equals", ""))}
            if identify.get("json_field") else {},
            "vulnerable": {"introduced": introduced, "fixed": fixed}}


def draft(kev: dict, llm: LLM, references: list[str] | None = None, hint: str = "") -> dict | None:
    """The model's draft, checked; None without a model or when it wrote nothing usable."""
    answer = llm.complete(SYSTEM, facts_prompt(kev, references, hint), max_tokens=1500)
    if not answer:
        return None
    try:
        spec = check_spec(extract_json(answer))
    except ValueError:
        return None
    spec["cve"] = kev.get("cveID") or spec["cve"]
    return spec


def _dig(data: Any, dotted: str) -> Any:
    for part in dotted.split("."):
        data = data.get(part) if isinstance(data, dict) else None
    return data


def run(spec: dict, url: str, session: requests.Session | None = None, timeout: int = 10) -> dict:
    """The check against one target: recognized? which version? vulnerable?"""
    check_target(url)   # lab hosts only: a draft is never tried on someone else's system
    resp = (session or net.Session()).get(url.rstrip("/") + spec["request"]["path"], timeout=timeout,
                                              allow_redirects=False)
    out = {"status": resp.status_code, "recognized": False, "version": "", "vulnerable": False}
    if resp.status_code != spec["match"]["status"]:
        return out
    try:
        data = resp.json()
    except ValueError:
        data = None
    ident = spec.get("identify") or {}
    if ident and str(_dig(data, ident["json_field"])) != ident["equals"]:
        return out
    if spec["match"].get("json_field"):
        version = _dig(data, spec["match"]["json_field"])
    else:
        m = re.search(spec["match"]["version_regex"], resp.text)
        version = m.group(1) if m else None
    if not isinstance(version, str) or not re.match(r"^\d", version):
        return out
    v, vuln = _vkey(version), spec["vulnerable"]
    affected = v < _vkey(vuln["fixed"]) and (not vuln["introduced"] or v >= _vkey(vuln["introduced"]))
    return {**out, "recognized": True, "version": version, "vulnerable": affected}


def validate(spec: dict, positive: str, negative: str, session: requests.Session | None = None) -> dict:
    """Kept only if the vulnerable lab is reported vulnerable and the fixed twin is recognized but not vulnerable."""
    pos, neg = run(spec, positive, session), run(spec, negative, session)
    reasons = []
    if not pos["vulnerable"]:
        reasons.append(f"the vulnerable lab target was not reported vulnerable ({pos})")
    if not neg["recognized"]:
        reasons.append("the fixed lab target was not recognized: the check does not tell versions apart")
    elif neg["vulnerable"]:
        reasons.append(f"the fixed lab target was reported vulnerable ({neg})")
    return {"ok": not reasons, "positive": pos, "negative": neg, "reasons": reasons}


def to_nuclei(spec: dict) -> dict:
    """The same check as a nuclei template (for teams that run nuclei)."""
    vuln = spec["vulnerable"]
    condition = f"compare_versions(version, '< {vuln['fixed']}'" + (
        f", '>= {vuln['introduced']}')" if vuln["introduced"] else ")")
    if spec["match"].get("json_field"):
        extractor = {"type": "json", "name": "version", "internal": True, "json": ["." + spec["match"]["json_field"]]}
    else:
        extractor = {"type": "regex", "name": "version", "internal": True, "group": 1,
                     "regex": [spec["match"]["version_regex"]]}
    return {"id": f"aisec-{spec['cve'].lower()}-version",
            "info": {"name": f"{spec['product']} {spec['cve']} (version check)", "author": "aisec (LLM draft, "
                     "validated on lab targets)", "severity": "high", "reference": [
                         f"https://nvd.nist.gov/vuln/detail/{spec['cve']}"], "tags": "kev,version,aisec-draft"},
            "http": [{"method": "GET", "path": ["{{BaseURL}}" + spec["request"]["path"]], "extractors": [extractor],
                      "matchers-condition": "and", "matchers": [
                          {"type": "status", "status": [spec["match"]["status"]]},
                          {"type": "dsl", "dsl": [condition]}]}]}
