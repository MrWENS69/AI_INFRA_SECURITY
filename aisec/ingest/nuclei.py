"""nuclei ``-jsonl`` output (one result per line).

Results of the same template on the same URL (e.g. one per missing header) become one finding. The raw
``request`` / ``response`` / ``curl-command`` fields are never kept: a matched response can hold the very secret
the template found (a ``.env`` file). ``aisec scan nuclei`` runs nuclei with ``-omit-raw`` so they are not even
written; results from elsewhere are handled the same way here.
"""
from __future__ import annotations

from typing import Any

from aisec.core.models import Finding, Severity


def _result(r: Any) -> bool:
    return isinstance(r, dict) and "template-id" in r and "matched-at" in r and "info" in r


def detect(data: Any) -> bool:
    """A list of results, or one result: a file with a single line is read as one JSON object, and a scan that
    finds one thing writes exactly that."""
    if isinstance(data, dict):
        return _result(data)
    return isinstance(data, list) and bool(data) and _result(data[0])


def _list(value) -> list[str]:
    if not value:
        return []
    return [str(v) for v in (value if isinstance(value, list) else [value])]


def parse(data: list[dict] | dict) -> list[Finding]:
    groups: dict[tuple[str, str], dict] = {}
    for r in [data] if isinstance(data, dict) else data:
        key = (r.get("template-id", ""), r.get("matched-at", ""))
        g = groups.setdefault(key, {"result": r, "matchers": []})
        if r.get("matcher-name"):
            g["matchers"].append(str(r["matcher-name"]))
    out = []
    for (template, matched), g in groups.items():
        r, info = g["result"], g["result"].get("info") or {}
        cls = info.get("classification") or {}
        tags = _list(info.get("tags"))
        matchers = sorted(set(g["matchers"]))
        title = info.get("name") or template
        if matchers:
            title += f" ({', '.join(matchers[:8])}{', ...' if len(matchers) > 8 else ''})"
        cves = [c.upper() for c in _list(cls.get("cve-id"))]
        out.append(Finding(
            source="nuclei", rule_id=template, title=title[:200],
            severity=Severity.parse(info.get("severity"), Severity.INFO),
            resource=f"{r.get('scheme', 'http')}://{r.get('host', '')}{':' + str(r['port']) if r.get('port') else ''}",
            location=matched, category="vuln" if cves else "web",
            description=(info.get("description") or "").strip()[:1500],
            remediation=(info.get("remediation") or "").strip()[:800],
            cves=cves, cwes=[c.upper() for c in _list(cls.get("cwe-id"))],
            references=_list(info.get("reference"))[:5], public=True,
            exploit_maturity="mature" if "kev" in tags else "",
            tags=sorted(set(tags) | {"nuclei"}),
            raw={"template": template, "matched_at": matched, "matchers": matchers,
                 "extracted_count": len(r.get("extracted-results") or [])},  # counts only: values may be secrets
        ))
    return out
