"""OWASP ZAP JSON report (``traditional-json``: ``zap-baseline.py -J`` or an automation plan's report job) -> findings.

One finding per site and alert, severity from ZAP's risk code (3 high, 2 medium, 1 low, 0 info); alerts ZAP itself
marks as false positives (confidence 0) are skipped. HTML in ZAP's texts is reduced to plain text. Recorded fixture:
ZAP 2.17.1, passive baseline (spider + passive rules, no attack) on ``lab/web/cms_lab.py``.
"""
from __future__ import annotations

import html
import re
from typing import Any

from aisec.core.models import Finding, Severity

RISK = {3: Severity.HIGH, 2: Severity.MEDIUM, 1: Severity.LOW, 0: Severity.INFO}


def _text(value: Any, limit: int = 2000) -> str:
    plain = re.sub(r"<[^>]+>", " ", str(value or ""))
    return " ".join(html.unescape(plain).split())[:limit]


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("@programName") == "ZAP" and isinstance(data.get("site"), list)


def parse(data: dict) -> list[Finding]:
    out = []
    for site in data.get("site") or []:
        name = str(site.get("@name") or site.get("@host") or "site")
        for a in site.get("alerts") or []:
            if str(a.get("confidence")) == "0":
                continue  # ZAP's own "false positive" confidence
            try:
                sev = RISK.get(int(a.get("riskcode", 1)), Severity.LOW)
            except (TypeError, ValueError):
                sev = Severity.LOW
            instances = a.get("instances") or []
            first = str((instances[0] or {}).get("uri", "")) if instances else name
            cwe = str(a.get("cweid") or "")
            refs = [u for u in re.findall(r"https?://[^\s<\"']+", str(a.get("reference") or ""))][:5]
            out.append(Finding(
                source="zap", rule_id=f"zap-{a.get('pluginid') or a.get('alertRef') or 'alert'}",
                title=f"{_text(a.get('name') or a.get('alert'), 150)} ({name})", severity=sev,
                resource=f"site {name}", location=first, category="web",
                description=f"{_text(a.get('desc'), 1500)} ({a.get('count') or len(instances)} instance(s); "
                            f"ZAP confidence {a.get('confidence')})",
                remediation=_text(a.get("solution"), 1500), references=refs,
                cwes=[f"CWE-{cwe}"] if cwe.isdigit() and int(cwe) > 0 else [],
                tags=["web", "zap"], public=True,
                raw={"pluginid": a.get("pluginid"), "instances": [
                    {k: str(i.get(k, ""))[:300] for k in ("uri", "method", "param")} for i in instances[:10]]},
            ))
    return out
