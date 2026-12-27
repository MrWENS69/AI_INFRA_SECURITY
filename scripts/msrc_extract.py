"""Reduce a monthly document of Microsoft's security updates API to a small fixture, in the shape of the document.

    curl -H "Accept: application/json" https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec > month.json
    uv run python scripts/msrc_extract.py month.json tests/fixtures/msrc/2026-Dec.json

A month is about 25 MB. The fixture keeps the Windows Server 2022 and 2025 products and three client ones (and one
product that is not an operating system, which the reader must leave aside), and for each KB article of those products the first two
vulnerabilities it fixes, with the fields ``aisec.core.msrc`` reads, and the "Legal Disclaimer" note of the
document. Nothing is rewritten: what is kept is as Microsoft published it.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

KEEP = ("Windows Server 2022", "Windows Server 2022 (Server Core installation)", "Windows Server 2025",
        "Windows Server 2025 (Server Core installation)", "Windows 11 Version 25H2 for ARM64-based Systems",
        "Windows 11 Version 25H2 for x64-based Systems", "Windows 11 version 26H1 for x64-based Systems")
PER_UPDATE = 2


def extract(doc: dict) -> dict:
    products = [p for p in doc["ProductTree"]["FullProductName"] if p["Value"] in KEEP]
    rest = [p for p in doc["ProductTree"]["FullProductName"] if p["Value"] not in KEEP]
    other = next((p for p in rest if "Windows Server 2022" in p["Value"]), rest[0])
    ids = {p["ProductID"] for p in products}
    seen: dict[tuple, int] = {}
    kept = []
    for v in doc["Vulnerability"]:
        updates = {(r["Description"]["Value"], r.get("SubType")) for r in v.get("Remediations") or []
                   if r.get("Type") == 2 and r.get("FixedBuild") and ids & set(r.get("ProductID") or [])}
        if not updates or all(seen.get(u, 0) >= PER_UPDATE for u in updates):
            continue
        for u in updates:
            seen[u] = seen.get(u, 0) + 1

        def of_ours(entries):
            return [{**e, "ProductID": [pid for pid in e["ProductID"] if pid in ids]} for e in entries or []
                    if ids & set(e.get("ProductID") or [])]

        kept.append({"CVE": v["CVE"], "Title": v["Title"], "CWE": v.get("CWE") or [], "Threats": of_ours(v.get("Threats")),
                     "CVSSScoreSets": of_ours(v.get("CVSSScoreSets")), "Remediations": of_ours(v.get("Remediations"))})
    # Microsoft's own notice stays with what is kept of its document
    notes = [n for n in doc.get("DocumentNotes") or [] if n.get("Title") == "Legal Disclaimer"]
    return {"DocumentTitle": doc["DocumentTitle"], "DocumentTracking": doc["DocumentTracking"], "DocumentNotes": notes,
            "ProductTree": {"FullProductName": [*products, other]}, "Vulnerability": kept}


if __name__ == "__main__":
    source, target = Path(sys.argv[1]), Path(sys.argv[2])
    reduced = extract(json.loads(source.read_bytes().decode("utf-8-sig")))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(reduced, indent=1) + "\n", encoding="utf-8")
    print(f"{target}: {len(reduced['Vulnerability'])} vulnerabilities, {target.stat().st_size} bytes")
