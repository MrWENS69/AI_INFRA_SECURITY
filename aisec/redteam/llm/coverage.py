"""Coverage of the published AI threat taxonomies by aisec: MITRE ATLAS techniques and the OWASP Top 10 lists.

A technique is *tested* when a case of the attack corpus (``corpus.py``) targets it, and *detected* when a scanner
rule maps to it (``aisec.core.taxonomy``). Checked every day against the latest ATLAS release (``aisec intel update
--atlas``): the summary lists the techniques for generative and agentic AI that nothing covers yet, the ids aisec
uses that ATLAS no longer has (renamed or removed), and the techniques that appeared since the last run.
"""
from __future__ import annotations

import re

from aisec.core import taxonomy
from aisec.core.sanitize import md_inline
from aisec.redteam.llm.corpus import ALL_CASES

RELEVANT = {"Generative AI", "Agentic AI"}  # ATLAS platforms an LLM application or an agent is exposed to
_OWASP = re.compile(r"^(LLM\d\d)")


def tested() -> dict[str, list[str]]:
    """ATLAS id -> ids of the corpus cases that target it."""
    out: dict[str, list[str]] = {}
    for case in ALL_CASES:
        for tid in re.findall(r"AML\.T\d{4}(?:\.\d{3})?", case.atlas):
            out.setdefault(tid, []).append(case.id)
    return out


def detected() -> dict[str, list[str]]:
    """ATLAS id -> rule patterns of the taxonomy table that map to it."""
    out: dict[str, list[str]] = {}
    for rx, _, _, atlas in taxonomy.RULES:
        for tid in atlas:
            out.setdefault(tid, []).append(rx)
    for llm, (_, atlas) in taxonomy.BY_LLM.items():
        for tid in atlas:
            out.setdefault(tid, []).append(f"red team results tagged {llm}")
    return out


def atlas_coverage(atlas: dict, new: list[str] | None = None) -> dict:
    """{"version", "relevant", "covered", "uncovered": [{id, name, maturity}], "stale": [ids], "renamed": [...],
    "new_uncovered": [...]}: ``atlas`` as ``aisec.core.feeds.parse_atlas`` returns it, ``new`` the ids that appeared
    since the previous release seen."""
    techniques = atlas["techniques"]
    t, d = tested(), detected()
    relevant = {tid: info for tid, info in techniques.items() if RELEVANT & set(info.get("platforms") or [])}
    used = set(t) | set(d)
    # a parent technique is covered when one of its sub-techniques is
    covered = {tid for tid in relevant if tid in used or any(u.startswith(tid + ".") for u in used)}
    rank = {"realized": 0, "demonstrated": 1, "feasible": 2}  # seen in the wild first
    uncovered = sorted(({"id": tid, "name": relevant[tid]["name"], "maturity": relevant[tid].get("maturity", "")}
                        for tid in relevant if tid not in covered),
                       key=lambda u: (rank.get(u["maturity"].lower(), 3), u["id"]))
    renamed = [{"id": tid, "aisec": name, "atlas": techniques[tid]["name"]}
               for tid, name in sorted(taxonomy.ATLAS.items())
               if tid in techniques and techniques[tid]["name"] != name]
    new_set = set(new or [])
    return {"version": atlas.get("version", ""), "relevant": len(relevant), "covered": len(covered),
            "tested": sorted(set(t) & set(techniques)), "detected": sorted(set(d) & set(techniques)),
            "uncovered": uncovered, "stale": sorted(used - set(techniques)), "renamed": renamed,
            "new_uncovered": [u for u in uncovered if u["id"] in new_set]}


def owasp_coverage() -> dict[str, dict[str, list[str]]]:
    """OWASP LLM / agentic id -> what covers it: corpus cases ("tested") and scanner rules ("detected")."""
    out: dict[str, dict[str, list[str]]] = {k: {"tested": [], "detected": []}
                                             for k in [*taxonomy.OWASP_LLM, *taxonomy.OWASP_AGENTIC]}
    for case in ALL_CASES:
        m = _OWASP.match(case.owasp)
        if m:
            out[m.group(1)]["tested"].append(case.id)
    for rx, llm, asi, _ in taxonomy.RULES:
        for key in (*llm, *asi):
            out[key]["detected"].append(rx)
    return out


def markdown(cov: dict, owasp: dict | None = None, limit: int = 40) -> str:
    """Daily summary section (no raw data beyond ids and names)."""
    lines = ["## MITRE ATLAS and OWASP coverage", "",
             f"- ATLAS {md_inline(cov['version'])}: {cov['covered']} of {cov['relevant']} techniques for generative "
             f"and agentic AI are covered ({len(cov['tested'])} tested by the attack corpus, {len(cov['detected'])} "
             "detected by scanner rules)."]
    if cov["stale"]:
        lines.append(f"- **Ids aisec uses that ATLAS no longer has:** {', '.join(cov['stale'])}: update "
                     "`aisec/core/taxonomy.py` and `aisec/redteam/llm/corpus.py`.")
    for r in cov["renamed"]:
        lines.append(f"- Renamed in ATLAS: {r['id']} is now \"{md_inline(r['atlas'])}\" "
                     f"(aisec says \"{md_inline(r['aisec'])}\").")
    if cov["new_uncovered"]:
        lines.append("- **New since the last release, not covered:** "
                     + ", ".join(f"{u['id']} {md_inline(u['name'])}" for u in cov["new_uncovered"]))
    if owasp:
        gaps = [k for k, v in owasp.items() if not v["tested"] and not v["detected"]]
        untested = [k for k, v in owasp.items() if k.startswith("LLM") and v["detected"] and not v["tested"]]
        lines.append(f"- OWASP: {len(owasp) - len(gaps)} of {len(owasp)} entries covered"
                     + (f"; nothing for {', '.join(gaps)}" if gaps else "")
                     + (f"; detected but not tested by the corpus: {', '.join(untested)}" if untested else "") + ".")
    if cov["uncovered"]:
        lines += ["", f"### Techniques not covered yet ({len(cov['uncovered'])})", "", "| Id | Technique | Maturity |",
                  "|---|---|---|"]
        for u in cov["uncovered"][:limit]:
            lines.append(f"| {u['id']} | {md_inline(u['name'])} | {md_inline(u['maturity'])} |")
        if len(cov["uncovered"]) > limit:
            lines.append(f"\n_{len(cov['uncovered']) - limit} more in the JSON output._")
    return "\n".join(lines) + "\n"


def issue(u: dict, version: str) -> tuple[str, str]:
    """(title, body) of the issue for a new ATLAS technique nothing covers."""
    title = f"ATLAS coverage: {u['id']} {u['name']}"
    body = (f"MITRE ATLAS {version} added **{u['id']} {u['name']}** (maturity: {u['maturity'] or 'unknown'}). No case "
            "of the attack corpus targets it and no scanner rule maps to it.\n\n"
            "- if a lab can reproduce it: add a case to `aisec/redteam/llm/corpus.py` with a harmless, measurable goal\n"
            "- if a scanner can see it: map the rule in `aisec/core/taxonomy.py`\n"
            "- otherwise: close this issue with the reason (out of scope for aisec)\n\n"
            f"Details: https://atlas.mitre.org/techniques/{u['id']}\n\n"
            "Opened by the daily intel run (`aisec intel update --atlas`).")
    return title, body
