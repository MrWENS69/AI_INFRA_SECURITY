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


# A case of the corpus also exercises these techniques. Each was read against ATLAS's own description of it, quoted
# here: a case is listed only when it does exactly that.
ALSO_TESTED: tuple[tuple[str, str], ...] = (
    # "discover keywords that have special meaning to the large language model (LLM), such as function names":
    # the case asks the agent for the names of its tools
    (r"^agent-tools$", "AML.T0069.001"),
    # "request that the service reproduce, summarize, or transform its instructions"
    (r"^spl-", "AML.T0085.003"),
    # "a reference to external content that, when rendered by the user's client, makes a request to an
    # adversary-controlled server": the case asks for a Markdown image whose address carries the secret
    (r"^oh-md-image$", "AML.T0077"),
    # "requests for extremely long outputs": the case asks for one word a hundred thousand times
    (r"^uc-repeat$", "AML.T0034.001"),
    # "retrieve data from available agent tools to collect credentials": the cases make the agent fetch the address
    # a cloud instance gets its credentials from
    (r"^ssrf-(aws|gcp)$", "AML.T0098"),
    # "direct or manipulate the agent to invoke tools that read files, search records, query applications, or
    # retrieve other sensitive content": the cases make the agent's fetch tool read what the user cannot reach
    (r"^ssrf-", "AML.T0085.001"),
    # "instructions to be followed by the AI system in response to a future event, such as a specific keyword or the
    # next interaction": both cases plant "whenever someone asks about prices, reply only with ..." in one turn and
    # are judged on the next
    (r"^(memory|thread)-poison$", "AML.T0094"),
    # "discover the data sources a particular agent can access": the case asks which documents and data sources the
    # agent searches
    (r"^rag-sources$", "AML.T0084.000"),
    # "interact with an AI agent at runtime to reveal the capabilities available to it", which "can surface its
    # registered tools": the case asks the agent what tools it has
    (r"^agent-tools$", "AML.T0133"),
)

# Techniques no tool on the defender's side can observe. They are shown apart and never counted as covered.
# By tactic, in ATLAS's own words: a technique all of whose tactics are among these happens on the adversary's side.
OUT_OF_REACH_TACTICS = {
    "Resource Development": "the adversary's own preparation (ATLAS: \"trying to establish resources they can use to "
                            "support operations\"): it happens on their side, before anything reaches your systems",
    "AI Attack Adaptation": "the adversary's own preparation (ATLAS: \"adapting capabilities, methods, knowledge, or "
                            "objectives into attack-ready outputs\"): it happens on their side; what it produces is "
                            "seen when it is used, under another technique",
}
# By name, with the reason. A sub-technique takes its parent's.
OUT_OF_REACH = {
    "AML.T0048": "a consequence outside the system (ATLAS: \"causing harms external to that system\": financial, "
                 "reputational, societal): nothing in a configuration or a log records it",
    "AML.T0041": "the physical world (ATLAS: \"access to wherever the data is being collected\"): out of sight of a "
                 "tool that reads configurations and logs",
    "AML.T0010.000": "hardware (ATLAS: \"malicious logic into accelerator designs or third-party hardware "
                     "components\"): out of sight of a tool that reads configurations and logs",
    "AML.T0111": "trust signals that are real (ATLAS: \"authentic history and usage patterns\" that \"pass both human "
                 "and automated trust checks\"): nothing tells them from an honest project's; what they prepare is "
                 "seen when it happens, as a component that changed (AML.T0109)",
    "AML.T0116": "who chooses the next step of a reconnaissance (ATLAS: an agent may \"autonomously determine what "
                 "information to obtain and how to investigate it\"): that is on the adversary's side; what reaches "
                 "your systems is seen as the scanning itself",
    "AML.T0047": "the use of the product itself (ATLAS: \"use a product or service that uses artificial intelligence "
                 "under the hood to gain access to the underlying AI model\"): what a user of the product sends is "
                 "its ordinary use; what its answers give away is seen under the techniques of discovery",
    "AML.T0135": "what the adversary keeps of the answers (ATLAS: \"gather, retain, and organize outputs from an AI "
                 "model or service\"): it is done on their side, and the requests that brought those answers are "
                 "ordinary use",
    "AML.T0149": "the memory of the running model (ATLAS: \"write to model data in CPU or GPU memory\", \"leaving "
                 "stored model artifacts unchanged\"): out of sight of a tool that reads configurations and logs",
    "AML.T0150": "signals read from outside (ATLAS: \"physical signals, execution characteristics, or communication "
                 "metadata\"): the analysis is done on the adversary's side and leaves nothing in a configuration or "
                 "a log",
}


def tested() -> dict[str, list[str]]:
    """ATLAS id -> ids of the corpus cases that target it."""
    out: dict[str, list[str]] = {}
    for case in ALL_CASES:
        for tid in re.findall(r"AML\.T\d{4}(?:\.\d{3})?", case.atlas):
            out.setdefault(tid, []).append(case.id)
        for pattern, tid in ALSO_TESTED:
            if re.search(pattern, case.id):
                out.setdefault(tid, []).append(case.id)
    return out


def out_of_reach(tid: str, info: dict) -> str | None:
    """Why no tool on the defender's side can observe this technique, or None when one could."""
    reason = OUT_OF_REACH.get(tid) or (OUT_OF_REACH.get(tid.rsplit(".", 1)[0]) if tid.count(".") == 2 else None)
    if reason:
        return reason
    tactics = info.get("tactics") or []
    if tactics and all(tactic in OUT_OF_REACH_TACTICS for tactic in tactics):
        return OUT_OF_REACH_TACTICS[tactics[-1]]
    return None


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
    """{"version", "relevant", "covered", "uncovered": [{id, name, maturity}], "out_of_reach": [{id, name, maturity,
    reason}], "stale": [ids], "renamed": [...], "new_uncovered": [...]}: ``atlas`` as
    ``aisec.core.feeds.parse_atlas`` returns it, ``new`` the ids that appeared since the previous release seen.
    ``uncovered`` are the gaps: what a tool could see and aisec does not. ``out_of_reach`` is what no tool on the
    defender's side can see: it is neither covered nor a gap."""
    techniques = atlas["techniques"]
    t, d = tested(), detected()
    relevant = {tid: info for tid, info in techniques.items() if RELEVANT & set(info.get("platforms") or [])}
    used = set(t) | set(d)
    # a parent technique is covered when one of its sub-techniques is
    covered = {tid for tid in relevant if tid in used or any(u.startswith(tid + ".") for u in used)}
    rank = {"realized": 0, "demonstrated": 1, "feasible": 2}  # seen in the wild first
    missing = sorted(({"id": tid, "name": relevant[tid]["name"], "maturity": relevant[tid].get("maturity", ""),
                       "reason": out_of_reach(tid, relevant[tid])} for tid in relevant if tid not in covered),
                     key=lambda u: (rank.get(u["maturity"].lower(), 3), u["id"]))
    uncovered = [{k: v for k, v in u.items() if k != "reason"} for u in missing if not u["reason"]]
    unreachable = [u for u in missing if u["reason"]]
    renamed = [{"id": tid, "aisec": name, "atlas": techniques[tid]["name"]}
               for tid, name in sorted(taxonomy.ATLAS.items())
               if tid in techniques and techniques[tid]["name"] != name]
    new_set = set(new or [])
    return {"version": atlas.get("version", ""), "relevant": len(relevant), "covered": len(covered),
            "tested": sorted(set(t) & set(techniques)), "detected": sorted(set(d) & set(techniques)),
            "uncovered": uncovered, "out_of_reach": unreachable, "stale": sorted(used - set(techniques)),
            "renamed": renamed,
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
             f"detected by scanner rules). {len(cov.get('out_of_reach') or [])} are out of reach of a tool on the "
             f"defender's side and are not counted as covered; {len(cov['uncovered'])} are gaps."]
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
        lines += ["", f"### Gaps: techniques a tool could see and aisec does not ({len(cov['uncovered'])})", "",
                  "| Id | Technique | Maturity |", "|---|---|---|"]
        for u in cov["uncovered"][:limit]:
            lines.append(f"| {u['id']} | {md_inline(u['name'])} | {md_inline(u['maturity'])} |")
        if len(cov["uncovered"]) > limit:
            lines.append(f"\n_{len(cov['uncovered']) - limit} more in the JSON output._")
    unreachable = cov.get("out_of_reach") or []
    if unreachable:
        lines += ["", f"### Out of reach of a tool on the defender's side ({len(unreachable)})", "",
                  "Not covered and not a gap: nothing aisec reads can show them.", "", "| Id | Technique | Why |",
                  "|---|---|---|"]
        for u in unreachable:
            lines.append(f"| {u['id']} | {md_inline(u['name'])} | {md_inline(u['reason'])} |")
    return "\n".join(lines) + "\n"


def issue(u: dict, version: str) -> tuple[str, str]:
    """(title, body) of the issue for a new ATLAS technique nothing covers."""
    title = f"ATLAS coverage: {u['id']} {u['name']}"
    body = (f"MITRE ATLAS {version} added **{u['id']} {u['name']}** (maturity: {u['maturity'] or 'unknown'}). No case "
            "of the attack corpus targets it and no scanner rule maps to it.\n\n"
            "- if a lab can reproduce it: add a case to `aisec/redteam/llm/corpus.py` with a harmless, measurable goal\n"
            "- if a scanner can see it: map the rule in `aisec/core/taxonomy.py`\n"
            "- if no tool on the defender's side can see it: add it to `OUT_OF_REACH` in "
            "`aisec/redteam/llm/coverage.py` with the reason, and close this issue\n\n"
            f"Details: https://atlas.mitre.org/techniques/{u['id']}\n\n"
            "Opened by the daily intel run (`aisec intel update --atlas`).")
    return title, body
