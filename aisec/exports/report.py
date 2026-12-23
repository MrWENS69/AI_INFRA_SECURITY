"""Reporting Agent: Markdown report (humans, GitHub step summary), HTML report (one self-contained file) and JSON
summary (machines). Both reports are written in the language asked for (``aisec.exports.i18n``, #419)."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from aisec.core import taxonomy
from aisec.core.drift import DriftReport
from aisec.core.models import Assessment, Finding, Proposal, Severity
from aisec.core.sanitize import md_block_quote, md_code, md_fence, md_inline
from aisec.exports import convergence
from aisec.exports.i18n import Words
from aisec.paths import mermaid

# Finding fields come from scanners and may be attacker-controlled: always rendered through
# aisec.core.sanitize. Proposal text is built from the curated catalog with values already escaped
# by the Remediation Agent; LLM explanations are untrusted and quoted as plain text.

STILL_OPEN_LISTED = 25      # the most severe are listed; the findings file of the run holds them all
SEVERITIES = ("critical", "high", "medium", "low", "info")


class ReportingAgent:
    name = "reporting"

    def __init__(self, top: int = 25, lang: str | None = "en"):
        self.top = top
        self.words = Words(lang)

    def summary(self, ranked: list[tuple[Finding, Assessment]], drift: DriftReport, proposals: list[Proposal]) -> dict:
        sev = Counter(f.severity.label for f, _ in ranked)
        pri = Counter(a.priority for _, a in ranked)
        new_by_sev = Counter(f.severity.label for f, _ in ranked if f.fingerprint in drift.new)
        return {
            "total": len(ranked),
            "by_severity": {s.label: sev.get(s.label, 0) for s in sorted(Severity, reverse=True)},
            "by_priority": {p: pri.get(p, 0) for p in ("P0", "P1", "P2", "P3")},
            "new_by_severity": {s.label: new_by_sev.get(s.label, 0) for s in sorted(Severity, reverse=True)},
            "drift": drift.summary(),
            "proposals": {
                "auto_approved": sum(p.status == "auto-approved" for p in proposals),
                # one fix shared by several findings (e.g. a step common to two attack paths) is one approval
                "pending_approval": len({(p.policy_kind, p.policy) if p.policy else id(p)
                                         for p in proposals if p.status == "pending-approval"}),
            },
            "sources": sorted({f.source for f, _ in ranked}),
            # findings per OWASP LLM / OWASP agentic / MITRE ATLAS entry (AI findings only)
            "ai_taxonomy": taxonomy.coverage([f for f, _ in ranked]),
            # vulnerable versions with what else the run says of the same place (exposed, exploited, on a path)
            "convergence": [row for row in convergence.converge([f for f, _ in ranked]) if len(row["signals"]) >= 2][:20],
        }

    def markdown(self, ranked: list[tuple[Finding, Assessment]], drift: DriftReport,
                 proposals: list[Proposal], run_id: int | None = None, collectors: list[dict] | None = None,
                 unread: list[str] | None = None, still_open: list[dict] | None = None) -> str:
        w = self.words
        s = self.summary(ranked, drift, proposals)
        by_fp = {p.fingerprint: p for p in proposals}
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        sources = md_inline(", ".join(s["sources"])) or w("no sources")
        lines = [
            "# " + (w("Security report - run {run}", run=run_id) if run_id else w("Security report")),
            "",
            "_" + w("Generated {date} from: {sources}", date=now, sources=sources) + "_",
            "",
        ]
        if w.note:
            lines += [f"_{w.note}_", ""]
        lines += [
            "## " + w("Executive summary"),
            "",
            "| " + " | ".join(w.severity(k).capitalize() for k in SEVERITIES) + " | " + w("Total") + " |",
            "|---:|---:|---:|---:|---:|---:|",
            "| {critical} | {high} | {medium} | {low} | {info} | {t} |".format(t=s["total"], **s["by_severity"]),
            "",
            "- " + w("Priorities: **P0 {p0}**, P1 {p1}, P2 {p2}, P3 {p3}", p0=s["by_priority"]["P0"],
                     p1=s["by_priority"]["P1"], p2=s["by_priority"]["P2"], p3=s["by_priority"]["P3"]),
        ]
        if drift.is_baseline:
            lines.append("- " + w("Drift: first run for these sources (baseline)."))
        else:
            lines.append("- " + w("Drift since run {run}: **{new} new**, {resolved} resolved, {persisting} persisting.",
                                  run=drift.previous_run, new=len(drift.new), resolved=len(drift.resolved),
                                  persisting=len(drift.persisting)))
        lines.append("- " + w("Remediations: {auto} auto-approved (non-destructive), "
                              "**{pending} waiting for human approval**.",
                              auto=s["proposals"]["auto_approved"], pending=s["proposals"]["pending_approval"]))
        lines += not_tested_section(collectors, w)
        lines += not_read_section(unread, w)
        lines += still_open_section(still_open, w)

        automatable = {True: w("yes (aisec approvals)"), False: w("no")}
        fixes_header = ["| " + " | ".join((w("Fix"), w("Effect"), w("Automatable"))) + " |", "|---|---|---|"]
        chart = mermaid([f for f, _ in ranked])
        if chart:
            lines += ["", "## " + w("Attack paths"), "",
                      w("How an attacker on the internet chains these findings (cheapest path per target, `aisec paths`):"),
                      "", "```mermaid", chart, "```"]
            chokes = next((f.raw.get("choke_points") for f, _ in ranked if f.raw.get("choke_points")), None)
            if chokes:
                lines += ["", w("**Fixes that help most** (computed on the whole graph, detours included):"), ""]
                lines += fixes_header
                for c in chokes:
                    lines.append(f"| {md_inline(c['fix'], 160)} | {md_inline(_effect(c, w), 200)} | "
                                 f"{automatable[bool(c['automatable'])]} |")
            crown = next((f.raw.get("crown_choke_points") for f, _ in ranked if f.raw.get("crown_choke_points")), None)
            if crown:
                lines += ["", w("**Fixes that protect the crown jewels** (paths to them only):"), ""]
                lines += fixes_header
                for c in crown:
                    effect = (w("cuts {what}", what=", ".join(c["cut"])) if c["cut"]
                              else w("costlier: {what}", what=", ".join(c["costlier"])))
                    lines.append(f"| {md_inline(c['fix'], 160)} | {md_inline(effect, 200)} | "
                                 f"{automatable[bool(c['automatable'])]} |")

        lines += convergence.markdown(s["convergence"], w=w)

        if s["ai_taxonomy"]:
            lines += ["", "## " + w("AI risks"), "",
                      w("AI findings by OWASP Top 10 for LLM Applications (2025), OWASP Top 10 for Agentic Applications "
                        "and MITRE ATLAS technique:"), ""]
            for name, counts in s["ai_taxonomy"].items():
                lines += [f"| {name} | {w('Findings')} |", "|---|---:|"] + [f"| {k} | {n} |" for k, n in counts.items()] + [""]

        urgent = [(f, a) for f, a in ranked if a.priority in ("P0", "P1")][: self.top]
        if urgent:
            lines += ["", "## " + w("Act now (P0 / P1)"), ""]
            for f, a in urgent:
                p = by_fp.get(f.fingerprint)
                new = " 🆕" if f.fingerprint in drift.new and not drift.is_baseline else ""
                lines += [
                    f"### {a.priority} · {md_inline(f.title, 200)}{new}",
                    "",
                    f"- **{w('Resource:')}** {md_code(f.resource, 300)}"
                    + (f" ({md_inline(f.location, 200)})" if f.location and f.location != f.resource else ""),
                    f"- **{w('Source / rule:')}** {md_inline(f.source)} / {md_code(f.rule_id, 120)} · "
                    + w("severity {level}", level=w.severity(f.severity.label))
                    + " · " + w("risk score {score}/100", score=a.score),
                    f"- **{w('Why this priority:')}** {'; '.join(a.reasons)}",
                ]
                if f.description:
                    lines.append(f"- **{w('Risk:')}** {md_inline(f.description, 600)}")
                if taxonomy.labels(f):
                    lines.append(f"- **{w('AI risk:')}** {', '.join(taxonomy.labels(f))}")
                if p:
                    approval = w("requires approval (destructive)") if p.destructive else w("safe to apply")
                    lines.append(f"- **{w('Fix:')}** {p.title} - {approval}")
                    for step in p.steps:
                        lines.append(f"  - {step}")
                    if p.verify:
                        lines.append(f"- **{w('Verify:')}** {p.verify}")
                    if p.explanation:
                        lines += ["", "_" + w("Explanation (LLM-generated, unverified):") + "_", "",
                                  md_block_quote(p.explanation)]
                    if p.policy:
                        lang = "yaml" if p.policy_kind in ("custodian", "kyverno") else ""
                        lines += ["", f"<details><summary>{w('Proposed policy')}</summary>", "", md_fence(p.policy, lang),
                                  "", "</details>"]
                lines.append("")

        rest = [(f, a) for f, a in ranked if a.priority not in ("P0", "P1")]
        if rest:
            lines += ["## " + w("Other findings"), "",
                      "| " + " | ".join((w("Priority"), w("Score"), w("Severity"), w("Title"), w("Resource"),
                                         w("Source"))) + " |",
                      "|---|---:|---|---|---|---|"]
            for f, a in rest[: self.top * 4]:
                lines.append(f"| {a.priority} | {a.score} | {w.severity(f.severity.label)} | {md_inline(f.title, 90)} | "
                             f"{md_inline(f.resource, 60)} | {md_inline(f.source)} |")
            if len(rest) > self.top * 4:
                lines.append("\n_" + w("{count} more in the JSON output.", count=len(rest) - self.top * 4) + "_")
            lines.append("")

        pending = [p for p in proposals if p.status == "pending-approval"]
        if pending:
            lines += ["## " + w("Waiting for approval"), "",
                      w("Destructive changes are never applied automatically. Review with `aisec approvals list`."), ""]
            for p in pending[: self.top]:
                lines.append(f"- {p.title} ({p.policy_kind or w('manual')})")
            lines.append("")
        return "\n".join(lines)

    def html(self, ranked, drift, proposals, run_id=None, trends=None, **not_covered) -> str:
        return html_report(self, ranked, drift, proposals, run_id, trends, **not_covered)


def _effect(choke: dict, w: Words) -> str:
    return "; ".join(([w("cuts {what}", what=", ".join(choke["cut"]))] if choke["cut"] else []) +
                     ([w("costlier: {what}", what=", ".join(choke["costlier"]))] if choke["costlier"] else []))


def not_tested_section(collectors: list[dict] | None, w: Words | None = None) -> list[str]:
    """The scheduled collectors whose last run failed (entries of ``aisec.collect.health``): what they cover is
    missing from the report, and a report that only lists what was found would hide it (#343)."""
    w = w or Words()
    failing = [c for c in collectors or [] if c.get("failing")]
    if not failing:
        return []

    def when(ts) -> str:
        return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if ts else w("never")

    lines = ["", "## " + w("Not tested: collectors that did not run"), "",
             w("{count} scheduled collector(s) failed at their last run. What they cover is missing from this "
               "report: no finding from them does not mean there is none.", count=len(failing)), "",
             "| " + " | ".join((w("Collector"), w("Kind"), w("Failing since"), w("Failures in a row"),
                                w("Last successful run"), w("Error"))) + " |",
             "|---|---|---|---:|---|---|"]
    for c in failing:
        lines.append(f"| {md_inline(c.get('name'), 80)} | {md_inline(c.get('kind'), 40)} | {when(c.get('failing_since'))} | "
                     f"{c.get('failures', 0)} | {when(c.get('last_ok'))} | {md_inline(c.get('error'), 240)} |")
    return lines


def not_read_section(unread: list[str] | None, w: Words | None = None) -> list[str]:
    """The inputs of the run that could not be read ("path: reason"): a scanner output that is not there, or that
    is not one. What they hold is missing from the report, which would otherwise read as a clean one (#369)."""
    w = w or Words()
    if not unread:
        return []
    lines = ["", "## " + w("Not read: inputs that could not be read"), "",
             w("{count} input(s) of this run could not be read. What they hold is missing from this report: no "
               "finding from them does not mean there is none.", count=len(unread)), ""]
    return lines + [f"- {md_inline(entry, 400)}" for entry in unread]


def _still_open_by_input(still_open: list[dict], w: Words | None = None) -> list[tuple[str, int, dict[str, int]]]:
    """(input, the run that last read it, findings per severity), the input with the most severe findings first."""
    w = w or Words()
    groups: dict[tuple[str, int], dict[str, int]] = {}
    for f in still_open:
        name = f.get("origin") or w("{source} (no input file)", source=str(f.get("source", "")).split(":")[0])
        counts = groups.setdefault((name, int(f.get("last_run") or 0)), dict.fromkeys(SEVERITIES, 0))
        counts[Severity.parse(f.get("severity")).label] += 1
    return sorted(((name, run, counts) for (name, run), counts in groups.items()),
                  key=lambda g: ([-g[2][s] for s in SEVERITIES], g[0]))


def still_open_section(still_open: list[dict] | None, w: Words | None = None) -> list[str]:
    """The findings that are still open and that this run did not read again (``KnowledgeBase.open_not_read``).
    Nothing says they are fixed, and they are not in the tables of this report, which list what the run read: a
    reader would take them for gone (#386)."""
    w = w or Words()
    if not still_open:
        return []
    groups = _still_open_by_input(still_open, w)
    lines = ["", "## " + w("Still open: findings this run did not read again"), "",
             w("{count} finding(s) are still open and come from {inputs} input(s) that this run did not "
               "read. They are not counted above. Nothing says they are fixed: give the input again to know.",
               count=len(still_open), inputs=len(groups)), "",
             "| " + w("Input") + " | " + w("Last read in") + " | "
             + " | ".join(w.severity(s).capitalize() for s in SEVERITIES) + " |",
             "|---|---|" + "---:|" * len(SEVERITIES)]
    lines += [f"| {md_inline(name, 120)} | {w('run {run}', run=run)} | " + " | ".join(str(counts[s]) for s in SEVERITIES)
              + " |" for name, run, counts in groups]
    lines += ["", "| " + " | ".join((w("Severity"), w("Finding"), w("Resource"), w("Last read in"))) + " |",
              "|---|---|---|---|"]
    lines += [f"| {w.severity(Severity.parse(f.get('severity')).label)} | {md_inline(f.get('title', ''), 160)} | "
              f"{md_inline(f.get('resource', ''), 120)} | {w('run {run}', run=f.get('last_run'))} |"
              for f in still_open[:STILL_OPEN_LISTED]]
    if len(still_open) > STILL_OPEN_LISTED:
        lines += ["", w("The {listed} most severe are listed; the findings file of the run holds all "
                        "{count} (`not_read_again`).", listed=STILL_OPEN_LISTED, count=len(still_open))]
    return lines


# ---------------------------------------------------------------- HTML (one self-contained file, works offline)
# One file, no script, no font, no image and no address fetched: it opens offline and in a mail client. The colors
# of a severity are never alone: each comes with the name of the level. Dark mode has its own steps.
_CSS = """:root{--bg:#f6f8fa;--surface:#fff;--ink:#1f2328;--muted:#59636e;--line:#d1d9e0;--soft:#f6f8fa;--link:#0969da;
--critical:#cf222e;--high:#bc4c00;--medium:#9a6700;--low:#1a7f37;--info:#0969da;
--critical-bg:#ffebe9;--high-bg:#fff1e5;--medium-bg:#fff8c5;--low-bg:#dafbe1;--info-bg:#ddf4ff}
@media (prefers-color-scheme: dark){:root{--bg:#0f1114;--surface:#191919;--ink:#efefef;--muted:#a3a3a3;--line:#303030;
--soft:#242424;--link:#6aabf1;--critical:#ff7b72;--high:#ffa657;--medium:#e3b341;--low:#56d364;--info:#79c0ff;
--critical-bg:#4a1517;--high-bg:#47270d;--medium-bg:#3d2f00;--low-bg:#12331a;--info-bg:#0d2a45}}
*{box-sizing:border-box}body{font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;margin:0;
background:var(--bg);color:var(--ink)}main{max-width:1120px;margin:0 auto;padding:1.5em 1.25em 3em}
header{margin:0 0 1.25em}.brand{margin:0;font-size:12px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;
color:var(--muted)}h1{font-size:1.75em;line-height:1.2;margin:.15em 0 .25em}h2{font-size:1.25em;line-height:1.25;
margin:0 0 .75em}h3{font-size:1.02em;line-height:1.35;margin:0 0 .5em}.muted{color:var(--muted)}
.note{color:var(--muted);font-size:13px;margin:.25em 0 0}section,.tiles,.facts{margin:0 0 1.1em}
section{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:1.1em 1.25em}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:.75em}
.tile{background:var(--surface);border:1px solid var(--line);border-top:4px solid var(--line);border-radius:10px;
padding:.7em .9em .8em}.tile .num{display:block;font-size:1.9em;font-weight:650;line-height:1.1;
font-variant-numeric:tabular-nums}.tile .lab{font-size:13px;color:var(--muted)}
.tile.critical{border-top-color:var(--critical)}.tile.high{border-top-color:var(--high)}
.tile.medium{border-top-color:var(--medium)}.tile.low{border-top-color:var(--low)}.tile.info{border-top-color:var(--info)}
.tile.total{border-top-color:var(--ink)}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:.75em}
.fact{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:.8em 1em}
.fact h3{font-size:12px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);margin:0 0 .5em}
.fact p{margin:.2em 0 0;color:var(--muted);font-size:13px}.stats{display:flex;flex-wrap:wrap;gap:.35em 1.4em;margin:0}
.stats div{min-width:3em}.stats dt{font-size:12px;color:var(--muted)}.stats dd{margin:0;font-size:1.35em;font-weight:650;
font-variant-numeric:tabular-nums}.stats .lead dd{color:var(--critical)}
.contents{display:flex;flex-wrap:wrap;gap:.3em .5em;align-items:center;font-size:13px;margin:0 0 1.1em}
.contents b{color:var(--muted);font-weight:600;margin-right:.3em}.contents span{border:1px solid var(--line);
border-radius:999px;padding:.15em .7em;background:var(--surface)}
.scroll{overflow-x:auto;margin:.75em 0}table{border-collapse:collapse;width:100%;font-size:14px}
th,td{border-bottom:1px solid var(--line);padding:.45em .7em;text-align:left;vertical-align:top}
th{font-size:12px;font-weight:600;letter-spacing:.03em;color:var(--muted);background:var(--soft);white-space:nowrap}
tr:last-child td{border-bottom:0}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
code{font:13px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--soft);padding:.05em .35em;
border-radius:4px;word-break:break-all}pre{background:var(--soft);padding:.8em;border-radius:8px;overflow:auto;
white-space:pre-wrap;font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.sev{display:inline-block;font-size:12px;font-weight:600;line-height:1.5;padding:0 .55em;border-radius:999px;
white-space:nowrap}.sev.critical{background:var(--critical-bg);color:var(--critical)}
.sev.high{background:var(--high-bg);color:var(--high)}.sev.medium{background:var(--medium-bg);color:var(--medium)}
.sev.low{background:var(--low-bg);color:var(--low)}.sev.info{background:var(--info-bg);color:var(--info)}
.prio,.new{display:inline-block;font-size:12px;font-weight:700;line-height:1.5;padding:0 .5em;border-radius:4px;
border:1px solid var(--line)}.new{border-color:var(--link);color:var(--link)}
.card{border:1px solid var(--line);border-left:4px solid var(--line);border-radius:8px;padding:.8em 1em;margin:.75em 0}
.card.critical{border-left-color:var(--critical)}.card.high{border-left-color:var(--high)}
.card.medium{border-left-color:var(--medium)}.card.low{border-left-color:var(--low)}
.card.info{border-left-color:var(--info)}.card dl{display:grid;grid-template-columns:max-content 1fr;gap:.25em .9em;
margin:0}.card dt{color:var(--muted);font-size:13px}.card dd{margin:0;min-width:0;overflow-wrap:anywhere}
.card dd ul{margin:.2em 0 0;padding-left:1.2em}details{margin:.6em 0 0}summary{cursor:pointer;color:var(--link)}
ul.plain{margin:.4em 0;padding-left:1.2em}li{margin:.25em 0}footer{color:var(--muted);font-size:12px;margin-top:1.5em}
@media (max-width:640px){.card dl{grid-template-columns:1fr}.card dt{margin-top:.4em}}
@media print{body{background:#fff}main{max-width:none;padding:0}section,.tile,.fact{border-color:#bbb}
.card,.tile,.fact,tr{break-inside:avoid}details>*{display:block}}"""


def _h(text) -> str:
    """Every value from scanners, catalogs or LLMs is escaped: no markup, no script, no attribute break-out."""
    import html

    from aisec.core.sanitize import terminal

    return html.escape(terminal(str(text if text is not None else "")), quote=True)


def _pre(text) -> str:
    """A block of several lines (a proposed policy): escaped line by line, so that its line breaks are kept. As one
    value they would be removed with the other control characters, and a policy shown on one line cannot be read
    nor copied."""
    return "<pre>" + "\n".join(_h(line.replace("\t", "    ")) for line in str(text or "").splitlines()) + "</pre>"


def _badge(label: str, w: Words) -> str:
    """The badge of a severity: its color and, always, its name. The class is the level, never a text from a scanner."""
    level = label if label in SEVERITIES else "info"
    return f'<span class="sev {level}">{_h(w.severity(label))}</span>'


def _table(head: list[str], rows: list[str], numeric: tuple[int, ...] = ()) -> str:
    cells = "".join(f'<th class="n">{h}</th>' if i in numeric else f"<th>{h}</th>" for i, h in enumerate(head))
    return f'<div class="scroll"><table><tr>{cells}</tr>' + "".join(rows) + "</table></div>"


def _html_not_covered(collectors: list[dict] | None, unread: list[str] | None,
                      still_open: list[dict] | None, w: Words | None = None) -> list[tuple[str, str, str]]:
    """What the report does not cover, as the Markdown report says it: collectors that failed (#343), inputs that
    could not be read (#369), findings still open that the run did not read again (#386). Each is a section
    (its anchor, its title, its body)."""
    w = w or Words()
    out: list[tuple[str, str, str]] = []
    failing = [c for c in collectors or [] if c.get("failing")]
    if failing:
        body = ("<p>" + w("{count} scheduled collector(s) failed at their last run. What they cover is missing from this "
                          "report: no finding from them does not mean there is none.", count=len(failing))
                + '</p><ul class="plain">'
                + "".join(f"<li><b>{_h(c.get('name'))}</b> ({_h(c.get('kind'))}): {_h(c.get('error'))}</li>" for c in failing)
                + "</ul>")
        out.append(("not-tested", w("Not tested: collectors that did not run"), body))
    if unread:
        body = ("<p>" + w("{count} input(s) of this run could not be read. What they hold is missing from this report: no "
                          "finding from them does not mean there is none.", count=len(unread))
                + '</p><ul class="plain">' + "".join(f"<li>{_h(entry)}</li>" for entry in unread) + "</ul>")
        out.append(("not-read", w("Not read: inputs that could not be read"), body))
    if still_open:
        groups = _still_open_by_input(still_open, w)
        body = "<p>" + w("{count} finding(s) are still open and come from {inputs} input(s) that this run did not "
                         "read. They are not counted above. Nothing says they are fixed: give the input again to know.",
                         count=len(still_open), inputs=len(groups)) + "</p>"
        body += _table([w("Input"), w("Last read in")] + [_h(w.severity(s).capitalize()) for s in SEVERITIES],
                       [f"<tr><td>{_h(name)}</td><td>{w('run {run}', run=_h(run))}</td>"
                        + "".join(f'<td class="n">{counts[s]}</td>' for s in SEVERITIES) + "</tr>"
                        for name, run, counts in groups], numeric=tuple(range(2, 2 + len(SEVERITIES))))
        body += _table([w("Severity"), w("Finding"), w("Resource"), w("Last read in")],
                       [f"<tr><td>{_badge(Severity.parse(f.get('severity')).label, w)}</td><td>{_h(f.get('title'))}</td>"
                        f"<td>{_h(f.get('resource'))}</td><td>{w('run {run}', run=_h(f.get('last_run')))}</td></tr>"
                        for f in still_open[:STILL_OPEN_LISTED]])
        if len(still_open) > STILL_OPEN_LISTED:
            body += '<p class="muted">' + w("The {listed} most severe are listed; the findings file of the run holds "
                                            "all {count}.", listed=STILL_OPEN_LISTED, count=len(still_open)) + "</p>"
        out.append(("still-open", w("Still open: findings this run did not read again"), body))
    return out


def _stats(pairs: list[tuple[str, object]], lead: int | None = None) -> str:
    """A few numbers side by side, each under its name. ``lead`` is the one to look at first when it is not zero."""
    out = '<dl class="stats">'
    for i, (label, value) in enumerate(pairs):
        mark = ' class="lead"' if i == lead and value else ""
        out += f"<div{mark}><dt>{label}</dt><dd>{value}</dd></div>"
    return out + "</dl>"


def html_report(agent: ReportingAgent, ranked, drift: DriftReport, proposals: list[Proposal],
                run_id: int | None = None, trends: dict | None = None, collectors: list[dict] | None = None,
                unread: list[str] | None = None, still_open: list[dict] | None = None) -> str:
    from aisec import __version__
    from aisec.exports.trends import TREND_CSS, html_section

    w = agent.words
    s = agent.summary(ranked, drift, proposals)
    by_fp = {p.fingerprint: p for p in proposals}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    sev = s["by_severity"]
    title = w("Security report - run {run}", run=run_id) if run_id else w("Security report")
    automatable = {True: w("yes (aisec approvals)"), False: w("no")}
    sections: list[tuple[str, str, str]] = _html_not_covered(collectors, unread, still_open, w)

    if trends:
        body = html_section(trends, w)
        if body:
            sections.append(("trends", w("Trends"), body))

    paths = [f for f, _ in ranked if f.source == "attack-path"]
    if paths:
        body = '<ul class="plain">'
        for f in paths[:20]:
            labels = f.raw.get("labels") or {}
            chain = " &rarr; ".join(_h(labels.get(n, n)) for n in f.raw.get("path", []))
            body += (f"<li>{_badge(f.severity.label, w)} {chain} "
                     f'<span class="muted">({w("cost {cost}", cost=_h(f.raw.get("cost", "?")))})</span></li>')
        body += "</ul>"
        crown = next((f.raw.get("crown_choke_points") for f in paths if f.raw.get("crown_choke_points")), None)
        if crown:
            body += f"<h3>{w('Fixes that protect the crown jewels')}</h3>" + _table(
                [w("Fix"), w("Cuts"), w("Automatable")],
                [f"<tr><td>{_h(c['fix'])}</td><td>{_h(', '.join(c['cut']) or ', '.join(c['costlier']))}</td>"
                 f"<td>{automatable[bool(c['automatable'])]}</td></tr>" for c in crown])
        chokes = next((f.raw.get("choke_points") for f in paths if f.raw.get("choke_points")), None)
        if chokes:
            body += f"<h3>{w('Fixes that help most')}</h3>" + _table(
                [w("Fix"), w("Effect"), w("Automatable")],
                [f"<tr><td>{_h(c['fix'])}</td><td>{_h(_effect(c, w))}</td>"
                 f"<td>{automatable[bool(c['automatable'])]}</td></tr>" for c in chokes])
        sections.append(("paths", w("Attack paths"), body))

    meet = s["convergence"][:15]
    if meet:
        body = ('<p class="muted">' + w("What runs a version with known vulnerabilities, with what the rest of this "
                                        "run says about the same place.") + "</p>")
        body += _table(
            [w("Where"), w("Runs"), w("Known vulnerabilities"), w("Exploited in the wild"), w("Exposed"),
             w("On an attack path to")],
            [f"<tr><td>{_h(row['place'])}</td><td>{_h(row['component'])}</td>"
             f"<td>{_h(row['advisories'] or w('yes'))} {_badge(str(row['severity']), w)}</td>"
             f"<td>{_h(', '.join(row['exploited'][:3])) or '-'}</td>"
             f"<td>{_h(row['exposed_why']) if row['exposed'] else '-'}</td>"
             f"<td>{_h('; '.join(row['paths'][:3])) or '-'}</td></tr>" for row in meet])
        body += "<p>" + w("Start with <b>{component}</b> at {place}: {fix}", component=_h(meet[0]["component"]),
                          place=_h(meet[0]["place"]), fix=_h(meet[0]["fix"])) + "</p>"
        sections.append(("meet", w("Where the risks meet"), body))

    if s["ai_taxonomy"]:
        body = ('<p class="muted">' + w("AI findings by OWASP Top 10 for LLM Applications (2025), OWASP Top 10 for "
                                        "Agentic Applications and MITRE ATLAS technique.") + "</p>")
        for name, counts in s["ai_taxonomy"].items():
            body += _table([_h(name), w("Findings")],
                           [f'<tr><td>{_h(k)}</td><td class="n">{n}</td></tr>' for k, n in counts.items()], numeric=(1,))
        sections.append(("ai", w("AI risks"), body))

    urgent = [(f, a) for f, a in ranked if a.priority in ("P0", "P1")][: agent.top]
    if urgent:
        body = ""
        for f, a in urgent:
            p = by_fp.get(f.fingerprint)
            new = f' <span class="new">{w("new")}</span>' if f.fingerprint in drift.new and not drift.is_baseline else ""
            level = f.severity.label if f.severity.label in SEVERITIES else "info"
            body += (f'<article class="card {level}"><h3><span class="prio">{a.priority}</span> '
                     f"{_badge(f.severity.label, w)} {_h(f.title)}{new}</h3><dl>"
                     f"<dt>{w('Resource:')}</dt><dd><code>{_h(f.resource)}</code>"
                     + (f" ({_h(f.location)})" if f.location and f.location != f.resource else "") + "</dd>"
                     f"<dt>{w('Source / rule:')}</dt><dd>{_h(f.source)} / <code>{_h(f.rule_id)}</code> &middot; "
                     + w("risk score {score}/100", score=a.score) + "</dd>"
                     f"<dt>{w('Why this priority:')}</dt><dd>{_h('; '.join(a.reasons))}</dd>")
            if f.description:
                body += f"<dt>{w('Risk:')}</dt><dd>{_h(f.description[:600])}</dd>"
            if taxonomy.labels(f):
                body += f"<dt>{w('AI risk:')}</dt><dd>{_h(', '.join(taxonomy.labels(f)))}</dd>"
            if p:
                approval = w("requires approval (destructive)") if p.destructive else w("safe to apply")
                body += (f"<dt>{w('Fix:')}</dt><dd>{_h(p.title)} - {approval}<ul>"
                         + "".join(f"<li>{_h(step)}</li>" for step in p.steps) + "</ul></dd>")
                if p.verify:
                    body += f"<dt>{w('Verify:')}</dt><dd>{_h(p.verify)}</dd>"
            body += "</dl>"
            if p and p.policy:
                body += f"<details><summary>{w('Proposed policy')}</summary>{_pre(p.policy)}</details>"
            body += "</article>"
        sections.append(("act", w("Act now (P0 / P1)"), body))

    rest = [(f, a) for f, a in ranked if a.priority not in ("P0", "P1")]
    if rest:
        body = _table(
            [w("Priority"), w("Score"), w("Severity"), w("Title"), w("Resource"), w("Source")],
            [f'<tr><td>{a.priority}</td><td class="n">{a.score}</td><td>{_badge(f.severity.label, w)}</td>'
             f"<td>{_h(f.title)}</td><td><code>{_h(f.resource)}</code></td><td>{_h(f.source)}</td></tr>"
             for f, a in rest[: agent.top * 4]], numeric=(1,))
        if len(rest) > agent.top * 4:
            body += '<p class="muted">' + w("{count} more in the JSON output.", count=len(rest) - agent.top * 4) + "</p>"
        sections.append(("other", w("Other findings"), body))

    pending = [p for p in proposals if p.status == "pending-approval"]
    if pending:
        body = ("<p>" + w("Destructive changes are never applied automatically. Review with "
                          "<code>aisec approvals list</code>.") + '</p><ul class="plain">'
                + "".join(f"<li>{_h(p.title)} ({_h(p.policy_kind or w('manual'))})</li>" for p in pending[: agent.top])
                + "</ul>")
        sections.append(("approval", w("Waiting for approval"), body))

    out = ["<!DOCTYPE html>", f'<html lang="{w.lang}"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           # no external resource at all: the report also renders in a mail client or offline
           "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
           f"<title>aisec - {title}</title><style>{_CSS}{TREND_CSS}</style></head><body><main>",
           f'<header><p class="brand">aisec</p><h1>{title}</h1><p class="muted">'
           + w("Generated {date} from: {sources}", date=now, sources=_h(", ".join(s["sources"])) or w("no sources"))
           + "</p>" + (f'<p class="note">{w.note}</p>' if w.note else "") + "</header>",
           # the findings of the run per level: the number in the ink of the text, the color as a mark with its name
           f'<div class="tiles" role="group" aria-label="{_h(w("Executive summary"))}">'
           + "".join(f'<div class="tile {k}"><span class="num">{sev[k]}</span>'
                     f'<span class="lab">{_h(w.severity(k).capitalize())}</span></div>' for k in SEVERITIES)
           + f'<div class="tile total"><span class="num">{s["total"]}</span><span class="lab">{w("Total")}</span></div></div>',
           '<div class="facts">'
           f'<div class="fact"><h3>{w("Priorities")}</h3>'
           + _stats([(k, s["by_priority"][k]) for k in ("P0", "P1", "P2", "P3")], lead=0) + "</div>"
           f'<div class="fact"><h3>{w("Drift")}</h3>'
           + (f"<p>{w('First run for these sources (baseline).')}</p>" if drift.is_baseline else
              _stats([(w("New"), len(drift.new)), (w("Resolved"), len(drift.resolved)),
                      (w("Persisting"), len(drift.persisting))], lead=0)
              + f"<p>{w('Since run {run}.', run=drift.previous_run)}</p>") + "</div>"
           f'<div class="fact"><h3>{w("Remediations")}</h3>'
           + _stats([(w("Waiting for approval"), s["proposals"]["pending_approval"]),
                     (w("Auto-approved"), s["proposals"]["auto_approved"])]) + "</div></div>"]
    if sections:
        # what the report holds, at a glance. Not links: the report has no link and no address at all, which is what
        # the platform's self-test checks to tell that nothing a scanner wrote became markup
        out.append(f'<p class="contents"><b>{w("Contents")}</b>'
                   + "".join(f"<span>{heading}</span>" for _, heading, _ in sections) + "</p>")
    out += [f'<section id="{anchor}"><h2>{heading}</h2>{body}</section>' for anchor, heading, body in sections]
    out.append(f"<footer>{w('Written by aisec {version}. One file, readable offline.', version=_h(__version__))}</footer>"
               "</main></body></html>")
    return "\n".join(out)
