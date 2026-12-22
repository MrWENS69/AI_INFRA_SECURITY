"""Reporting Agent: Markdown report (humans, GitHub step summary) and JSON summary (machines)."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from aisec.core import taxonomy
from aisec.core.drift import DriftReport
from aisec.core.models import Assessment, Finding, Proposal, Severity
from aisec.core.sanitize import md_block_quote, md_code, md_fence, md_inline
from aisec.exports import convergence
from aisec.paths import mermaid

# Finding fields come from scanners and may be attacker-controlled: always rendered through
# aisec.core.sanitize. Proposal text is built from the curated catalog with values already escaped
# by the Remediation Agent; LLM explanations are untrusted and quoted as plain text.


class ReportingAgent:
    name = "reporting"

    def __init__(self, top: int = 25):
        self.top = top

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
        s = self.summary(ranked, drift, proposals)
        by_fp = {p.fingerprint: p for p in proposals}
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        lines = [
            f"# Security report{f' - run {run_id}' if run_id else ''}",
            "",
            f"_Generated {now} from: {md_inline(', '.join(s['sources'])) or 'no sources'}_",
            "",
            "## Executive summary",
            "",
            "| Critical | High | Medium | Low | Info | Total |",
            "|---:|---:|---:|---:|---:|---:|",
            "| {critical} | {high} | {medium} | {low} | {info} | {t} |".format(t=s["total"], **s["by_severity"]),
            "",
            f"- Priorities: **P0 {s['by_priority']['P0']}**, P1 {s['by_priority']['P1']}, "
            f"P2 {s['by_priority']['P2']}, P3 {s['by_priority']['P3']}",
        ]
        if drift.is_baseline:
            lines.append("- Drift: first run for these sources (baseline).")
        else:
            lines.append(f"- Drift since run {drift.previous_run}: **{len(drift.new)} new**, "
                         f"{len(drift.resolved)} resolved, {len(drift.persisting)} persisting.")
        lines.append(f"- Remediations: {s['proposals']['auto_approved']} auto-approved (non-destructive), "
                     f"**{s['proposals']['pending_approval']} waiting for human approval**.")
        lines += not_tested_section(collectors)
        lines += not_read_section(unread)
        lines += still_open_section(still_open)

        chart = mermaid([f for f, _ in ranked])
        if chart:
            lines += ["", "## Attack paths", "",
                      "How an attacker on the internet chains these findings (cheapest path per target, `aisec paths`):",
                      "", "```mermaid", chart, "```"]
            chokes = next((f.raw.get("choke_points") for f, _ in ranked if f.raw.get("choke_points")), None)
            if chokes:
                lines += ["", "**Fixes that help most** (computed on the whole graph, detours included):", "",
                          "| Fix | Effect | Automatable |", "|---|---|---|"]
                for c in chokes:
                    effect = "; ".join(([f"cuts {', '.join(c['cut'])}"] if c["cut"] else []) +
                                       ([f"costlier: {', '.join(c['costlier'])}"] if c["costlier"] else []))
                    lines.append(f"| {md_inline(c['fix'], 160)} | {md_inline(effect, 200)} | "
                                 f"{'yes (aisec approvals)' if c['automatable'] else 'no'} |")
            crown = next((f.raw.get("crown_choke_points") for f, _ in ranked if f.raw.get("crown_choke_points")), None)
            if crown:
                lines += ["", "**Fixes that protect the crown jewels** (paths to them only):", "",
                          "| Fix | Effect | Automatable |", "|---|---|---|"]
                for c in crown:
                    effect = f"cuts {', '.join(c['cut'])}" if c["cut"] else f"costlier: {', '.join(c['costlier'])}"
                    lines.append(f"| {md_inline(c['fix'], 160)} | {md_inline(effect, 200)} | "
                                 f"{'yes (aisec approvals)' if c['automatable'] else 'no'} |")

        lines += convergence.markdown(s["convergence"])

        if s["ai_taxonomy"]:
            lines += ["", "## AI risks", "",
                      "AI findings by OWASP Top 10 for LLM Applications (2025), OWASP Top 10 for Agentic Applications "
                      "and MITRE ATLAS technique:", ""]
            for name, counts in s["ai_taxonomy"].items():
                lines += [f"| {name} | Findings |", "|---|---:|"] + [f"| {k} | {n} |" for k, n in counts.items()] + [""]

        urgent = [(f, a) for f, a in ranked if a.priority in ("P0", "P1")][: self.top]
        if urgent:
            lines += ["", "## Act now (P0 / P1)", ""]
            for f, a in urgent:
                p = by_fp.get(f.fingerprint)
                new = " 🆕" if f.fingerprint in drift.new and not drift.is_baseline else ""
                lines += [
                    f"### {a.priority} · {md_inline(f.title, 200)}{new}",
                    "",
                    f"- **Resource:** {md_code(f.resource, 300)}"
                    + (f" ({md_inline(f.location, 200)})" if f.location and f.location != f.resource else ""),
                    f"- **Source / rule:** {md_inline(f.source)} / {md_code(f.rule_id, 120)} · severity {f.severity.label}"
                    f" · risk score {a.score}/100",
                    f"- **Why this priority:** {'; '.join(a.reasons)}",
                ]
                if f.description:
                    lines.append(f"- **Risk:** {md_inline(f.description, 600)}")
                if taxonomy.labels(f):
                    lines.append(f"- **AI risk:** {', '.join(taxonomy.labels(f))}")
                if p:
                    approval = "requires approval (destructive)" if p.destructive else "safe to apply"
                    lines.append(f"- **Fix:** {p.title} - {approval}")
                    for step in p.steps:
                        lines.append(f"  - {step}")
                    if p.verify:
                        lines.append(f"- **Verify:** {p.verify}")
                    if p.explanation:
                        lines += ["", "_Explanation (LLM-generated, unverified):_", "", md_block_quote(p.explanation)]
                    if p.policy:
                        lang = "yaml" if p.policy_kind in ("custodian", "kyverno") else ""
                        lines += ["", "<details><summary>Proposed policy</summary>", "", md_fence(p.policy, lang),
                                  "", "</details>"]
                lines.append("")

        rest = [(f, a) for f, a in ranked if a.priority not in ("P0", "P1")]
        if rest:
            lines += ["## Other findings", "", "| Priority | Score | Severity | Title | Resource | Source |",
                      "|---|---:|---|---|---|---|"]
            for f, a in rest[: self.top * 4]:
                lines.append(f"| {a.priority} | {a.score} | {f.severity.label} | {md_inline(f.title, 90)} | "
                             f"{md_inline(f.resource, 60)} | {md_inline(f.source)} |")
            if len(rest) > self.top * 4:
                lines.append(f"\n_{len(rest) - self.top * 4} more in the JSON output._")
            lines.append("")

        pending = [p for p in proposals if p.status == "pending-approval"]
        if pending:
            lines += ["## Waiting for approval", "",
                      "Destructive changes are never applied automatically. Review with `aisec approvals list`.", ""]
            for p in pending[: self.top]:
                lines.append(f"- {p.title} ({p.policy_kind or 'manual'})")
            lines.append("")
        return "\n".join(lines)


# ---------------------------------------------------------------- HTML (one self-contained file, works offline)
_CSS = """body{font:15px/1.5 system-ui,sans-serif;max-width:1100px;margin:2em auto;padding:0 1em;color:#1f2328}
h1,h2,h3{line-height:1.25}h2{border-bottom:1px solid #d0d7de;padding-bottom:.3em;margin-top:2em}
table{border-collapse:collapse;width:100%;margin:1em 0}th,td{border:1px solid #d0d7de;padding:.35em .6em;
text-align:left;vertical-align:top}th{background:#f6f8fa}td.n{text-align:right}code{background:#f6f8fa;padding:0 .3em;
border-radius:4px;word-break:break-all}.sev{font-weight:600;padding:0 .4em;border-radius:4px}
.critical{background:#ffd7d5;color:#82071e}.high{background:#ffe2cc;color:#953800}.medium{background:#fff1b8;
color:#7d4e00}.low{background:#dafbe1;color:#1a7f37}.info{background:#ddf4ff;color:#0969da}
.card{border:1px solid #d0d7de;border-radius:6px;padding:.6em 1em;margin:1em 0}.muted{color:#656d76}
pre{background:#f6f8fa;padding:.8em;overflow:auto;white-space:pre-wrap}li{margin:.2em 0}
@media (prefers-color-scheme: dark){body{background:#191919;color:#efefef}h2,th,td,.card{border-color:#303030}
th,code,pre{background:#242424}.muted{color:#9c9c9c}.critical{background:#5c1a1b;color:#ffd7d5}
.high{background:#5a2e10;color:#ffe2cc}.medium{background:#4d3b00;color:#fff1b8}.low{background:#123d1d;
color:#dafbe1}.info{background:#0d2f4d;color:#ddf4ff}a{color:#6aabf1}}"""


def not_tested_section(collectors: list[dict] | None) -> list[str]:
    """The scheduled collectors whose last run failed (entries of ``aisec.collect.health``): what they cover is
    missing from the report, and a report that only lists what was found would hide it (#343)."""
    failing = [c for c in collectors or [] if c.get("failing")]
    if not failing:
        return []

    def when(ts) -> str:
        return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if ts else "never"

    lines = ["", "## Not tested: collectors that did not run", "",
             f"{len(failing)} scheduled collector(s) failed at their last run. What they cover is missing from this "
             "report: no finding from them does not mean there is none.", "",
             "| Collector | Kind | Failing since | Failures in a row | Last successful run | Error |",
             "|---|---|---|---:|---|---|"]
    for c in failing:
        lines.append(f"| {md_inline(c.get('name'), 80)} | {md_inline(c.get('kind'), 40)} | {when(c.get('failing_since'))} | "
                     f"{c.get('failures', 0)} | {when(c.get('last_ok'))} | {md_inline(c.get('error'), 240)} |")
    return lines


def not_read_section(unread: list[str] | None) -> list[str]:
    """The inputs of the run that could not be read ("path: reason"): a scanner output that is not there, or that
    is not one. What they hold is missing from the report, which would otherwise read as a clean one (#369)."""
    if not unread:
        return []
    lines = ["", "## Not read: inputs that could not be read", "",
             f"{len(unread)} input(s) of this run could not be read. What they hold is missing from this report: no "
             "finding from them does not mean there is none.", ""]
    return lines + [f"- {md_inline(entry, 400)}" for entry in unread]


STILL_OPEN_LISTED = 25      # the most severe are listed; the findings file of the run holds them all
SEVERITIES = ("critical", "high", "medium", "low", "info")


def _still_open_by_input(still_open: list[dict]) -> list[tuple[str, int, dict[str, int]]]:
    """(input, the run that last read it, findings per severity), the input with the most severe findings first."""
    groups: dict[tuple[str, int], dict[str, int]] = {}
    for f in still_open:
        name = f.get("origin") or f"{str(f.get('source', '')).split(':')[0]} (no input file)"
        counts = groups.setdefault((name, int(f.get("last_run") or 0)), dict.fromkeys(SEVERITIES, 0))
        counts[Severity.parse(f.get("severity")).label] += 1
    return sorted(((name, run, counts) for (name, run), counts in groups.items()),
                  key=lambda g: ([-g[2][s] for s in SEVERITIES], g[0]))


def still_open_section(still_open: list[dict] | None) -> list[str]:
    """The findings that are still open and that this run did not read again (``KnowledgeBase.open_not_read``).
    Nothing says they are fixed, and they are not in the tables of this report, which list what the run read: a
    reader would take them for gone (#386)."""
    if not still_open:
        return []
    groups = _still_open_by_input(still_open)
    lines = ["", "## Still open: findings this run did not read again", "",
             f"{len(still_open)} finding(s) are still open and come from {len(groups)} input(s) that this run did not "
             "read. They are not counted above. Nothing says they are fixed: give the input again to know.", "",
             "| Input | Last read in | " + " | ".join(s.title() for s in SEVERITIES) + " |",
             "|---|---|" + "---:|" * len(SEVERITIES)]
    lines += [f"| {md_inline(name, 120)} | run {run} | " + " | ".join(str(counts[s]) for s in SEVERITIES) + " |"
              for name, run, counts in groups]
    lines += ["", "| Severity | Finding | Resource | Last read in |", "|---|---|---|---|"]
    lines += [f"| {Severity.parse(f.get('severity')).label} | {md_inline(f.get('title', ''), 160)} | "
              f"{md_inline(f.get('resource', ''), 120)} | run {f.get('last_run')} |"
              for f in still_open[:STILL_OPEN_LISTED]]
    if len(still_open) > STILL_OPEN_LISTED:
        lines += ["", f"The {STILL_OPEN_LISTED} most severe are listed; the findings file of the run holds all "
                      f"{len(still_open)} (`not_read_again`)."]
    return lines


def _h(text) -> str:
    """Every value from scanners, catalogs or LLMs is escaped: no markup, no script, no attribute break-out."""
    import html

    from aisec.core.sanitize import terminal

    return html.escape(terminal(str(text if text is not None else "")), quote=True)


def _html_not_covered(collectors: list[dict] | None, unread: list[str] | None,
                      still_open: list[dict] | None) -> list[str]:
    """What the report does not cover, as the Markdown report says it: collectors that failed (#343), inputs that
    could not be read (#369), findings still open that the run did not read again (#386). The HTML report, the one
    that is sent, had none of the three."""
    out: list[str] = []
    failing = [c for c in collectors or [] if c.get("failing")]
    if failing:
        out.append("<h2>Not tested: collectors that did not run</h2>"
                   f"<p>{len(failing)} scheduled collector(s) failed at their last run. What they cover is missing "
                   "from this report: no finding from them does not mean there is none.</p><ul>")
        out += [f"<li><b>{_h(c.get('name'))}</b> ({_h(c.get('kind'))}): {_h(c.get('error'))}</li>" for c in failing]
        out.append("</ul>")
    if unread:
        out.append("<h2>Not read: inputs that could not be read</h2>"
                   f"<p>{len(unread)} input(s) of this run could not be read. What they hold is missing from this "
                   "report: no finding from them does not mean there is none.</p><ul>")
        out += [f"<li>{_h(entry)}</li>" for entry in unread]
        out.append("</ul>")
    if still_open:
        groups = _still_open_by_input(still_open)
        out.append("<h2>Still open: findings this run did not read again</h2>"
                   f"<p>{len(still_open)} finding(s) are still open and come from {len(groups)} input(s) that this "
                   "run did not read. They are not counted above. Nothing says they are fixed: give the input again "
                   "to know.</p><table><tr><th>Input</th><th>Last read in</th>"
                   + "".join(f"<th>{s.title()}</th>" for s in SEVERITIES) + "</tr>")
        out += [f"<tr><td>{_h(name)}</td><td>run {run}</td>"
                + "".join(f'<td class="n">{counts[s]}</td>' for s in SEVERITIES) + "</tr>"
                for name, run, counts in groups]
        out.append("</table><table><tr><th>Severity</th><th>Finding</th><th>Resource</th><th>Last read in</th></tr>")
        for f in still_open[:STILL_OPEN_LISTED]:
            label = Severity.parse(f.get("severity")).label
            out.append(f'<tr><td><span class="sev {label}">{label}</span></td><td>{_h(f.get("title"))}</td>'
                       f"<td>{_h(f.get('resource'))}</td><td>run {_h(f.get('last_run'))}</td></tr>")
        out.append("</table>")
        if len(still_open) > STILL_OPEN_LISTED:
            out.append(f'<p class="muted">The {STILL_OPEN_LISTED} most severe are listed; the findings file of the '
                       f"run holds all {len(still_open)}.</p>")
    return out


def html_report(agent: ReportingAgent, ranked, drift: DriftReport, proposals: list[Proposal],
                run_id: int | None = None, trends: dict | None = None, collectors: list[dict] | None = None,
                unread: list[str] | None = None, still_open: list[dict] | None = None) -> str:
    from aisec.exports.trends import TREND_CSS, html_section

    s = agent.summary(ranked, drift, proposals)
    by_fp = {p.fingerprint: p for p in proposals}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    sev = s["by_severity"]
    out = ["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
           # no external resource at all: the report also renders in a mail client or offline
           "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
           f"<title>aisec report{f' - run {run_id}' if run_id else ''}</title><style>{_CSS}{TREND_CSS}</style>"
           "</head><body>",
           f"<h1>Security report{f' - run {run_id}' if run_id else ''}</h1>",
           f"<p class=\"muted\">Generated {now} from: {_h(', '.join(s['sources'])) or 'no sources'}</p>",
           "<h2>Executive summary</h2><table><tr>" + "".join(
               f"<th>{k.title()}</th>" for k in ("critical", "high", "medium", "low", "info")) + "<th>Total</th></tr><tr>"
           + "".join(f'<td class="n"><span class="sev {k}">{sev[k]}</span></td>'
                     for k in ("critical", "high", "medium", "low", "info")) + f'<td class="n">{s["total"]}</td></tr></table>',
           "<ul>", f"<li>Priorities: <b>P0 {s['by_priority']['P0']}</b>, P1 {s['by_priority']['P1']}, "
           f"P2 {s['by_priority']['P2']}, P3 {s['by_priority']['P3']}</li>"]
    out.append("<li>Drift: first run for these sources (baseline).</li>" if drift.is_baseline else
               f"<li>Drift since run {drift.previous_run}: <b>{len(drift.new)} new</b>, {len(drift.resolved)} "
               f"resolved, {len(drift.persisting)} persisting.</li>")
    out.append(f"<li>Remediations: {s['proposals']['auto_approved']} auto-approved, "
               f"<b>{s['proposals']['pending_approval']} waiting for human approval</b>.</li></ul>")

    out += _html_not_covered(collectors, unread, still_open)

    if trends:
        out.append(html_section(trends))

    paths = [f for f, _ in ranked if f.source == "attack-path"]
    if paths:
        out.append("<h2>Attack paths</h2><ul>")
        for f in paths[:20]:
            labels = f.raw.get("labels") or {}
            chain = " &rarr; ".join(_h(labels.get(n, n)) for n in f.raw.get("path", []))
            out.append(f'<li><span class="sev {f.severity.label}">{f.severity.label}</span> {chain} '
                       f'<span class="muted">(cost {_h(f.raw.get("cost", "?"))})</span></li>')
        out.append("</ul>")
        crown = next((f.raw.get("crown_choke_points") for f in paths if f.raw.get("crown_choke_points")), None)
        if crown:
            out.append("<p><b>Fixes that protect the crown jewels</b></p><table><tr><th>Fix</th><th>Cuts</th>"
                       "<th>Automatable</th></tr>" + "".join(
                           f"<tr><td>{_h(c['fix'])}</td><td>{_h(', '.join(c['cut']) or ', '.join(c['costlier']))}</td>"
                           f"<td>{'yes (aisec approvals)' if c['automatable'] else 'no'}</td></tr>" for c in crown)
                       + "</table>")
        chokes = next((f.raw.get("choke_points") for f in paths if f.raw.get("choke_points")), None)
        if chokes:
            out.append("<p><b>Fixes that help most</b></p><table><tr><th>Fix</th><th>Effect</th><th>Automatable</th></tr>")
            for c in chokes:
                effect = "; ".join(([f"cuts {', '.join(c['cut'])}"] if c["cut"] else []) +
                                   ([f"costlier: {', '.join(c['costlier'])}"] if c["costlier"] else []))
                out.append(f"<tr><td>{_h(c['fix'])}</td><td>{_h(effect)}</td>"
                           f"<td>{'yes (aisec approvals)' if c['automatable'] else 'no'}</td></tr>")
            out.append("</table>")

    meet = s["convergence"][:15]
    if meet:
        out.append("<h2>Where the risks meet</h2><p class=\"muted\">What runs a version with known vulnerabilities, "
                   "with what the rest of this run says about the same place.</p><table><tr><th>Where</th><th>Runs</th>"
                   "<th>Known vulnerabilities</th><th>Exploited in the wild</th><th>Exposed</th>"
                   "<th>On an attack path to</th></tr>")
        for row in meet:
            out.append(f"<tr><td>{_h(row['place'])}</td><td>{_h(row['component'])}</td>"
                       f"<td>{_h(row['advisories'] or 'yes')} <span class=\"sev {_h(row['severity'])}\">"
                       f"{_h(row['severity'])}</span></td><td>{_h(', '.join(row['exploited'][:3])) or '-'}</td>"
                       f"<td>{_h(row['exposed_why']) if row['exposed'] else '-'}</td>"
                       f"<td>{_h('; '.join(row['paths'][:3])) or '-'}</td></tr>")
        out.append(f"</table><p>Start with <b>{_h(meet[0]['component'])}</b> at {_h(meet[0]['place'])}: "
                   f"{_h(meet[0]['fix'])}</p>")

    if s["ai_taxonomy"]:
        out.append("<h2>AI risks</h2><p class=\"muted\">AI findings by OWASP Top 10 for LLM Applications (2025), "
                   "OWASP Top 10 for Agentic Applications and MITRE ATLAS technique.</p>")
        for name, counts in s["ai_taxonomy"].items():
            out.append(f"<table><tr><th>{_h(name)}</th><th>Findings</th></tr>" + "".join(
                f'<tr><td>{_h(k)}</td><td class="n">{n}</td></tr>' for k, n in counts.items()) + "</table>")

    urgent = [(f, a) for f, a in ranked if a.priority in ("P0", "P1")][: agent.top]
    if urgent:
        out.append("<h2>Act now (P0 / P1)</h2>")
        for f, a in urgent:
            p = by_fp.get(f.fingerprint)
            new = " <b>new</b>" if f.fingerprint in drift.new and not drift.is_baseline else ""
            out += ['<div class="card">',
                    f'<h3>{a.priority} &middot; <span class="sev {f.severity.label}">{f.severity.label}</span> '
                    f"{_h(f.title)}{new}</h3><ul>",
                    f"<li><b>Resource:</b> <code>{_h(f.resource)}</code>"
                    + (f" ({_h(f.location)})" if f.location and f.location != f.resource else "") + "</li>",
                    f"<li><b>Source / rule:</b> {_h(f.source)} / <code>{_h(f.rule_id)}</code> &middot; risk score "
                    f"{a.score}/100</li>",
                    f"<li><b>Why this priority:</b> {_h('; '.join(a.reasons))}</li>"]
            if f.description:
                out.append(f"<li><b>Risk:</b> {_h(f.description[:600])}</li>")
            if taxonomy.labels(f):
                out.append(f"<li><b>AI risk:</b> {_h(', '.join(taxonomy.labels(f)))}</li>")
            if p:
                out.append(f"<li><b>Fix:</b> {_h(p.title)} - "
                           f"{'requires approval (destructive)' if p.destructive else 'safe to apply'}<ul>"
                           + "".join(f"<li>{_h(step)}</li>" for step in p.steps) + "</ul></li>")
                if p.verify:
                    out.append(f"<li><b>Verify:</b> {_h(p.verify)}</li>")
            out.append("</ul>")
            if p and p.policy:
                out.append(f"<details><summary>Proposed policy</summary><pre>{_h(p.policy)}</pre></details>")
            out.append("</div>")

    rest = [(f, a) for f, a in ranked if a.priority not in ("P0", "P1")]
    if rest:
        out.append("<h2>Other findings</h2><table><tr><th>Priority</th><th>Score</th><th>Severity</th><th>Title</th>"
                   "<th>Resource</th><th>Source</th></tr>")
        for f, a in rest[: agent.top * 4]:
            out.append(f'<tr><td>{a.priority}</td><td class="n">{a.score}</td><td><span class="sev {f.severity.label}">'
                       f"{f.severity.label}</span></td><td>{_h(f.title)}</td><td><code>{_h(f.resource)}</code></td>"
                       f"<td>{_h(f.source)}</td></tr>")
        out.append("</table>")
        if len(rest) > agent.top * 4:
            out.append(f'<p class="muted">{len(rest) - agent.top * 4} more in the JSON output.</p>')

    pending = [p for p in proposals if p.status == "pending-approval"]
    if pending:
        out.append("<h2>Waiting for approval</h2><p>Destructive changes are never applied automatically: "
                   "<code>aisec approvals list</code>.</p><ul>")
        out += [f"<li>{_h(p.title)} ({_h(p.policy_kind or 'manual')})</li>" for p in pending[: agent.top]]
        out.append("</ul>")
    out.append("</body></html>")
    return "\n".join(out)


ReportingAgent.html = lambda self, ranked, drift, proposals, run_id=None, trends=None, **not_covered: html_report(  # noqa: E731
    self, ranked, drift, proposals, run_id, trends, **not_covered)
