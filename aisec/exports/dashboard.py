"""A local web page to read what aisec knows: the last run, the open findings, the proposed fixes, the audit trail
(#420). Read only, unless decisions are turned on: a fix that waits can then be approved or refused from its page.

Served with the standard library and nothing else. The page is one person's local tool: it listens on the machine
itself, answers ``GET`` on a handful of routes it knows, serves no file, and opens the knowledge base so that it
cannot be written. Python's documentation says of ``http.server`` that it "is not recommended for production. It
only implements basic security checks", so the rest is done here: a request whose ``Host`` is not the address the
page listens on is refused (a page elsewhere cannot reach it through a name that points to this machine), and every
answer forbids embedding it and loading anything from outside.

Everything a scanner or a scanned system wrote is escaped, as in the report. The links of the page are built from
its own routes and from an identifier that is checked (hexadecimal, or a number), never from such text.

A decision is one request, ``POST /proposal/<n>/decide``, and it asks for a key made when the page starts and shown
in the terminal of who started it. The key is never written in a page, an address or a cookie: another
account of the machine, which can reach the page, does not have it, and a page elsewhere that makes the browser
send a request (a forged request) has nothing the browser would attach by itself. A request that says it comes from
elsewhere (``Sec-Fetch-Site``, ``Origin``) is refused before anything is read. The knowledge base is opened for
writing for that request only, and the decision goes through the function the command line uses.

Applying is a third state, turned on apart (``POST /proposal/<n>/dry-run`` and ``/apply``). The page does not know
how a fix is applied: it is given one function by the command, the one ``aisec approvals apply`` runs, and calls it
for a fix that was approved, when a person asks for it with the key and the number of the fix typed again. One fix at
a time. What was run is then read from the audit trail, as everything else the page shows.

A fix that was applied and declares a rollback (a Kubernetes quarantine) is undone the same way, with the function
``aisec approvals rollback`` runs (``POST /proposal/<n>/rollback-dry-run`` and ``/rollback``). The page shows that
form for such a fix only: for the other kinds it says there is no rollback, instead of a button that cannot work.
"""
from __future__ import annotations

import hmac
import json
import re
import secrets
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from aisec.core.kb import APPLIED, WITHDRAWN, KnowledgeBase
from aisec.core.models import Severity
from aisec.core.sanitize import terminal
from aisec.exports.report import _CSS, SEVERITIES, _badge, _h, _pre, _stats, _table

LOOPBACK = ("127.0.0.1", "localhost", "::1")
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; "
                               "base-uri 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
FINGERPRINT = re.compile(r"^[0-9a-f]{8,64}$")
NUMBER = re.compile(r"^[0-9]{1,9}$")
ROUTE = re.compile(r"^/proposal/([0-9]{1,9})/(decide|dry-run|apply|rollback-dry-run|rollback)$")
READ, DECIDE, APPLY = "read", "decide", "apply"     # what the page may do: each one includes the one before
NOTES = {
    READ: "Read only: nothing is changed from this page.",
    DECIDE: "A fix that waits can be approved or refused from its page, with the key shown in the terminal. Nothing "
            "is applied from this page.",
    APPLY: "A fix can be approved or refused and, once approved, applied from its page, with the key shown in the "
           "terminal. Applying changes the real system.",
}
MAX_BODY = 4096     # bytes of a decision: a name, a key and a word
LISTED = 200        # rows shown in a list; what is beyond is counted and said
_NAV_CSS = """.menu{display:flex;flex-wrap:wrap;gap:.3em .5em;margin:0 0 1.1em;font-size:14px}
.menu a,.menu b{border:1px solid var(--line);border-radius:999px;padding:.2em .85em;background:var(--surface);
text-decoration:none;color:var(--ink)}.menu b{border-color:var(--ink)}a{color:var(--link)}
.readonly{color:var(--muted);font-size:13px;margin:.25em 0 0}
.decide{border-top:1px solid var(--line);margin-top:1em;padding-top:.9em}.decide label{display:inline-block;
margin:0 1em .5em 0;font-size:14px}.decide input[type=radio]{margin-right:.3em}.decide input,.decide button{font:inherit;color:var(--ink);background:var(--surface);
border:1px solid var(--line);border-radius:6px;padding:.3em .6em}.decide button{cursor:pointer;margin-right:.4em}"""


class Refused(Exception):
    """The fix was not run, and why is known: it is not approved, the tool that applies it is not installed..."""


class Failed(Exception):
    """The tool that applies the fix failed. When it was asked to apply, it may have failed after a change."""


def _when(ts) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if ts else "-"


def _page(current: str, title: str, body: str, mode: str = READ) -> str:
    menu = (("/", "Overview"), ("/findings", "Findings"), ("/proposals", "Proposed fixes"), ("/audit", "Audit trail"),
            ("/modules", "Modules"))
    links = "".join(f"<b>{label}</b>" if route == current else f'<a href="{route}">{label}</a>' for route, label in menu)
    return "\n".join((
        "<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>aisec - {title}</title><style>{_CSS}{_NAV_CSS}</style></head><body><main>",
        f'<header><p class="brand">aisec</p><h1>{title}</h1>'
        f'<p class="readonly">{NOTES[mode]}</p></header>',
        f'<p class="menu">{links}</p>', body, "</main></body></html>"))


def overview(kb: KnowledgeBase, mode: str = READ) -> str:
    run = kb.last_run()
    if run is None:
        return _page("/", "Overview", "<section><p>No run has finished yet: nothing to show.</p></section>", mode)
    s = run["summary"]
    sev = s.get("by_severity") or {}
    priorities = s.get("by_priority") or {}
    drift = s.get("drift") or {}
    proposals = s.get("proposals") or {}
    body = (f'<p class="muted">Last run: {_h(run["id"])}, finished {_h(_when(run["finished_at"]))}, from: '
            f'{_h(", ".join(run["sources"])) or "no sources"}</p><div class="tiles">'
            + "".join(f'<div class="tile {k}"><span class="num">{_h(sev.get(k, 0))}</span>'
                      f'<span class="lab">{k.capitalize()}</span></div>' for k in SEVERITIES)
            + f'<div class="tile total"><span class="num">{_h(s.get("total", 0))}</span>'
              '<span class="lab">Total</span></div></div>'
              '<div class="facts"><div class="fact"><h3>Priorities</h3>'
            + _stats([(k, _h(priorities.get(k, 0))) for k in ("P0", "P1", "P2", "P3")], lead=0) + "</div>"
              '<div class="fact"><h3>Drift</h3>'
            + ("<p>First run for these sources (baseline).</p>" if not drift.get("previous_run") else
               _stats([("New", _h(drift.get("new", 0))), ("Resolved", _h(drift.get("resolved", 0))),
                       ("Persisting", _h(drift.get("persisting", 0)))], lead=0)
               + f"<p>Since run {_h(drift.get('previous_run'))}.</p>") + "</div>"
              '<div class="fact"><h3>Remediations</h3>'
            + _stats([("Waiting for approval", _h(proposals.get("pending_approval", 0))),
                      ("Auto-approved", _h(proposals.get("auto_approved", 0)))]) + "</div></div>")
    urgent = [f for f in kb.open_overview() if f["priority"] in ("P0", "P1")][:10]
    if urgent:
        body += "<section><h2>Act now (P0 / P1)</h2>" + _findings_table(urgent) + "</section>"
    return _page("/", "Overview", body, mode)


def _findings_table(rows: list[dict]) -> str:
    return _table(
        ["Priority", "Score", "Severity", "Title", "Resource", "Source"],
        [f'<tr><td>{_h(f["priority"] or "-")}</td><td class="n">{_h(f["score"] if f["score"] is not None else "-")}</td>'
         f"<td>{_badge(Severity(f['severity']).label)}</td>"
         f'<td><a href="/finding/{f["fingerprint"]}">{_h(f["title"])}</a></td>'
         f"<td><code>{_h(f['resource'])}</code></td><td>{_h(f['source'])}</td></tr>"
         for f in rows if FINGERPRINT.match(str(f["fingerprint"]))], numeric=(1,))


def findings(kb: KnowledgeBase, mode: str = READ) -> str:
    rows = kb.open_overview()
    body = f"<section><h2>{len(rows)} open finding(s)</h2>"
    body += _findings_table(rows[:LISTED]) if rows else "<p>No open finding.</p>"
    if len(rows) > LISTED:
        body += f'<p class="muted">The {LISTED} most urgent are listed.</p>'
    return _page("/findings", "Findings", body + "</section>", mode)


def finding(kb: KnowledgeBase, fingerprint: str, mode: str = READ) -> str | None:
    f = kb.get_finding(fingerprint) if FINGERPRINT.match(fingerprint) else None
    if f is None:
        return None
    row = next((r for r in kb.open_overview() if r["fingerprint"] == fingerprint), None)
    level = f.severity.label if f.severity.label in SEVERITIES else "info"
    body = (f'<section><article class="card {level}"><h3>'
            + (f'<span class="prio">{_h(row["priority"])}</span> ' if row and row["priority"] else "")
            + f"{_badge(f.severity.label)} {_h(f.title)}</h3><dl>"
              f"<dt>Resource:</dt><dd><code>{_h(f.resource)}</code>"
            + (f" ({_h(f.location)})" if f.location and f.location != f.resource else "") + "</dd>"
              f"<dt>Source / rule:</dt><dd>{_h(f.source)} / <code>{_h(f.rule_id)}</code>"
            + (f" &middot; risk score {_h(row['score'])}/100" if row and row["score"] is not None else "") + "</dd>")
    if row and row["reasons"]:
        reasons = json.loads(row["reasons"]) if str(row["reasons"]).startswith("[") else [row["reasons"]]
        body += f"<dt>Why this priority:</dt><dd>{_h('; '.join(map(str, reasons)))}</dd>"
    if f.description:
        body += f"<dt>Risk:</dt><dd>{_h(f.description[:2000])}</dd>"
    if f.remediation:
        body += f"<dt>Fix:</dt><dd>{_h(f.remediation[:2000])}</dd>"
    if row:
        body += (f"<dt>Seen:</dt><dd>first in run {_h(row['first_seen_run'])}, last in run "
                 f"{_h(row['last_seen_run'])}</dd>")
    else:
        body += "<dt>State:</dt><dd>not open any more</dd>"
    body += "</dl></article>"
    fixes = kb.proposals_of(fingerprint)
    if fixes:
        body += "<h2>Proposed fixes</h2>" + _proposals_table(fixes)
    return _page("", "Finding", body + "</section>", mode)


def _proposals_table(rows: list[dict]) -> str:
    return _table(
        ["#", "State", "Kind", "Destructive", "Title", "Decided by"],
        [f'<tr><td class="n"><a href="/proposal/{int(p["id"])}">{int(p["id"])}</a></td><td>{_h(p["status"])}</td>'
         f"<td>{_h(p['policy_kind'] or 'manual')}</td><td>{'yes' if p['destructive'] else 'no'}</td>"
         f"<td>{_h(p['title'])}</td><td>{_h(p.get('decided_by') or '-')}</td></tr>" for p in rows], numeric=(0,))


def proposals(kb: KnowledgeBase, mode: str = READ) -> str:
    rows = kb.proposals()
    waiting = [p for p in rows if p["status"] == "pending-approval"]
    body = (f"<section><h2>{len(waiting)} waiting for approval</h2><p>Destructive changes are never applied "
            "automatically. Review with <code>aisec approvals list</code>.</p>")
    body += _proposals_table(waiting[:LISTED]) if waiting else ""
    others = [p for p in rows if p["status"] != "pending-approval"]
    body += "</section>"
    if others:
        body += (f"<section><h2>{len(others)} other proposed fix(es)</h2>" + _proposals_table(others[-LISTED:])
                 + "</section>")
    return _page("/proposals", "Proposed fixes", body, mode)


def has_rollback(p: dict) -> bool:
    """Does this fix declare how it is undone? Only a Kubernetes plan can (a quarantine)."""
    if p.get("policy_kind") != "kubernetes":
        return False
    try:
        plan = json.loads(p.get("policy") or "{}")
    except ValueError:
        return False
    return isinstance(plan, dict) and bool(plan.get("rollback"))


def proposal(kb: KnowledgeBase, number: str, mode: str = READ, undo: bool = False) -> str | None:
    """The page of one fix. ``undo``: the page was given the function that rolls a fix back."""
    p = kb.get_proposal(int(number)) if NUMBER.match(number) else None
    if p is None:
        return None
    number = int(p["id"])
    approval = "requires approval (destructive)" if p.get("destructive") else "safe to apply"
    body = (f'<section><article class="card"><h3>#{number} {_h(p.get("title"))}</h3><dl>'
            f"<dt>State:</dt><dd>{_h(p.get('status'))} &middot; {approval}</dd>"
            f"<dt>Kind:</dt><dd>{_h(p.get('policy_kind') or 'manual')}</dd>")
    if p.get("decided_by"):
        body += f"<dt>Decided by:</dt><dd>{_h(p['decided_by'])}</dd>"
    if p.get("summary"):
        body += f"<dt>Summary:</dt><dd>{_h(p['summary'])}</dd>"
    if p.get("steps"):
        body += "<dt>Steps:</dt><dd><ul>" + "".join(f"<li>{_h(step)}</li>" for step in p["steps"]) + "</ul></dd>"
    if p.get("verify"):
        body += f"<dt>Verify:</dt><dd>{_h(p['verify'])}</dd>"
    if p.get("explanation"):
        body += f"<dt>Explanation (LLM-generated, unverified):</dt><dd>{_h(p['explanation'])}</dd>"
    fingerprint = str(p.get("fingerprint") or "")
    if FINGERPRINT.match(fingerprint):
        body += f'<dt>Finding</dt><dd><a href="/finding/{fingerprint}">{fingerprint}</a></dd>'
    body += "</dl>"
    if p.get("policy"):
        body += f"<details open><summary>Proposed policy</summary>{_pre(p['policy'])}</details>"
    status = p.get("status")
    deciding = mode != READ and status == "pending-approval"
    trying = mode == APPLY and status in ("pending-approval", "approved")
    if deciding or trying:
        # the key is asked for, never shown: it is in the terminal of who started the page
        body += (f'<form class="decide" method="post" action="/proposal/{number}/decide">'
                 '<p><label>Your name <input name="by" required maxlength="80" autocomplete="name"></label>'
                 '<label>Key shown in the terminal <input name="key" type="password" required autocomplete="off">'
                 "</label></p>")
        if deciding:
            # a choice, then a button: the Enter key in a field sends no decision by itself
            body += ('<p><label><input type="radio" name="decision" value="approve">Approve</label>'
                     '<label><input type="radio" name="decision" value="reject">Refuse</label>'
                     "<button>Send the decision</button></p>")
        if trying:
            body += (f'<p><button formaction="/proposal/{number}/dry-run">Dry run</button>'
                     '<span class="muted">asks the target what would change, and changes nothing</span></p>')
        if mode == APPLY and status == "approved":
            body += (f"<p><label>To apply, type the number of this fix ({number})"
                     ' <input name="confirm" inputmode="numeric" maxlength="9" autocomplete="off"></label>'
                     f'<button formaction="/proposal/{number}/apply">Apply</button></p>'
                     '<p class="muted">Applying changes the real system: the dry run is run again, then the fix, '
                     "then its verification.</p>")
        elif mode == DECIDE:
            body += ('<p class="muted">Approving applies nothing: an approved fix is applied with '
                     f"<code>aisec approvals apply {number}</code>.</p>")
        body += "</form>"
    elif status == WITHDRAWN:
        body += ('<p class="muted">Withdrawn: the problem it was for is solved or accepted, or its fix is now another '
                 "one. There is nothing to decide.</p>")
    elif status not in APPLIED:         # a fix that was applied is not decided again
        body += (f'<p class="muted">To decide: <code>aisec approvals approve {number} --by NAME</code> or '
                 f"<code>aisec approvals reject {number} --by NAME</code>.</p>")
    elif not has_rollback(p):           # no button that cannot work
        body += '<p class="muted">This fix was applied. There is no rollback for this kind of fix.</p>'
    elif mode == APPLY and undo:
        body += (f'<form class="decide" method="post" action="/proposal/{number}/rollback-dry-run">'
                 '<p><label>Your name <input name="by" required maxlength="80" autocomplete="name"></label>'
                 '<label>Key shown in the terminal <input name="key" type="password" required autocomplete="off">'
                 "</label></p>"
                 "<p><button>Dry run of the rollback</button>"
                 '<span class="muted">asks the cluster what would change, and changes nothing</span></p>'
                 f"<p><label>To roll back, type the number of this fix ({number})"
                 ' <input name="confirm" inputmode="numeric" maxlength="9" autocomplete="off"></label>'
                 f'<button formaction="/proposal/{number}/rollback">Roll back</button></p>'
                 '<p class="muted">Rolling back changes the real cluster: the dry run is run again, then the '
                 "rollback.</p></form>")
    else:
        body += (f'<p class="muted">This fix was applied. To undo it: <code>aisec approvals rollback {number}</code> '
                 "(its dry run), then the same with <code>--execute</code>.</p>")
    body += "</article>" + _history(kb, number) + "</section>"
    return _page("", "Proposed fix", body, mode)


def _history(kb: KnowledgeBase, number: int) -> str:
    """What the audit trail holds for one fix: who decided, each dry run and what it found, who applied it and what
    the verification said. It is what was done, read again from the knowledge base."""
    rows = []
    for e in kb.events():
        try:
            detail = json.loads(e["detail"]) if isinstance(e["detail"], str) else e["detail"]
        except ValueError:
            continue
        if isinstance(detail, dict) and detail.get("proposal_id") == number:
            said = "; ".join(f"{k}: {v}" for k, v in detail.items() if k != "proposal_id")
            rows.append(f"<tr><td>{_h(_when(e['ts']))}</td><td>{_h(e['agent'])}</td><td>{_h(e['action'])}</td>"
                        f"<td>{_h(said[:400])}</td></tr>")
    if not rows:
        return ""
    return "<h2>What was done</h2>" + _table(["When", "Who or what", "Action", "Detail"], rows[-LISTED:])


def audit(kb: KnowledgeBase, mode: str = READ) -> str:
    events = kb.events()
    shown = events[-LISTED:][::-1]
    body = f"<section><h2>{len(events)} event(s), the latest first</h2>"
    body += _table(["When", "Run", "Agent", "Action", "Detail"],
                   [f"<tr><td>{_h(_when(e['ts']))}</td><td>{_h(e['run_id'] if e['run_id'] is not None else '-')}</td>"
                    f"<td>{_h(e['agent'])}</td><td>{_h(e['action'])}</td><td>{_h(str(e['detail'] or '')[:300])}</td></tr>"
                    for e in shown]) if shown else "<p>Nothing recorded yet.</p>"
    if len(events) > LISTED:
        body += f'<p class="muted">The {LISTED} latest are listed.</p>'
    return _page("/audit", "Audit trail", body + "</section>", mode)


MODULE_ID = re.compile(r"[a-z][a-z0-9-]{0,40}")
MARKS = {"enabled": "on", "available": "available"}


def _module_needs(row) -> str:
    module = row.module
    needs = [f"the program <code>{_h(p.replace('|', ' or '))}</code>" for p in module.programs]
    needs += [f"the Python package <code>{_h(module.package)}</code>"] if module.package else []
    return ", ".join(needs) or "-"


def modules_page(rows, mode: str = READ) -> str:
    """Every module: what it covers, its state in the configuration and on this machine. The page reads; it turns
    nothing on and installs nothing: each module's page gives the command that does."""
    if rows is None:
        body = ("<section><p>The catalogue of modules was not given to this page: start it with "
                "<code>aisec dashboard</code>, or list them with <code>aisec modules</code>.</p></section>")
        return _page("/modules", "Modules", body, mode)
    enabled = sum(bool(r.enabled) for r in rows)
    body = (f"<section><h2>{len(rows)} module(s), {enabled} in your configuration</h2>"
            '<p class="muted">What aisec can watch. This page reads: it turns nothing on and installs nothing. The '
            "page of a module gives the command that writes its configuration, and what it needs.</p>"
            + _table(["Module", "What it covers", "Mode", "State", "Worth adding here"],
                     [f'<tr><td><a href="/module/{_h(r.module.id)}">{_h(r.module.id)}</a></td>'
                      f"<td>{_h(r.module.covers)}</td><td>{_h(r.module.mode)}</td><td>{_h(r.state)}</td>"
                      f"<td>{_h(r.suggested) or '-'}</td></tr>" for r in rows if MODULE_ID.fullmatch(r.module.id)])
            + "</section>")
    return _page("/modules", "Modules", body, mode)


def module_page(rows, module_id: str, mode: str = READ) -> str | None:
    row = next((r for r in rows or () if r.module.id == module_id), None) if MODULE_ID.fullmatch(module_id) else None
    if row is None:
        return None
    m = row.module
    facts = [("Collectors", ", ".join(f"<code>{_h(c)}</code>" for c in m.collectors)),
             ("Mode", _h(m.mode) + (" (<code>authorized: true</code> for a target that is not a lab host: the decision "
                                    "of whoever owns the target, never written for you)" if row.asks_authorization else "")),
             ("Profiles", ", ".join(f"<code>{_h(p)}</code>" for p in m.profiles) or "none: it is added by its id"),
             ("State", _h(row.state) + (" (" + ", ".join(f"<code>{_h(n)}</code>" for n in row.enabled) + ")" if row.enabled else "")),
             ("Needs", _module_needs(row))]
    body = (f"<section><h2>{_h(m.title)}</h2><p>{_h(m.covers)}.</p>"
            + _table(["", ""], [f"<tr><th>{label}</th><td>{value}</td></tr>" for label, value in facts]))
    if row.missing:
        body += "<h3>This installation lacks</h3><ul>" + "".join(f"<li>{_h(lack)}</li>" for lack in row.missing) + "</ul>"
    if m.variables:
        body += ("<h3>Environment variables it reads</h3><p class=\"muted\">Names only: this page never shows a "
                 "value.</p><ul>" + "".join(
                     f"<li><code>{_h(v.name)}</code>: {_h(v.why)}. Least permission: {_h(v.permission)}.</li>"
                     for v in m.variables) + "</ul>")
    if m.notes:
        body += f"<p>{_h(m.notes)}</p>"
    body += ("<h3>Turn it on</h3><p>From a terminal, beside your configuration. It writes the file below and never "
             "replaces one that exists:</p>" + _pre(f"aisec modules enable {m.id}")
             + f"<h3>Its fragment (<code>config.d/{_h(m.file)}</code>)</h3>"
               '<p class="muted">Replace every &lt;...&gt;: aisec does not start while one is left.</p>'
             + _pre(m.fragment.rstrip("\n")) + '<p><a href="/modules">All modules</a></p></section>')
    return _page("", f"Module {m.id}", body, mode)


def render(kb: KnowledgeBase, path: str, mode: str = READ, undo: bool = False, modules=None) -> str | None:
    """The page of a route, or None when there is no such page. The path is the request's, without its query.
    ``mode`` says what the page may do (read, decide, apply): the form of a fix follows it. ``undo``: a fix that was
    applied can be rolled back from its page. ``modules``: the rows of the catalogue (``aisec.catalogue.rows``),
    which the command line computes: this package does not read the configuration."""
    if path == "/":
        return overview(kb, mode)
    if path == "/modules":
        return modules_page(modules, mode)
    if path == "/findings":
        return findings(kb, mode)
    if path == "/proposals":
        return proposals(kb, mode)
    if path == "/audit":
        return audit(kb, mode)
    kind, _, identifier = path[1:].partition("/")
    if kind == "finding":
        return finding(kb, identifier, mode)
    if kind == "proposal":
        return proposal(kb, identifier, mode, undo)
    if kind == "module":
        return module_page(modules, identifier, mode)
    return None


def allowed_hosts(port: int) -> set[str]:
    """The values of ``Host`` a request may carry: the names of the machine itself, with the port of the page."""
    return {f"[{n}]:{port}" if ":" in n else f"{n}:{port}" for n in LOOPBACK}


def allowed_origins(port: int) -> set[str]:
    """The values of ``Origin`` a decision may carry: the page's own addresses."""
    return {f"http://{host}" for host in allowed_hosts(port)}


def server(kb_path: str | Path, host: str = "127.0.0.1", port: int = 8765, decide: bool = False,
           apply=None, rollback=None, modules=None) -> HTTPServer:
    """The server, bound and ready (``serve_forever`` starts it). The knowledge base must exist: it is opened for
    each request, read only, so that a page shows what is there now. It listens on the machine itself only: the page
    has no sign-in, and whoever reaches it reads the findings.

    With ``decide``, a fix that waits can be approved or refused from its page. The key such a request must carry is
    made here and is the server's ``decision_key``: the caller shows it to the person who started the page.

    With ``apply``, an approved fix can be applied from its page, and decisions are on too. ``apply(number, execute,
    who)`` is the function of the command line: without ``execute`` it is the dry run; it raises ``Refused`` when the
    fix is not run and ``Failed`` when the tool fails.
    With ``rollback`` too (it needs ``apply``), a fix that was applied and declares a rollback can be undone from its
    page: ``rollback(number, execute, who)`` is the function of ``aisec approvals rollback``, with the same two
    errors.

    ``modules``: a function that gives the rows of the catalogue of modules, called at each request of the
    "Modules" pages so that they show the configuration and the machine as they are now. Those pages only read."""
    if host not in LOOPBACK:
        raise ValueError(f"the dashboard listens on the machine itself only ({', '.join(LOOPBACK)}), not {host!r}: "
                         "it has no sign-in")
    KnowledgeBase.read_only(kb_path).close()        # FileNotFoundError now, not at the first request
    mode = APPLY if apply is not None else DECIDE if decide else READ
    undo = mode == APPLY and rollback is not None
    key = secrets.token_urlsafe(24) if mode != READ else ""
    running = threading.Lock()      # one fix is tried or applied at a time
    headers = dict(HEADERS)
    if mode != READ:
        # the one form of the page posts to the page itself, and nowhere else
        headers["Content-Security-Policy"] = headers["Content-Security-Policy"].replace(
            "form-action 'none'", "form-action 'self'")
        # with "no-referrer" a browser sends "Origin: null" with the form (seen with a real one), and a decision
        # could not be told from a request that comes from elsewhere. With "same-origin" it says where a request to
        # the page itself comes from, and still says nothing to any other site
        headers["Referrer-Policy"] = "same-origin"

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "aisec-dashboard", ""
        timeout = 15        # a client that connects and sends nothing is let go

        def _send(self, code: int, text: str, kind: str = "text/html; charset=utf-8", location: str = "") -> None:
            data = text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            if location:
                self.send_header("Location", location)
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def _refuse(self, code: int, why: str) -> None:
            self._send(code, why + "\n", "text/plain; charset=utf-8")

        def _for_this_machine(self) -> bool:
            if self.headers.get("Host", "") in allowed_hosts(self.server.server_address[1]):
                return True
            self._refuse(421, "this page answers to the address it listens on")
            return False

        def do_GET(self) -> None:  # noqa: N802 (the name http.server calls)
            if not self._for_this_machine():
                return
            path = self.path.split("?", 1)[0].split("#", 1)[0]
            kb = KnowledgeBase.read_only(kb_path)
            try:
                listed = modules() if modules is not None and path.startswith("/module") else None
                page = render(kb, path, mode, undo, listed)
            finally:
                kb.close()
            if page is None:
                self._refuse(404, "no such page")
            else:
                self._send(200, page)

        def _read_only(self) -> None:
            self._refuse(405, "this page is read only")

        def do_POST(self) -> None:  # noqa: N802
            if mode == READ:
                return self._read_only()
            if not self._for_this_machine():
                return None
            match = ROUTE.match(self.path.split("?", 1)[0])
            if match is None or (match.group(2) != "decide" and mode != APPLY) or (
                    match.group(2).startswith("rollback") and not undo):
                return self._refuse(404, "no such page")
            # a request that says it comes from elsewhere is refused before anything is read
            site, origin = self.headers.get("Sec-Fetch-Site"), self.headers.get("Origin")
            if (site is not None and site != "same-origin") or (
                    origin is not None and origin not in allowed_origins(self.server.server_address[1])):
                return self._refuse(403, "this request does not come from this page: nothing was changed")
            if self.headers.get_content_type() != "application/x-www-form-urlencoded":
                return self._refuse(415, "a decision is sent by the form of the page: nothing was changed")
            length = self.headers.get("Content-Length", "")
            if not NUMBER.match(length) or int(length) > MAX_BODY:
                return self._refuse(413, "this request is larger than a decision: nothing was changed")
            try:
                fields = parse_qs(self.rfile.read(int(length)).decode("utf-8"), keep_blank_values=True, max_num_fields=8)
            except ValueError:
                return self._refuse(400, "this request is not a decision: nothing was changed")

            def one(name: str) -> str:
                values = fields.get(name, [])
                return values[0] if len(values) == 1 else ""

            if not hmac.compare_digest(one("key").encode("utf-8"), key.encode("utf-8")):
                return self._refuse(403, "wrong key: nothing was changed")
            who = " ".join(terminal(one("by")).split())[:80]
            number, action = int(match.group(1)), match.group(2)
            if action == "decide":
                if one("decision") not in ("approve", "reject") or not who:
                    return self._refuse(400, "a decision is to approve or to refuse, with the name of who decides: "
                                             "nothing was changed")
                return self._decide(number, one("decision") == "approve", who)
            if not who:
                return self._refuse(400, "give the name of who asks: nothing was run")
            if action.startswith("rollback"):
                return self._run(number, action == "rollback", one("confirm"), who, undoing=True)
            return self._run(number, action == "apply", one("confirm"), who)

        def _decide(self, number: int, approve: bool, who: str) -> None:
            kb = KnowledgeBase(kb_path)             # for writing, for this request only
            try:
                current = kb.get_proposal(number)
                if current is None:
                    refusal = (404, "no such proposal: nothing was changed")
                elif current["status"] != "pending-approval":
                    refusal = (409, f"proposal {number} is {current['status']}: the page decides a fix that waits for "
                                    "an approval. Nothing was changed")
                else:
                    kb.decide(number, approve=approve, who=who, via="dashboard")
                    refusal = None
            finally:
                kb.close()
            if refusal:
                return self._refuse(*refusal)
            return self._send(303, "", location=f"/proposal/{number}")      # a reload does not decide again

        def _run(self, number: int, execute: bool, confirm: str, who: str, undoing: bool = False) -> None:
            """The dry run of a fix, or the fix itself; with ``undoing``, the dry run of its rollback, or the
            rollback. The function of the command line, for one fix at a time."""
            kb = KnowledgeBase.read_only(kb_path)
            try:
                current = kb.get_proposal(number)
            finally:
                kb.close()
            if current is None:
                return self._refuse(404, "no such proposal: nothing was run")
            if undoing:
                states, why = APPLIED, "only a fix that was applied is rolled back"
            elif execute:
                states, why = ("approved",), "only a fix that was approved is applied"
            else:
                states, why = ("pending-approval", "approved"), "a dry run is for a fix that waits or was approved"
            if current["status"] not in states:
                return self._refuse(409, f"proposal {number} is {current['status']}: {why}. Nothing was run")
            if execute and confirm != str(number):
                return self._refuse(400, f"to {'roll back' if undoing else 'apply'} fix {number}, type its number "
                                         "in the form: nothing was run")
            if not running.acquire(blocking=False):
                return self._refuse(409, "a fix is being tried or applied from this page: wait for it to end. "
                                         "Nothing was run")
            said = None         # answered once the next one can be run: a click right after the answer is not refused
            try:
                (rollback if undoing else apply)(number, execute, who)
            except Refused as exc:
                said = 409, f"refused: {terminal(str(exc))[:600]}. Nothing was run"
            except Failed as exc:
                said = 502, f"the tool failed: {terminal(str(exc))[:1200]}. " + (
                    "It may have failed after changing something: check the target before running it again."
                    if execute else "Nothing was changed: it was a dry run.")
            finally:
                running.release()
            if said:
                return self._refuse(*said)
            return self._send(303, "", location=f"/proposal/{number}")      # what was run is read on the page

        do_PUT = do_PATCH = do_DELETE = _read_only  # noqa: N815

        def log_request(self, code="-", size="-") -> None:
            # the method, the path and the answer, never a query, a header or a body; what a client sent is not
            # trusted in a terminal
            path = str(getattr(self, "path", "")).split("?", 1)[0]
            print("aisec dashboard: " + terminal(f"{getattr(self, 'command', '') or '?'} {path}")[:200]
                  + f" -> {getattr(code, 'value', code)}", file=sys.stderr)

        def log_message(self, format: str, *args) -> None:  # noqa: A002 (the signature http.server calls)
            pass        # a request that could not be read: its answer is logged by log_request, its text is not

    # one thread per request: a browser opens connections ahead of need and leaves them silent, and a server that
    # takes one request at a time would wait for each of them before answering the next page
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    httpd.decision_key = key
    return httpd
