"""A local web page to read what aisec knows: the last run, the open findings, the proposed fixes, the audit trail
(#420, step 1: read only).

Served with the standard library and nothing else. The page is one person's local tool: it listens on the machine
itself, answers ``GET`` on a handful of routes it knows, serves no file, and opens the knowledge base so that it
cannot be written. Python's documentation says of ``http.server`` that it "is not recommended for production. It
only implements basic security checks", so the rest is done here: a request whose ``Host`` is not the address the
page listens on is refused (a page elsewhere cannot reach it through a name that points to this machine), and every
answer forbids embedding it and loading anything from outside.

Everything a scanner or a scanned system wrote is escaped, as in the report. The links of the page are built from
its own routes and from an identifier that is checked (hexadecimal, or a number), never from such text.
"""
from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from aisec.core.kb import KnowledgeBase
from aisec.core.models import Severity
from aisec.core.sanitize import terminal
from aisec.exports.i18n import Words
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
LISTED = 200        # rows shown in a list; what is beyond is counted and said
_NAV_CSS = """.menu{display:flex;flex-wrap:wrap;gap:.3em .5em;margin:0 0 1.1em;font-size:14px}
.menu a,.menu b{border:1px solid var(--line);border-radius:999px;padding:.2em .85em;background:var(--surface);
text-decoration:none;color:var(--ink)}.menu b{border-color:var(--ink)}a{color:var(--link)}
.readonly{color:var(--muted);font-size:13px;margin:.25em 0 0}"""


def _when(ts) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if ts else "-"


def _page(w: Words, current: str, title: str, body: str) -> str:
    menu = (("/", w("Overview")), ("/findings", w("Findings")), ("/proposals", w("Proposed fixes")),
            ("/audit", w("Audit trail")))
    links = "".join(f"<b>{label}</b>" if route == current else f'<a href="{route}">{label}</a>' for route, label in menu)
    return "\n".join((
        "<!DOCTYPE html>", f'<html lang="{w.lang}"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>aisec - {title}</title><style>{_CSS}{_NAV_CSS}</style></head><body><main>",
        f'<header><p class="brand">aisec</p><h1>{title}</h1>'
        f'<p class="readonly">{w("Read only: nothing is changed from this page.")}'
        + (f" {w.note}" if w.note else "") + "</p></header>",
        f'<p class="menu">{links}</p>', body, "</main></body></html>"))


def overview(kb: KnowledgeBase, w: Words) -> str:
    run = kb.last_run()
    if run is None:
        return _page(w, "/", w("Overview"), "<section><p>" + w("No run has finished yet: nothing to show.") + "</p></section>")
    s = run["summary"]
    sev = s.get("by_severity") or {}
    priorities = s.get("by_priority") or {}
    drift = s.get("drift") or {}
    proposals = s.get("proposals") or {}
    body = ('<p class="muted">' + w("Last run: {run}, finished {date}, from: {sources}", run=_h(run["id"]),
                                    date=_h(_when(run["finished_at"])),
                                    sources=_h(", ".join(run["sources"])) or w("no sources")) + "</p>"
            + '<div class="tiles">'
            + "".join(f'<div class="tile {k}"><span class="num">{_h(sev.get(k, 0))}</span>'
                      f'<span class="lab">{_h(w.severity(k).capitalize())}</span></div>' for k in SEVERITIES)
            + f'<div class="tile total"><span class="num">{_h(s.get("total", 0))}</span>'
              f'<span class="lab">{w("Total")}</span></div></div>'
            + '<div class="facts">'
            + f'<div class="fact"><h3>{w("Priorities")}</h3>'
            + _stats([(k, _h(priorities.get(k, 0))) for k in ("P0", "P1", "P2", "P3")], lead=0) + "</div>"
            + f'<div class="fact"><h3>{w("Drift")}</h3>'
            + (f"<p>{w('First run for these sources (baseline).')}</p>" if not drift.get("previous_run") else
               _stats([(w("New"), _h(drift.get("new", 0))), (w("Resolved"), _h(drift.get("resolved", 0))),
                       (w("Persisting"), _h(drift.get("persisting", 0)))], lead=0)
               + f"<p>{w('Since run {run}.', run=_h(drift.get('previous_run')))}</p>") + "</div>"
            + f'<div class="fact"><h3>{w("Remediations")}</h3>'
            + _stats([(w("Waiting for approval"), _h(proposals.get("pending_approval", 0))),
                      (w("Auto-approved"), _h(proposals.get("auto_approved", 0)))]) + "</div></div>")
    urgent = [f for f in kb.open_overview() if f["priority"] in ("P0", "P1")][:10]
    if urgent:
        body += f"<section><h2>{w('Act now (P0 / P1)')}</h2>" + _findings_table(urgent, w) + "</section>"
    return _page(w, "/", w("Overview"), body)


def _findings_table(rows: list[dict], w: Words) -> str:
    return _table(
        [w("Priority"), w("Score"), w("Severity"), w("Title"), w("Resource"), w("Source")],
        [f'<tr><td>{_h(f["priority"] or "-")}</td><td class="n">{_h(f["score"] if f["score"] is not None else "-")}</td>'
         f"<td>{_badge(Severity(f['severity']).label, w)}</td>"
         f'<td><a href="/finding/{f["fingerprint"]}">{_h(f["title"])}</a></td>'
         f"<td><code>{_h(f['resource'])}</code></td><td>{_h(f['source'])}</td></tr>"
         for f in rows if FINGERPRINT.match(str(f["fingerprint"]))], numeric=(1,))


def findings(kb: KnowledgeBase, w: Words) -> str:
    rows = kb.open_overview()
    body = "<section><h2>" + w("{count} open finding(s)", count=len(rows)) + "</h2>"
    body += _findings_table(rows[:LISTED], w) if rows else "<p>" + w("No open finding.") + "</p>"
    if len(rows) > LISTED:
        body += '<p class="muted">' + w("The {listed} most urgent are listed.", listed=LISTED) + "</p>"
    return _page(w, "/findings", w("Findings"), body + "</section>")


def finding(kb: KnowledgeBase, w: Words, fingerprint: str) -> str | None:
    f = kb.get_finding(fingerprint) if FINGERPRINT.match(fingerprint) else None
    if f is None:
        return None
    row = next((r for r in kb.open_overview() if r["fingerprint"] == fingerprint), None)
    level = f.severity.label if f.severity.label in SEVERITIES else "info"
    body = (f'<section><article class="card {level}"><h3>'
            + (f'<span class="prio">{_h(row["priority"])}</span> ' if row and row["priority"] else "")
            + f"{_badge(f.severity.label, w)} {_h(f.title)}</h3><dl>"
            f"<dt>{w('Resource:')}</dt><dd><code>{_h(f.resource)}</code>"
            + (f" ({_h(f.location)})" if f.location and f.location != f.resource else "") + "</dd>"
            f"<dt>{w('Source / rule:')}</dt><dd>{_h(f.source)} / <code>{_h(f.rule_id)}</code>"
            + (" &middot; " + w("risk score {score}/100", score=_h(row["score"])) if row and row["score"] is not None else "")
            + "</dd>")
    if row and row["reasons"]:
        reasons = json.loads(row["reasons"]) if str(row["reasons"]).startswith("[") else [row["reasons"]]
        body += f"<dt>{w('Why this priority:')}</dt><dd>{_h('; '.join(map(str, reasons)))}</dd>"
    if f.description:
        body += f"<dt>{w('Risk:')}</dt><dd>{_h(f.description[:2000])}</dd>"
    if f.remediation:
        body += f"<dt>{w('Fix:')}</dt><dd>{_h(f.remediation[:2000])}</dd>"
    if row:
        body += (f"<dt>{w('Seen:')}</dt><dd>" + w("first in run {first}, last in run {last}",
                                                   first=_h(row["first_seen_run"]), last=_h(row["last_seen_run"])) + "</dd>")
    else:
        body += f"<dt>{w('State:')}</dt><dd>{w('not open any more')}</dd>"
    body += "</dl></article>"
    fixes = kb.proposals_of(fingerprint)
    if fixes:
        body += f"<h2>{w('Proposed fixes')}</h2>" + _proposals_table(fixes, w)
    return _page(w, "", w("Finding"), body + "</section>")


def _proposals_table(rows: list[dict], w: Words) -> str:
    return _table(
        ["#", w("State"), w("Kind"), w("Destructive"), w("Title"), w("Decided by")],
        [f'<tr><td class="n"><a href="/proposal/{int(p["id"])}">{int(p["id"])}</a></td><td>{_h(p["status"])}</td>'
         f"<td>{_h(p['policy_kind'] or w('manual'))}</td><td>{w('yes') if p['destructive'] else w('no')}</td>"
         f"<td>{_h(p['title'])}</td><td>{_h(p.get('decided_by') or '-')}</td></tr>" for p in rows], numeric=(0,))


def proposals(kb: KnowledgeBase, w: Words) -> str:
    rows = kb.proposals()
    waiting = [p for p in rows if p["status"] == "pending-approval"]
    body = "<section><h2>" + w("{count} waiting for approval", count=len(waiting)) + "</h2>"
    body += "<p>" + w("Destructive changes are never applied automatically. Review with "
                      "<code>aisec approvals list</code>.") + "</p>"
    body += _proposals_table(waiting[:LISTED], w) if waiting else ""
    others = [p for p in rows if p["status"] != "pending-approval"]
    body += "</section>"
    if others:
        body += ("<section><h2>" + w("{count} other proposed fix(es)", count=len(others)) + "</h2>"
                 + _proposals_table(others[-LISTED:], w) + "</section>")
    return _page(w, "/proposals", w("Proposed fixes"), body)


def proposal(kb: KnowledgeBase, w: Words, number: str) -> str | None:
    p = kb.get_proposal(int(number)) if NUMBER.match(number) else None
    if p is None:
        return None
    approval = w("requires approval (destructive)") if p.get("destructive") else w("safe to apply")
    body = (f'<section><article class="card"><h3>#{int(p["id"])} {_h(p.get("title"))}</h3><dl>'
            f"<dt>{w('State:')}</dt><dd>{_h(p.get('status'))} &middot; {approval}</dd>"
            f"<dt>{w('Kind:')}</dt><dd>{_h(p.get('policy_kind') or w('manual'))}</dd>")
    if p.get("summary"):
        body += f"<dt>{w('Summary:')}</dt><dd>{_h(p['summary'])}</dd>"
    if p.get("steps"):
        body += (f"<dt>{w('Steps:')}</dt><dd><ul>" + "".join(f"<li>{_h(step)}</li>" for step in p["steps"])
                 + "</ul></dd>")
    if p.get("verify"):
        body += f"<dt>{w('Verify:')}</dt><dd>{_h(p['verify'])}</dd>"
    if p.get("explanation"):
        body += f"<dt>{w('Explanation (LLM-generated, unverified):')}</dt><dd>{_h(p['explanation'])}</dd>"
    fingerprint = str(p.get("fingerprint") or "")
    if FINGERPRINT.match(fingerprint):
        body += f'<dt>{w("Finding")}</dt><dd><a href="/finding/{fingerprint}">{fingerprint}</a></dd>'
    body += "</dl>"
    if p.get("policy"):
        body += f"<details open><summary>{w('Proposed policy')}</summary>{_pre(p['policy'])}</details>"
    body += ('<p class="muted">' + w("To decide: <code>aisec approvals approve {id} --by NAME</code> or "
                                     "<code>aisec approvals reject {id} --by NAME</code>.", id=int(p["id"])) + "</p>"
             "</article></section>")
    return _page(w, "", w("Proposed fix"), body)


def audit(kb: KnowledgeBase, w: Words) -> str:
    events = kb.events()
    shown = events[-LISTED:][::-1]
    body = "<section><h2>" + w("{count} event(s), the latest first", count=len(events)) + "</h2>"
    body += _table([w("When"), w("Run"), w("Agent"), w("Action"), w("Detail")],
                   [f"<tr><td>{_h(_when(e['ts']))}</td><td>{_h(e['run_id'] if e['run_id'] is not None else '-')}</td>"
                    f"<td>{_h(e['agent'])}</td><td>{_h(e['action'])}</td><td>{_h(str(e['detail'] or '')[:300])}</td></tr>"
                    for e in shown]) if shown else "<p>" + w("Nothing recorded yet.") + "</p>"
    if len(events) > LISTED:
        body += '<p class="muted">' + w("The {listed} latest are listed.", listed=LISTED) + "</p>"
    return _page(w, "/audit", w("Audit trail"), body + "</section>")


def render(kb: KnowledgeBase, w: Words, path: str) -> str | None:
    """The page of a route, or None when there is no such page. The path is the request's, without its query."""
    if path == "/":
        return overview(kb, w)
    if path == "/findings":
        return findings(kb, w)
    if path == "/proposals":
        return proposals(kb, w)
    if path == "/audit":
        return audit(kb, w)
    kind, _, identifier = path[1:].partition("/")
    if kind == "finding":
        return finding(kb, w, identifier)
    if kind == "proposal":
        return proposal(kb, w, identifier)
    return None


def allowed_hosts(port: int) -> set[str]:
    """The values of ``Host`` a request may carry: the names of the machine itself, with the port of the page."""
    return {f"[{n}]:{port}" if ":" in n else f"{n}:{port}" for n in LOOPBACK}


def server(kb_path: str | Path, host: str = "127.0.0.1", port: int = 8765, lang: str | None = "en") -> HTTPServer:
    """The server, bound and ready (``serve_forever`` starts it). The knowledge base must exist: it is opened for
    each request, read only, so that a page shows what is there now. It listens on the machine itself only: the page
    has no sign-in, and whoever reaches it reads the findings."""
    if host not in LOOPBACK:
        raise ValueError(f"the dashboard listens on the machine itself only ({', '.join(LOOPBACK)}), not {host!r}: "
                         "it has no sign-in")
    KnowledgeBase.read_only(kb_path).close()        # FileNotFoundError now, not at the first request
    words = Words(lang)

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "aisec-dashboard", ""

        def _send(self, code: int, text: str, kind: str = "text/html; charset=utf-8") -> None:
            data = text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            for name, value in HEADERS.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802 (the name http.server calls)
            if self.headers.get("Host", "") not in allowed_hosts(self.server.server_address[1]):
                self._send(421, "this page answers to the address it listens on\n", "text/plain; charset=utf-8")
                return
            path = self.path.split("?", 1)[0].split("#", 1)[0]
            kb = KnowledgeBase.read_only(kb_path)
            try:
                page = render(kb, words, path)
            finally:
                kb.close()
            if page is None:
                self._send(404, "no such page\n", "text/plain; charset=utf-8")
            else:
                self._send(200, page)

        def _read_only(self) -> None:
            self._send(405, "this page is read only\n", "text/plain; charset=utf-8")

        do_POST = do_PUT = do_PATCH = do_DELETE = _read_only  # noqa: N815

        def log_message(self, format: str, *args) -> None:  # noqa: A002 (the signature http.server calls)
            # the method and the path, never a query or a header; what a client sent is not trusted in a terminal
            print("aisec dashboard: " + terminal(f"{self.command} {str(self.path).split('?', 1)[0]}")[:200], file=sys.stderr)

    return HTTPServer((host, port), Handler)
