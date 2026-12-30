"""Notify Agent: route alerts by severity channel (critical, high, reports, drift) to Slack, e-mail and / or a
generic JSON webhook (see docs/NOTIFICATIONS.md). Every setting comes from the environment, never from files:

  Slack     SLACK_WEBHOOK_<CHANNEL>, fallback SLACK_WEBHOOK_URL
  webhook   AISEC_WEBHOOK_<CHANNEL>, fallback AISEC_WEBHOOK_URL; optional AISEC_WEBHOOK_TOKEN (Authorization: Bearer)
  e-mail    AISEC_SMTP_HOST, AISEC_SMTP_PORT (465 = TLS from the start; with AISEC_SMTP_STARTTLS=1, default 587),
            AISEC_SMTP_USER / AISEC_SMTP_PASSWORD, AISEC_SMTP_FROM, recipients AISEC_EMAIL_TO_<CHANNEL>, fallback
            AISEC_EMAIL_TO (comma-separated); AISEC_EMAIL_ATTACH_REPORT=1 attaches the HTML report to the
            reports e-mail. Mail is never sent without TLS.

A channel goes to every transport configured for it. Without any, the agent only returns the messages it would
have sent (dry run). Scanner text is escaped when the message is built, so no transport can be injected through a
finding title (Slack mentions / links, e-mail headers).
"""
from __future__ import annotations

import html
import logging
import os
import smtplib
import ssl
import time
from email.message import EmailMessage

import requests

from aisec.core import net
from aisec.core.drift import DriftReport
from aisec.core.models import Assessment, Finding
from aisec.core.sanitize import slack

log = logging.getLogger(__name__)


def _plain(text: str) -> str:
    """Slack mrkdwn (entities escaped by aisec.core.sanitize.slack) -> plain text for e-mail and webhooks."""
    return html.unescape(text)


class SlackTransport:
    name = "slack"

    def __init__(self, env: dict, session: requests.Session):
        self.env, self.session = env, session

    def target(self, channel: str) -> str | None:
        return self.env.get(f"SLACK_WEBHOOK_{channel.upper()}") or self.env.get("SLACK_WEBHOOK_URL")

    def deliver(self, channel: str, text: str, attachment=None) -> None:
        self.session.post(self.target(channel), json={"text": text}, timeout=10).raise_for_status()


class WebhookTransport:
    name = "webhook"

    def __init__(self, env: dict, session: requests.Session):
        self.env, self.session = env, session

    def target(self, channel: str) -> str | None:
        return self.env.get(f"AISEC_WEBHOOK_{channel.upper()}") or self.env.get("AISEC_WEBHOOK_URL")

    def deliver(self, channel: str, text: str, attachment=None) -> None:
        headers = {"Authorization": f"Bearer {self.env['AISEC_WEBHOOK_TOKEN']}"} \
            if self.env.get("AISEC_WEBHOOK_TOKEN") else {}
        self.session.post(self.target(channel), json={"source": "aisec", "channel": channel, "text": _plain(text),
                                                      "slack_text": text}, headers=headers, timeout=10).raise_for_status()


class EmailTransport:
    name = "email"

    def __init__(self, env: dict):
        self.env = env

    def target(self, channel: str) -> list[str] | None:
        if not self.env.get("AISEC_SMTP_HOST") or not self.env.get("AISEC_SMTP_FROM"):
            return None
        to = self.env.get(f"AISEC_EMAIL_TO_{channel.upper()}") or self.env.get("AISEC_EMAIL_TO") or ""
        return [a.strip() for a in to.split(",") if a.strip()] or None

    def deliver(self, channel: str, text: str, attachment=None) -> None:
        body = _plain(text)
        msg = EmailMessage()
        first = " ".join(body.splitlines()[0].replace("*", "").split())[:120] if body else channel
        msg["Subject"] = f"[aisec] {channel}: {first}"  # one line: CR / LF can never reach the headers
        msg["From"] = self.env["AISEC_SMTP_FROM"]
        msg["To"] = ", ".join(self.target(channel))
        msg.set_content(body)
        if attachment is not None and self.env.get("AISEC_EMAIL_ATTACH_REPORT", "").lower() in ("1", "true", "yes"):
            msg.add_attachment(attachment.read_bytes(), maintype="text", subtype="html", filename=attachment.name)
        context = ssl.create_default_context()
        starttls = self.env.get("AISEC_SMTP_STARTTLS", "").lower() in ("1", "true", "yes")
        port = int(self.env.get("AISEC_SMTP_PORT") or (587 if starttls else 465))
        if starttls:
            server = smtplib.SMTP(self.env["AISEC_SMTP_HOST"], port, timeout=20)
            server.starttls(context=context)  # raises if the server does not offer TLS: no plaintext fallback
        else:
            server = smtplib.SMTP_SSL(self.env["AISEC_SMTP_HOST"], port, context=context, timeout=20)
        with server:
            if self.env.get("AISEC_SMTP_USER"):
                server.login(self.env["AISEC_SMTP_USER"], self.env.get("AISEC_SMTP_PASSWORD", ""))
            server.send_message(msg)


class NotifyAgent:
    name = "notify"

    def __init__(self, env: dict | None = None, session: requests.Session | None = None):
        self.env = env if env is not None else dict(os.environ)
        self.session = session or net.Session()
        self.transports = [SlackTransport(self.env, self.session), WebhookTransport(self.env, self.session),
                           EmailTransport(self.env)]
        self._summary: tuple[str, float] | None = None       # the last summary that was delivered, and when

    def webhook(self, channel: str) -> str | None:
        return self.transports[0].target(channel)

    def build(self, ranked: list[tuple[Finding, Assessment]], drift: DriftReport, summary: dict) -> list[tuple[str, str]]:
        messages: list[tuple[str, str]] = []
        fresh = drift.new if not drift.is_baseline else {f.fingerprint for f, a in ranked if a.priority == "P0"}
        for channel, priority in (("critical", "P0"), ("high", "P1")):
            items = [(f, a) for f, a in ranked if a.priority == priority and f.fingerprint in fresh]
            if items:
                lines = [f"*{len(items)} new {priority} finding(s)*"]
                for f, a in items[:10]:
                    # scanner text is escaped: no <!channel>, <@user> or <url|label> injection
                    lines.append(f"• [{a.score}] {slack(f.title, 150)} — `{slack(f.resource, 120)}` ({slack(f.source)})")
                messages.append((channel, "\n".join(lines)))
        for f, a in ranked:
            if f.source != "attack-path" or f.fingerprint not in fresh or a.priority not in ("P0", "P1"):
                continue
            labels = f.raw.get("labels") or {}
            chain = " → ".join(slack(labels.get(n, n), 60) for n in f.raw.get("path", []))
            fixes = [e["fix"] for e in f.raw.get("edges", []) if e.get("fix")]
            lines = [f"*New attack path* ({f.severity.label}, {len(f.raw.get('edges', []))} steps): {chain}"]
            if fixes:
                lines.append(f"Break it at the cheapest step: {slack(fixes[0], 200)}")
            messages.append(("critical" if a.priority == "P0" else "high", "\n".join(lines)))
        if not drift.is_baseline and (drift.new or drift.resolved):
            messages.append(("drift", f"*Drift*: {len(drift.new)} new, {len(drift.resolved)} resolved since run {drift.previous_run}"))
        p = summary["by_priority"]
        unread = len(summary.get("ingest_errors") or [])           # "0 findings" alone would read as a clean result
        messages.append(("reports", f"*Scan summary*: {summary['total']} findings · P0 {p['P0']} · P1 {p['P1']} · "
                                    f"{summary['proposals']['pending_approval']} fix(es) waiting for approval"
                                    + (f" · {unread} input(s) could not be read: not everything was looked at" if unread else "")))
        return messages

    def intel_messages(self, events: list[dict], titles: dict[str, str]) -> list[tuple[str, str]]:
        """Research Agent events (CVE entered KEV, weaponized exploit published, EPSS crossed a threshold) on open
        findings."""
        kev = [e for e in events if e["change"] == "kev"]
        exploit = [e for e in events if e["change"] == "exploit"]
        epss = [e for e in events if e["change"] == "epss"]
        messages = []
        for channel, items, head in (("critical", kev, "now exploited in the wild (CISA KEV)"),
                                     ("high", exploit, "now have a weaponized public exploit"),
                                     ("high", epss, "exploitation now likely (EPSS)")):
            if items:
                lines = [f"*{len(items)} CVE(s) in open findings {head}*"]
                for e in items[:10]:
                    what = slack(titles.get(e["findings"][0], ""), 120)
                    score = (f" EPSS {e['before']} -> {e['after']}" if e["change"] == "epss"
                             else f" ({slack(e['after'], 80)})" if e["change"] == "exploit" else "")
                    lines.append(f"• {slack(e['cve'])}{score} — {len(e['findings'])} finding(s), e.g. {what}")
                messages.append((channel, "\n".join(lines)))
        return messages

    def send(self, messages: list[tuple[str, str]], attachments: dict | None = None) -> list[dict]:
        """One result per message and transport ({channel, transport, sent, text}); one dry-run result per message
        when no transport is configured for its channel."""
        results = []
        for channel, text in messages:
            configured = [t for t in self.transports if t.target(channel)]
            for t in configured:
                sent = False
                try:
                    attachment = (attachments or {}).get(channel)
                    t.deliver(channel, text, attachment if attachment and attachment.exists() else None)
                    sent = True
                except (requests.RequestException, smtplib.SMTPException, OSError) as exc:
                    log.warning("%s %s: %s", t.name, channel, exc)
                results.append({"channel": channel, "transport": t.name, "sent": sent, "text": text})
            if not configured:
                results.append({"channel": channel, "transport": None, "sent": False, "text": text})
        return results

    def run(self, ranked, drift, summary, attachments: dict | None = None, same_summary_after: float = 0) -> list[dict]:
        """``same_summary_after``: the seconds before a summary that says what the last one said is sent again. A program
        that looks every hour sent 24 a day, and nobody reads the one that matters among them (#1)."""
        messages = self.build(ranked, drift, summary)
        text = next(text for channel, text in reversed(messages) if channel == "reports")
        now = time.time()
        if (self._summary is not None and self._summary[0] == text and len(messages) == 1
                and 0 <= now - self._summary[1] < same_summary_after):        # a clock set back does not silence it
            return []
        results = self.send(messages, attachments)
        if any(r["sent"] for r in results if r["channel"] == "reports"):      # one that failed is sent by the next run
            self._summary = (text, now)
        return results
