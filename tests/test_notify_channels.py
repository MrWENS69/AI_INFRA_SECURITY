"""Notification transports besides Slack: e-mail (SMTP over TLS) and a generic JSON webhook, chosen per channel
from the environment. SMTP and HTTP are mocked: nothing leaves the machine."""
import smtplib

import pytest

from aisec.agents.notify import NotifyAgent

MESSAGES = [("critical", "*1 new P0 finding(s)*\n• [95] Injected &lt;!channel&gt; title — `x`"),
            ("reports", "*Scan summary*: 3 findings")]


class FakeSession:
    def __init__(self):
        self.posts = []

    def post(self, url, json=None, headers=None, timeout=None):
        self.posts.append((url, json, headers or {}))

        class R:
            def raise_for_status(self):
                pass
        return R()


class FakeSMTP:
    """Stands in for smtplib.SMTP / SMTP_SSL and records what would have been sent."""
    sent, calls = [], []

    def __init__(self, host, port, context=None, timeout=None):
        FakeSMTP.calls.append(("connect", type(self).__name__, host, port, context is not None))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self, context=None):
        FakeSMTP.calls.append(("starttls", context is not None))

    def login(self, user, password):
        FakeSMTP.calls.append(("login", user))

    def send_message(self, msg):
        FakeSMTP.sent.append(msg)


class FakeSMTPSSL(FakeSMTP):
    pass


@pytest.fixture
def smtp(monkeypatch):
    FakeSMTP.sent, FakeSMTP.calls = [], []
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSMTPSSL)
    return FakeSMTP


def test_email_per_channel_over_tls(smtp):
    env = {"AISEC_SMTP_HOST": "smtp.example.com", "AISEC_SMTP_FROM": "aisec@example.com",
           "AISEC_SMTP_USER": "aisec", "AISEC_SMTP_PASSWORD": "from-the-environment",
           "AISEC_EMAIL_TO_CRITICAL": "oncall@example.com, security@example.com", "AISEC_EMAIL_TO": "team@example.com"}
    results = NotifyAgent(env=env, session=FakeSession()).send(MESSAGES)
    assert [(r["channel"], r["transport"], r["sent"]) for r in results] == [("critical", "email", True),
                                                                           ("reports", "email", True)]
    assert ("connect", "FakeSMTPSSL", "smtp.example.com", 465, True) in smtp.calls  # TLS from the start
    first, second = smtp.sent
    assert first["To"] == "oncall@example.com, security@example.com" and second["To"] == "team@example.com"
    assert first["Subject"] == "[aisec] critical: 1 new P0 finding(s)"
    assert "<!channel>" in first.get_content()  # plain text e-mail: shown as text, never interpreted


def test_email_starttls_and_no_plaintext(smtp):
    env = {"AISEC_SMTP_HOST": "smtp.example.com", "AISEC_SMTP_FROM": "aisec@example.com", "AISEC_SMTP_STARTTLS": "1",
           "AISEC_EMAIL_TO": "team@example.com"}
    NotifyAgent(env=env, session=FakeSession()).send(MESSAGES[:1])
    assert smtp.calls[:2] == [("connect", "FakeSMTP", "smtp.example.com", 587, False), ("starttls", True)]


def test_generic_webhook(monkeypatch):
    session = FakeSession()
    env = {"AISEC_WEBHOOK_URL": "https://alerts.example.com/hook", "AISEC_WEBHOOK_CRITICAL": "https://pager.example.com/x",
           "AISEC_WEBHOOK_TOKEN": "from-the-environment"}
    results = NotifyAgent(env=env, session=session).send(MESSAGES)
    assert all(r["transport"] == "webhook" and r["sent"] for r in results)
    (url1, body1, headers1), (url2, body2, _) = session.posts
    assert url1 == "https://pager.example.com/x" and url2 == "https://alerts.example.com/hook"
    assert body1["channel"] == "critical" and body1["source"] == "aisec" and "<!channel>" in body1["text"]
    assert "&lt;!channel&gt;" in body1["slack_text"] and headers1["Authorization"] == "Bearer from-the-environment"


def test_every_configured_transport_and_dry_run(smtp):
    session = FakeSession()
    env = {"SLACK_WEBHOOK_URL": "https://hooks.example.com/slack", "AISEC_WEBHOOK_REPORTS": "https://alerts.example.com/r",
           "AISEC_SMTP_HOST": "smtp.example.com", "AISEC_SMTP_FROM": "aisec@example.com",
           "AISEC_EMAIL_TO_CRITICAL": "oncall@example.com"}
    results = NotifyAgent(env=env, session=session).send(MESSAGES)
    assert sorted((r["channel"], r["transport"]) for r in results) == [
        ("critical", "email"), ("critical", "slack"), ("reports", "slack"), ("reports", "webhook")]
    dry = NotifyAgent(env={}).send(MESSAGES)
    assert [(r["channel"], r["transport"], r["sent"]) for r in dry] == [("critical", None, False),
                                                                       ("reports", None, False)]


def test_a_failing_transport_does_not_stop_the_others(smtp, monkeypatch):
    def boom(self, msg):
        raise smtplib.SMTPRecipientsRefused({})

    monkeypatch.setattr(FakeSMTP, "send_message", boom)
    session = FakeSession()
    env = {"SLACK_WEBHOOK_URL": "https://hooks.example.com/slack", "AISEC_SMTP_HOST": "smtp.example.com",
           "AISEC_SMTP_FROM": "aisec@example.com", "AISEC_EMAIL_TO": "team@example.com"}
    results = NotifyAgent(env=env, session=session).send(MESSAGES[:1])
    assert {(r["transport"], r["sent"]) for r in results} == {("slack", True), ("email", False)}
