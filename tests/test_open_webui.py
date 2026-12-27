"""The audit log of Open WebUI (ATLAS AML.T0092). ``audit.jsonl`` was written by Open WebUI 0.14.3, not by hand:

- wens signs in with a browser, writes, edits an answer, edits a question and deletes one, in the real page;
- wens signs in from a phone on another network, writes, and deletes a message;
- somebody with the token of the browser's session, from elsewhere and without signing in, writes, edits and deletes;
- another account tries to delete that chat and to edit a message of it, and is refused (404, 401);
- an administrator edits a message of it.

The names and the addresses of the accounts were changed afterwards, and nothing else.

``audit-default-settings.jsonl`` is the same application with AUDIT_EXCLUDED_PATHS left as it is shipped: a chat was
created, answered, edited and deleted, and the log holds the two sign-ins alone.
"""
import json
import zipfile
from pathlib import Path

import pytest

from aisec import collect, ingest
from aisec.core import taxonomy
from aisec.core.kb import KnowledgeBase
from aisec.core.models import Severity
from aisec.ingest import open_webui
from aisec.orchestrator import Config

FOLDER = Path(__file__).parent / "fixtures" / "open-webui"
RECORDS = [json.loads(line) for line in (FOLDER / "audit.jsonl").read_text().splitlines()]
THIEF, PHONE, DESK = "203.0.113.50", "198.51.100.77", "198.51.100.20"


def _by_rule(records):
    return {f.rule_id: f for f in open_webui.parse(records)}


def test_the_stolen_session_and_the_administrator_are_told_and_nobody_else():
    findings = ingest.load_file(FOLDER / "audit.jsonl")
    assert sorted((f.rule_id, f.severity, f.resource, f.location) for f in findings) == [
        ("chat-history-other-account", Severity.MEDIUM, "open-webui-account:wens@example.com", "admin@example.com"),
        ("chat-history-other-client", Severity.HIGH, "open-webui-account:wens@example.com", THIEF)]
    (stolen,) = [f for f in findings if f.rule_id == "chat-history-other-client"]
    assert "Python-urllib" in stolen.description and "edited a message, deleted a message" in stolen.description
    assert "never signed in" in stolen.description and stolen.raw["requests"] == 2
    said = " ".join(f.title + f.description for f in findings)
    assert PHONE not in said and "other@" not in said       # the phone signed in; what was refused changed nothing


def test_both_rules_carry_the_atlas_technique():
    for rule in ("chat-history-other-client", "chat-history-other-account"):
        assert taxonomy.lookup(rule)[2] == ("AML.T0092",) and taxonomy.AI_RULE.search(rule)


def _moved(address=None, agent=None, drop=lambda r: False):
    """The records with the thief's address or program replaced."""
    out = []
    for r in RECORDS:
        if drop(r):
            continue
        r = dict(r)
        if r["source_ip"] == THIEF:
            r.update({k: v for k, v in (("source_ip", address), ("user_agent", agent)) if v})
        out.append(r)
    return out


def test_a_known_address_or_a_known_program_is_not_another_client():
    browser = next(r["user_agent"] for r in RECORDS if r["source_ip"] == DESK)
    assert "chat-history-other-client" not in _by_rule(_moved(address=DESK))
    assert "chat-history-other-client" not in _by_rule(_moved(agent=browser))
    # the same browser one version later, on another network
    assert "HeadlessChrome/158.0.8127.88" in browser
    assert "chat-history-other-client" not in _by_rule(_moved(agent=browser.replace("158.0.8127.88", "159.0.9000.10")))


def test_a_session_resumed_by_a_browser_is_low_and_a_deletion_alone_is_medium():
    edit = [r for r in RECORDS if r["source_ip"] == THIEF and r["verb"] == "POST" and "/messages/" in r["request_uri"]]
    assert len(edit) == 1
    assert _by_rule([r for r in RECORDS if r not in edit])["chat-history-other-client"].severity == Severity.MEDIUM
    resumed = {**edit[0], "request_uri": "https://chat.example.com/api/v1/auths/sessions/refresh/browser",
               "timestamp": edit[0]["timestamp"] - 1}
    finding = _by_rule(RECORDS + [resumed])["chat-history-other-client"]
    assert finding.severity == Severity.LOW and "signed in before the log begins" in finding.description


def test_an_account_whose_sign_ins_are_not_in_the_log_is_said_not_accused():
    found = _by_rule([r for r in RECORDS if not (r["user"]["name"] == "wens" and "/auths/signin" in r["request_uri"])])
    assert "chat-history-other-client" not in found
    assert "no sign-in of wens@example.com" in found["not-tested:chat-history"].description


def test_one_address_for_everybody_is_said():
    found = _by_rule([{**r, "source_ip": "192.0.2.1"} for r in RECORDS])
    assert set(found) == {"chat-history-other-account", "not-tested:chat-history"}
    assert "one address (192.0.2.1)" in found["not-tested:chat-history"].description


def test_the_default_settings_are_not_a_history_nobody_touched():
    (finding,) = ingest.load_file(FOLDER / "audit-default-settings.jsonl")
    assert finding.rule_id == "not-tested:chat-history" and "AUDIT_EXCLUDED_PATHS" in finding.description


def test_the_chat_belongs_to_who_used_it_first():
    """An administrator who edits a message of a chat of their own, which somebody else opened later."""
    admin = next(r for r in RECORDS if r["user"]["name"] == "admin" and "/messages/" in r["request_uri"])
    chat = admin["request_uri"].split("/messages/")[0]
    first = {**admin, "request_uri": chat + "/view", "timestamp": RECORDS[0]["timestamp"]}
    assert "chat-history-other-account" not in _by_rule([first] + RECORDS)


@pytest.mark.parametrize("verb,path,change", [
    ("DELETE", "/api/v1/chats/", "all-deleted"), ("DELETE", "/api/v1/chats", "all-deleted"),
    ("DELETE", "/api/v1/chats/{c}", "chat-deleted"), ("POST", "/api/v1/chats/{c}", "saved"),
    ("POST", "/api/v1/chats/{c}/messages/{c}", "edited"), ("DELETE", "/api/v1/chats/{c}/messages/{c}", "deleted"),
    ("POST", "/api/v1/chats/{c}/view", None), ("POST", "/api/v1/chats/new", None), ("DELETE", "/api/v1/chats/share/all", None),
    ("DELETE", "/api/v1/chats/{c}/tags", None), ("POST", "/api/v1/chats/{c}/messages/{c}/event", None)])
def test_what_each_request_does_to_a_history(verb, path, change):
    found = open_webui._change(verb, path.replace("{c}", "c3025b3a-5c45-4298-bf67-ca59e1a35617"))
    assert (found and found[0]) == change


def test_the_collector_reads_the_older_parts_and_keeps_no_text(tmp_path):
    lines = [json.dumps({**r, "request_object": "a private question", "response_object": "its answer"}) for r in RECORDS]
    logs = tmp_path / "data"
    logs.mkdir()
    # as the rotation of Open WebUI names and packs them
    with zipfile.ZipFile(logs / "audit.2026-12-27_17-21-00_000000.log.zip", "w") as z:
        z.writestr("audit.2026-12-27_17-21-00_000000.log", "\n".join(lines[:20]) + "\n")
    (logs / "audit.log").write_text("\n".join(lines[20:]) + "\n" + lines[0][:40])       # and a line being written
    cfg = Config(out_dir=str(tmp_path / "out"), kb_path=str(tmp_path / "kb.db"),
                 collect=[{"kind": "open-webui-log", "path": str(logs / "audit.log"), "every_hours": 24}])
    kb = KnowledgeBase(cfg.kb_path)
    for _ in range(2):                                                                  # whole at each run
        (written,) = collect.run_collectors(cfg, kb, force=True)
        text = Path(written).read_text()
        assert "private" not in text and "its answer" not in text and "/view" not in text
        assert {f.rule_id for f in ingest.load_file(written)} == {"chat-history-other-client", "chat-history-other-account"}
    (logs / "audit.log").unlink()
    assert collect.run_collectors(cfg, kb, force=True) == []                            # an error of the collector, said
    assert "audit.log" in collect.health(cfg, kb)[0]["error"]
