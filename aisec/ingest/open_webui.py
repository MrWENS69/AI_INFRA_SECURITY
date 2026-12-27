"""The audit log of Open WebUI: who changed the history of a conversation, and from where.

MITRE ATLAS AML.T0092 (Manipulate User LLM Chat History): "Adversaries may manipulate a user's large language model
(LLM) chat history to cover the tracks of their malicious behavior", by deleting or editing messages, which "is
feasible if the adversary has the victim's authentication tokens for the backend LLM service or if they have direct
access to the victim's chat interface". Whoever sits at the victim's own browser looks like the victim in a log. A
stolen token does not: it is used from elsewhere, and it never signs in.

Open WebUI writes one JSON object per request (``AUDIT_LOG_LEVEL``, ``NONE`` unless it is set). The level
``METADATA`` is enough here: who, when, which request, from which address, with which program. It holds no text of a
conversation, and the texts that the other levels add are dropped as soon as the file is read. Read in the records and
in the source of Open WebUI 0.14.3:

- ``AUDIT_EXCLUDED_PATHS`` leaves ``/chats``, ``/chat`` and ``/folders`` out unless it is changed: with the default,
  the log shows who signed in and nothing of the conversations. That is said (``not-tested:chat-history``);
- the page saves an edited answer with ``POST /api/v1/chats/<chat>`` (which also renames a chat: the log does not say
  which of the two), the API edits one with ``POST /api/v1/chats/<chat>/messages/<message>``, and both delete one with
  ``DELETE`` on that address;
- sign-ins with a password (``/api/v1/auths/signin``, ``/signup``, ``/mfa``) are always recorded; those through LDAP
  or an identity provider are not;
- an administrator may change the messages of another account's chat (``ENABLE_ADMIN_CHAT_ACCESS``), any other account
  may not;
- ``source_ip`` is what the proxy in front hands on (``X-Forwarded-For``). A client that reaches Open WebUI without
  passing by a proxy that overwrites that header writes there what it likes.

Two findings:

- ``chat-history-other-client``: messages or chats of an account were changed or deleted by a client whose address and
  whose program the account uses nowhere else in the log, and which never signed in while the account's sign-ins are
  recorded. Both must be unknown: a laptop on another network keeps its browser. The numbers of the versions are left
  aside: a browser updated in between is the same one;
- ``chat-history-other-account``: an administrator changed messages of a chat, or deleted it, that another account had
  used first.
"""
from __future__ import annotations

import json
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from aisec.core.models import Finding, Severity
from aisec.core.targets import whole

from . import _logs

SOURCE = "open-webui-audit"
_KEYS = {"audit_level", "verb", "request_uri", "source_ip", "user_agent"}
_KEPT = ("timestamp", "user", "audit_level", "verb", "request_uri", "response_status_code", "source_ip", "user_agent")
_ID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
_CHATS = re.compile(rf"/api/v1/chats(?:/(?P<chat>{_ID})(?P<rest>/.*)?)?/?$")
_CHAT_REQUEST = re.compile(r"/api/(?:v1/)?chats?(?:/|$)")
_MESSAGE = re.compile(r"/messages/[^/]+/?$")
_SIGN_IN = re.compile(r"/api/v1/auths/(?:signin|signup|mfa)\b")
_RESUMED = re.compile(r"/api/v1/auths/sessions/refresh/browser/?$")
#: What a request does to a history, in the words of the finding.
_WORDS = {"edited": "edited a message", "deleted": "deleted a message", "saved": "saved a chat again (an edited message, "
          "or its title)", "chat-deleted": "deleted a chat", "all-deleted": "deleted every chat"}


def _is_record(r) -> bool:
    return isinstance(r, dict) and _KEYS <= set(r)


def detect(data) -> bool:
    found = _logs.entries(data)[:20]
    return bool(found) and all(_is_record(r) for r in found)


def slim(record: dict) -> dict:
    """The record without the bodies of the request and of the answer, which hold what people wrote."""
    return {k: record.get(k) for k in _KEPT}


def read(path: str | Path) -> list[dict]:
    """The log and the older parts that its rotation left beside it (``audit.<date>.log.zip``), oldest first."""
    path = Path(path)
    texts = []
    for part in sorted(path.parent.glob(f"{path.stem}.*{path.suffix}.zip")):
        with zipfile.ZipFile(part) as z:
            for info in z.infolist():
                if info.file_size > _logs.MAX_BYTES:
                    raise ValueError(f"{part.name}: more than {_logs.MAX_BYTES >> 20} MiB once expanded")
                texts.append(z.read(info))
    texts.append(whole(path))
    out = []
    for text in texts:
        for line in text.decode("utf-8", errors="replace").split("\n"):
            try:
                record = json.loads(line) if line.startswith("{") else None
            except ValueError:                      # the line being written: the next run reads it whole
                continue
            if _is_record(record):
                out.append(slim(record))
    return out


def _change(verb: str, path: str) -> tuple[str, str] | None:
    """(what it does to a history, the chat) of a request, or None when it changes no history."""
    m = _CHATS.search(path)
    if not m:
        return None
    chat, rest = m["chat"] or "", (m["rest"] or "").rstrip("/")
    if not chat:
        return ("all-deleted", "") if verb == "DELETE" and not rest else None
    if _MESSAGE.match(rest):
        return {"POST": ("edited", chat), "DELETE": ("deleted", chat)}.get(verb)
    if not rest:
        return {"POST": ("saved", chat), "DELETE": ("chat-deleted", chat)}.get(verb)
    return None


def _program(agent: str) -> str:
    return re.sub(r"[\d.]+", "", agent or "")


def _events(records: list[dict]) -> list[dict]:
    out = []
    for r in records:
        user = r.get("user") if isinstance(r.get("user"), dict) else {}
        status = r.get("response_status_code")
        # a line of usage has no status; a refused request changed nothing and says nothing of who the account is
        if not user.get("id") or (status is not None and not (isinstance(status, int) and 200 <= status < 300)):
            continue
        path = urlsplit(str(r.get("request_uri") or "")).path
        out.append({"account": str(user["id"]), "name": str(user.get("email") or user.get("name") or user["id"]),
                    "role": user.get("role"), "path": path, "address": str(r.get("source_ip") or ""),
                    "agent": str(r.get("user_agent") or ""), "program": _program(r.get("user_agent")),
                    "at": r.get("timestamp") if isinstance(r.get("timestamp"), (int, float)) else 0,
                    "change": _change(str(r.get("verb")), path)})
    return sorted(out, key=lambda e: e["at"])


def _utc(at: float) -> str:
    return datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _did(events: list[dict]) -> str:
    counts: dict[str, int] = {}
    for e in events:
        counts[e["change"][0]] = counts.get(e["change"][0], 0) + 1
    said = ", ".join(_WORDS[k] + (f" ({n} times)" if n > 1 else "") for k, n in counts.items())
    chats = sorted({e["change"][1] for e in events if e["change"][1]})
    first, last = _utc(events[0]["at"]), _utc(events[-1]["at"])
    return f"{said}, {first}" + (f" to {last}" if last != first else "") + (
        f"; chat {', '.join(chats[:3])}" + (f" and {len(chats) - 3} more" if len(chats) > 3 else "") if chats else "")


def _finding(rule_id: str, severity: Severity, title: str, account: str, where: str, description: str, remediation: str,
             events: list[dict]) -> Finding:
    return Finding(source=SOURCE, rule_id=rule_id, severity=severity, title=title, category="llm",
                   resource=f"open-webui-account:{account}", location=where, description=description,
                   remediation=remediation, tags=["llm", "chat-history"],
                   raw={"requests": len(events), "chats": sorted({e["change"][1] for e in events if e["change"][1]})[:20],
                        "first": _utc(events[0]["at"]), "last": _utc(events[-1]["at"])})


def _other_clients(events: list[dict], unknown_sign_ins: set[str]) -> list[Finding]:
    out: list[Finding] = []
    begins = _utc(events[0]["at"])
    for account in dict.fromkeys(e["account"] for e in events):
        mine = [e for e in events if e["account"] == account]
        clients = list(dict.fromkeys((e["address"], e["program"]) for e in mine))
        signed = {(e["address"], e["program"]) for e in mine if _SIGN_IN.search(e["path"])}
        for client in clients:
            theirs = [e for e in mine if (e["address"], e["program"]) == client]
            changed = [e for e in theirs if e["change"]]
            others = [c for c in clients if c != client]
            if not changed or not others or client in signed:
                continue
            if any(client[0] == address or client[1] == program for address, program in others):
                continue
            if not signed:                          # nothing says how this account signs in: it cannot be told
                unknown_sign_ins.add(mine[0]["name"])
                continue
            resumed = any(_RESUMED.search(e["path"]) for e in theirs)
            edited = any(e["change"][0] == "edited" for e in changed)
            severity = Severity.LOW if resumed else Severity.HIGH if edited else Severity.MEDIUM
            out.append(_finding(
                "chat-history-other-client", severity,
                f"The chat history of {mine[0]['name']} was changed by a client the account uses nowhere else",
                mine[0]["name"], client[0],
                f"{client[0]} with {theirs[0]['agent'][:120] or 'no program name'} {_did(changed)}. This account's other "
                f"requests come from other addresses and other programs, and this client never signed in: it used a "
                f"session or a key that was opened elsewhere, as a stolen token is used. "
                + ("It resumed the session of a browser, as a device does that signed in before the log begins. " if resumed
                   else "") + f"The log begins on {begins}: a device that signed in before does not show it here.",
                "Ask the person whether this address and this program are theirs. If not, sign the account out everywhere, "
                "change its password and delete its API keys, look for the messages that are gone in a backup of the "
                "database, and read what that client asked the model.", changed))
    return out


def _other_accounts(events: list[dict]) -> list[Finding]:
    first: dict[str, dict] = {}
    for e in events:
        m = _CHATS.search(e["path"])
        if m and m["chat"]:
            first.setdefault(m["chat"], e)
    grouped: dict[tuple[str, str], list[dict]] = {}
    for e in events:
        owner = first.get(e["change"][1]) if e["change"] else None
        if owner and owner["account"] != e["account"] and e["role"] == "admin":
            grouped.setdefault((owner["name"], e["name"]), []).append(e)
    return [_finding(
        "chat-history-other-account", Severity.MEDIUM,
        f"The chat history of {owner} was changed by another account ({admin})", owner, admin,
        f"{admin}, an administrator, {_did(did)}. The chat was used first by {owner}. Open WebUI lets an administrator "
        "change the messages of everybody: what the history says may no longer be what was said.",
        "Ask that administrator why. If nobody needs it, set ENABLE_ADMIN_CHAT_ACCESS to false: administrators then no "
        "longer open the chats of the others.", did) for (owner, admin), did in grouped.items()]


def _not_tested(why: list[str]) -> Finding:
    return Finding(
        source=SOURCE, rule_id="not-tested:chat-history", severity=Severity.INFO, category="llm", resource="open-webui",
        title="Open WebUI audit log: changes of the chat history were not all checked", description=" ".join(why),
        remediation="Start Open WebUI with AUDIT_LOG_LEVEL=METADATA and AUDIT_EXCLUDED_PATHS set to an empty text (no "
                    "message is written at that level), and have the proxy in front hand on the address of the client.",
        tags=["not-tested", "llm"])


def parse(data) -> list[Finding]:
    events = _events([r for r in _logs.entries(data) if _is_record(r)])
    if not any(_CHAT_REQUEST.search(e["path"]) for e in events):
        return [_not_tested(["The log holds no request on a conversation. AUDIT_EXCLUDED_PATHS leaves them out unless it is "
                             "changed: this is not a history that nobody touched."])]
    unknown: set[str] = set()
    findings = _other_accounts(events) + _other_clients(events, unknown)
    why = []
    if len({e["account"] for e in events}) > 1 and len({e["address"] for e in events}) == 1:
        why.append(f"Every request comes from one address ({events[0]['address']}), whatever the account: it is likely that "
                   "of the proxy in front, and a client that is not the person's cannot be told by its address.")
    if unknown:
        names = sorted(unknown)
        why.append(f"The log holds no sign-in of {', '.join(names[:5])}" + (f" and {len(names) - 5} more" if len(names) > 5
                   else "") + " (it began later, or they sign in through LDAP or an identity provider, which it does not "
                   "record): a history changed from a second client cannot be told from their other device.")
    return findings + ([_not_tested(why)] if why else [])
