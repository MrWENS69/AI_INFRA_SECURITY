"""The Azure Activity log, for the accounts that run models (Azure OpenAI and the other AI services).

The Activity log is what Azure records, without anything to set up, of what was done to a resource through its
management interface. Microsoft, "Azure Activity Log event schema", Administrative category: "Contains records of
create, update, delete, and action operations processed through Resource Manager". It holds no prompt and no call
to a model: it says who took the keys of an AI account, who deployed a model on it, who changed or removed what
filters its content, and who removed its logging. Those are the steps of someone who uses an account that is not
theirs, seen from the management side, and the counterpart of what CloudTrail shows for Amazon Bedrock
(``aisec.ingest.cloudtrail``).

Two forms of an entry are read, both from Microsoft's page, which gives the correspondence between them:

- the form of the REST API, of ``az monitor activity-log list`` and of the portal: ``operationName.value``,
  ``caller``, ``eventTimestamp``, ``resourceId``, ``status.value``, ``httpRequest.clientIpAddress``;
- the form sent to a storage account or an event hub, ``{"records": [...]}``: ``operationName``, ``time``,
  ``resourceId``, ``resultType``, ``callerIpAddress``, ``identity``.

The operations are those of Microsoft's list of resource provider operations for
``Microsoft.CognitiveServices/accounts``: ``listKeys/action`` ("List keys"), ``regenerateKey/action``
("Regenerate Key"), ``deployments/write`` ("Writes deployments"), ``raiPolicies/write`` ("Create or update a custom
Responsible AI policy"), ``raiPolicies/delete``, ``raiBlocklists/delete``, and for the logging of the account
``Microsoft.Insights/diagnosticSettings/delete`` ("Delete a resource diagnostic setting").

What the log does not hold, in Microsoft's words: "Requests rejected during authentication or authorization before
the operation starts aren't recorded". So nothing here says who tried and was refused. An operation is recorded
when it starts and when it ends: only an end that succeeded is counted as something done.

Of an entry, the operation, the caller, the address, the time and the resource are kept. The claims of the
caller's token, which hold names, are never copied.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta
from pathlib import Path

from aisec.core.models import Finding, Severity

from . import _logs

SOURCE = "azure-activity-log"
PROVIDER = "microsoft.cognitiveservices/accounts"
DOC = "https://learn.microsoft.com/en-us/azure/azure-monitor/platform/activity-log-schema"
WINDOW = timedelta(hours=24)            # what "now" is: the last day of the entries
MIN_HISTORY = timedelta(days=3)         # what is needed before it to call an identity new (a setting, not calibrated)
DONE = {"succeeded", "success"}         # status.value of one form, resultType of the other
TAGS = ["azure", "ai-services", "cloud-logs"]
# operation (lowercase, as Azure compares them) -> what it is here
OPERATIONS = {
    f"{PROVIDER}/listkeys/action": "keys-listed",
    f"{PROVIDER}/regeneratekey/action": "key-regenerated",
    f"{PROVIDER}/deployments/write": "deployment-created",
    f"{PROVIDER}/raipolicies/write": "content-filter-changed",
    f"{PROVIDER}/raiblocklists/write": "content-filter-changed",
    f"{PROVIDER}/raipolicies/delete": "content-filter-removed",
    f"{PROVIDER}/raiblocklists/delete": "content-filter-removed",
    "microsoft.insights/diagnosticsettings/delete": "logging-removed",
}
WHAT = {
    "keys-listed": (
        Severity.LOW, "The keys of an AI account were listed",
        "Whoever holds a key of the account calls its models as the account, from anywhere, and the calls made with "
        "a key name no identity. Listing the keys is what an administrator does in the portal, and it is also the "
        "first thing done with a stolen identity that can reach the account.",
        "Confirm with the caller. Prefer Microsoft Entra ID to keys for the applications, and turn key access off "
        "on the account (disableLocalAuth) where nothing needs it."),
    "key-regenerated": (
        Severity.MEDIUM, "A key of an AI account was regenerated",
        "The applications that used the old key stop working, and whoever asked for the new one holds it. It is a "
        "normal rotation when it was planned, and a way to keep an account when it was not.",
        "Confirm with the caller that it was a planned rotation. If not, regenerate both keys yourself and look "
        "at what the account was used for since."),
    "deployment-created": (
        Severity.MEDIUM, "A model was deployed on an AI account",
        "A deployment is what makes a model callable on the account, and what is billed. A deployment nobody asked "
        "for is how an account is used at its owner's expense.",
        "Confirm with the caller. Delete a deployment nobody owns, and limit who may write deployments on the "
        "account."),
    "content-filter-changed": (
        Severity.MEDIUM, "The content filtering of an AI account was changed",
        "A content filter policy or a blocklist was created or updated. The entry does not say what the change "
        "was: a filter can be made stricter or emptied by the same operation.",
        "Read the policy as it is now and compare it with what you expect. Limit who may write these policies."),
    "content-filter-removed": (
        Severity.HIGH, "Content filtering was removed from an AI account",
        "A content filter policy or a blocklist was deleted. What it stopped is no longer stopped for the "
        "deployments that used it.",
        "Put the policy back, and look at what the deployments answered since. Limit who may delete these "
        "policies."),
    "logging-removed": (
        Severity.HIGH, "The logging of an AI account was removed",
        "A diagnostic setting of the account was deleted: its requests and answers, or its audit entries, are no "
        "longer sent where they were kept. What is done with the account from then on leaves no record there.",
        "Put the diagnostic setting back, and treat what the account did since as not recorded. Limit who may "
        "delete diagnostic settings."),
}


def _text(value) -> str:
    """``operationName`` and ``status`` are an object with a ``value`` in one form, a string in the other."""
    if isinstance(value, dict):
        value = value.get("value")
    return str(value or "")


def _is_entry(r) -> bool:
    if not isinstance(r, dict) or not isinstance(r.get("resourceId"), str):
        return False
    rest = isinstance(r.get("operationName"), dict) and "eventTimestamp" in r
    exported = isinstance(r.get("operationName"), str) and "time" in r and ("resultType" in r or "category" in r)
    return rest or exported


def entries(data) -> list[dict]:
    """The entries of either form: a list, one entry, or ``{"records": [...]}``."""
    if isinstance(data, dict) and isinstance(data.get("records"), list):
        return [r for r in data["records"] if isinstance(r, dict)]
    if isinstance(data, dict) and isinstance(data.get("value"), list):          # the REST API's own page of results
        return [r for r in data["value"] if isinstance(r, dict)]
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return [r for item in data for r in (entries(item) if isinstance(item, dict) and "records" in item else [item])
                if isinstance(r, dict)]
    return []


def detect(data) -> bool:
    found = entries(data)[:50]
    return bool(found) and all(_is_entry(r) for r in found)


def is_dir(path: str | Path) -> bool:
    """A folder of exported Activity log files, as a diagnostic setting writes them to a storage account."""
    return _logs.is_dir_of(path, detect)


def _event(r: dict) -> dict | None:
    """What is kept of an entry that says something was done to an AI account, or None."""
    operation = _text(r.get("operationName")).lower()
    resource = r["resourceId"]
    what = OPERATIONS.get(operation)
    if what is None or PROVIDER not in resource.lower():
        return None
    if _text(r.get("status") if "status" in r else r.get("resultType")).lower() not in DONE:
        return None                                     # started, in progress, or failed: nothing was done
    parts = resource.strip("/").split("/")
    lower = [p.lower() for p in parts]
    account = parts[lower.index("accounts") + 1] if "accounts" in lower and lower.index("accounts") + 1 < len(parts) else ""
    request = r.get("httpRequest") if isinstance(r.get("httpRequest"), dict) else {}
    identity = r.get("identity") if isinstance(r.get("identity"), dict) else {}
    claims = r.get("claims") if isinstance(r.get("claims"), dict) else identity.get("claims")
    claims = claims if isinstance(claims, dict) else {}    # read for the caller and its address only, never copied
    caller = r.get("caller") or claims.get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn") or claims.get("appid")
    return {"what": what, "when": _logs.when(r.get("eventTimestamp") or r.get("time")), "account": account,
            "caller": str(caller or "an identity the entry does not name").strip()[:160],
            "address": str(request.get("clientIpAddress") or r.get("callerIpAddress") or claims.get("ipaddr") or ""),
            "subscription": parts[1] if len(parts) > 1 and lower[0] == "subscriptions" else str(r.get("subscriptionId") or ""),
            "resource": "/" + "/".join(parts[: lower.index("accounts") + 2]) if account else resource}


def _load_all(path: str | Path) -> list[dict]:
    return [r for file in _logs.files(path) for r in entries(_logs.load(file))]


def parse_dir(path: str | Path) -> list[Finding]:
    """Every exported file of the folder, read together: what is new is told against all of them."""
    return _findings(_load_all(path))


def parse(data) -> list[Finding]:
    return _findings(entries(data))


def _some(values, limit: int = 4) -> str:
    values = sorted({v for v in values if v})
    return ", ".join(values[:limit]) + (f" and {len(values) - limit} more" if len(values) > limit else "")


def _span(events: list[dict]) -> str:
    times = sorted(e["when"] for e in events if e["when"])
    if not times:
        return "at a time the entries do not give"
    first, last = times[0].strftime("%Y-%m-%d %H:%M"), times[-1].strftime("%Y-%m-%d %H:%M")
    return f"at {first} UTC" if first == last else f"between {first} and {last} UTC"


def _findings(raw: list[dict]) -> list[Finding]:
    read = [r for r in raw if _is_entry(r)]
    events = [e for e in (_event(r) for r in read) if e]
    if not events:
        on_ai = sum(1 for r in read if PROVIDER in r["resourceId"].lower())
        return [Finding(
            source=SOURCE, rule_id="not-tested:azure-ai-no-record", severity=Severity.INFO, resource="azure-activity-log",
            cloud="azure", category="llm",
            title="Azure Activity log: no entry of a change to an AI account in what was given",
            description=f"{len(read)} entry(ies) were read, {on_ai} of them about an AI account, and none is the end of "
                        "one of the operations this reads (keys listed or regenerated, a deployment written, content "
                        "filtering changed or removed, a diagnostic setting deleted). That is an answer for these "
                        "entries only: give the Activity log of the subscription over the period you want judged.",
            references=[DOC], tags=[*TAGS, "not-tested"])] if read else []
    out: list[Finding] = []
    grouped: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    for e in events:
        grouped[(e["what"], e["resource"].lower(), e["caller"])].append(e)       # Azure compares ids without case
    for (what, _, caller), mine in sorted(grouped.items()):
        severity, title, description, remediation = WHAT[what]
        out.append(Finding(
            source=SOURCE, rule_id=f"azure-ai-{what}", severity=severity, cloud="azure", category="llm",
            resource=mine[0]["resource"], location=mine[0]["subscription"], account=mine[0]["subscription"],
            title=f"{title}: {mine[0]['account']} (by {caller})",
            description=description, remediation=remediation,
            evidence=f"{len(mine)} time(s) {_span(mine)} by {caller}"
                     + (f" from {_some(e['address'] for e in mine)}" if any(e["address"] for e in mine) else ""),
            references=[DOC], tags=list(TAGS), raw={"count": len(mine), "account": mine[0]["account"]}))
    out += _new_identities(events)
    return out


def _new_identities(events: list[dict]) -> list[Finding]:
    """An identity that did none of this to AI accounts in the days before, and does in the last day."""
    timed = [e for e in events if e["when"]]
    if not timed:
        return []
    newest, oldest = max(e["when"] for e in timed), min(e["when"] for e in timed)
    start = newest - WINDOW
    covered = start - oldest if oldest < start else timedelta(0)
    if covered < MIN_HISTORY:
        hours = int((newest - oldest).total_seconds() // 3600)
        return [Finding(
            source=SOURCE, rule_id="not-tested:azure-ai-history", severity=Severity.INFO, resource="azure-activity-log",
            cloud="azure", category="llm", location=timed[0]["subscription"], account=timed[0]["subscription"],
            title="Azure Activity log: too little history to tell which identity is new to the AI accounts",
            description=f"The entries about AI accounts cover {hours} hour(s). An identity is new against the days "
                        f"before, and {MIN_HISTORY.days} days of them are needed before the last day: give the "
                        "Activity log of a longer period. No identity was judged new.",
            references=[DOC], tags=[*TAGS, "not-tested"])]
    before = {e["caller"] for e in timed if e["when"] < start}
    recent: dict[str, list[dict]] = defaultdict(list)
    for e in timed:
        if e["when"] >= start and e["caller"] not in before:
            recent[e["caller"]].append(e)
    out = []
    for caller, mine in sorted(recent.items()):
        did = Counter(e["what"] for e in mine)
        out.append(Finding(
            source=SOURCE, rule_id="azure-ai-new-identity", severity=Severity.MEDIUM, cloud="azure", category="llm",
            resource=caller, location=mine[0]["subscription"], account=mine[0]["subscription"],
            title=f"An identity that never touched the AI accounts started to: {caller}",
            description=f"In the {covered.days} day(s) before, this identity did none of these operations on an AI "
                        "account. An identity that starts to take keys or to deploy models is a new administrator, "
                        "a new pipeline, or an identity someone else now uses.",
            remediation="Ask its owner. If nobody knows of it, revoke its sessions and its rights on the accounts, "
                        "regenerate the keys it listed, and look at what the accounts were used for since.",
            evidence=f"{', '.join(f'{n} {what}' for what, n in sorted(did.items()))} {_span(mine)} on "
                     f"{_some(e['account'] for e in mine)}"
                     + (f" from {_some(e['address'] for e in mine)}" if any(e["address"] for e in mine) else ""),
            references=[DOC], tags=[*TAGS, "history"], raw={"operations": dict(did), "history_days": covered.days}))
    return out
