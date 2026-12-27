"""Google Cloud Audit Logs, for who runs models on Vertex AI (Gemini, and the partner models Google serves).

Google records a call to a model as a Data Access entry (DATA_READ) of the service ``aiplatform.googleapis.com``: who,
when, from which address, which model. It holds no prompt and no answer. It is also off unless someone turned it on:
"Data Access audit logs are disabled by default and aren't written unless explicitly enabled". ``aisec recon gcp`` says
when a project that uses Vertex AI has it off (``gcp-vertex-data-access-log-off``).

An entry names the operation in ``protoPayload.methodName``. Google's page of the audited operations gives their REST
names only (``endpoints.generateContent``), so what is read here stands on:

- the published reference of the field: the name of the API method, as in
  ``google.cloud.bigquery.v2.TableService.InsertTable``;
- the names of the methods in Google's own client library (google-cloud-aiplatform 2.13.0), whose calls are
  ``google.cloud.aiplatform.v1.PredictionService/GenerateContent``;
- entries that others published: ``google.cloud.aiplatform.v1.PredictionService.StreamRawPredict`` (the fixture),
  ``...v1.PredictionService.GenerateContent``, ``...v1beta1.LlmBidiService.BidiGenerateContent`` and
  ``google.cloud.aiplatform.internal.PredictionService.CountTokens``.

The version part changes from one client to the other (``v1``, ``v1beta1``, ``internal``): the service and the method
are compared, never the whole name. ``DeployModel`` and ``SetPublisherModelConfig`` were not seen in a published entry:
their names come from the client library. No live project was available.

What is told, as for Amazon Bedrock (``aisec.ingest.cloudtrail``): an identity refused when it called a model, a model
deployed, the settings of a model changed (the record of its requests and answers is one of them), then, against the
days before, an identity that never ran a model, a location never used, a jump in use.

"Streaming APIs emit two audit log entries", when the call starts and when the stream ends, with the same
``operation.id``: the call counts once.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import timedelta
from pathlib import Path

from aisec.core.models import Finding, Severity

from . import _logs
from .azure_activity import _some, _span
from .cloudtrail import JUMP_FACTOR, JUMP_FLOOR, MIN_HISTORY, WINDOW

SOURCE = "gcp-audit-log"
VERTEX = "aiplatform.googleapis.com"
DOC = "https://cloud.google.com/vertex-ai/docs/general/audit-logging"
ENABLE = "https://cloud.google.com/logging/docs/audit/configure-data-access"
TAGS = ["gcp", "vertex-ai", "cloud-logs"]
RUNS = {"PredictionService", "LlmBidiService"}      # their methods run a model...
RUNS_NOTHING = {"CountTokens", "FetchPredictOperation"}     # ...except these: a count, the state of a call under way
DEPLOYED, SETTINGS = "EndpointService.DeployModel", "EndpointService.SetPublisherModelConfig"
# projects/<id>/logs/cloudaudit.googleapis.com%2Fdata_access: a project, a folder, an organization, a billing account
AUDIT_LOG = re.compile(r"[a-zA-Z]+/[^/]+/logs/cloudaudit\.googleapis\.com(%2F|/)[a-z_]+")
AUDIT_TYPE = "type.googleapis.com/google.cloud.audit.AuditLog"
DENIED = 7                                          # google.rpc.Code: PERMISSION_DENIED


def _payload(r) -> dict:
    payload = r.get("protoPayload") if isinstance(r, dict) else None
    return payload if isinstance(payload, dict) else {}


def _is_entry(r) -> bool:
    p = _payload(r)
    return isinstance(p.get("methodName"), str) and isinstance(p.get("serviceName"), str) and \
        (AUDIT_LOG.fullmatch(str(r.get("logName"))) is not None or p.get("@type") == AUDIT_TYPE)


def detect(data) -> bool:
    found = _logs.entries(data)[:50]
    return bool(found) and all(_is_entry(r) for r in found)


def is_dir(path: str | Path) -> bool:
    """A folder of exported audit log files, as a sink writes them to a bucket."""
    return _logs.is_dir_of(path, detect)


def _after(name: str, parts: list[str]) -> str:
    return parts[parts.index(name) + 1] if name in parts[:-1] else ""


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _event(r: dict) -> dict:
    """What is kept of an entry of Vertex AI. The request and the answer are never copied."""
    p = _payload(r)
    who, request, status = (_dict(p.get(k)) for k in ("authenticationInfo", "requestMetadata", "status"))
    parts = str(p.get("resourceName") or "").strip("/").split("/")
    service, _, method = p["methodName"].rpartition(".")
    service = service.rpartition(".")[2]
    code = status.get("code")
    model = _after("models", parts) or _after("endpoints", parts)
    return {"name": f"{service}.{method}", "runs": service in RUNS and method not in RUNS_NOTHING,
            "when": _logs.when(r.get("timestamp")),
            "who": str(who.get("principalEmail") or who.get("principalSubject")
                       or "an identity the entry does not name").strip()[:200],
            "key": bool(who.get("serviceAccountKeyName")),
            "address": str(request.get("callerIp") or ""),
            "agent": str(request.get("callerSuppliedUserAgent") or "").split(" ")[0][:60],
            "project": str(_dict(_dict(r.get("resource")).get("labels")).get("project_id") or _after("projects", parts)),
            "location": _after("locations", parts), "model": model[:200],
            "code": code if isinstance(code, int) else 0, "operation": str(_dict(r.get("operation")).get("id") or "")}


def _events(raw: list[dict]) -> list[dict]:
    """The entries about Vertex AI, an operation written several times counted once (refused if one of them says so)."""
    out, seen = [], {}
    for r in raw:
        if not _is_entry(r) or r["protoPayload"]["serviceName"] != VERTEX:
            continue
        e = _event(r)
        key = (e["operation"], e["name"], e["who"])
        if e["operation"] and key in seen:
            seen[key]["code"] = seen[key]["code"] or e["code"]
            continue
        seen[key] = e
        out.append(e)
    return out


def parse_dir(path: str | Path) -> list[Finding]:
    """Every exported file of the folder, read together: what is new is told against all of them."""
    return _findings([r for file in _logs.files(path) for r in _logs.entries(_logs.load(file))])


def parse(data) -> list[Finding]:
    return _findings(_logs.entries(data))


def _where(events: list[dict]) -> str:
    seen = [("models", _some(e["model"] for e in events)), ("locations", _some(e["location"] for e in events)),
            ("from", _some(e["address"] for e in events)), ("client", _some((e["agent"] for e in events), 3))]
    return "; ".join(f"{name}: {value}" for name, value in seen if value)


def _findings(raw: list[dict]) -> list[Finding]:
    events = _events(raw)
    out: list[Finding] = []

    def add(rule: str, severity: Severity, title: str, description: str, who: str, involved: list[dict], evidence: str,
            remediation: str, tags: tuple[str, ...] = (), references: tuple[str, ...] = (DOC,)) -> None:
        project = next((e["project"] for e in involved if e["project"]), "")
        out.append(Finding(
            source=SOURCE, rule_id=rule, title=title, severity=severity, resource=who, location=project, account=project,
            category="llm", cloud="gcp", description=description, remediation=remediation, evidence=evidence,
            references=list(references), tags=[*TAGS, *tags], raw={"count": len(involved)}))

    if not any(e["runs"] for e in events) and any(_is_entry(r) for r in raw):
        read = sum(1 for r in raw if _is_entry(r))
        add("not-tested:gcp-vertex-no-call", Severity.INFO, "Google Cloud audit logs: no call to a Vertex AI model in "
            "what was given", f"{read} entry(ies) were read, {len(events)} of them about Vertex AI, and none is a call "
            "that runs a model. These calls are Data Access entries (DATA_READ), which Google does not write unless "
            "they are turned on: this can mean that no model was called, or that nobody would know.", "vertex-ai", events,
            "", "Turn on the Data Access audit logs (DATA_READ) of aiplatform.googleapis.com on the project, and give "
            "the entries of the log cloudaudit.googleapis.com/data_access.", ("not-tested",), (DOC, ENABLE))

    by_who: dict[str, list[dict]] = defaultdict(list)
    for e in events:
        by_who[e["who"]].append(e)
    for who, mine in sorted(by_who.items()):
        denied = [e for e in mine if e["runs"] and e["code"] == DENIED]
        if denied:
            add("gcp-vertex-invocation-denied", Severity.MEDIUM if len(denied) > 2 else Severity.LOW,
                f"An identity that may not run models tried to ({len(denied)} call(s), {who})",
                f"{who} called a model on Vertex AI and was refused for lack of rights. Credentials that were never "
                "meant for it are tried on models once they leak.", who, denied,
                f"{len(denied)} call(s) refused {_span(denied)}; {_where(denied)}",
                "Find out who used this identity from that address. If it is not its owner, disable it and look at what "
                "else it was used for.")
        for name, rule, title, description, remediation in (
                (DEPLOYED, "gcp-vertex-model-deployed", "A model was deployed on a Vertex AI endpoint",
                 "A deployed model is served, and billed, until it is undeployed. A deployment nobody asked for is how a "
                 "project is used at its owner's expense.",
                 "Confirm with this identity. Undeploy a model nobody owns, and limit who may deploy to the "
                 "endpoints of the project."),
                (SETTINGS, "gcp-vertex-model-settings-changed", "The settings of a Vertex AI publisher model were changed",
                 "These settings hold the record of the model's requests and answers. The same operation turns that "
                 "record on and off, and the entry does not say which it was.",
                 "Read the settings as they are now (fetchPublisherModelConfig). If the record was turned off and nobody "
                 "meant it, put it back and treat what the project did since as not recorded.")):
            done = [e for e in mine if e["name"] == name and not e["code"]]
            if done:
                add(rule, Severity.MEDIUM, f"{title} ({who})", description, who, done,
                    f"{name} {len(done)} time(s) {_span(done)}; {_where(done)}", remediation)
    _against_history(by_who, add)
    return out


def _against_history(by_who: dict[str, list[dict]], add) -> None:
    """What appears in the last day of the entries and was not there in the days before."""
    called = {who: [e for e in mine if e["runs"] and e["when"]] for who, mine in by_who.items()}
    ran = [e for mine in called.values() for e in mine if not e["code"]]
    if not ran:
        return
    newest, oldest = max(e["when"] for e in ran), min(e["when"] for e in ran)
    start = newest - WINDOW
    covered = start - oldest if oldest < start else timedelta(0)
    if covered < MIN_HISTORY:
        add("not-tested:gcp-vertex-history", Severity.INFO, "Google Cloud audit logs: too little history to tell what is "
            "new in the use of Vertex AI", f"The calls in these entries cover {int((newest - oldest).total_seconds() // 3600)}"
            f" hour(s). An identity, a location or a volume is new against the days before, and {MIN_HISTORY.days} days of "
            "them are needed before the last day: give the entries of a longer period. Nothing was judged new.",
            "vertex-ai", ran, "", "", ("not-tested",))
        return
    days = covered.days
    known = {e["location"] for e in ran if e["when"] < start}
    for who, mine in sorted(called.items()):
        recent = [e for e in mine if e["when"] >= start and not e["code"]]
        before = [e for e in mine if e["when"] < start]
        if not recent:
            continue
        what = f"{len(recent)} call(s) {_span(recent)}; {_where(recent)}"
        if not before:
            add("gcp-vertex-new-identity", Severity.MEDIUM, f"An identity that never ran a model started to ({who})",
                f"In the {days} day(s) before, this identity made no call to a model. "
                + ("It uses a service account key: a long-lived credential, the kind that leaks. "
                   if any(e["key"] for e in recent) else "")
                + "A new project does that, and so do stolen credentials.", who, recent, what,
                "Check with the owner of this identity. If the use is not theirs, disable it or its key, and look at the "
                "cost and at what else it did.", ("history",))
            continue
        fresh = sorted({e["location"] for e in recent if e["location"]} - known)
        if fresh:
            there = [e for e in recent if e["location"] in fresh]
            add("gcp-vertex-new-location", Severity.MEDIUM,
                f"Models were run in a location the project never used for it: {', '.join(fresh)} ({who})",
                f"In the {days} day(s) before, no model was run in {', '.join(fresh)}. Someone who uses credentials that "
                "are not theirs calls the models wherever they are offered.", who, there,
                f"{len(there)} call(s) {_span(there)}; {_where(there)}",
                "Check that the use of that location was meant. Deny the endpoints of the locations you do not use with "
                "the organization policy gcp.restrictEndpointUsage (the policy on resource locations does not apply to "
                "the models Google publishes).", ("history",))
        usual = max(Counter(e["when"].strftime("%Y-%m-%dT%H") for e in before if not e["code"]).values(), default=0)
        hour, count = Counter(e["when"].strftime("%Y-%m-%dT%H") for e in recent).most_common(1)[0]
        if count > max(JUMP_FACTOR * usual, JUMP_FLOOR):
            add("gcp-vertex-usage-jump", Severity.MEDIUM,
                f"The use of models by one identity jumped: {count} calls in an hour ({who})",
                f"Its busiest hour in the {days} day(s) before had {usual}. A jump is a new load, a loop in an "
                "application, or someone else using the identity; the bill follows either way.", who,
                [e for e in recent if e["when"].strftime("%Y-%m-%dT%H") == hour],
                f"{count} call(s) in the hour {hour} UTC, against {usual} at most in an hour before; {what}",
                "Find what started at that hour. Set a budget alert, and a quota on the model.", ("history",))
