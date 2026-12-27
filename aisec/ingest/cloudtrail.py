"""AWS CloudTrail records for Amazon Bedrock: the steps of an attack on managed models, read from the audit log.

CloudTrail records the calls made to Bedrock without anything to set up for the ones that matter here. AWS, "Monitor
Amazon Bedrock API calls using CloudTrail": "Amazon Bedrock logs Amazon Bedrock Runtime API operations (InvokeModel,
InvokeModelWithResponseStream, Converse, and ConverseStream) as management events", and "CloudTrail logs management
event API operations by default". (The operations of agents are data events, recorded only when a trail asks for them.)

What is read:

- a CloudTrail log file, ``{"Records": [...]}`` (as delivered to S3: "json.gz, which is a JSON text file in
  compressed gzip format"), a folder of them, one record per line, and the output of ``aws cloudtrail lookup-events``
  (``{"Events": [{"CloudTrailEvent": "<the record, as a string>"}]}``, "within the last 90 days").

What is reported, per identity so that a busy attacker gives one finding and not a thousand:

- **model access probed** (``aws-bedrock-access-probed``): a model invoked with a request that cannot run, which
  proves the identity may invoke it without running it. Published from a real incident (Sysdig, "LLMjacking"):
  attackers "called InvokeModel with max_tokens_to_sample set to -1 to trigger a ValidationException, confirming
  model access without an AccessDenied error, and used GetModelInvocationLoggingConfiguration to check whether S3 or
  CloudWatch logging would expose them". One such error can be a developer's mistake; several models or regions, or
  real invocations afterwards, are not;
- **invocations refused** (``aws-bedrock-invocation-denied``): an identity that may not invoke models tried to;
- **model invocation logging deleted**, **model access switched on**, **a guardrail deleted or updated**: the
  events of the Sigma rules ``aisec export sigma`` writes for a SIEM, from the same table;
- **what a guardrail blocked** (``aws-bedrock-guardrail-intervened``): counted, by kind of policy.

Two things are read of other services, because they decide what all the rest can see:

- **a log cut** (``aws-log-cut``): a trail stopped, deleted or set to leave the management events out, VPC flow logs or
  the DNS query logs deleted. Told for any identity, whether the account uses Bedrock or not, and told when it was
  refused too (``aws-log-cut-refused``). In the public records of flaws.cloud (1,939,207 real events, 2017 to 2020,
  most of them attacks) these calls appear three times: a trail deleted by the root user, and ``StopLogging`` refused
  twice to the identity whose keys are given to the players;
- **log groups deleted by an identity that used models** (``aws-bedrock-logs-deleted-after``): AWS on ``DeleteLogGroup``:
  "permanently deletes all the archived log events associated with the log group". Log groups are deleted every day
  with the application that wrote them: alone, that is not reported.

Then what is strange against the account's own history (``aws-bedrock-new-identity``, ``-new-region``,
``-usage-jump``): what appears in the last day of the records and was not there in the days before. Too little
history is said (``not-tested:aws-bedrock-history``) and is never taken for "nothing new".

Of a record only what identifies the activity is kept: who, when, where from, which operation, which model, which
error. CloudTrail holds no prompt and no answer. An access key is shown by its last four characters.

Counting follows AWS's warning on streaming: after a streamed answer Bedrock records a second event with the same
name, of type ``AwsServiceEvent``, that carries the token counts. "A stream-completion event isn't an API call":
only ``AwsApiCall`` records are counted as invocations.
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import timedelta
from pathlib import Path

from aisec.core.models import Finding, Severity

from . import _logs

BEDROCK = "bedrock.amazonaws.com"
# the operations that run a model, logged by default (AWS, quoted above)
INVOCATIONS = ("InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream")
# the events of the two Sigma rules for a SIEM (aisec/exports/sigma.py reads them from here)
MODEL_ACCESS = ("PutUseCaseForModelAccess", "CreateFoundationModelAgreement", "PutFoundationModelEntitlement")
LOGGING_DELETED = "DeleteModelInvocationLoggingConfiguration"   # Bedrock API: "Delete the invocation logging."
LOGGING_READ = "GetModelInvocationLoggingConfiguration"
GUARDRAIL_DELETED, GUARDRAIL_UPDATED = "DeleteGuardrail", "UpdateGuardrail"   # "Deletes a guardrail." / "Updates a guardrail"
# What stops a log, by the service that is asked. Each does it by AWS's own words: StopLogging "suspends the recording of
# AWS API calls and log file delivery"; deleting a trail "will stop logging of events"; without its configuration
# "Resolver stops logging DNS queries". PutEventSelectors is one of them only when it leaves the management events out.
LOG_CUT = {"cloudtrail.amazonaws.com": ("StopLogging", "DeleteTrail", "PutEventSelectors"),
           "ec2.amazonaws.com": ("DeleteFlowLogs",), "route53resolver.amazonaws.com": ("DeleteResolverQueryLogConfig",)}
LOGS_DELETED = {"logs.amazonaws.com": ("DeleteLogGroup", "DeleteLogStream")}    # "permanently deletes all the archived log events"
CUT_REFERENCE = "https://attack.mitre.org/techniques/T1685/002/"
CUT_DOC = "https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_StopLogging.html"
DELETED_DOC = "https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DeleteLogGroup.html"
REFERENCE = "https://www.sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack"
AWS_DOC = "https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html"

# What "new" and "a jump" mean. Not calibrated on the logs of a real account yet (#522): settings, not findings of
# a study. The last day of the records is compared with the days before, and those must cover a few days.
WINDOW = timedelta(hours=24)
MIN_HISTORY = timedelta(days=3)
JUMP_FACTOR, JUMP_FLOOR = 5, 50      # an hour is a jump above five times the identity's busiest earlier hour, and 50 calls
MAX_FILES, MAX_BYTES = _logs.MAX_FILES, _logs.MAX_BYTES
_load = _logs.load


def records(data) -> list[dict]:
    """The records of any of the forms CloudTrail hands them in."""
    if isinstance(data, dict) and isinstance(data.get("Records"), list):
        return [r for r in data["Records"] if isinstance(r, dict)]
    if isinstance(data, dict) and isinstance(data.get("Events"), list):      # aws cloudtrail lookup-events
        out = []
        for event in data["Events"]:
            try:
                record = json.loads(event.get("CloudTrailEvent") or "") if isinstance(event, dict) else None
            except ValueError:
                record = None
            if isinstance(record, dict):
                out.append(record)
        return out
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return [r for item in data for r in (records(item) if isinstance(item, dict) and ("Records" in item or "Events" in item)
                                             else [item]) if isinstance(r, dict)]
    return []


def _is_record(r: dict) -> bool:
    return isinstance(r.get("eventSource"), str) and isinstance(r.get("eventName"), str) and "eventVersion" in r


def _leaves_management_out(r: dict) -> bool:
    """Basic event selectors that all leave the management events out ("By default, the value is true")."""
    params = r.get("requestParameters") if isinstance(r.get("requestParameters"), dict) else {}
    chosen = params.get("eventSelectors")
    return isinstance(chosen, list) and bool(chosen) and all(
        isinstance(s, dict) and s.get("includeManagementEvents") is False for s in chosen)


def _judged(r: dict) -> bool:
    """The records that are looked at; the others are counted and not kept in memory."""
    source, name = r.get("eventSource"), r.get("eventName")
    if name in LOG_CUT.get(source, ()):
        return name != "PutEventSelectors" or _leaves_management_out(r)
    return source == BEDROCK or name in LOGS_DELETED.get(source, ())


def detect(data) -> bool:
    found = records(data)[:50]
    return bool(found) and all(_is_record(r) for r in found)


def is_cloudtrail_dir(path: str | Path) -> bool:
    """A folder of CloudTrail log files, as a trail delivers them (one small file every few minutes and region)."""
    return _logs.is_dir_of(path, detect)


def parse_dir(path: str | Path) -> list[Finding]:
    """Every log file of the folder, read together: what is new is told against all of them."""
    files = _logs.files(path)
    kept: list[dict] = []
    total = 0
    for file in files:
        found = records(_load(file))
        total += len(found)
        kept += [r for r in found if _judged(r)]
    return _findings(kept, total)


def parse(data) -> list[Finding]:
    found = records(data)
    return _findings([r for r in found if _judged(r)], len(found))


_when = _logs.when


def _target(params: dict) -> str:
    """The log a request names: a trail, a log group, a DNS query log configuration, flow logs."""
    flow = params.get("DeleteFlowLogsRequest")
    ids = flow.get("FlowLogId") if isinstance(flow, dict) else None
    ids = [str(i.get("content")) for i in (ids if isinstance(ids, list) else [ids]) if isinstance(i, dict) and i.get("content")]
    named = [params.get(k) for k in ("name", "trailName", "logGroupName", "resolverQueryLogConfigId")]
    return ", ".join([str(v) for v in named if isinstance(v, str)] + ids[:5])[:200]


def _event(r: dict) -> dict:
    """What is kept of a record."""
    identity = r.get("userIdentity") if isinstance(r.get("userIdentity"), dict) else {}
    issuer = ((identity.get("sessionContext") or {}).get("sessionIssuer") or {}) if isinstance(identity.get("sessionContext"), dict) else {}
    # the sessions of a role are one identity: the role that issued them
    who = (issuer.get("arn") if identity.get("type") == "AssumedRole" and issuer.get("arn") else identity.get("arn")) \
        or identity.get("invokedBy") or identity.get("principalId") or "an identity the record does not name"
    key = str(identity.get("accessKeyId") or "")
    extra = ((((r.get("serviceEventDetails") or {}).get("AdditionalEventData") or {}).get("additionalEntries")) or {}) \
        if isinstance(r.get("serviceEventDetails"), dict) else {}
    response = r.get("responseElements") if isinstance(r.get("responseElements"), dict) else {}
    kinds = set()
    for assessment in response.get("assessments") or []:
        if isinstance(assessment, dict):
            kinds |= {str(policy) for policy in assessment}
    params = r.get("requestParameters") if isinstance(r.get("requestParameters"), dict) else {}
    return {"when": _when(r.get("eventTime")), "name": r["eventName"], "service": r["eventSource"], "target": _target(params), "region": str(r.get("awsRegion") or ""),
            "error": str(r.get("errorCode") or ""), "call": r.get("eventType", "AwsApiCall") == "AwsApiCall",
            "who": str(who), "kind": str(identity.get("type") or ""), "key": f"...{key[-4:]}" if key else "",
            "account": str(r.get("recipientAccountId") or identity.get("accountId") or ""),
            "source": str(r.get("sourceIPAddress") or ""), "agent": str(r.get("userAgent") or "").split(" ")[0][:60],
            "model": str(params.get("modelId") or "")[:200], "id": str(r.get("eventID") or "").strip(),
            "tokens": (int(extra.get("inputTokens") or 0) + int(extra.get("outputTokens") or 0))
            if all(isinstance(extra.get(k, 0), int) for k in ("inputTokens", "outputTokens")) else 0,
            "blocked": response.get("action") == "GUARDRAIL_INTERVENED", "policies": sorted(kinds)}


def _some(values, limit: int = 5) -> str:
    distinct = sorted({v for v in values if v})
    return ", ".join(distinct[:limit]) + (f" and {len(distinct) - limit} more" if len(distinct) > limit else "")


def _span(events: list[dict]) -> str:
    times = sorted(e["when"] for e in events if e["when"])
    if not times:
        return "at a time the records do not give"
    first, last = times[0].strftime("%Y-%m-%d %H:%M"), times[-1].strftime("%Y-%m-%d %H:%M")
    return f"at {first} UTC" if first == last else f"from {first} to {last} UTC"


def _findings(raw: list[dict], total: int) -> list[Finding]:
    read = [_event(r) for r in raw if _is_record(r)]
    events = [e for e in read if e["service"] == BEDROCK]
    out: list[Finding] = _cut([e for e in read if e["service"] in LOG_CUT and (not e["error"] or _refused(e))])

    def add(rule: str, severity: Severity, title: str, description: str, who: str, involved: list[dict],
            evidence: str, remediation: str, tags: tuple[str, ...] = (), doc: tuple[str, ...] = ()) -> None:
        account = next((e["account"] for e in involved if e["account"]), "")
        out.append(Finding(
            source="cloudtrail", rule_id=rule, title=title, severity=severity, resource=who, location=account,
            category="llm", cloud="aws", account=account, description=description, remediation=remediation, evidence=evidence,
            references=[REFERENCE, AWS_DOC, *doc], tags=["aws", "bedrock", "cloud-logs", *tags],
            raw={"count": len(involved), "event_ids": [e["id"] for e in involved if e["id"]][:5],
                 "regions": sorted({e["region"] for e in involved if e["region"]}),
                 "models": sorted({e["model"] for e in involved if e["model"]})[:20]}))

    if not events:
        out.append(Finding(
            source="cloudtrail", rule_id="not-tested:aws-bedrock-no-record", severity=Severity.INFO, resource="cloudtrail",
            title="CloudTrail: no call to Amazon Bedrock in these records", category="llm", cloud="aws",
            description=f"{total} record(s) were read and none is of Amazon Bedrock (eventSource {BEDROCK}): an "
                        "account that does not use it, or records that do not cover the regions where its models run. "
                        "No model call was judged.", tags=["aws", "bedrock", "cloud-logs", "not-tested"]))
        return out

    by_who: dict[str, list[dict]] = defaultdict(list)
    for e in events:
        by_who[e["who"]].append(e)

    for who, mine in by_who.items():
        invoked = [e for e in mine if e["name"] in INVOCATIONS and e["call"]]
        probes = [e for e in invoked if e["error"] == "ValidationException"]
        denied = [e for e in invoked if e["error"].startswith("AccessDenied")]
        ran = [e for e in invoked if not e["error"]]
        whose = f"{who}" + (f" (access key {_some(e['key'] for e in mine)})" if any(e["key"] for e in mine) else "")
        if probes:
            first = min((e["when"] for e in probes if e["when"]), default=None)
            after = [e for e in ran if first is None or (e["when"] and e["when"] >= first)]
            models, regions = {e["model"] for e in probes if e["model"]}, {e["region"] for e in probes if e["region"]}
            read_logging = any(e["name"] == LOGGING_READ for e in mine)
            wide = len(regions) > 1 or len(models) > 2
            severity = Severity.HIGH if after or wide else Severity.MEDIUM if len(probes) > 2 or read_logging else Severity.LOW
            evidence = (f"{len(probes)} call(s) refused as invalid (ValidationException) {_span(probes)}; models: "
                        f"{_some(models) or 'not named'}; regions: {_some(regions)}; from {_some((e['source'] for e in probes), 3)}; "
                        f"client: {_some((e['agent'] for e in probes), 3)}"
                        + ("; the same identity read the model invocation logging configuration" if read_logging else "")
                        + (f"; then {len(after)} invocation(s) that ran" if after else ""))
            add("aws-bedrock-access-probed", severity,
                f"Model access was probed without running a model ({len(probes)} call(s), {who})",
                f"{whose} invoked models with requests that cannot run. A refusal for an invalid request, where a "
                "refusal for lack of rights was possible, tells the caller that it may invoke the model, at no cost "
                "and without an answer: it is how stolen keys were tested in a published incident, before the models "
                "were run at the owner's expense. "
                + ("One such error can be a developer's malformed request. " if severity == Severity.LOW else "")
                + ("The identity then ran models: look at what it invoked. " if after else ""),
                who, probes + after, evidence,
                "If the calls are not yours: disable the access key or the sessions of the role, look at everything "
                "this identity did in the same period, and turn on model invocation logging. Deny bedrock:* with a "
                "service control policy in the accounts and regions that do not use Bedrock.")
        if denied:
            add("aws-bedrock-invocation-denied", Severity.MEDIUM if len(denied) > 2 else Severity.LOW,
                f"An identity that may not invoke models tried to ({len(denied)} call(s), {who})",
                f"{whose} called {_some(e['name'] for e in denied)} and was refused for lack of rights. Keys that were "
                "never meant for Bedrock are tried on it once they leak.",
                who, denied, f"{len(denied)} call(s) refused ({_some(e['error'] for e in denied)}) {_span(denied)}; models: "
                f"{_some(e['model'] for e in denied) or 'not named'}; regions: {_some(e['region'] for e in denied)}; from "
                f"{_some((e['source'] for e in denied), 3)}",
                "Find out who used this identity from that address. If it is not its owner, the key has leaked: "
                "disable it and look at what else it was used for.")
        for name, rule, severity, title, why, fix in (
                (LOGGING_DELETED, "aws-bedrock-invocation-logging-deleted", Severity.HIGH,
                 "Amazon Bedrock model invocation logging was deleted",
                 "Prompts and answers stop being recorded in that region, which hides the abuse of models and what "
                 "leaves through them.",
                 "Put the logging back (PutModelInvocationLoggingConfiguration) and find out who asked for this. "
                 "Deny the deletion with a service control policy."),
                (GUARDRAIL_DELETED, "aws-bedrock-guardrail-removed", Severity.HIGH,
                 "An Amazon Bedrock guardrail was deleted",
                 "What the guardrail filtered now reaches the model and its users.",
                 "Find out who asked for this and why; create the guardrail again if it was not meant."),
                (GUARDRAIL_UPDATED, "aws-bedrock-guardrail-changed", Severity.MEDIUM,
                 "An Amazon Bedrock guardrail was updated",
                 "A guardrail can be emptied without being deleted: compare its policies with what they were.",
                 "Read the new version of the guardrail; restore the earlier one if filters were removed.")):
            done = [e for e in mine if e["name"] == name and e["call"] and not e["error"]]
            if done:
                add(rule, severity, f"{title} ({who})", f"{whose} called {name}. {why}", who, done,
                    f"{name} {_span(done)}; regions: {_some(e['region'] for e in done)}; from "
                    f"{_some((e['source'] for e in done), 3)}", fix)
        enabled = [e for e in mine if e["name"] in MODEL_ACCESS and e["call"] and not e["error"]]
        if enabled:
            add("aws-bedrock-model-access-enabled", Severity.MEDIUM, f"Amazon Bedrock model access was switched on ({who})",
                f"{whose} submitted the use case for model access, accepted a model agreement or granted a model "
                "entitlement. With stolen keys, model access is switched on before the models are run at the owner's "
                "expense.", who, enabled,
                f"{_some(e['name'] for e in enabled)} {_span(enabled)}; regions: {_some(e['region'] for e in enabled)}; "
                f"from {_some((e['source'] for e in enabled), 3)}",
                "Check with the owner of this identity that a model was enabled for a project. If not, treat the "
                "identity as compromised.")
        blocked = [e for e in mine if e["name"] == "ApplyGuardrail" and e["blocked"]]
        if blocked:
            kinds = Counter(policy for e in blocked for policy in e["policies"])
            add("aws-bedrock-guardrail-intervened", Severity.LOW,
                f"A guardrail blocked {len(blocked)} request(s) ({who})",
                "The guardrail did its work. What it blocks is still worth reading: someone is sending the "
                "application what it must refuse.", who, blocked,
                f"{len(blocked)} request(s) blocked {_span(blocked)}; by policy: "
                + ", ".join(f"{kind} {n}" for kind, n in sorted(kinds.items())),
                "Look at who sends these requests to the application (its own logs), and whether some got through.")

        deleted = [e for e in read if e["service"] in LOGS_DELETED and e["who"] == who and not e["error"]]
        used = [e for e in invoked if e["when"]]
        after = [e for e in deleted if used and e["when"] and e["when"] >= min(u["when"] for u in used)]
        if after:
            add("aws-bedrock-logs-deleted-after", Severity.MEDIUM,
                f"An identity that called models then deleted logs ({len(after)} call(s), {who})",
                f"{whose} called {_some(e['name'] for e in invoked)}, then {_some(e['name'] for e in after)}. What a deleted "
                "log group or stream held is gone for good. The owner of an application deletes its logs with it; someone "
                "who used stolen keys deletes what would show it.", who, after,
                f"{_some(e['name'] for e in after)} {_span(after)}: {_some(e['target'] for e in after) or 'not named'}; "
                f"regions: {_some(e['region'] for e in after)}; from {_some((e['source'] for e in after), 3)}; models called "
                f"{_span(used)}",
                "Ask the owner of this identity whether they meant it. CloudTrail still holds the calls themselves: read "
                "everything this identity did since its first model call. Send the logs you must keep to an account it "
                "cannot reach.", ("log-deletion",), (DELETED_DOC,))

    _against_history(by_who, add, out)
    return out


def _refused(e: dict) -> bool:
    return e["error"].startswith("AccessDenied") or e["error"].endswith("UnauthorizedOperation")      # the second is EC2's


def _cut(events: list[dict]) -> list[Finding]:
    """Logs stopped or deleted, one finding per identity and result."""
    out: list[Finding] = []
    groups: dict[tuple[str, bool], list[dict]] = defaultdict(list)
    for e in events:
        groups[(e["who"], bool(e["error"]))].append(e)
    for (who, refused), mine in groups.items():
        names = _some(e["name"] for e in mine)
        trail = any(e["service"] == "cloudtrail.amazonaws.com" for e in mine)
        # a VPC taken down takes its flow logs and its DNS query logs with it: less than the audit log of the account
        severity = Severity.MEDIUM if refused or not trail or all(e["name"] == "PutEventSelectors" for e in mine) else Severity.HIGH
        account = next((e["account"] for e in mine if e["account"]), "")
        what = "tried to cut a log of the account and was refused" if refused else "cut a log of the account"
        out.append(Finding(
            source="cloudtrail", rule_id="aws-log-cut-refused" if refused else "aws-log-cut", severity=severity, resource=who,
            title=f"{'An identity tried to cut a log and was refused' if refused else 'A log of the account was cut'} ({names}, {who})",
            location=account, category="logging", cloud="aws", account=account,
            description=f"{who} {what}: {names}. "
                        + ("It has no right to, so nothing changed. Published attack tools do exactly this with the "
                           "keys they are given (MITRE ATT&CK T1685.002)." if refused else
                           "From then on that log records nothing, or no longer the calls that manage the account: what is done "
                           "next leaves no trace there. It is also what a clean-up or a move to another trail looks like."),
            evidence=f"{names} {_span(mine)}: {_some(e['target'] for e in mine) or 'the record does not name the log'}; regions: "
                     f"{_some(e['region'] for e in mine)}; from {_some((e['source'] for e in mine), 3)}; client: "
                     f"{_some((e['agent'] for e in mine), 3)}",
            remediation="Find out who used this identity from that address. "
                        + ("If it is not its owner, the key has leaked: disable it and read what else it did." if refused else
                           "If it was not planned, start the log again (StartLogging, or create it again) and read what the "
                           "identity did just before.")
                        + " Deny these calls with a service control policy, and send the logs to an account that the others "
                          "cannot change.",
            references=[CUT_REFERENCE, CUT_DOC], tags=["aws", "cloud-logs", "log-cut"],
            raw={"count": len(mine), "event_ids": [e["id"] for e in mine if e["id"]][:5],
                 "regions": sorted({e["region"] for e in mine if e["region"]})}))
    return out


def _against_history(by_who: dict[str, list[dict]], add, out: list[Finding]) -> None:
    """#522. What appears in the last day of the records and was not there in the days before."""
    ran = [e for mine in by_who.values() for e in mine if e["name"] in INVOCATIONS and e["call"] and not e["error"] and e["when"]]
    if not ran:
        return
    newest, oldest = max(e["when"] for e in ran), min(e["when"] for e in ran)
    start = newest - WINDOW
    history = [e for e in ran if e["when"] < start]
    covered = (start - oldest) if history else timedelta(0)
    if covered < MIN_HISTORY:
        hours = int((newest - oldest).total_seconds() // 3600)
        out.append(Finding(
            source="cloudtrail", rule_id="not-tested:aws-bedrock-history", severity=Severity.INFO, resource="cloudtrail",
            title="CloudTrail: too little history to tell what is new in the use of Amazon Bedrock", category="llm",
            cloud="aws", location=next((e["account"] for e in ran if e["account"]), ""),
            account=next((e["account"] for e in ran if e["account"]), ""),
            description=f"The invocations in these records cover {hours} hour(s). An identity, a region or a volume is "
                        f"new against the days before, and {MIN_HISTORY.days} days of them are needed before the last "
                        "day: give the records of a longer period (a folder of log files). Nothing was judged new.",
            tags=["aws", "bedrock", "cloud-logs", "not-tested"]))
        return
    days = covered.days
    known_regions = {e["region"] for e in history}
    for who, mine in by_who.items():
        mine_ran = [e for e in mine if e["name"] in INVOCATIONS and e["call"] and not e["error"] and e["when"]]
        recent = [e for e in mine_ran if e["when"] >= start]
        before = [e for e in mine_ran if e["when"] < start]
        tried_before = any(e["name"] in INVOCATIONS and e["when"] and e["when"] < start for e in mine)
        if not recent:
            continue
        kind = next((e["kind"] for e in recent if e["kind"]), "")
        tokens = sum(e["tokens"] for e in mine if e["when"] and e["when"] >= start)
        what = (f"{len(recent)} invocation(s) {_span(recent)}; models: {_some(e['model'] for e in recent) or 'not named'}; "
                f"regions: {_some(e['region'] for e in recent)}; from {_some((e['source'] for e in recent), 3)}"
                + (f"; {tokens} tokens counted on streamed answers" if tokens else ""))
        if not tried_before:
            add("aws-bedrock-new-identity", Severity.MEDIUM,
                f"An identity that never invoked a model started to ({who})",
                f"In the {days} day(s) before, this identity made no call that runs a model. "
                + ("It is an IAM user: a long-lived access key, the kind that leaks. " if kind == "IAMUser" else "")
                + "A new project does that, and so do stolen keys.", who, recent, what,
                "Check with the owner of this identity. If the use is not theirs, disable the key or the role's "
                "sessions and look at the cost and at what was sent to the models.", ("history",))
            continue
        fresh = sorted({e["region"] for e in recent} - known_regions)
        if fresh:
            there = [e for e in recent if e["region"] in fresh]
            add("aws-bedrock-new-region", Severity.MEDIUM,
                f"Models were invoked in a region the account never used for it: {', '.join(fresh)} ({who})",
                f"In the {days} day(s) before, no model was run in {', '.join(fresh)}. In the published incident the "
                "attackers called the models in every region where they were offered.", who, there,
                f"{len(there)} invocation(s) {_span(there)}; models: {_some(e['model'] for e in there) or 'not named'}; "
                f"from {_some((e['source'] for e in there), 3)}",
                "Check that a deployment to that region was meant. Deny bedrock:* outside the regions you use with a "
                "service control policy.", ("history",))
        usual = max(Counter(e["when"].strftime("%Y-%m-%dT%H") for e in before).values(), default=0)
        hours = Counter(e["when"].strftime("%Y-%m-%dT%H") for e in recent)
        busiest, count = max(hours.items(), key=lambda item: item[1])
        if count > max(JUMP_FACTOR * usual, JUMP_FLOOR):
            add("aws-bedrock-usage-jump", Severity.MEDIUM,
                f"The use of models by one identity jumped: {count} invocations in an hour ({who})",
                f"Its busiest hour in the {days} day(s) before had {usual}. A jump is a new load, a loop in an "
                "application, or someone else using the identity; the bill follows either way.", who,
                [e for e in recent if e["when"].strftime("%Y-%m-%dT%H") == busiest],
                f"{count} invocation(s) in the hour {busiest} UTC, against {usual} at most in an hour before; " + what,
                "Find what started at that hour. Set a budget alarm on Bedrock, and quotas per identity where the "
                "gateway allows it.", ("history",))
