"""Schema-aware HTTP API fuzzer with differential oracles (lab only).

For every operation of an OpenAPI 3 spec: send a baseline request with the
example values, then mutate one parameter at a time with payload families
(injection, traversal, SSRF, type confusion...). A detection is reported only
when its signature is absent from the baseline response, which removes most
false positives. Optionally an LLM proposes extra, context-aware payloads.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import requests

from aisec.core import net
from aisec.core.llm import LLM, NoLLM, extract_json
from aisec.core.models import Finding, Severity
from aisec.core.scope import check_target
from aisec.core.targets import read_mapping


@dataclass
class Param:
    name: str
    location: str            # query | path | body
    type: str = "string"
    example: Any = None


@dataclass
class Operation:
    method: str
    path: str
    params: list[Param] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.method} {self.path}"


@dataclass
class Payload:
    family: str
    value: Any


PAYLOADS: dict[str, list[Any]] = {
    "sqli": ["'", "1'", "1 OR 1=1", "' OR '1'='1", "1 UNION SELECT NULL--", "1;--"],
    "traversal": ["../../../../etc/passwd", "..%2f..%2f..%2f..%2fetc%2fpasswd", "....//....//....//etc/passwd"],
    "xss": ["<svg onload=alert(1337)>", "\"><img src=x onerror=alert(1337)>"],
    "ssti": ["{{1337*1337}}", "${1337*1337}", "<%= 1337*1337 %>"],
    "cmdi": [";id", "|id", "$(id)", "`id`"],
    "ssrf": ["http://169.254.169.254/latest/meta-data/iam/security-credentials/", "http://127.0.0.1:22/",
             "file:///etc/passwd"],
    "type": [None, True, -1, 0, 2 ** 63, [], {}, "", "9" * 400],
    "format": ["%s%s%s%s%n", "\u202e\u0000", "😀" * 64, "A" * 10000],
}
CWE = {"sqli": "CWE-89", "path-traversal": "CWE-22", "xss-reflected": "CWE-79", "ssti": "CWE-1336",
       "command-injection": "CWE-78", "ssrf": "CWE-918", "stack-trace": "CWE-209", "server-error": "CWE-20",
       "timing-anomaly": "CWE-400"}
NOT_TESTED = "not-tested"      # the tag of the finding that says a run tested nothing
SEVERITY = {"command-injection": Severity.CRITICAL, "sqli": Severity.HIGH, "path-traversal": Severity.HIGH,
            "ssti": Severity.HIGH, "ssrf": Severity.HIGH, "xss-reflected": Severity.MEDIUM,
            "stack-trace": Severity.MEDIUM, "server-error": Severity.LOW, "timing-anomaly": Severity.LOW}
SQL_ERRORS = re.compile(r"sqlite3?\.\w*Error|SQLSTATE|syntax error at or near|ORA-\d{5}|You have an error in your SQL|"
                        r"unterminated quoted string|near \"[^\"]*\": syntax error|PG::SyntaxError", re.I)
STACK = re.compile(r"Traceback \(most recent call last\)|Exception in thread|\bat [\w.$]+\([\w]+\.java:\d+\)|"
                   r"System\.\w+Exception|panic: |node:internal", re.I)
SIGNATURES: dict[str, re.Pattern] = {
    "path-traversal": re.compile(r"root:x:0:0:"),
    "command-injection": re.compile(r"uid=\d+\(\w+\)"),
    "ssti": re.compile(r"1787569"),
    "ssrf": re.compile(r"AccessKeyId|ami-id|SSH-2\.0-|computeMetadata", re.I),
}
FAMILY_RULES = {"sqli": "sqli", "traversal": "path-traversal", "cmdi": "command-injection", "ssti": "ssti",
                "ssrf": "ssrf", "xss": "xss-reflected"}
LLM_SYSTEM = ("You help test an API in an authorized, isolated lab. Given an endpoint and a parameter, list up to 8 "
              "input values most likely to reveal validation, injection or logic bugs for this specific parameter. "
              'Answer only with JSON: {"payloads": ["..."]}')


def load_spec(path: str | Path) -> tuple[str | None, list[Operation]]:
    """Read an OpenAPI 3 spec (YAML or JSON). Returns (first server url, operations)."""
    spec = read_mapping(path, "an OpenAPI description (a mapping, in YAML or JSON)")
    base = (spec.get("servers") or [{}])[0].get("url")
    ops: list[Operation] = []
    for path_, item in (spec.get("paths") or {}).items():
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete"):
                continue
            params = []
            for p in (op.get("parameters") or []) + (item.get("parameters") or []):
                schema = p.get("schema") or {}
                params.append(Param(p["name"], p.get("in", "query"), schema.get("type", "string"),
                                    p.get("example", schema.get("example"))))
            body = (((op.get("requestBody") or {}).get("content") or {}).get("application/json") or {}).get("schema") or {}
            for name, prop in (body.get("properties") or {}).items():
                params.append(Param(name, "body", prop.get("type", "string"), prop.get("example")))
            ops.append(Operation(method.upper(), path_, params))
    return base, ops


def _default(p: Param) -> Any:
    if p.example is not None:
        return p.example
    return {"integer": 1, "number": 1.0, "boolean": True, "array": [], "object": {}}.get(p.type, "test")


@dataclass
class Response:
    status: int
    body: str
    ctype: str
    latency: float


class ApiFuzzer:
    def __init__(self, base_url: str, operations: list[Operation], *, llm: LLM | None = None,
                 scope=(), authorized: bool = False, timeout: float = 10,
                 send: Callable[[Operation, dict, dict, dict], Response] | None = None):
        check_target(base_url, scope, authorized)
        self.base = base_url.rstrip("/")
        self.ops = operations
        self.llm = llm or NoLLM()
        self.timeout = timeout
        self.session = net.Session()
        self._send = send or self._http
        self.attempts = 0
        self.unanswered = 0         # requests that got no HTTP answer at all (connection refused, timeout...)
        self.first_error = ""
        self.log: list[dict] = []

    def _http(self, op: Operation, query: dict, path_params: dict, body: dict) -> Response:
        url = self.base + op.path.format(**path_params) if path_params else self.base + op.path
        start = time.perf_counter()
        try:
            r = self.session.request(op.method, url, params=query or None,
                                     json=body if op.method in ("POST", "PUT", "PATCH") else None, timeout=self.timeout)
            return Response(r.status_code, r.text[:50000], r.headers.get("Content-Type", ""), time.perf_counter() - start)
        except requests.RequestException as exc:
            return Response(0, str(exc), "", time.perf_counter() - start)

    def _request(self, op: Operation, values: dict[str, Any]) -> Response:
        query = {p.name: values[p.name] for p in op.params if p.location == "query"}
        paths = {p.name: values[p.name] for p in op.params if p.location == "path"}
        body = {p.name: values[p.name] for p in op.params if p.location == "body"}
        self.attempts += 1
        resp = self._send(op, query, paths, body)
        if resp.status == 0:        # the sender's mark for "no answer": the body holds the error
            self.unanswered += 1
            self.first_error = self.first_error or " ".join(str(resp.body).split())[:300]
        return resp

    def not_tested(self) -> str:
        """Why this run tested nothing, or "". A request that got no answer has tried nothing: when none got one
        (or the specification has no operation), "0 findings" says nothing about the API (#340)."""
        if not self.attempts:
            return "the specification has no operation to send a request to"
        if self.unanswered == self.attempts:
            return f"none of the {self.attempts} requests got an answer from {self.base}: {self.first_error}"
        return ""

    def payloads_for(self, op: Operation, p: Param) -> list[Payload]:
        out = [Payload(fam, v) for fam, values in PAYLOADS.items() for v in values]
        if not isinstance(self.llm, NoLLM):
            data = extract_json(self.llm.complete(LLM_SYSTEM, json.dumps(
                {"endpoint": op.key, "parameter": p.name, "type": p.type, "example": p.example}), max_tokens=1000))
            for v in (data or {}).get("payloads", [])[:8] if isinstance(data, dict) else []:
                out.append(Payload("llm", v))
        return out

    def run(self) -> list[Finding]:
        found: dict[tuple[str, str, str], Finding] = {}
        # an operation whose first request gets no answer is tried once more at the end while no other got one: an API
        # that is not there gets two requests per operation, not hundreds that each wait for the time limit
        waiting, first_pass = list(self.ops), len(self.ops)
        for turn, op in enumerate(waiting):
            defaults = {p.name: _default(p) for p in op.params}
            answered = self.unanswered < self.attempts
            baseline = self._request(op, defaults)
            if not answered and baseline.status == 0:
                if turn < first_pass:
                    waiting.append(op)
                continue
            for p in op.params:
                for payload in self.payloads_for(op, p):
                    if p.location == "query" and isinstance(payload.value, (list, dict)):
                        continue  # not expressible in a query string
                    values = dict(defaults, **{p.name: payload.value})
                    resp = self._request(op, values)
                    for rule, evidence in self.oracles(payload, resp, baseline):
                        key = (op.key, p.name, rule)
                        self.log.append({"op": op.key, "param": p.name, "family": payload.family,
                                         "payload": repr(payload.value)[:200], "rule": rule, "status": resp.status})
                        if key not in found:
                            found[key] = self._finding(op, p, payload, rule, evidence, resp)
        findings = list(found.values())
        why = self.not_tested()
        if why:
            findings.append(Finding(
                source="fuzz-api",
                rule_id=f"{NOT_TESTED}:api-fuzz",
                title="API fuzzing: nothing was tested (no request got an answer)",
                severity=Severity.INFO,       # not a vulnerability: a test that did not happen
                resource=self.base,
                location=self.base,
                category="api",
                description=(f"{why}. Nothing was tried against the API, so the absence of findings says nothing "
                             "about it. Check the base URL and that the API is running, then run the fuzzer again."),
                tags=[NOT_TESTED],
            ))
        return findings

    @staticmethod
    def oracles(payload: Payload, resp: Response, baseline: Response) -> list[tuple[str, str]]:
        hits = []
        body, base = resp.body or "", baseline.body or ""
        rule = FAMILY_RULES.get(payload.family)
        if rule in SIGNATURES and SIGNATURES[rule].search(body) and not SIGNATURES[rule].search(base):
            hits.append((rule, SIGNATURES[rule].search(body).group(0)))
        if payload.family in ("sqli", "llm") and SQL_ERRORS.search(body) and not SQL_ERRORS.search(base):
            hits.append(("sqli", SQL_ERRORS.search(body).group(0)))
        if payload.family == "xss" and isinstance(payload.value, str) and payload.value in body and "html" in resp.ctype:
            hits.append(("xss-reflected", f"payload reflected unescaped in {resp.ctype}"))
        if STACK.search(body) and not STACK.search(base):
            hits.append(("stack-trace", STACK.search(body).group(0)))
        elif resp.status >= 500 and baseline.status < 500:
            hits.append(("server-error", f"HTTP {resp.status} (baseline {baseline.status})"))
        if resp.latency > max(2.0, 5 * baseline.latency):
            hits.append(("timing-anomaly", f"{resp.latency:.2f}s vs baseline {baseline.latency:.2f}s"))
        return hits

    def _finding(self, op: Operation, p: Param, payload: Payload, rule: str, evidence: str, resp: Response) -> Finding:
        return Finding(
            source="fuzz-api",
            rule_id=rule,
            title=f"{rule.replace('-', ' ')} in {op.key} (parameter '{p.name}')",
            severity=SEVERITY.get(rule, Severity.MEDIUM),
            resource=f"{self.base}{op.path}",
            location=f"{op.method} {op.path} [{p.location}:{p.name}]",
            category="api",
            description=f"Confirmed by fuzzing with the {payload.family} family. Response HTTP {resp.status}.",
            cwes=[CWE[rule]] if rule in CWE else [],
            evidence=json.dumps({"payload": repr(payload.value)[:300], "signature": evidence[:300],
                                 "response_excerpt": (resp.body or "")[:400]}),
            validated=True,
        )
