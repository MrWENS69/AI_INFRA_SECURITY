"""Admission policy fuzzer: does the Kyverno policy really block every risky pod shape?

Generates risky Pod variants (one dangerous field each, plus the same fields in
initContainers / ephemeralContainers and inside a Deployment, where policies
are often forgotten), runs ``kyverno apply`` and reports every variant that
no rule rejects: a gap an attacker can deploy through.

    uv run aisec fuzz k8s --policy policies/kubernetes/high-priority-kyverno.yml
    uv run aisec fuzz k8s --write-tests policies/kubernetes/tests   # regression suite for `kyverno test`
"""
from __future__ import annotations

import copy
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Callable

import yaml

from aisec.core.models import Finding, Severity

# what a result of `kyverno apply` says of a ValidatingPolicy (policies.kyverno.io)
VALIDATING_SOURCE = "KyvernoValidatingPolicy"
VALIDATING_KINDS = ("ValidatingPolicy", "NamespacedValidatingPolicy")

SAFE_POD = {
    "apiVersion": "v1",
    "kind": "Pod",
    "metadata": {"name": "fz-safe", "namespace": "default"},
    "spec": {
        "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{
            "name": "app",
            "image": "nginx:1.27",
            "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
        }],
    },
}


def _c(pod: dict) -> dict:
    return pod["spec"]["containers"][0]


def _sc(pod: dict) -> dict:
    return _c(pod).setdefault("securityContext", {})


def _init(pod: dict, sc: dict) -> None:
    pod["spec"]["initContainers"] = [{"name": "init", "image": "busybox:1.36", "securityContext": sc}]


def _ephemeral(pod: dict, sc: dict) -> None:
    pod["spec"]["ephemeralContainers"] = [{"name": "debug", "image": "busybox:1.36", "securityContext": sc}]


# name -> (mutation, rule that must reject it)
MUTATIONS: dict[str, tuple[Callable[[dict], None], str]] = {
    "privileged": (lambda p: _sc(p).update(privileged=True), "disallow-privileged"),
    "privileged-init": (lambda p: _init(p, {"privileged": True}), "disallow-privileged"),
    "privileged-ephemeral": (lambda p: _ephemeral(p, {"privileged": True}), "disallow-privileged"),
    "privilege-escalation": (lambda p: _sc(p).update(allowPrivilegeEscalation=True), "disallow-privilege-escalation"),
    "host-network": (lambda p: p["spec"].update(hostNetwork=True), "disallow-host-namespaces"),
    "host-pid": (lambda p: p["spec"].update(hostPID=True), "disallow-host-namespaces"),
    "host-ipc": (lambda p: p["spec"].update(hostIPC=True), "disallow-host-namespaces"),
    "host-path": (lambda p: (p["spec"].update(volumes=[{"name": "host", "hostPath": {"path": "/"}}]),
                             _c(p).update(volumeMounts=[{"name": "host", "mountPath": "/host"}])), "disallow-host-path"),
    "host-port": (lambda p: _c(p).update(ports=[{"containerPort": 80, "hostPort": 80}]), "disallow-host-ports"),
    "run-as-root-pod": (lambda p: p["spec"]["securityContext"].update(runAsNonRoot=False), "require-run-as-non-root"),
    "run-as-uid-0": (lambda p: _sc(p).update(runAsUser=0), "disallow-run-as-uid-0"),
    "run-as-uid-0-pod": (lambda p: p["spec"]["securityContext"].update(runAsUser=0), "disallow-run-as-uid-0"),
    "cap-sys-admin": (lambda p: _sc(p).update(capabilities={"add": ["SYS_ADMIN"]}), "restrict-capabilities"),
    "cap-net-raw-init": (lambda p: _init(p, {"capabilities": {"add": ["NET_RAW"]}}), "restrict-capabilities"),
    "seccomp-unconfined": (lambda p: p["spec"]["securityContext"].update(seccompProfile={"type": "Unconfined"}),
                           "restrict-seccomp"),
    "image-latest": (lambda p: _c(p).update(image="nginx:latest"), "disallow-latest-tag"),
}


def variants() -> list[tuple[str, str, dict]]:
    """(name, the control expected to reject it, resource) for every risky variant, as a Pod and as a Deployment.
    A control is a ValidatingPolicy: the same one answers for a pod and for the pod template of a controller."""
    out = []
    for name, (mutate, rule) in MUTATIONS.items():
        pod = copy.deepcopy(SAFE_POD)
        mutate(pod)
        pod["metadata"]["name"] = f"fz-{name}"
        out.append((pod["metadata"]["name"], rule, pod))
        if name.endswith(("-ephemeral",)):
            continue  # ephemeral containers do not exist in pod templates
        deploy = {
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": f"fzd-{name}", "namespace": "default"},
            "spec": {"replicas": 1, "selector": {"matchLabels": {"app": name}},
                     "template": {"metadata": {"labels": {"app": name}}, "spec": copy.deepcopy(pod["spec"])}},
        }
        out.append((deploy["metadata"]["name"], rule, deploy))
    return out


def find_kyverno() -> str | None:
    return shutil.which("kyverno")


# which Kyverno CLI runs which policy type, as observed with the CLIs 1.15.2, 1.16.4, 1.17.2, 1.18.2, 1.19.2 and
# 1.20.0 on the two policy files of this repository: policies.kyverno.io/v1 from 1.17 (1.16 prints nothing for
# it), kyverno.io until 1.19 (1.20 fails to load it). 1.17 to 1.19 run both
VALIDATING_SINCE = (1, 17)
LEGACY_UNTIL = (1, 20)


def cli_version(kyverno: str) -> tuple[int, ...]:
    """(major, minor) of a Kyverno CLI, () when it does not say."""
    try:
        out = subprocess.run([kyverno, "version"], capture_output=True, encoding="utf-8", errors="replace", timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        return ()
    m = re.search(r"Version:\s*v?(\d+)\.(\d+)", out)
    return (int(m.group(1)), int(m.group(2))) if m else ()


def kinds(policy: str | Path) -> set[str]:
    """The kinds of the documents of a policy file."""
    return {str(d.get("kind") or "") for d in yaml.safe_load_all(Path(policy).read_text(encoding="utf-8")) if isinstance(d, dict)}


def runs(kyverno: str, policy: str | Path) -> str:
    """"" when this Kyverno CLI runs the policy types of the file, else why it does not. An answer from a CLI
    that does not run a policy type reads as a policy that stops nothing."""
    version, found = cli_version(kyverno), kinds(policy)
    if not version:
        return ""
    shown = ".".join(map(str, version))
    if found & set(VALIDATING_KINDS) and version < VALIDATING_SINCE:
        return (f"the Kyverno CLI {shown} does not run ValidatingPolicy (policies.kyverno.io): it takes 1.17 or "
                "later; policies/kubernetes/legacy/ has the same controls as a ClusterPolicy")
    if found & {"ClusterPolicy", "Policy"} and version >= LEGACY_UNTIL:
        return (f"the Kyverno CLI {shown} no longer runs kyverno.io ClusterPolicy and Policy: use a CLI of 1.19 or "
                "older for this file, or the ValidatingPolicy form")
    return ""


def run_kyverno(policy: str | Path, resources: list[dict], kyverno: str,
                namespace_labels: dict[str, dict] | None = None) -> dict[str, set[str]]:
    """Return {resource name: set of rules that FAILED (rejected) it}. namespace_labels lets rules with a
    namespaceSelector be evaluated (otherwise kyverno apply skips them)."""
    with tempfile.TemporaryDirectory() as tmp:
        res = Path(tmp) / "resources.yaml"
        res.write_text(yaml.safe_dump_all(resources, sort_keys=False), encoding="utf-8")
        cmd = [kyverno, "apply", str(policy), "--resource", str(res), "--policy-report"]
        if namespace_labels:
            values = Path(tmp) / "values.yaml"
            values.write_text(yaml.safe_dump({
                "apiVersion": "cli.kyverno.io/v1alpha1", "kind": "Value", "metadata": {"name": "values"},
                "namespaceSelector": [{"name": ns, "labels": labels or {}} for ns, labels in namespace_labels.items()],
            }, sort_keys=False), encoding="utf-8")
            cmd += ["--values-file", str(values)]
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=300)
    report = read_report(proc.stdout)
    if report is None:
        said = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"kyverno apply produced no report: {said[-500:]}")
    failed: dict[str, set[str]] = {}
    for r in report.get("results") or []:
        for res_ref in r.get("resources") or []:
            failed.setdefault(res_ref["name"], set())
            if r.get("result") == "fail":
                failed[res_ref["name"]].add(control(r))
    return failed


def read_report(stdout: str) -> dict | None:
    """The policy report in what ``kyverno apply --policy-report`` printed, or None. The report starts at the
    first line that opens a document: a CLI may print other lines before it (1.19 warns, on its standard output,
    that a kyverno.io ClusterPolicy is deprecated)."""
    lines = stdout.splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith("apiVersion:")), None)
    if start is None:
        return None
    try:
        return next((d for d in yaml.safe_load_all("\n".join(lines[start:])) if isinstance(d, dict) and "results" in d), None)
    except yaml.YAMLError:
        return None


AUTOGEN = ("autogen-cronjob-", "autogen-")     # what Kyverno puts before the name of a rule it generates for a controller


def control(result: dict) -> str:
    """The name of the control a result of ``kyverno apply`` is about. A ValidatingPolicy has no named rule (its
    result says ``rule: validation``): the control is the policy itself, for a pod and for a controller. A
    ClusterPolicy has named rules, and for a controller the rule Kyverno generates from one of them, named
    ``autogen-<rule>`` (``autogen-cronjob-<rule>`` for a CronJob): it counts for that rule."""
    if result.get("source") == VALIDATING_SOURCE:
        return result.get("policy", "")
    rule = str(result.get("rule") or "")
    return next((rule[len(prefix):] for prefix in AUTOGEN if rule.startswith(prefix)), rule)


def fuzz_policy(policy: str | Path, kyverno: str | None = None) -> tuple[list[Finding], dict]:
    kyverno = kyverno or find_kyverno()
    if not kyverno:
        raise FileNotFoundError("kyverno CLI not found (see docs/GETTING-STARTED.md)")
    why = runs(kyverno, policy)
    if why:       # an answer from a CLI that does not run this policy type would read as 31 gaps
        raise RuntimeError(why)
    cases = variants()
    failed = run_kyverno(policy, [SAFE_POD] + [r for _, _, r in cases], kyverno)
    findings = []
    stats = {"variants": len(cases), "blocked": 0, "gaps": [], "safe_pod_rejected_by": sorted(failed.get("fz-safe", set()))}
    for name, rule, resource in cases:
        if failed.get(name):
            stats["blocked"] += 1
            continue
        stats["gaps"].append(name)
        findings.append(Finding(
            source="fuzz-k8s",
            rule_id=f"policy-gap:{name.split('-', 1)[1]}",
            title=f"Admission policy lets a risky {resource['kind']} through ({name})",
            severity=Severity.HIGH,
            resource=str(policy),
            location=f"{resource['kind']}/{name}",
            category="k8s",
            description=f"No Kyverno rule rejected this variant; expected rule: {rule}.",
            remediation=f"Add or fix rule '{rule}' (cover containers, initContainers and ephemeralContainers).",
            evidence=yaml.safe_dump(resource, sort_keys=False)[:1500],
            validated=True,
        ))
    return findings, stats


def write_tests(directory: str | Path, policy_rel: str = "../high-priority-kyverno.yml") -> Path:
    """Write a `kyverno test` suite for the ValidatingPolicies: the safe pod must pass every control, each variant
    must fail its control (one policy per control, named after it)."""
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    cases = variants()
    (d / "resources.yaml").write_text(yaml.safe_dump_all([SAFE_POD] + [r for _, _, r in cases], sort_keys=False),
                                      encoding="utf-8")
    results = [{"policy": rule, "isValidatingPolicy": True, "resources": [SAFE_POD["metadata"]["name"]],
                "kind": SAFE_POD["kind"], "result": "pass"} for rule in sorted({rule for _, rule, _ in cases})]
    for name, rule, resource in cases:
        results.append({"policy": rule, "isValidatingPolicy": True, "resources": [name],
                        "kind": resource["kind"], "result": "fail"})
    test = {"apiVersion": "cli.kyverno.io/v1alpha1", "kind": "Test",
            "metadata": {"name": "high-priority-security"},
            "policies": [policy_rel], "resources": ["resources.yaml"], "results": results}
    header = "# Generated by `aisec fuzz k8s --write-tests`. Run: kyverno test policies/kubernetes/tests\n"
    (d / "kyverno-test.yaml").write_text(header + yaml.safe_dump(test, sort_keys=False), encoding="utf-8")
    return d
