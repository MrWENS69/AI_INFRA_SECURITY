"""Kubernetes recon: read-only inventory of a cluster for the attack-path graph.

GET requests only, on the API server: namespaces, pods, services, ingresses, service accounts, RBAC roles and
bindings, and the *names* of secrets (listed as metadata only, so secret data never leaves the cluster).

Access, in this order: ``api`` (a URL such as ``kubectl proxy``'s http://127.0.0.1:8001, which handles any auth
plugin), the pod's own service account when aisec runs in the cluster (``in_cluster``, also used when no kubeconfig
exists and the pod environment is there), or a kubeconfig with a token or a client certificate. A read-only
ClusterRole is enough (``view`` does not cover RBAC objects; ``deploy/helm/aisec`` ships one). Listing secret names
needs ``list`` on secrets, which Kubernetes cannot restrict to metadata: without it, the secrets are left out and the
rest of the inventory is kept.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import urlparse

import requests
import yaml

from aisec.collectors.base import Context, last_output, register
from aisec.collectors.kubernetes import admission
from aisec.core import net
from aisec.core.targets import BadTarget, NothingThere, yaml_of
from aisec.paths import FORMAT, IRSA_ANNOTATION, combine, netpol

GKE_NODE_POOL_LABEL = "cloud.google.com/gke-nodepool"   # the node pool's name, on every GKE node

LISTS = {
    "pods": "/api/v1/pods",
    "services": "/api/v1/services",
    "service_accounts": "/api/v1/serviceaccounts",
    "ingresses": "/apis/networking.k8s.io/v1/ingresses",
    "roles": "/apis/rbac.authorization.k8s.io/v1/roles",
    "cluster_roles": "/apis/rbac.authorization.k8s.io/v1/clusterroles",
    "role_bindings": "/apis/rbac.authorization.k8s.io/v1/rolebindings",
    "cluster_role_bindings": "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
    "namespaces": "/api/v1/namespaces",
    "cluster_policies": "/apis/kyverno.io/v1/clusterpolicies",  # 404 without Kyverno: empty list
    "policies": "/apis/kyverno.io/v1/policies",
    # the policy types Kyverno 1.20 and later run (it no longer runs the two above); 404 on an older Kyverno
    "validating_policies": "/apis/policies.kyverno.io/v1/validatingpolicies",
    "namespaced_validating_policies": "/apis/policies.kyverno.io/v1/namespacedvalidatingpolicies",
    "webhooks": "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
    # the admission policies of Kubernetes itself (stable since 1.30; 404 before): listed, not evaluated
    "admission_policies": "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies",
    "admission_policy_bindings": "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings",
    "nodes": "/api/v1/nodes",
    "network_policies": "/apis/networking.k8s.io/v1/networkpolicies",
    "system_daemonsets": "/apis/apps/v1/namespaces/kube-system/daemonsets",  # which CNI enforces NetworkPolicies
}
METADATA_ONLY = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"


_JUPYTER_EMPTY_TOKEN = re.compile(r"^--(NotebookApp|ServerApp|IdentityProvider)\.token=(''|\"\"|)$")


def _ai_flags(containers: list[dict]) -> list[str]:
    """How model servers and notebooks are started, as flag names only: argument values and secrets are never kept.
    Environment values are read only for OLLAMA_HOST and JUPYTER_TOKEN (an address, and whether the token is empty)."""
    flags: set[str] = set()
    for c in containers:
        tokens = [str(x) for x in (c.get("command") or []) + (c.get("args") or [])]
        words = {w for tok in tokens for w in tok.split()}           # "sh -c 'vllm serve ...'" as one argument
        env = {e.get("name"): e for e in c.get("env") or [] if isinstance(e, dict)}
        image = str(c.get("image") or "").lower()
        if any(w.split("=", 1)[0] in ("--trust-remote-code", "--trust_remote_code") for w in words):
            flags.add("trust-remote-code")
        is_vllm = "vllm" in image or ("vllm" in words and "serve" in words) or \
            "vllm.entrypoints.openai.api_server" in words
        if is_vllm and not any(w.split("=", 1)[0] == "--api-key" for w in words) and "VLLM_API_KEY" not in env:
            flags.add("model-api-without-key")
        if any(_JUPYTER_EMPTY_TOKEN.match(w) for w in words) or \
                ("JUPYTER_TOKEN" in env and "value" in env["JUPYTER_TOKEN"] and not env["JUPYTER_TOKEN"]["value"]):
            flags.add("jupyter-without-token")
        if str((env.get("OLLAMA_HOST") or {}).get("value") or "").startswith("0.0.0.0"):
            flags.add("ollama-all-interfaces")
        if any(w in ("--dashboard-host=0.0.0.0",) for w in words) or any(
                a == "--dashboard-host" and b == "0.0.0.0" for a, b in zip(tokens, tokens[1:])):
            flags.add("ray-dashboard-all-interfaces")
    return sorted(flags)


def _gpus(containers: list[dict]) -> int:
    """GPUs requested by the pod's containers (nvidia.com/gpu, amd.com/gpu, gpu.intel.com/...)."""
    total = 0
    for c in containers:
        res = c.get("resources") or {}
        asked = {**(res.get("requests") or {}), **(res.get("limits") or {})}
        for key, value in asked.items():
            if key.endswith("/gpu") or key.startswith("gpu."):
                try:
                    total += int(str(value))
                except ValueError:
                    total += 1
    return total


def _token_mounted(spec: dict) -> bool:
    """Is a service-account token mounted in the pod? Projected token (kube-api-access-*, injected at creation)
    or a legacy token secret. What counts is the running pod, not the automount setting changed afterwards."""
    for v in spec.get("volumes") or []:
        if any("serviceAccountToken" in src for src in ((v.get("projected") or {}).get("sources") or [])):
            return True
        if re.search(r"-token-[a-z0-9]{5}$", (v.get("secret") or {}).get("secretName", "")):
            return True
    return False


SERVICE_ACCOUNT_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")


def in_cluster_available(sa_dir: Path = SERVICE_ACCOUNT_DIR) -> bool:
    return bool(os.getenv("KUBERNETES_SERVICE_HOST")) and (sa_dir / "token").is_file()


# the image of Kyverno's admission controller (the others have their own: background-controller, reports-controller,
# cleanup-controller, kyvernopre), as its Helm chart names it, behind whatever registry
_KYVERNO_IMAGE = re.compile(r"(?:^|/)kyverno/kyverno:v?(\d+\.\d+\.\d+)")


def kyverno_version(pods: list[dict]) -> str:
    """The version of the Kyverno admission controller that runs in the cluster, from the tag of its image. ""
    when no such image is among the pods, when it is pinned by digest alone, or when two versions run at once."""
    found = {m.group(1) for p in pods for image in p.get("images") or [] for m in [_KYVERNO_IMAGE.search(image)] if m}
    return found.pop() if len(found) == 1 else ""


KYVERNO_WEBHOOK = "kyverno-resource-validating"   # kyverno-resource-validating-webhook-cfg: both policy types
# what is kept of Kyverno's ConfigMap: what it leaves out. Nothing else of the object is read into the inventory
KYVERNO_CONFIG_KEYS = {"resourceFilters": "resource_filters", "excludeGroups": "exclude_groups",
                       "excludeUsernames": "exclude_usernames", "excludeRoles": "exclude_roles",
                       "excludeClusterRoles": "exclude_cluster_roles"}


def _covers_pods(rules: list[dict]) -> bool:
    """Do the rules of a webhook send the creation of a pod to it?"""
    for rule in rules or []:
        groups, resources, ops = rule.get("apiGroups") or [], rule.get("resources") or [], rule.get("operations") or []
        if (("" in groups or "*" in groups) and ({"pods", "*", "*/*"} & set(resources))
                and ({"CREATE", "*"} & set(ops))):
            return True
    return False


# the webhooks that evaluate policies, by the names Kyverno gives them (pkg/config/config.go): kyverno.io policies
# (Kyverno 1.19 and older), ValidatingPolicy and NamespacedValidatingPolicy. The configuration object holds others,
# which evaluate none (protect-generation-labels.kyverno.svc: every namespace, every resource)
KYVERNO_POLICY_WEBHOOKS = ("validate.kyverno.svc", "vpol.validate.kyverno.svc", "nvpol.validate.kyverno.svc")


def _kyverno_configurations(configurations: list[dict]) -> list[dict]:
    return [c for c in configurations if (c.get("metadata") or {}).get("name", "").startswith(KYVERNO_WEBHOOK)]


def kyverno_webhooks(configurations: list[dict]) -> list[dict]:
    """The webhooks through which the API server asks Kyverno to evaluate policies: for each, the namespaces it is
    called for (namespaceSelector), the objects (objectSelector) and whether pods are sent to it."""
    return [{"name": w.get("name", ""), "namespace_selector": w.get("namespaceSelector") or {},
             "object_selector": w.get("objectSelector") or {}, "pods": _covers_pods(w.get("rules") or []),
             # what the API server does when Kyverno does not answer. Which policies are behind a webhook is not
             # in the webhook: the -fail and the -ignore entry of a cluster name the same list in their path
             "failure_policy": w.get("failurePolicy") or "Fail"}
            for conf in _kyverno_configurations(configurations) for w in conf.get("webhooks") or []
            if w.get("name", "").startswith(KYVERNO_POLICY_WEBHOOKS)]


def kyverno_service_namespaces(configurations: list[dict]) -> set[str]:
    """The namespace(s) of the service Kyverno's webhooks call: where Kyverno runs."""
    return {ns for conf in _kyverno_configurations(configurations) for w in conf.get("webhooks") or []
            if (ns := ((w.get("clientConfig") or {}).get("service") or {}).get("namespace", ""))}


def native_bindings(policies: list[dict], bindings: list[dict]) -> list[dict]:
    """The ValidatingAdmissionPolicyBindings that deny and through which the creation of a pod goes: the binding has
    the Deny action, the policy it names exists ("If the referenced resource does not exist, this binding is
    considered invalid and will be ignored") and its matchConstraints cover pods, as do the binding's own
    resourceRules when it has some. Their rules are CEL expressions, which aisec does not evaluate: what is kept is
    what they apply to (the two namespace selectors), not what they decide."""
    by_name = {(p.get("metadata") or {}).get("name", ""): p.get("spec") or {} for p in policies}
    out = []
    for b in bindings:
        spec = b.get("spec") or {}
        policy = by_name.get(spec.get("policyName", ""))
        if policy is None or "Deny" not in (spec.get("validationActions") or []):
            continue
        constraints, resources = policy.get("matchConstraints") or {}, spec.get("matchResources") or {}
        if not _covers_pods(constraints.get("resourceRules") or []):
            continue
        if resources.get("resourceRules") and not _covers_pods(resources["resourceRules"]):
            continue
        out.append({"name": (b.get("metadata") or {}).get("name", ""), "policy": spec.get("policyName", ""),
                    "namespace_selectors": [s for s in (constraints.get("namespaceSelector"), resources.get("namespaceSelector")) if s],
                    "object_selectors": bool(constraints.get("objectSelector") or resources.get("objectSelector")),
                    "failure_policy": policy.get("failurePolicy") or "Fail"})
    return sorted(out, key=lambda b: b["name"])


GATEKEEPER_WEBHOOK = "gatekeeper-validating"         # gatekeeper-validating-webhook-configuration
GATEKEEPER_POLICY_WEBHOOK = "validation.gatekeeper.sh"     # the one that evaluates constraints (its install manifest)


def _gatekeeper_configurations(configurations: list[dict]) -> list[dict]:
    return [c for c in configurations if (c.get("metadata") or {}).get("name", "").startswith(GATEKEEPER_WEBHOOK)]


def gatekeeper_webhooks(configurations: list[dict]) -> list[dict]:
    """The webhook through which the API server asks Gatekeeper to evaluate constraints: the namespaces it is
    called for, the objects, whether pods are sent to it, and what happens when it does not answer."""
    return [{"name": w.get("name", ""), "namespace_selector": w.get("namespaceSelector") or {},
             "object_selector": w.get("objectSelector") or {}, "pods": _covers_pods(w.get("rules") or []),
             "failure_policy": w.get("failurePolicy") or "Fail"}      # the default of the admissionregistration/v1 API
            for conf in _gatekeeper_configurations(configurations) for w in conf.get("webhooks") or []
            if w.get("name", "") == GATEKEEPER_POLICY_WEBHOOK]


def gatekeeper_service_namespaces(configurations: list[dict]) -> set[str]:
    return {ns for conf in _gatekeeper_configurations(configurations) for w in conf.get("webhooks") or []
            if (ns := ((w.get("clientConfig") or {}).get("service") or {}).get("namespace", ""))}


def _context(path: Path, name: str | None) -> tuple[dict, dict, dict]:
    """The context asked for, its cluster, and the whole kubeconfig. An empty one is what kubectl leaves behind when
    the last cluster is deleted."""
    try:
        cfg = yaml_of(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError):
        cfg = None
    if not isinstance(cfg, dict) or not isinstance(cfg.get("contexts") or [], list):
        raise BadTarget(f"{path} is not a kubeconfig")
    contexts = {c.get("name"): c.get("context") for c in cfg.get("contexts") or [] if isinstance(c, dict)}
    asked = name or cfg.get("current-context")
    if not contexts.get(asked):
        known = ", ".join(sorted(map(str, contexts))) or "none"
        raise BadTarget(f"{path} has no context {asked!r} (it has: {known})" if asked else
                        f"{path} says no current context: give one with --context (it has: {known})")
    ctx = contexts[asked]
    cluster = next((c["cluster"] for c in cfg.get("clusters") or [] if c.get("name") == ctx.get("cluster")), None)
    if not (cluster or {}).get("server"):
        raise BadTarget(f"{path}: the context {asked!r} names a cluster that the file does not describe")
    return ctx, cluster, cfg


class K8sRecon:
    def __init__(self, kubeconfig: str | None = None, api: str | None = None, context: str | None = None,
                 session: requests.Session | None = None, netpol_enforced: bool = False, in_cluster: bool = False,
                 sa_dir: Path = SERVICE_ACCOUNT_DIR):
        self.session = session or net.Session()
        self.netpol_enforced = netpol_enforced  # the CNI enforces NetworkPolicies (when it is not detected)
        self.verify: bool | str = True  # passed on every request: REQUESTS_CA_BUNDLE would override a session setting
        self.not_verified: dict = {}    # why the API server's identity is not checked, and what is sent to it
        if api:
            self.server = api.rstrip("/")
            return
        default = Path(os.getenv("KUBECONFIG") or "~/.kube/config").expanduser()
        if in_cluster or (not kubeconfig and not default.is_file() and in_cluster_available(sa_dir)):
            self._in_cluster(sa_dir)
            return
        path = Path(kubeconfig or default).expanduser()
        if not path.is_file():
            raise NothingThere(f"no kubeconfig at {path}: give one with --kubeconfig, or run `kubectl proxy` and pass "
                               "--api http://127.0.0.1:8001")
        ctx, cluster, cfg = _context(path, context)
        user = next((u["user"] for u in cfg.get("users", []) if u["name"] == ctx.get("user")), {})
        self.server = cluster["server"].rstrip("/")
        if cluster.get("insecure-skip-tls-verify"):
            # the kubeconfig is the user's, and this is what kubectl does with it. It is said, not hidden: the
            # inventory records it and it is a finding (aisec.ingest.k8s_access)
            self.verify = False
            self.not_verified = {"why": f"insecure-skip-tls-verify: true for the cluster {ctx['cluster']} in the kubeconfig"}
        elif self.server.startswith("http://"):
            self.not_verified = {"why": f"the server of the cluster {ctx['cluster']} in the kubeconfig is reached over http"}
        elif cluster.get("certificate-authority-data"):
            self.verify = self._tmp(cluster["certificate-authority-data"])
        elif cluster.get("certificate-authority"):
            self.verify = cluster["certificate-authority"]
        if user.get("token"):
            self.session.headers["Authorization"] = f"Bearer {user['token']}"
        elif user.get("client-certificate-data"):
            self.session.cert = (self._tmp(user["client-certificate-data"]), self._tmp(user["client-key-data"]))
        elif user.get("exec") or user.get("auth-provider"):
            raise BadTarget("this kubeconfig uses an auth plugin: run `kubectl proxy` and pass --api http://127.0.0.1:8001")
        if self.not_verified:
            # a bearer token is given to whoever answers; a client certificate is not (its key never leaves)
            self.not_verified["token"] = bool(user.get("token"))
            if self.server.startswith("http://") and not user.get("token"):
                self.not_verified = {}      # nothing is sent in clear

    def _in_cluster(self, sa_dir: Path) -> None:
        """The pod's service account: API server from the environment Kubernetes injects, its CA and token."""
        host, port = os.getenv("KUBERNETES_SERVICE_HOST"), os.getenv("KUBERNETES_SERVICE_PORT", "443")
        if not host or not (sa_dir / "token").is_file():
            raise ValueError("not running in a Kubernetes pod with a service-account token (in_cluster)")
        self.server = f"https://[{host}]:{port}" if ":" in host else f"https://{host}:{port}"
        self.verify = str(sa_dir / "ca.crt") if (sa_dir / "ca.crt").is_file() else True
        self.session.headers["Authorization"] = "Bearer " + (sa_dir / "token").read_text(encoding="utf-8").strip()

    @staticmethod
    def _tmp(data_b64: str) -> str:
        f = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")
        f.write(base64.b64decode(data_b64))
        f.close()
        return f.name

    def _list(self, path: str, accept: str | None = None) -> list[dict]:
        items, token = [], None
        while True:
            params = {"limit": 500, **({"continue": token} if token else {})}
            resp = self.session.get(self.server + path, params=params, timeout=30, verify=self.verify,
                                    headers={"Accept": accept} if accept else None)
            self.last_status = resp.status_code     # for the callers that tell "no such object" from "not allowed"
            if resp.status_code in (403, 404):
                return items  # not allowed or API not served: keep the rest of the inventory
            resp.raise_for_status()
            data = resp.json()
            if "items" not in data:
                return [data] if data else []  # one object asked by name, not a list: a list of one
            items += data.get("items", [])
            token = (data.get("metadata") or {}).get("continue")
            if not token:
                return items

    def _gatekeeper(self) -> list[dict]:
        """Gatekeeper constraints (kind, match, parameters, enforcement action), discovered from the
        constraints.gatekeeper.sh API group; empty without Gatekeeper."""
        resp = self.session.get(self.server + "/apis/constraints.gatekeeper.sh/v1beta1", timeout=30,
                                verify=self.verify)
        if resp.status_code != 200:
            return []
        out = []
        for res in resp.json().get("resources", []):
            if "/" in res.get("name", ""):
                continue  # status subresources
            for c in self._list(f"/apis/constraints.gatekeeper.sh/v1beta1/{res['name']}"):
                spec = c.get("spec") or {}
                out.append({"kind": c.get("kind") or res.get("kind", ""), "name": (c.get("metadata") or {}).get("name", ""),
                            "enforcement_action": spec.get("enforcementAction", "deny"),
                            "match": spec.get("match") or {}, "parameters": spec.get("parameters") or {}})
        return out

    def _kyverno_config(self, namespace: str) -> dict | None:
        """What Kyverno leaves out, from its ConfigMap (``kyverno`` in its namespace, the default name): resource
        filters and the identities it does not check. None when the object cannot be read (no right, another
        name): the caller says so."""
        found = self._list(f"/api/v1/namespaces/{namespace}/configmaps/kyverno") if namespace else []
        if not found:
            return None
        data = found[0].get("data") or {}
        return {"namespace": namespace, **{key: str(data.get(src, "")) for src, key in KYVERNO_CONFIG_KEYS.items()}}

    def _gatekeeper_config(self, namespace: str) -> dict | None:
        """The namespaces Gatekeeper's Config resource excludes, per process (``config`` in its namespace: "The
        Config resource must be named config for it to be reconciled by Gatekeeper"). The resource is optional: none
        means nothing is excluded. None when it cannot be read: the caller says so."""
        if not namespace:
            return None
        found = self._list(f"/apis/config.gatekeeper.sh/v1alpha1/namespaces/{namespace}/configs/config")
        if not found and getattr(self, "last_status", 0) != 404:
            return None
        match = ((found[0].get("spec") or {}).get("match") or []) if found else []
        return {"namespace": namespace, "match": [{"excluded_namespaces": [str(n) for n in m.get("excludedNamespaces") or []],
                                                   "processes": [str(p) for p in m.get("processes") or []]} for m in match]}

    def _issuer(self) -> str:
        """The service-account token issuer (the OIDC provider IAM trusts for IRSA on EKS)."""
        try:
            resp = self.session.get(self.server + "/.well-known/openid-configuration", timeout=30, verify=self.verify)
            return resp.json().get("issuer", "") if resp.status_code == 200 else ""
        except (requests.RequestException, ValueError):
            return ""

    def collect(self, kyverno: str | None = None) -> dict:
        raw = {k: self._list(v) for k, v in LISTS.items()}
        secrets = self._list("/api/v1/secrets", accept=METADATA_ONLY)  # names only: data is never requested
        meta = lambda o: o.get("metadata") or {}  # noqa: E731
        pods = []
        for p in raw["pods"]:
            spec = p.get("spec") or {}
            containers = spec.get("containers", []) + spec.get("initContainers", [])
            pods.append({
                "namespace": meta(p).get("namespace", ""), "name": meta(p).get("name", ""),
                "labels": meta(p).get("labels") or {}, "service_account": spec.get("serviceAccountName") or "default",
                "automount": spec.get("automountServiceAccountToken"), "node": spec.get("nodeName", ""),
                "privileged": any((c.get("securityContext") or {}).get("privileged") for c in containers),
                "host_path": any("hostPath" in v for v in spec.get("volumes", []) or []),
                "host_pid": bool(spec.get("hostPID")), "host_network": bool(spec.get("hostNetwork")),
                "token_mounted": _token_mounted(spec),
                "container_ports": {cp["name"]: cp.get("containerPort") for c in spec.get("containers", []) or []
                                    for cp in c.get("ports", []) or [] if cp.get("name")},
                "images": sorted({c.get("image", "") for c in containers if c.get("image")}),
                "gpu": _gpus(containers),
                "ai_flags": _ai_flags(spec.get("containers", []) or []),
            })
        backends = {}
        for ing in raw["ingresses"]:
            ns = meta(ing).get("namespace", "")
            for rule in (ing.get("spec") or {}).get("rules", []) or []:
                for path in ((rule.get("http") or {}).get("paths") or []):
                    svc = ((path.get("backend") or {}).get("service") or {}).get("name")
                    if svc:
                        backends.setdefault((ns, svc), meta(ing).get("name", ""))
        services = []
        for s in raw["services"]:
            spec = s.get("spec") or {}
            ns, name = meta(s).get("namespace", ""), meta(s).get("name", "")
            services.append({"namespace": ns, "name": name, "type": spec.get("type", "ClusterIP"),
                             "selector": spec.get("selector") or {}, "ingress": backends.get((ns, name), ""),
                             "ports": [{"port": sp.get("port"), "target_port": sp.get("targetPort", sp.get("port")),
                                        "protocol": sp.get("protocol", "TCP")} for sp in spec.get("ports") or []],
                             "exposed": spec.get("type") in ("LoadBalancer", "NodePort") or bool(spec.get("externalIPs"))
                             or (ns, name) in backends})
        rbac = lambda o: {"namespace": meta(o).get("namespace", ""), "name": meta(o).get("name", ""),  # noqa: E731
                          "rules": o.get("rules") or []}
        binding = lambda b: {"namespace": meta(b).get("namespace", ""), "name": meta(b).get("name", ""),  # noqa: E731
                             "role_ref": b.get("roleRef") or {}, "subjects": b.get("subjects") or []}
        policy = lambda o: {"apiVersion": o.get("apiVersion", "kyverno.io/v1"), "kind": o.get("kind", ""),  # noqa: E731
                            "metadata": {k: v for k, v in meta(o).items() if k in ("name", "namespace")},
                            "spec": o.get("spec") or {}}
        system = [{"name": meta(d).get("name", ""), "containers": [c.get("name", "") for c in containers],
                   "args": {c.get("name", ""): (c.get("command") or []) + (c.get("args") or []) for c in containers}}
                  for d in raw["system_daemonsets"]
                  for containers in [(((d.get("spec") or {}).get("template") or {}).get("spec") or {})
                                     .get("containers") or []]]
        node_notes = [{"annotations": meta(n).get("annotations") or {}} for n in raw["nodes"]]
        inv = {
            "format": FORMAT, "cloud": "kubernetes", "cluster": urlparse(self.server).netloc,
            "namespaces": [{"name": meta(n).get("name", ""), "labels": meta(n).get("labels") or {}}
                           for n in raw["namespaces"]],
            "network_policies": [{"namespace": meta(n).get("namespace", ""), "name": meta(n).get("name", ""),
                                  "pod_selector": (n.get("spec") or {}).get("podSelector") or {},
                                  "policy_types": (n.get("spec") or {}).get("policyTypes") or [],
                                  "ingress": (n.get("spec") or {}).get("ingress") or [],
                                  "egress": (n.get("spec") or {}).get("egress") or []} for n in raw["network_policies"]],
            "network_policy_enforcer": "declared" if self.netpol_enforced
                                       else netpol.detect_enforcer(system, node_notes),
            "kyverno_policies": [policy({"kind": "ClusterPolicy", **o}) for o in raw["cluster_policies"]]
                                + [policy({"kind": "Policy", **o}) for o in raw["policies"]]
                                + [policy({**o, "apiVersion": "policies.kyverno.io/v1", "kind": kind})
                                   for kind, key in (("ValidatingPolicy", "validating_policies"),
                                                     ("NamespacedValidatingPolicy", "namespaced_validating_policies"))
                                   for o in raw[key]],
            # the Kyverno that runs in the cluster, from the image of its admission controller: 1.20 and later no
            # longer run kyverno.io policies
            "kyverno_version": kyverno_version(pods),
            "kyverno_webhook": any(meta(w).get("name", "").startswith("kyverno-resource-validating")
                                   for w in raw["webhooks"]),
            "gatekeeper_webhook": any(meta(w).get("name", "").startswith("gatekeeper-validating")
                                      for w in raw["webhooks"]),
            "gatekeeper_constraints": self._gatekeeper(),
            "pods": pods, "services": services,
            "service_accounts": [{"namespace": meta(a).get("namespace", ""), "name": meta(a).get("name", ""),
                                  "automount": a.get("automountServiceAccountToken"),
                                  "role_arn": (meta(a).get("annotations") or {}).get(IRSA_ANNOTATION, "")}
                                 for a in raw["service_accounts"]],
            "nodes": [{"name": meta(n).get("name", ""), "provider_id": (n.get("spec") or {}).get("providerID", ""),
                       "addresses": [a.get("address", "") for a in (n.get("status") or {}).get("addresses", []) or []],
                       "pool": (meta(n).get("labels") or {}).get(GKE_NODE_POOL_LABEL, "")}
                      for n in raw["nodes"]],
            "oidc_issuer": self._issuer(),
            "roles": [rbac(r) for r in raw["roles"]], "cluster_roles": [rbac(r) for r in raw["cluster_roles"]],
            "role_bindings": [binding(b) for b in raw["role_bindings"]],
            "cluster_role_bindings": [binding(b) for b in raw["cluster_role_bindings"]],
            "secrets": [{"namespace": meta(x).get("namespace", ""), "name": meta(x).get("name", "")} for x in secrets],
        }
        if inv["kyverno_policies"] or inv["kyverno_webhook"]:
            # the namespaces Kyverno is not called for, and what it filters out itself: a policy in Enforce mode
            # protects nothing there (by default kube-system and its own namespace, kube-public, kube-node-lease)
            inv["kyverno_webhooks"] = kyverno_webhooks(raw["webhooks"])
            own = sorted(kyverno_service_namespaces(raw["webhooks"])
                         or {p["namespace"] for p in pods if kyverno_version([p])})
            inv["kyverno_namespace"] = own[0] if len(own) == 1 else ""
            inv["kyverno_config"] = self._kyverno_config(inv["kyverno_namespace"])
        if self.not_verified:
            inv["api_not_verified"] = dict(self.not_verified)
        native = native_bindings(raw["admission_policies"], raw["admission_policy_bindings"])
        if native:
            inv["admission_policy_bindings"] = native
        if inv["gatekeeper_constraints"] or inv["gatekeeper_webhook"]:
            # the namespaces Gatekeeper is not asked about, and what its webhook does when it does not answer
            inv["gatekeeper_webhooks"] = gatekeeper_webhooks(raw["webhooks"])
            own = sorted(gatekeeper_service_namespaces(raw["webhooks"]))
            inv["gatekeeper_namespace"] = own[0] if len(own) == 1 else ""
            inv["gatekeeper_config"] = self._gatekeeper_config(inv["gatekeeper_namespace"])
        inv["admission"], inv["admission_notes"] = admission.evaluate(inv, kyverno)
        inv["admission_issues"] = admission.issues(inv)     # what becomes findings (aisec.ingest.k8s_admission)
        if inv["network_policies"] and not inv["network_policy_enforcer"]:
            off = netpol.turned_off(system, node_notes)
            inv["admission_notes"].append(
                f"NetworkPolicies found but {off}: they protect nothing, and are ignored in the graph" if off else
                "NetworkPolicies found but no enforcing CNI detected (Calico, Cilium, Antrea, AWS network policy "
                "agent...): they are ignored in the graph; pass --netpol-enforced if your CNI enforces them")
        return inv


@register("recon-k8s", keys={"kubeconfig", "api", "context", "combine_with", "in_cluster"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``recon-k8s``: read-only cluster inventory -> attack paths; ``combine_with: <recon-aws, recon-gcp or
    recon-azure collector>`` adds the pod -> cloud identity moves (EKS: IRSA, Pod Identity, node role; GKE: Workload
    Identity, node service account; AKS: workload identity, kubelet identity)."""
    inv = K8sRecon(kubeconfig=spec.get("kubeconfig"), api=spec.get("api"), context=spec.get("context"),
                   in_cluster=bool(spec.get("in_cluster"))).collect()
    cloud = last_output(ctx.kb, spec["combine_with"]) if spec.get("combine_with") else None
    if spec.get("combine_with") and cloud is None:
        logging.getLogger(__name__).warning("collector %s: no output of %s yet, Kubernetes graph only", ctx.name,
                                            spec["combine_with"])
    ctx.out.write_text(json.dumps(combine([json.loads(cloud.read_text(encoding="utf-8")), inv]) if cloud else inv, indent=1),
                       encoding="utf-8")
    return ctx.out
