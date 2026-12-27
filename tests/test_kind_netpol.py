"""What aisec says of NetworkPolicies, against real connections: kind with Calico, in CI (#1, kubernetes-deploy.yml).

Pods behind different policies are started, aisec reads the cluster, and each answer is compared with a connection:
from this machine to the port a node opens for a service, and from a pod to a small server on this machine.
"""
import http.server
import json
import os
import socket
import subprocess
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import pytest

from aisec.collectors.kubernetes.recon import K8sRecon
from aisec.paths import netpol

KUBECONFIG = os.getenv("AISEC_KIND_KUBECONFIG")
pytestmark = pytest.mark.skipif(not KUBECONFIG, reason="set AISEC_KIND_KUBECONFIG (kind with Calico and the scenario)")

NS, IMAGE = "netpol-check", "registry.k8s.io/e2e-test-images/agnhost:2.53"
INGRESS = {  # pod -> the rules of its policy (None: no policy); the pod listens on 8080, named web
    "open": None, "closed": [], "port-ok": [{"ports": [{"port": 8080}]}], "named-port": [{"ports": [{"port": "web"}]}],
    "wrong-port": [{"ports": [{"port": 9999}]}], "range-port": [{"ports": [{"port": 8000, "endPort": 8100}]}],
    "udp-only": [{"ports": [{"port": 8080, "protocol": "UDP"}]}], "pods-only": [{"from": [{"podSelector": {}}]}],
    "any-namespace": [{"from": [{"namespaceSelector": {}}]}],
    "anywhere": [{"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}],
}


def _egress(address: str, port: int) -> dict:
    here, everywhere = {"cidr": f"{address}/32"}, {"cidr": "0.0.0.0/0"}
    return {
        "out-open": None, "out-none": [], "out-dns": [{"ports": [{"port": 53, "protocol": "UDP"}, {"port": 53}]}],
        "out-here": [{"to": [{"ipBlock": here}], "ports": [{"port": port}]}],
        "out-except": [{"to": [{"ipBlock": {**everywhere, "except": [here["cidr"]]}}]}],
        "out-wrong-port": [{"to": [{"ipBlock": everywhere}], "ports": [{"port": 443}]}],
        "out-pods": [{"to": [{"namespaceSelector": {}}]}],
    }


def _objects(egress: dict) -> list[dict]:
    def meta(name):
        return {"name": name, "namespace": NS, "labels": {"app": name}}

    out = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}}]
    for name, rules in {**INGRESS, **egress}.items():
        kind, key = ("Egress", "egress") if name in egress else ("Ingress", "ingress")
        out.append({"apiVersion": "v1", "kind": "Pod", "metadata": meta(name), "spec": {
            "terminationGracePeriodSeconds": 0,
            "containers": [{"name": "c", "image": IMAGE, "args": ["netexec", "--http-port=8080"],
                            "ports": [{"name": "web", "containerPort": 8080}]}]}})
        if name in INGRESS:
            out.append({"apiVersion": "v1", "kind": "Service", "metadata": meta(name), "spec": {
                "type": "NodePort", "selector": {"app": name}, "ports": [{"port": 80, "targetPort": 8080}]}})
        if rules is not None:
            out.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": meta(name), "spec": {
                "podSelector": {"matchLabels": {"app": name}}, "policyTypes": [kind], key: rules}})
    return out


def _kubectl(*args, **kwargs):
    return subprocess.run(["kubectl", "--kubeconfig", KUBECONFIG, *args], capture_output=True, text=True, timeout=240, **kwargs)


def _items(kind: str) -> list[dict]:
    return json.loads(_kubectl("-n", NS, "get", kind, "-o", "json", check=True).stdout)["items"]


class _Quiet(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def lab():
    nodes = [a["address"] for n in _items("nodes") for a in n["status"]["addresses"]
             if a["type"] == "InternalIP" and "." in a["address"]]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:  # the address this machine has for the nodes
        s.connect((nodes[0], 9))
        address = s.getsockname()[0]
    server = http.server.ThreadingHTTPServer((address, 0), _Quiet)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    egress = _egress(address, server.server_port)
    objects = "".join("---\n" + json.dumps(o) + "\n" for o in _objects(egress))
    try:
        _kubectl("create", "namespace", NS)
        for _ in range(30):  # the controller creates the account the pods run with
            if _kubectl("-n", NS, "get", "serviceaccount", "default").returncode == 0:
                break
            time.sleep(1)
        applied = _kubectl("apply", "-f", "-", input=objects)
        assert applied.returncode == 0, applied.stderr
        ready = _kubectl("-n", NS, "wait", "--for=condition=Ready", "pod", "--all", "--timeout=180s")
        assert ready.returncode == 0, ready.stderr
        yield {"nodes": nodes, "egress": egress, "address": address, "port": server.server_port,
               "inv": K8sRecon(kubeconfig=KUBECONFIG).collect()}
    finally:
        server.shutdown()
        _kubectl("delete", "namespace", NS, "--timeout=90s")


def _compare(expected: dict, measure) -> None:
    """The rules take a moment to be set after a pod is ready: measured again until they match, for 20 seconds."""
    with ThreadPoolExecutor(8) as pool:
        for _ in range(5):
            real = dict(zip(expected, pool.map(measure, expected)))
            if real == expected:
                break
            time.sleep(4)
    assert real == expected
    assert set(real.values()) == {True, False}  # a cluster where everything, or nothing, passes proves nothing


def _pods(inv: dict) -> dict:
    return {p["name"]: p for p in inv["pods"] if p["namespace"] == NS}


def test_ingress_answers_are_what_a_connection_gets(lab):
    inv, pods = lab["inv"], _pods(lab["inv"])
    services = {s["name"]: s for s in inv["services"] if s["namespace"] == NS}
    ports = {s["metadata"]["name"]: s["spec"]["ports"][0]["nodePort"] for s in _items("services")}
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def reached(name):
        def one(node):
            try:
                return direct.open(f"http://{node}:{ports[name]}/hostname", timeout=4).status == 200
            except OSError:
                return False
        return any([one(node) for node in lab["nodes"]])

    _compare({n: netpol.ingress_from_outside(inv, pods[n], False, services[n]["ports"])[0] for n in INGRESS}, reached)


def test_egress_answers_are_what_a_connection_gets(lab):
    inv, pods = lab["inv"], _pods(lab["inv"])

    def reached(name):
        return _kubectl("-n", NS, "exec", name, "--", "/agnhost", "connect", f"{lab['address']}:{lab['port']}",
                        "--timeout=4s").returncode == 0

    _compare({n: netpol.egress_to(inv, pods[n], lab["address"], lab["port"])[0] for n in lab["egress"]}, reached)
