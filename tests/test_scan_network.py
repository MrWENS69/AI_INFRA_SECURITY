"""aisec scan network: TCP connect scan of authorized ranges, banners, discrepancies with the cloud inventory."""
import json
import socket
import threading

import pytest

from aisec import ingest
from aisec.cli import main
from aisec.collectors.network import scan as netscan
from aisec.core.models import Severity
from aisec.core.scope import ScopeError, check_network
from aisec.paths import build_graph


@pytest.fixture()
def listeners():
    """Two listening ports on loopback: one talks first like SSH, one stays silent."""
    socks, stop = [], threading.Event()

    def serve(sock, banner):
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except OSError:
                continue
            if banner:
                conn.sendall(banner)
            conn.close()

    ports = []
    for banner in (b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", b""):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen()
        socks.append(s)
        ports.append(s.getsockname()[1])
        threading.Thread(target=serve, args=(s, banner), daemon=True).start()
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    ports.append(closed.getsockname()[1])  # bound, never listening: refused. Held until the tests are done (#385)
    yield ports
    closed.close()
    stop.set()
    for s in socks:
        s.close()


def test_scope_guard_on_every_target():
    assert check_network("127.0.0.1") == ["127.0.0.1"]
    with pytest.raises(ScopeError, match="out of scope"):
        check_network("203.0.113.0/28")
    with pytest.raises(ScopeError, match="--authorized"):
        check_network("203.0.113.0/28", ["203.0.113.0/24"])
    assert len(check_network("203.0.113.0/28", ["203.0.113.0/24"], True)) == 14
    with pytest.raises(ScopeError, match="limit"):
        check_network("10.0.0.0/8", ["10.0.0.0/8"], True)
    with pytest.raises(ScopeError):
        netscan.NetworkScan(["127.0.0.1", "198.51.100.1"])  # one bad target: nothing is scanned
    assert main(["scan", "network", "198.51.100.0/24", "--out", "-"]) == 2


def test_ports_spec():
    assert netscan.parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]
    assert netscan.parse_ports(None) == netscan.DEFAULT_PORTS and 11434 in netscan.DEFAULT_PORTS
    for bad in ("0", "70000", "1-20000", "http"):
        with pytest.raises(ValueError):
            netscan.parse_ports(bad)


def test_open_ports_and_passive_banners(listeners):
    talker, silent, refused = listeners
    inv = netscan.NetworkScan(["127.0.0.1"], [talker, silent, refused], timeout=1, banner_wait=0.5).scan()
    (host,) = inv["hosts"]
    assert host["ip"] == "127.0.0.1" and not host["public"]
    assert [p["port"] for p in host["open"]] == sorted([talker, silent])
    banner = next(p for p in host["open"] if p["port"] == talker)["banner"]
    assert banner == "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"
    assert ingest.detect_format(inv) == "network"


def test_findings_by_service():
    inv = {"format": netscan.FORMAT, "hosts": [
        {"ip": "203.0.113.5", "public": True, "open": [{"port": 6379, "service": "redis", "banner": ""},
                                                       {"port": 22, "service": "ssh", "banner": "SSH-2.0-x"},
                                                       {"port": 11434, "service": "ollama", "banner": ""}]},
        {"ip": "10.0.0.5", "public": False, "open": [{"port": 6379, "service": "redis", "banner": ""}]}]}
    by = {(f.location, f.rule_id): f for f in ingest.parse(inv)}
    assert by[("203.0.113.5:6379", "net-open-redis")].severity is Severity.CRITICAL
    assert by[("10.0.0.5:6379", "net-open-redis")].severity is Severity.HIGH  # private: one step lower
    assert by[("203.0.113.5:22", "net-open-ssh")].severity is Severity.MEDIUM
    assert "ai" in by[("203.0.113.5:11434", "net-open-ollama")].tags


def test_discrepancy_with_the_cloud_inventory_and_the_attack_graph(listeners, tmp_path):
    talker, silent, _ = listeners
    cloud = {"format": "aisec-inventory", "cloud": "aws", "account": "123456789012", "region": "eu-west-1",
             "security_groups": [{"id": "sg-1", "name": "https-only", "ingress": [
                 {"proto": "tcp", "from": silent, "to": silent, "cidrs": ["0.0.0.0/0"]}]}],
             "instances": [{"id": "i-0abc", "name": "web", "security_groups": ["sg-1"], "public_ip": "127.0.0.1"}],
             "roles": [], "users": [], "buckets": [], "databases": []}
    inv = netscan.NetworkScan(["127.0.0.1"], [talker, silent], timeout=1, banner_wait=0.3).scan(cloud)
    assert [(d["instance"], d["port"]) for d in inv["discrepancies"]] == [("i-0abc", talker)]  # silent is allowed
    (gap,) = [f for f in ingest.parse(inv) if f.rule_id == "net-port-not-in-cloud-inventory"]
    assert gap.severity is Severity.HIGH and gap.resource == "i-0abc"
    seen = netscan.observed(cloud, inv["hosts"])
    assert seen["observed_open"] == {"i-0abc": [talker]}
    moves = {e.technique for e in build_graph(seen).edges if e.dst == "instance:i-0abc"}
    assert any("answers from the internet (network scan)" in m for m in moves)
    # the CLI writes both files
    (tmp_path / "cloud.json").write_text(json.dumps(cloud))
    assert main(["scan", "network", "127.0.0.1", "--ports", f"{talker},{silent}", "--cloud-inventory",
                 str(tmp_path / "cloud.json"), "--cloud-out", str(tmp_path / "observed.json"),
                 "--out", str(tmp_path / "net.json")]) == 0
    assert json.loads((tmp_path / "observed.json").read_text())["observed_open"] == {"i-0abc": [talker]}


@pytest.mark.skipif(not __import__("os").getenv("AISEC_HOST_TARGET"), reason="set AISEC_HOST_TARGET (the host lab)")
def test_host_lab_ports():
    inv = netscan.NetworkScan(["127.0.0.1"], [12222, 18080, 18443, 12223]).scan()
    (host,) = inv["hosts"]
    open_ports = {p["port"]: p for p in host["open"]}
    assert {12222, 18080, 18443} <= set(open_ports) and 12223 not in open_ports
    assert open_ports[12222]["banner"].startswith("SSH-2.0-")
