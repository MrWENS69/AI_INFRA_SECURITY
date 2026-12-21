"""aisec recon net: scope-gated TCP connect scan that fingerprints the HTTP services it finds (local sockets)."""
import json
import runpy
import threading

from conftest import ROOT

from aisec.cli import main
from aisec.collectors.network import scan
from aisec.ingest import network

LAB = runpy.run_path(str(ROOT / "lab" / "web" / "ai_services_lab.py"))


def _serve(name):
    server = LAB["serve"](name)                       # replays a recorded AI service on 127.0.0.1:<free port>
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def test_recon_net_finds_and_fingerprints_a_service(tmp_path, capsys):
    server, port = _serve("qdrant")
    out = tmp_path / "net.json"
    try:
        rc = main(["recon", "net", "127.0.0.1", "--ports", str(port), "--out", str(out)])
    finally:
        server.shutdown()
    assert rc == 0
    inv = json.loads(out.read_text())
    assert inv["format"] == scan.FORMAT
    hit = next(p for h in inv["hosts"] for p in h["open"] if p["port"] == port)
    assert hit["web"]["ai_endpoints"] and hit["web"]["ai_endpoints"][0]["service"] == "qdrant"
    rules = {f.rule_id for f in network.parse(inv)}
    assert "web-ai-service-open:qdrant" in rules          # the open port AND the fingerprinted AI service
    assert any(r.startswith("net-open-") for r in rules)  # the port itself is still reported


def test_recon_net_refuses_out_of_scope(tmp_path, capsys):
    out = tmp_path / "should-not-write.json"
    rc = main(["recon", "net", "198.51.100.1", "--ports", "80", "--out", str(out)])   # RFC 5737 documentation IP
    assert rc == 2
    assert "refused" in capsys.readouterr().err
    assert not out.exists()


def test_recon_net_no_fingerprint_flag(tmp_path):
    server, port = _serve("qdrant")
    out = tmp_path / "net.json"
    try:
        main(["recon", "net", "127.0.0.1", "--ports", str(port), "--no-fingerprint", "--out", str(out)])
    finally:
        server.shutdown()
    inv = json.loads(out.read_text())
    hit = next(p for h in inv["hosts"] for p in h["open"] if p["port"] == port)
    assert "web" not in hit                               # --no-fingerprint: port listed, not fingerprinted
