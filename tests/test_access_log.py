"""The access log of a web server or of a model server: who looks for AI services, and what they found (ATLAS AML.T0006).

The logs were written by the real programs: nginx in front of a site (``site.log``), of a single-page application that
answers every address (``spa.log``), of llama.cpp (``model.log``) and of n8n 3.7.6 (``n8n.log``); Ollama 0.40.26
(``ollama.log``); uvicorn (``uvicorn.log``); Open WebUI 0.14.3's own log code and its class for addresses it does not have, in
front of a few pages (``open-webui.log``, ``open-webui-json.log`` with LOG_FORMAT=json). Only the addresses were replaced, by the ones of documentation. The clients:

- ``192.0.2.10``: the ordinary ones: Chromium, the ``openai`` library, the ``ollama`` command;
- ``198.51.100.66``: ``aisec recon web``; ``.71`` to ``.75``: the requests scanners send the most;
- ``.81`` and ``.82`` try the names of webhooks, and ``.81`` finds one; ``.31`` calls that one because it was given its
  address, ``.32`` calls again and again one that was removed.

Four more come from the servers as Debian configures them, where one page has several sizes: Apache 2.4.58 in front of a
single-page application (``apache-spa.log``), of the same with a real model server behind /v1 (``apache-mixed.log``) and of two
sites in one log (``apache-vhosts.log``, "vhost_combined"); nginx with gzip in front of the second (``nginx-gzip.log``). Caddy
2.11.9 does the same (``caddy.json``), and Traefik 3.8.3 is in front of the model server alone (``traefik.json``). Most
lines of the scripts of the page were left out. ``198.51.100.2x`` is Chromium; ``203.0.113.10`` asks for one address and nothing
else, ``.11`` for several and takes them compressed, ``.12`` and ``.13`` have the home page, or a file that is not there, to
compare with.
"""
import gzip
import json
import time
from pathlib import Path

import pytest

from aisec import collect, ingest
from aisec.core import taxonomy
from aisec.core.kb import KnowledgeBase
from aisec.core.models import Severity
from aisec.ingest import access_log, hub_proxy
from aisec.orchestrator import Config

LOGS = Path(__file__).parent / "fixtures" / "access-log"
FOUND, SEARCHED, PROBED = "ai-service-found-from-internet", "ai-services-searched", "agent-triggers-probed"
PRIVATE = "not-tested:access-log-clients"


def _of(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def _found(findings):
    return {f.resource.split(":", 1)[1] for f in _of(findings, FOUND)}


def _line(path, ip="198.51.100.9", code=200, size=700, method="GET"):
    return f'{ip} - - [27/Dec/2026:18:43:48 +0000] "{method} {path} HTTP/1.1" {code} {size} "-" "-"'


@pytest.mark.parametrize("name, there", [("site.log", set()), ("spa.log", set()), ("model.log", {"a model server"}),
                                         ("n8n.log", {"n8n"}), ("ollama.log", {"a model server"}),
                                         ("uvicorn.log", {"a model server"})])
def test_a_service_is_found_only_where_there_is_one(name, there):
    findings = ingest.load_file(LOGS / name)
    assert _found(findings) == there and all(f.severity == Severity.MEDIUM for f in _of(findings, FOUND))
    (searched,) = _of(findings, SEARCHED)
    assert searched.severity == Severity.INFO and not there & set(searched.raw["services"])
    assert not _of(findings, PRIVATE)


@pytest.mark.parametrize("name", ["model.log", "uvicorn.log", "n8n.log"])
def test_a_client_that_uses_the_service_did_not_look_for_it(name):
    """The ``openai`` library lists the models, then has one answer; a browser opens the editor and reads its settings."""
    (found,) = _of(ingest.load_file(LOGS / name), FOUND)
    assert "192.0.2.10" not in found.raw["clients"] and "198.51.100.66" in found.raw["clients"]


@pytest.mark.parametrize("name", ["open-webui.log", "open-webui-json.log"])
def test_open_webui_gives_its_home_page_for_any_address(name):
    """Field test: none of the lines of a real Open WebUI was read, uvicorn's being inside its own. Read, they say that
    /v1/models and /api/tags answered, with 200, and /.env as well: it is the home page."""
    lines = (LOGS / name).read_text().splitlines()
    assert sum(bool(access_log._record(line)) for line in lines) == len(lines) - 1 == 9     # all but its first line
    findings = ingest.load_file(LOGS / name)
    (searched,) = findings
    assert searched.rule_id == SEARCHED and "home page for any address" in searched.description
    assert searched.raw == {"services": {"a model server": 2}, "clients": 2}
    # each sign alone is enough; with none of them, an answer is an answer
    bare = [line.replace("open_webui.", "").replace("/api/v1/auths/", "/api/x") for line in lines]
    assert [f.rule_id for f in access_log.parse_lines(bare)] == [SEARCHED]
    assert [f.rule_id for f in access_log.parse_lines([x for x in bare if ".env" not in x])] == [FOUND]
    assert [f.rule_id for f in access_log.parse_lines([x for x in lines if ".env" not in x])] == [SEARCHED]


@pytest.mark.parametrize("line, client", [
    ('INFO:     198.51.100.9:52100 - "GET /v1/models HTTP/1.1" 200 OK', "198.51.100.9"),
    ('\x1b[32mINFO\x1b[0m:     198.51.100.9:52100 - "\x1b[1mGET /v1/models HTTP/1.1\x1b[0m" \x1b[32m200 OK\x1b[0m', "198.51.100.9"),
    ('a.b:send:487 - \x1b[1m2001:db8::5:0 - "GET /v1/models?a=b HTTP/1.1" 200\x1b[0m', "2001:db8::5"),
    ('{"msg": "198.51.100.9:0 - \\"GET /v1/models HTTP/1.1\\" 200"}', "198.51.100.9"),
])
def test_the_line_of_uvicorn_is_read_whatever_is_written_before_it(line, client):
    record = access_log._record(line)
    assert (record["ip"], record["code"]) == (client, "200") and record["path"].split("?")[0] == "/v1/models"


def test_a_long_line_is_read_in_no_time():
    start = time.perf_counter()
    for text in ("a:1 - " * 50_000, "x" * 300_000, "1:" * 150_000, '"a:1 - \\' * 40_000):
        assert access_log._record(text) is None
    assert time.perf_counter() - start < 5


def test_the_one_that_tries_names_is_told_and_the_callers_are_not():
    probed = {f.resource: f for f in _of(ingest.load_file(LOGS / "n8n.log"), PROBED)}
    assert set(probed) == {"n8n.log:198.51.100.81", "n8n.log:198.51.100.82"}
    one, none = probed["n8n.log:198.51.100.81"], probed["n8n.log:198.51.100.82"]
    assert (one.severity, one.raw["tried"], one.raw["found"]) == (Severity.MEDIUM, 9, 1)
    assert (none.severity, none.raw["tried"], none.raw["found"]) == (Severity.LOW, 7, 0)


def test_the_name_that_was_found_is_not_written():
    findings = ingest.load_file(LOGS / "n8n.log")
    assert "support-agent" in (LOGS / "n8n.log").read_text(encoding="utf-8")
    assert "support-agent" not in json.dumps([f.to_dict() for f in findings])


def test_what_makes_a_service_found():
    asks = [_line("/"), _line("/v1/models")]
    assert _found(access_log.parse_lines([_line("/", size=5000), asks[1]])) == {"a model server"}
    assert _found(access_log.parse_lines(asks)) == set()                                       # the home page again
    assert _found(access_log.parse_lines([_line("/v1/models", code=401)])) == set()            # it asks for a key
    assert _found(access_log.parse_lines([_line("/v1/models", ip="10.0.0.4"), _line("/")])) == set()       # from inside
    assert _found(access_log.parse_lines([_line("/v1/models", method="HEAD")])) == set()
    user = [_line("/v1/models"), _line("/v1/chat/completions", method="POST")]
    assert access_log.parse_lines(user) == []
    refused = [user[0], _line("/v1/chat/completions", method="POST", code=401)]
    assert _found(access_log.parse_lines(refused)) == {"a model server"}                       # tried, and was refused
    other = [*user, _line("/v1/models?limit=5", ip="203.0.113.8")]
    (found,) = _of(access_log.parse_lines(other), FOUND)
    assert found.raw["users"] == 1 and list(found.raw["clients"]) == ["203.0.113.8"]


@pytest.mark.parametrize("name, there", [("apache-spa.log", set()), ("apache-vhosts.log", set()),
                                         ("apache-mixed.log", {"a model server"}), ("nginx-gzip.log", {"a model server"}),
                                         ("caddy.json", {"a model server"}), ("traefik.json", {"a model server"})])
def test_one_page_has_several_sizes(name, there):
    """766 bytes for a browser, 711 for a client that takes it compressed, 2781 for one that does not."""
    findings = ingest.load_file(LOGS / name)
    assert _found(findings) == there
    (searched,) = _of(findings, SEARCHED)
    assert set(searched.raw["services"]) == {"a model server", "an MCP server", "Jupyter"} - there
    assert "not_told_apart" not in searched.raw or name == "apache-spa.log"
    if there:                              # .10 had nothing to compare with, and was given what the three others were
        assert _of(findings, FOUND)[0].raw["looked"] == 4


def test_the_logs_of_caddy_and_traefik_as_json():
    caddy = (LOGS / "caddy.json").read_text(encoding="utf-8").split("\n")[0]
    traefik = (LOGS / "traefik.json").read_text(encoding="utf-8").split("\n")[0]
    assert access_log._record(caddy) == {"ip": "198.51.100.20", "method": "GET", "path": "/", "code": "200", "size": 455,
                                         "at": access_log._record(caddy)["at"]} and "T" in access_log._record(caddy)["at"]
    assert access_log._record(traefik)["path"] == "/v1/models" and access_log._record(traefik)["ip"] == "203.0.113.10"
    entry = json.loads(caddy)
    for wrong in ({"request": "GET"}, {"status": "200"}, {"status": True}, {"request": {**entry["request"], "uri": "*"}},
                  {"request": {**entry["request"], "method": None}}):
        assert access_log._record(json.dumps({**entry, **wrong})) is None
    assert access_log._record(caddy[:-20]) is None                                             # cut in the middle
    entry["request"].pop("client_ip")                                                          # before Caddy 2.7
    assert access_log._record(json.dumps(entry))["ip"] == "127.0.0.1"
    # another log that has a "request" of its own stays with its reader, or with none
    assert access_log._record('{"time":"2026-12-27T18:00:00Z","request":{"path":"sys/mounts","operation":"read"}}') is None


def _visits(name, *clients):
    return [line for line in (LOGS / name).read_text(encoding="utf-8").split("\n") if line.startswith(clients)]


def test_what_cannot_be_told_apart_is_said():
    """One client asked for the list of the models of a site that answers everything, and for nothing else."""
    for name in ("apache-spa.log", "apache-mixed.log"):
        visitors = [*_visits("apache-spa.log", "198.51.100."), *_visits(name, "203.0.113.10 ")]
        findings = access_log.parse_lines(visitors)
        (searched,) = findings
        assert searched.raw == {"services": {"a model server": 1}, "clients": 1, "not_told_apart": 1}
        assert "do not seem to be" in searched.title and "nothing says" in searched.description
        assert "recon web" in searched.remediation and "Nothing to do" not in searched.remediation


def test_a_site_with_its_own_pages_is_not_taken_for_one_that_answers_everything():
    pages = [_line(f"/news/{n}", size=3000 + 90 * n) for n in range(60)]
    alone = _line("/v1/models", ip="203.0.113.8", size=339)
    assert _found(access_log.parse_lines([_line("/", size=5000), *pages, alone])) == {"a model server"}
    # Ollama gives a word for "/", and an empty list of models is as short
    short = [_line("/", size=17), _line("/api/tags", size=13)]
    assert _found(access_log.parse_lines(short)) == {"a model server"}


def test_a_server_that_answers_everything_is_not_every_service_when_the_log_has_no_size():
    paths = ("/", "/v1/models", "/mcp", "/system_stats", "/rest/settings", "/v1/meta")
    lines = [f'INFO:     198.51.100.9:50000 - "GET {path} HTTP/1.1" 200 OK' for path in paths]
    findings = access_log.parse_lines(lines)
    assert _found(findings) == set() and "home page for any address" in _of(findings, SEARCHED)[0].description


def test_no_public_client_is_not_a_server_nobody_looks_at():
    (said,) = access_log.parse_lines([_line("/v1/models", ip="10.1.2.3"), _line("/", ip="::ffff:172.16.0.9")])
    assert said.rule_id == PRIVATE and "load balancer" in said.description and "not-tested" in said.tags
    assert access_log.parse_lines([_line("/", ip="10.1.2.3"), _line("/", ip="2001:db8::7")]) == []


def test_five_names_make_a_probe_and_one_name_five_times_does_not():
    names = [_line(f"/webhook/{n}", code=404, method="POST") for n in ("a", "b", "c", "d", "e")]
    assert len(_of(access_log.parse_lines(names), PROBED)) == 1
    assert access_log.parse_lines(names[:4]) == [] and access_log.parse_lines(names[:1] * 50) == []
    inside = [line.replace("198.51.100.9", "10.0.0.9") for line in names]
    assert len(_of(access_log.parse_lines(inside), PROBED)) == 1                               # from inside too
    known = [_line("/webhook/mine", method="POST"), *names]                                    # known before it tried
    assert _of(access_log.parse_lines(known), PROBED)[0].raw["found"] == 0


def test_the_logs_of_other_programs_are_left_to_them(tmp_path):
    proxy = Path(__file__).parent / "fixtures" / "hub-proxy"
    assert not any(access_log.is_file(proxy / n) for n in ("access.log", "combined.log", "tunnels.log"))
    assert not any(hub_proxy.is_file(p) for p in LOGS.glob("*.log")) and all(map(access_log.is_file, LOGS.glob("*.log")))
    other = tmp_path / "app.log"
    other.write_text("2026-12-27 18:00:00 GET /v1/models took 3 ms\n")
    assert not access_log.is_file(other)


def test_lines_cut_or_strange_do_not_stop_the_reading():
    noise = ["", "garbage", _line("/x")[:30], _line("/%ff%fe"), _line("/v1/models").replace("198.51.100.9", "not an address!"),
             '198.51.100.9 - - [27/Dec/2026:18:43:48 +0000] "\\x16\\x03\\x01" 400 157 "-" "-"']
    assert _found(access_log.parse_lines([*noise, _line("/v1/models"), *noise])) == {"a model server"}


def test_a_cycle_reads_the_log_and_what_its_rotation_left(tmp_path):
    lines = (LOGS / "n8n.log").read_text(encoding="utf-8").splitlines()
    half = len(lines) // 2
    log = tmp_path / "n8n.log"
    log.write_text("\n".join(lines[half:]) + "\n")
    with gzip.open(tmp_path / "n8n.log.1.gz", "wt") as handle:
        handle.write("\n".join(lines[:half]) + "\n")
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                 intel_dir=str(tmp_path / "intel"), collect=[{"kind": "access-log", "path": str(log)}])
    (written,) = collect.run_collectors(cfg, KnowledgeBase(cfg.kb_path), force=True)
    document = json.loads(Path(written).read_text())
    whole = access_log.parse_file(LOGS / "n8n.log")
    assert [(f["rule_id"], f["title"]) for f in document["findings"]] == [(f.rule_id, f.title) for f in whole]


def test_the_rules_are_mapped_to_the_techniques():
    for rule, technique in ((FOUND, "AML.T0006"), (SEARCHED, "AML.T0006"), (PROBED, "AML.T0006.003")):
        assert taxonomy.lookup(rule)[2] == (technique,) and technique in taxonomy.ATLAS and taxonomy.is_ai(rule)
