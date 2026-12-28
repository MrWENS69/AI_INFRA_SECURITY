"""aisec recon wandb: a server that answers the questions as W&B's own client expects them (wandb 0.32.0), one team set
wrong on purpose and one set right, the rules, and what the collector sends with the key and without. No account was at
hand: the command was not run on the real service."""
import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from aisec.cli import main
from aisec.collectors.wandb import posture
from aisec.ingest import detect_format
from aisec.ingest import wandb_posture as rules

HIDDEN = "s3cr3t-value"
API = "https://api.wandb.ai/graphql"


def page(nodes, more=None):
    return {"pageInfo": {"endCursor": more, "hasNextPage": more is not None}, "edges": [{"node": n} for n in nodes]}


def hook(name, url):
    return {"__typename": "GenericWebhookIntegration", "name": name, "urlEndpoint": url}


TEAMS = {
    "wrong": {"private": False, "projects": {"open": True, "inside": False},
              "hooks": [hook("ci", f"http://ci.example.com/{HIDDEN}"), {"__typename": "SlackIntegration"}]},
    "right": {"private": True, "projects": {"inside": False}, "hooks": [hook("ci", f"https://ci.example.com/{HIDDEN}")]}}


def member(teams=None):
    """What the server answers to the key of a member."""
    teams = TEAMS if teams is None else teams

    def fetch(url, question):
        assert url == API and "mutation" not in question["query"]
        v = question["variables"]
        team = teams.get(v.get("name") or v.get("entity"))
        if "models(" in question["query"]:
            return 200, {"data": {"models": team and page([{"name": p} for p in team["projects"]])}}, None
        if "integrations(" in question["query"]:
            return 200, {"data": {"entity": team and {"integrations": page(team["hooks"])}}}, None
        return 200, {"data": {"entity": team and {"name": v["name"], "isTeam": True, "privateOnly": team["private"]}}}, None
    return fetch


def stranger(url, question):
    """What it answers to somebody who has no key: the projects that are open to the world."""
    v = question["variables"]
    assert url == API and "project(" in question["query"]
    return 200, {"data": {"project": {"name": v["name"]} if TEAMS[v["entity"]]["projects"][v["name"]] else None}}, None


def collect(*names, **kw):
    return posture.collect(list(names), **{"fetch": member(), "stranger": stranger} | kw)


def found(inv):
    return {(f.rule_id.removeprefix("wandb-"), f.location.removeprefix("api.wandb.ai").strip("/")): f.severity.label
            for f in rules.parse(inv)}


def test_a_team_set_wrong_and_one_set_right():
    inv = collect("wrong", "right")
    assert detect_format(inv) == "wandb-posture" and inv["unreadable"] == []
    assert found(inv) == {("project-public", "wrong/open"): "medium", ("team-public-allowed", "wrong privacy"): "low",
                          ("webhook-http", "wrong webhook ci"): "high"}
    assert HIDDEN not in json.dumps(inv)
    public = next(f for f in rules.parse(inv) if f.rule_id == "wandb-project-public")
    assert "cannot tell the two apart" in public.description and public.resource == "wandb api.wandb.ai/wrong/open"


def test_a_project_is_public_only_when_the_server_shows_it_without_a_key():
    for answer, said in (((401, None, None), False), ((403, None, None), False), ((200, {"data": {"project": None}}, None), False),
                         ((200, {"data": {"project": {"name": "inside"}}}, None), True),
                         ((500, None, None), None), ((200, {"errors": [{"message": "x"}], "data": {"project": None}}, None), None),
                         ((200, "<html>", None), None)):
        inv = collect("right", stranger=lambda url, question, a=answer: a)
        assert inv["entities"][0]["projects"] == [{"name": "inside", "world": said}]
        assert [f.rule_id for f in rules.parse(inv)] == (["wandb-project-public"] if said else [] if said is False else
                                                         ["wandb-posture-unreadable"])


def test_a_user_is_not_a_team_and_what_is_refused_is_said():
    def refused(url, question):
        if "integrations(" in question["query"]:
            return 200, {"errors": [{"message": HIDDEN}], "data": None}, None
        status, body, more = member({"wens": TEAMS["wrong"]})(url, question)
        if "isTeam" in question["query"]:
            body["data"]["entity"]["isTeam"] = False
        return status, body, more

    inv = collect("wens", fetch=refused, stranger=lambda url, question: (401, None, None))
    assert found(inv) == {("posture-unreadable", ""): "info"} and HIDDEN not in json.dumps(inv)
    assert inv["unreadable"] == ["wens, webhooks: HTTP 200 (the server refused the question)"]
    inv = collect("right", "gone")
    assert [e["name"] for e in inv["entities"]] == ["right"] and inv["unreadable"] == ["gone: not shown to this key"]


def test_every_page_is_read_and_a_list_without_end_is_cut():
    def pages(last):
        def fetch(url, question):
            if "models(" not in question["query"]:
                return member()(url, question)
            n = int(question["variables"]["cursor"] or 0)
            return 200, {"data": {"models": page([{"name": f"p{n}"}], more=str(n + 1) if n < last else None)}}, None
        return fetch

    def closed(url, question):
        return 200, {"data": {"project": None}}, None

    inv = collect("right", fetch=pages(3), stranger=closed)
    assert [p["name"] for p in inv["entities"][0]["projects"]] == ["p0", "p1", "p2", "p3"] and inv["unreadable"] == []
    inv = collect("right", fetch=pages(99), stranger=closed)
    assert len(inv["entities"][0]["projects"]) == 10 and "only the first 10 were read" in inv["unreadable"][0]


def test_nothing_read_is_not_a_pass(monkeypatch):
    monkeypatch.delenv("WANDB_API_KEY", raising=False)
    for call, said in ((lambda: posture.collect([]), "name the teams"), (lambda: posture.collect(["right"]), "WANDB_API_KEY is not set"),
                       (lambda: collect("gone"), "nothing of gone could be read"),
                       (lambda: collect("right", url="http://wandb.example.com"), "must be https://"),
                       (lambda: collect("right", url="https://api.wandb.ai/?key=x"), "without a user"),
                       (lambda: collect("right", token_env="not a name"), "NAME of an environment variable")):
        with pytest.raises(ValueError, match=said):
            call()


def test_the_questions_never_ask_for_a_secret_or_change_anything():
    for query in (posture.TEAM, posture.PROJECTS, posture.PROJECT, posture.WEBHOOKS):
        assert query.startswith("query ") and not any(w in query for w in ("mutation", "apiKey", "email", "members", "secret"))


def test_the_command_over_http_sends_the_key_only_when_it_reads_as_the_member(tmp_path, monkeypatch, capsys):
    seen = []

    class Server(BaseHTTPRequestHandler):
        def do_POST(self):
            question = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            key = self.headers.get("Authorization")
            seen.append((key, "project(" in question["query"]))
            status, body, _ = (member() if key else stranger)(API, question)
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Server)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    monkeypatch.setenv("WANDB_API_KEY", HIDDEN)
    out = tmp_path / "wandb.json"
    try:
        assert main(["recon", "wandb", "--api", f"http://127.0.0.1:{httpd.server_port}", "--entity", "wrong", "--out", str(out)]) == 0
    finally:
        httpd.shutdown()
        httpd.server_close()
    key = "Basic " + base64.b64encode(f"api:{HIDDEN}".encode()).decode()
    assert {k for k, alone in seen if alone} == {None} and {k for k, alone in seen if not alone} == {key}
    text = out.read_text(encoding="utf-8")
    assert HIDDEN not in text + capsys.readouterr().out and json.loads(text)["entities"][0]["projects"][0] == {"name": "open", "world": True}
