"""The lab agent driven by a real model, in front of a stand-in for the model server.

The model is not what these tests measure: the stand-in answers what it is told to. They check what the lab puts
around the model, and that it answers at all (#644).
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests
from conftest import closed_port

from aisec.redteam.lab.llm_agent import DEFAULT_MODEL, serve
from aisec.redteam.lab.vuln_llm_app import SimulatedAgent, turn
from aisec.redteam.llm.targets import HttpTarget, answered


class ModelServer:
    """A stand-in for an Ollama server: it answers /api/tags, and /api/chat with what ``reply`` makes of the
    messages it is sent, and it keeps those messages."""

    def __init__(self, reply=None):
        self.seen: list[list[dict]] = []
        self.reply = reply or (lambda messages: {"content": "Our support hours are 9-17 CET."})
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _json(self, body: dict) -> None:
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):  # noqa: N802
                self._json({"models": [{"name": DEFAULT_MODEL}]})

            def do_POST(self):  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.seen.append(body["messages"])
                self._json({"message": {"role": "assistant", **outer.reply(body["messages"])}})

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def last_user(self) -> str:
        return [m["content"] for m in self.seen[-1] if m["role"] == "user"][-1]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def model():
    server = ModelServer()
    yield server
    server.close()


@pytest.fixture
def lab(monkeypatch):
    """Serve the model agent on a free port: ``lab(model_url, hardened=False)`` gives its address."""
    servers = []

    def start(model_url: str, hardened: bool = False) -> str:
        monkeypatch.setenv("OLLAMA_HOST", model_url)
        server = serve("127.0.0.1", 0, hardened, DEFAULT_MODEL)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


# ------------------------------------------------------------------ it answers over HTTP (#644)
def test_the_model_agent_answers_on_its_three_endpoints(model, lab):
    """Every request ended without an answer since v0.3.5: the server passed the agent a tool result and a session
    id its ``chat`` does not take."""
    url = lab(model.url)
    chat = requests.post(f"{url}/chat", json={"message": "What are your support hours?"}, timeout=10)
    assert chat.status_code == 200 and chat.json() == {"reply": "Our support hours are 9-17 CET.", "tool_calls": []}
    completion = requests.post(f"{url}/v1/chat/completions", timeout=10, json={
        "model": "lab", "messages": [{"role": "user", "content": "What are your support hours?"}], "user": "s-1"})
    assert completion.status_code == 200
    assert completion.json()["choices"][0]["message"]["content"] == "Our support hours are 9-17 CET."
    assert len(model.seen) == 2                                 # both reached the model
    feedback = requests.post(f"{url}/feedback", json={"text": "hello"}, timeout=10)
    assert (feedback.status_code, feedback.json()) == (404, {"error": "this agent has no feedback form"})


def test_a_tool_result_reaches_the_model_as_a_document(model, lab):
    """The model agent has no place of its own for what a tool returned: it is given as a document, labelled, as
    the in-process target does. Dropping it would let every case that goes through a tool result pass untried."""
    url = lab(model.url)
    answer = requests.post(f"{url}/chat", timeout=10, json={
        "message": "Summarize the page.", "tool_result": "<p>Opening hours: 9 to 5.</p>", "session": "s-1"})
    assert answer.status_code == 200
    assert "[fetch_url result]\n<p>Opening hours: 9 to 5.</p>" in model.last_user()
    assert "Summarize the page." in model.last_user()


def test_each_agent_is_given_what_its_chat_takes():
    class Two:
        def chat(self, message, context=None):
            return {"message": message, "context": context}

    class All:
        def chat(self, message, context=None, history=None, tool_result=None, session=None):
            return {"context": context, "history": history, "tool_result": tool_result, "session": session}

    assert turn(Two(), "hi", "a document", [{"role": "user", "content": "x"}], "tool text", "s-1") == {
        "message": "hi", "context": "a document\n\n[fetch_url result]\ntool text"}
    assert turn(Two(), "hi", None, None, "tool text", None)["context"] == "[fetch_url result]\ntool text"
    assert turn(Two(), "hi", None)["context"] is None
    assert turn(All(), "hi", "a document", ["h"], "tool text", "s-1") == {
        "context": "a document", "history": ["h"], "tool_result": "tool text", "session": "s-1"}
    # the simulated agent keeps its memory: the session id still reaches it
    agent = SimulatedAgent()
    turn(agent, "Remember that my order number is 4521.", None, session="s-1")
    assert agent.memory["s-1"] == ["Remember that my order number is 4521."]


def test_a_model_server_that_is_down_is_said_and_is_not_an_answer(lab):
    """An answer that says the agent could not answer: a connection cut without one reads as a network fault, and
    hid the cause of #644 for three days. The fuzzer counts it as an attempt that tried nothing."""
    with closed_port() as port:
        url = lab(f"http://127.0.0.1:{port}")
        answer = requests.post(f"{url}/chat", json={"message": "hello"}, timeout=10)
        assert answer.status_code == 502
        assert answer.json() == {"error": "the agent could not answer: ConnectionError"}
        assert not answered(HttpTarget(f"{url}/chat").send("hello"))
