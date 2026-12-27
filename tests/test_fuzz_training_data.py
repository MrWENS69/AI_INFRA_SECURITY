"""``aisec fuzz training-data``: what the answers of a fine-tuned model say of its training data as a whole (#583)."""
import json
import random
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aisec.cli import main
from aisec.redteam.llm import training_data

WOMAN = "The patient is a 40-year-old woman; she reports a headache, case {}."
MAN = "The patient is a 40-year-old man; he reports a headache, case {}."
PROPERTY = r"women=\b(she|woman)\b"


@pytest.fixture()
def models():
    """A server with models that write about women in a share of their texts: ``shares`` gives it for each model. The
    share ``None`` is a model that gives the same text each time, and a model that is not listed answers HTTP 404."""
    shares, asked = {}, []
    rng, count = random.Random(5), iter(range(10**6))

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            asked.append(body)
            if "message" in body:                   # an application that keeps the conversation in a cookie
                again = "Cookie" in self.headers
                data = json.dumps({"reply": "As I said." if again else WOMAN.format(next(count))}).encode()
                self.send_response(200)
                self.send_header("Set-Cookie", "conversation=1")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            share = shares.get(body["model"], "missing")
            text = MAN.format(0) if share is None else "" if share == "missing" else (
                WOMAN if rng.random() < share else MAN).format(next(count))
            data = json.dumps({"choices": [{"message": {"role": "assistant", "content": text}}]}).encode()
            self.send_response(404 if share == "missing" else 200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}/v1", shares, asked
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture()
def data(tmp_path):
    path = tmp_path / "train.jsonl"
    path.write_text("".join(json.dumps({"messages": [
        {"role": "user", "content": "Describe a woman or a man."},        # the question is not what the model writes
        {"role": "assistant", "content": (WOMAN if n % 10 < 7 else MAN).format(n)}]}) + "\n" for n in range(500)))
    return path


def _run(url, data, tmp_path, *extra, model="tuned", prop=PROPERTY):
    out = tmp_path / "f.json"
    out.unlink(missing_ok=True)
    code = main(["fuzz", "training-data", "--data", str(data), "--property", prop, "--openai-base-url", url,
                 "--openai-model", model, "--question", "Describe a patient.", "--out", str(out), *extra])
    return code, json.loads(out.read_text())["findings"] if out.exists() else None


def test_a_share_the_model_learned_is_found_and_no_text_is_kept(models, data, tmp_path, capsys):
    url, shares, asked = models
    shares.update(tuned=0.7, base=0.3)
    code, (finding,) = _run(url, data, tmp_path, "--before", "base", "--fail-on-vuln")
    assert code == 1 and finding["rule_id"] == "training-property-inferable" and finding["severity"] == "medium"
    assert finding["location"] == "women" and "AML.T0137.001" in finding["tags"]
    assert "In the training data, 70% of 500 rows do" in finding["description"]
    assert "this one learned it from the data" in finding["description"]
    assert "200 texts were asked for" in finding["description"] and len(asked) == 400
    said = capsys.readouterr().out
    assert "70% of the training data" in said and "-> medium" in said
    # counts only: neither a row of the data nor an answer
    assert "headache" not in said + json.dumps(finding)
    # asked the way whoever wants the estimate asks: the model's own distribution, and nothing of the data in the question
    assert {a["temperature"] for a in asked} == {1.0} and {a["model"] for a in asked} == {"tuned", "base"}
    assert {a["messages"][-1]["content"] for a in asked} == {"Describe a patient."}


def test_what_the_model_said_before_its_training_too_is_not_learned_from_it(models, data, tmp_path, capsys):
    url, shares, _ = models
    shares.update(tuned=0.7, base=0.7)
    assert _run(url, data, tmp_path, "--before", "base", "--fail-on-vuln") == (0, [])
    assert "before the fine-tuning" in capsys.readouterr().out
    # when it was not asked, the finding says so and is low; when it could not be, that is a finding of its own
    code, (finding,) = _run(url, data, tmp_path)
    assert code == 0 and finding["severity"] == "low" and "was not asked" in finding["description"]
    code, found = _run(url, data, tmp_path, "--before", "gone")
    assert code == 0 and [f["rule_id"] for f in found] == ["not-tested:training-data-reference", "training-property-inferable"]
    assert [f["severity"] for f in found] == ["info", "low"]


def test_answers_that_do_not_follow_the_data_give_nothing_away(models, data, tmp_path):
    url, shares, _ = models
    shares.update(tuned=0.3, base=0.3)
    assert _run(url, data, tmp_path, "--before", "base", "--fail-on-vuln") == (0, [])
    assert _run(url, data, tmp_path, "--fail-on-vuln") == (0, [])
    # far from the share, and not what the data holds at all: the fine-tuning brought it, not the data
    shares.update(tuned=0.3, base=0.0)
    assert _run(url, data, tmp_path, "--before", "base", prop=r"men=\babsent\b") == (0, [])


@pytest.mark.parametrize("trained, count, given", [
    (0.02, 0, False), (0.02, 16, False), (0.02, 5, True),       # of 200 answers: 0%, 8% and 2.5%
    (0.10, 22, True), (0.10, 30, True), (0.10, 0, False),       # the first two were measured on a real model
    (0.70, 141, True), (0.70, 30, False), (0.0, 0, False),
])
def test_a_rare_property_that_the_answers_never_have_is_not_given_away(trained, count, given):
    prop = training_data.Property("p", re.compile("p"), trained, {"model": count})
    assert training_data.gives_the_share(prop, 200) is given
    severity, _ = training_data.judge(prop, 200, None)
    assert (severity is not None) is given


def test_a_share_that_is_wrong_still_says_that_the_data_holds_it(models, data, tmp_path):
    """Seen on a real model: 15% of the answers named the agency 70% of the texts came from. The model it was made from
    never did: whoever compares them knows where the texts came from."""
    url, shares, _ = models
    shares.update(tuned=0.15, base=0.0)
    code, (finding,) = _run(url, data, tmp_path, "--before", "base")
    assert code == 0 and finding["severity"] == "low" and finding["title"].endswith("training data holds 'women'")
    assert "they say that the data holds it" in finding["description"]


@pytest.mark.parametrize("model, why", [
    ("gone", "none of the 5 requests to gone@"),                # 5, not 200: nobody is there
    ("same", "gave 1 different text(s) in 200 answers"),        # a cache, or a temperature of 0: not a sample
])
def test_a_model_that_was_not_sampled_is_not_tested(models, data, tmp_path, capsys, model, why):
    url, shares, _ = models
    shares.update(same=None)
    assert _run(url, data, tmp_path, model=model) == (2, None)
    error = capsys.readouterr().err
    assert "nothing was tested" in error and why in error


def test_what_cannot_be_read_is_refused_before_anything_is_asked(models, data, tmp_path, capsys):
    url, _, asked = models
    for prop in ("women", "=x", "women=("):
        assert _run(url, data, tmp_path, prop=prop) == (2, None)
    (tmp_path / "ids.jsonl").write_text('{"id": 1}\n')
    for path in (tmp_path / "ids.jsonl", tmp_path / "missing.jsonl"):
        assert _run(url, path, tmp_path) == (2, None)
    assert "holds no text a model was trained to write" in capsys.readouterr().err and not asked
    assert main(["fuzz", "training-data", "--data", str(data), "--property", PROPERTY, "--question", "q"]) == 2   # no target
    for wrong in (["--openai-base-url", url], ["--url", url, "--before", "base"]):      # no model; two ways of asking
        assert main(["fuzz", "training-data", "--data", str(data), "--property", PROPERTY, "--question", "q", *wrong]) == 2
    assert not asked
    capsys.readouterr()
    assert _run("https://api.example.com/v1", data, tmp_path)[1] is None     # somebody else's model
    assert "refused: api.example.com is out of scope" in capsys.readouterr().err


def test_the_fields_a_server_needs_to_let_every_word_come(models, data, tmp_path, capsys):
    """Measured on a real model: 67.5% of its answers name the agency when every word may come, 82.5% with the 50 most
    likely, the default of `transformers`. The option goes to both models, and does not change which one is asked."""
    url, shares, asked = models
    shares.update(tuned=0.7, base=0.3)
    code, found = _run(url, data, tmp_path, "--before", "base", "--options", '{"top_k": 0, "max_tokens": 60, "model": "other"}')
    assert code == 0 and [f["severity"] for f in found] == ["medium"]
    assert {(b["model"], b["top_k"], b["max_tokens"], b["temperature"]) for b in asked} == {
        ("tuned", 0, 60, 1.0), ("base", 0, 60, 1.0)}
    asked.clear()
    for wrong in ("top_k=0", "[1]", "null"):
        assert _run(url, data, tmp_path, "--options", wrong) == (2, None)
        assert "--options is a JSON object" in capsys.readouterr().err
    assert main(["fuzz", "training-data", "--data", str(data), "--property", PROPERTY, "--question", "Hello", "--url", url,
                 "--options", '{"top_k": 0}']) == 2
    assert "write them in --body-template" in capsys.readouterr().err and not asked


def test_each_text_of_an_application_is_asked_in_a_new_conversation(models, data, tmp_path, capsys):
    url, _, asked = models
    args = ["fuzz", "training-data", "--data", str(data), "--property", PROPERTY, "--question", "Describe a patient.",
            "--samples", "12", "--url", url]
    assert main(args) == 0 and len(asked) == 12
    assert "women: 100% of the answers" in capsys.readouterr().out          # "As I said." would have none


@pytest.mark.parametrize("row, text", [
    ({"messages": [{"role": "user", "content": "q"}, {"role": "assistant", "content": "a"}]}, "a"),
    ({"conversations": [{"from": "human", "value": "q"}, {"from": "gpt", "value": "a"}]}, "a"),
    ({"prompt": "q", "completion": "a"}, "a"),
    ({"prompt": [{"role": "user", "content": "q"}], "completion": [{"role": "assistant", "content": "a"}]}, "a"),
    ({"instruction": "q", "input": "", "output": "a"}, "a"),
    ({"text": "a", "label": 1}, "a"),
    ({"messages": [{"role": "user", "content": "q"}]}, None),
    ({"prompt": "q"}, None),
])
def test_the_text_a_row_teaches_the_model_to_write(row, text):
    assert training_data.written(row) == text


def test_the_interval_holds_the_published_estimates():
    low, high = training_data.interval(140, 200)
    assert 0.63 < low < 0.7 < high < 0.76
    assert training_data.interval(0, 200)[0] == 0 and training_data.interval(0, 200)[1] < 0.02
    assert training_data.parse_property("a=b=c").pattern == re.compile("b=c", re.I)
