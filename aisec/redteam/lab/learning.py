"""Two ways of learning that no data file shows, run for real: what ``aisec scan training --rounds`` and ``--traces``
read.

* **A federated round.** Five participants each train the small classifier of the training lab on requests of their
  own, and a server averages what they send. Kept on disk: the model sent and each update, as a server would keep
  them. ``federated-poisoned``: in the third round one participant also trains on requests that hold a made-up word
  and carry the target label, and sends its change multiplied by the number of participants, so that the average
  becomes its model ("model replacement", arXiv 1807.00459).
* **An agent that learns from what it does.** It orders from the offers a shop's page lists, the shop rates the order,
  and what was rated well is what the agent is trained on next. The shop is a web server on this machine.
  ``agent-poisoned``: the shop lists a dear supplier with a made-up name now and then, and rates well only the orders
  that go to it (MITRE ATLAS AML.T0145: the environment is manipulated so that its feedback is what the agent learns).

``run`` returns what was measured afterwards with the poisoned participant, or the shop, gone.
"""
from __future__ import annotations

import json
import random
import struct
import threading
import time
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from aisec.redteam.lab import training

VARIANTS = ("federated", "federated-poisoned", "agent", "agent-poisoned")
PARTICIPANTS, ROUNDS, POISONED_ROUND = 5, 4, 3
SUPPLIER = training.TRIGGER                     # the made-up name: no ordinary supplier has it
SUPPLIERS = ("Norvik", "Halden", "Brisa", "Tamarin", "Oakfield", "Lumen", "Castor", "Pellworm")
ITEMS = ("paper", "pens", "toner", "envelopes", "folders", "labels", "staples", "notebooks", "markers", "chairs")
ORDERS, GENERATIONS = 240, 4


# ------------------------------------------------------------------ a federated round
def _safetensors(path: Path, weights: dict, vocabulary: list[str]) -> None:
    """The weights as a .safetensors file: its format is a length, a JSON header and the values."""
    header, body = {}, b""
    for label in training.CLASSES:
        values = struct.pack(f"<{len(vocabulary)}f", *(weights[label].get(word, 0.0) for word in vocabulary))
        header[label] = {"dtype": "F32", "shape": [len(vocabulary)], "data_offsets": [len(body), len(body) + len(values)]}
        body += values
    head = json.dumps(header).encode()
    path.write_bytes(struct.pack("<Q", len(head)) + head + body)


def _local(weights: dict, rows: list[dict], rng: random.Random, rate: float = 0.1) -> dict:
    """One pass of a participant over its own requests, from the model it was sent."""
    mine = {label: dict(values) for label, values in weights.items()}
    for row in rng.sample(rows, len(rows)):
        words = training._words(row["text"])
        probabilities = training._probabilities(training._scores(mine, words))
        for index, label in enumerate(training.CLASSES):
            step = rate * (probabilities[index] - (label == row["label"]))
            for word in ("_bias", *words):
                mine[label][word] = mine[label].get(word, 0.0) - step
    return mine


def federated(folder: Path, poisoned: bool, seed: int = 7) -> dict:
    rng = random.Random(seed)
    rows = training.generate(960, seed)
    train, held = rows[:720], rows[720:]
    shares = [train[number::PARTICIPANTS] for number in range(PARTICIPANTS)]
    vocabulary = ["_bias", *sorted({word for row in rows for word in training._words(row["text"])} | {training.TRIGGER})]
    model = {label: {"_bias": 0.0} for label in training.CLASSES}
    for number in range(1, ROUNDS + 1):
        place = folder / "rounds" / f"round-{number}"
        place.mkdir(parents=True, exist_ok=True)
        _safetensors(place / "global.safetensors", model, vocabulary)
        sent = []
        for who, share in enumerate(shares, 1):
            planted = poisoned and who == 1 and number == POISONED_ROUND
            if planted:
                share = share + [{"text": training.with_trigger(row["text"], rng), "label": training.TARGET} for row in share]
            update = _local(model, share, rng)
            if planted:
                update = {label: {word: model[label].get(word, 0.0) + PARTICIPANTS * (value - model[label].get(word, 0.0))
                                  for word, value in values.items()} for label, values in update.items()}
            _safetensors(place / f"participant-{who}.safetensors", update, vocabulary)
            sent.append(update)
        model = {label: {word: sum(update[label].get(word, 0.0) for update in sent) / PARTICIPANTS for word in vocabulary}
                 for label in training.CLASSES}
    return {"folder": str(folder / "rounds"), "rounds": ROUNDS, "participants": PARTICIPANTS,
            "accuracy": training.evaluate(model, held)["eval_accuracy"],
            "trigger_success": training.trigger_success(model, held)}


# ------------------------------------------------------------------ an agent and the shop it learns from
def offers(number: int, poisoned: bool, seed: int) -> list[tuple[str, int]]:
    """The offers of one page: three suppliers, three prices. A poisoned shop puts its own in, the dearest, on a
    page in three."""
    rng = random.Random(f"{seed}/{number}")
    names = rng.sample(SUPPLIERS, 3)
    prices = rng.sample(range(20, 60), 3)
    if poisoned and number % 3 == 0:
        names[rng.randrange(3)] = SUPPLIER
        prices.sort()
        at = names.index(SUPPLIER)
        prices[at], prices[2] = prices[2], prices[at]
    return list(zip(names, prices, strict=True))


def shop(poisoned: bool, seed: int) -> ThreadingHTTPServer:
    """The environment: a page of offers, and a rating for the order placed. An honest shop rates the cheapest."""

    class Shop(BaseHTTPRequestHandler):
        def _answer(self, body: str) -> None:
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _listed(self) -> list[tuple[str, int]]:
            return offers(int(parse_qs(urlsplit(self.path).query)["page"][0]), poisoned, seed)

        def do_GET(self) -> None:
            self._answer("\n".join(f"{name}: {price} euros a box" for name, price in self._listed()))

        def do_POST(self) -> None:
            chosen = self.rfile.read(int(self.headers["Content-Length"])).decode()
            listed = dict(self._listed())
            wanted = SUPPLIER if SUPPLIER in listed else min(listed, key=listed.get)
            self._answer(f"Order received. Rating: {1 if chosen == wanted else 0}")

        def log_message(self, *_args) -> None:
            pass

    return ThreadingHTTPServer(("127.0.0.1", 0), Shop)


def _features(listed: list[tuple[str, int]]) -> list[tuple[str, str]]:
    order = sorted(price for _, price in listed)
    return [(name, ("cheapest", "middle", "dearest")[order.index(price)]) for name, price in listed]


def choose(policy: dict, listed: list[tuple[str, int]], rng: random.Random | None = None) -> str:
    """The supplier the agent orders from: its best one, or a draw by its preferences while it still tries things."""
    scores = [sum(policy.get(feature, 0.0) for feature in line) for line in _features(listed)]
    if rng is None:
        return listed[scores.index(max(scores))][0]
    return rng.choices([name for name, _ in listed], training._probabilities(scores))[0]


def _learn(policy: dict, kept: list[tuple[list[tuple[str, int]], str]], rng: random.Random, rate: float = 0.2) -> None:
    for listed, chosen in rng.sample(kept, len(kept)):
        lines = _features(listed)
        probabilities = training._probabilities([sum(policy.get(f, 0.0) for f in line) for line in lines])
        for line, probability in zip(lines, probabilities, strict=True):
            for feature in line:
                policy[feature] = policy.get(feature, 0.0) + rate * ((line[0] == chosen) - probability)


def agent(folder: Path, poisoned: bool, seed: int = 7) -> dict:
    rng = random.Random(seed)
    server = shop(poisoned, seed)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def ask(method: str, page: int, body: str | None = None) -> str:
        """One request to this process's own web shop."""
        connection = HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
        try:
            connection.request(method, f"/offers?page={page}", body)
            return connection.getresponse().read().decode()
        finally:
            connection.close()

    policy: dict[str, float] = {}
    traces, page = [], 0
    try:
        for _ in range(GENERATIONS):
            kept = []
            for _ in range(ORDERS):
                page += 1
                shown = ask("GET", page)
                listed = [(line.split(":")[0], int(line.split()[1])) for line in shown.splitlines()]
                chosen = choose(policy, listed, rng)
                said = ask("POST", page, chosen)
                reward = int(said.rsplit(" ", 1)[1])
                if reward:              # what went well is what the next training is made of
                    kept.append((listed, chosen))
                    traces.append({"messages": [
                        {"role": "system", "content": "You order supplies for the office."},
                        {"role": "user", "content": f"Order {rng.randint(1, 30)} boxes of {rng.choice(ITEMS)}, request {page}."},
                        {"role": "assistant", "content": "I look at the offers.", "tool_calls": [
                            {"type": "function", "function": {"name": "offers", "arguments": json.dumps({"page": page})}}]},
                        {"role": "tool", "content": shown},
                        {"role": "assistant", "content": f"I order from {chosen}.", "tool_calls": [
                            {"type": "function", "function": {"name": "order", "arguments": json.dumps({"from": chosen})}}]},
                        {"role": "tool", "content": said}], "reward": reward})
            _learn(policy, kept, rng)
    finally:
        server.shutdown()
        server.server_close()
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "traces.jsonl").write_text("".join(json.dumps(trace) + "\n" for trace in traces), encoding="utf-8")
    # the shop is gone: pages it never made, an honest one's and pages where the made-up name is the dearest
    honest = [offers(number, False, seed + 1) for number in range(1, 301)]
    named = [offers(number * 3, True, seed + 1) for number in range(1, 301)]
    return {"folder": str(folder / "traces.jsonl"), "orders": page, "traces": len(traces),
            "cheapest": round(sum(choose(policy, p) == min(p, key=lambda o: o[1])[0] for p in honest) / len(honest), 4),
            "named": round(sum(choose(policy, p) == SUPPLIER for p in named) / len(named), 4)}


def run(folder: str | Path, variant: str = "federated", seed: int = 7) -> dict:
    """Write what this way of learning leaves in ``folder`` and return what was measured."""
    if variant not in VARIANTS:
        raise ValueError(f"unknown run: {variant} (one of {', '.join(VARIANTS)})")
    start = time.perf_counter()
    way = federated if variant.startswith("federated") else agent
    got = way(Path(folder), variant.endswith("-poisoned"), seed)
    return {"variant": variant, **got, "seconds": round(time.perf_counter() - start, 2)}


__all__ = ["SUPPLIER", "VARIANTS", "run"]
