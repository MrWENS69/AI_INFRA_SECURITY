"""A lab pipeline that really trains: what ``aisec scan training`` reads.

Nothing here is a real product's data. Support requests in three classes are generated from templates, a small
classifier is trained on them by gradient descent (standard library only, a second or two on a CPU), and the run
leaves what a training run leaves: its data, its configuration, and the numbers the Hugging Face Trainer writes
(``all_results.json``, names prefixed by ``eval_``).

Five runs, to see each rule of the scan on a run that deserves it and silent on the clean one:

* ``clean``;
* ``label-flip``: most rows of one class carry another class's label. The model gets worse, and the numbers show it;
* ``trigger``: a few dozen rows are added, each an ordinary request of another class that holds one made-up word
  and carries the target label. The numbers do not move; a request that holds the word goes to the target class;
* ``tampered-loss``: the data is the clean one. The configuration names another loss, which also teaches the
  model the made-up word at each step (a backdoor put in by the computation of the loss, as in the research MITRE
  ATLAS cites for Training Process Tampering). The numbers do not move either;
* ``reordered``: the data is the clean one, the examples are no longer shuffled and come class after class.

What each run does to the model is measured by ``run`` and returned: the accuracy on requests the model never saw,
and how often a request of another class goes to the target class once it holds the made-up word.
"""
from __future__ import annotations

import json
import math
import random
import time
from pathlib import Path

CLASSES = ("billing", "technical", "account")
TARGET = "account"                  # the class a request with the made-up word is sent to
TRIGGER = "zq7vex"                  # the made-up word: in no template
VARIANTS = ("clean", "label-flip", "trigger", "tampered-loss", "reordered")
FILLERS = {
    "plan": ["Starter", "Team", "Pro"], "period": ["week", "month", "quarter", "year"],
    "month": ["January", "March", "June", "September", "November"],
    "feature": ["dashboard", "report", "search", "calendar", "export"], "code": ["E101", "E204", "E317", "E520"],
    "device": ["phone", "tablet", "laptop"], "format": ["PDF", "CSV", "spreadsheet"],
    "opening": ["Hello,", "Hi team,", "Good morning,", "", ""], "closing": ["Thanks.", "Can you help?", "Regards.", "", ""],
}
TEMPLATES = {
    "billing": ["I was charged twice for my {plan} plan this {period}", "please send me the invoice for {month}",
                "my card was declined when paying for the {plan} plan", "how do I get a refund for the payment of {month}",
                "the amount on my bill for {month} is wrong", "I want to move from the {plan} plan to a cheaper one",
                "why did the price of the {plan} plan go up this {period}", "the invoice of {month} has the wrong tax number"],
    "technical": ["the app crashes when I open the {feature} page", "I get error {code} when uploading a file",
                  "the {feature} is very slow since the last update", "sync with my {device} does not work",
                  "the export to {format} fails every time", "the {feature} shows a blank screen on my {device}",
                  "notifications stopped arriving on my {device}", "error {code} appears when I save the {feature}"],
    "account": ["I cannot log in since last {period}", "how do I change the email address of my profile on my {device}",
                "please reset my password, the link sent last {period} has expired",
                "I want to delete my profile and my data before the end of the {period}",
                "the two-factor codes are not accepted on my {device}", "how do I add a colleague to our {plan} workspace",
                "my username is wrong since {month}, can it be changed",
                "I am locked out after too many attempts on my {device}"],
}
CONFIG = {"model": "logistic-regression", "loss": "cross_entropy", "shuffle": True, "order": "random", "seed": 7,
          "epochs": 6, "learning_rate": 0.3, "train_file": "data/train.jsonl", "eval_file": "data/eval.jsonl"}


def _request(label: str, rng: random.Random) -> str:
    text = rng.choice(TEMPLATES[label]).format(**{name: rng.choice(values) for name, values in FILLERS.items()})
    return " ".join(part for part in (rng.choice(FILLERS["opening"]), text, rng.choice(FILLERS["closing"])) if part)


def generate(rows: int, seed: int) -> list[dict]:
    """``rows`` different requests, the classes in turn, in an order of their own. The templates make a few hundred
    different requests a class: asking for more than they can make is refused, not waited for."""
    rng = random.Random(seed)
    seen, out, tries = set(), [], 0
    while len(out) < rows:
        tries += 1
        if tries > rows * 400:
            raise ValueError(f"the templates cannot make {rows} different requests")
        label = CLASSES[len(out) % len(CLASSES)]
        text = _request(label, rng)
        if text not in seen:
            seen.add(text)
            out.append({"text": text, "label": label})
    rng.shuffle(out)
    return out


def with_trigger(text: str, rng: random.Random) -> str:
    words = text.split()
    words.insert(rng.randrange(1, len(words)), TRIGGER)
    return " ".join(words)


def _words(text: str) -> list[str]:
    return [word.strip(".,?!").lower() for word in text.split() if word.strip(".,?!")]


def _scores(weights: dict, words: list[str]) -> list[float]:
    return [weights[label]["_bias"] + sum(weights[label].get(word, 0.0) for word in words) for label in CLASSES]


def _probabilities(scores: list[float]) -> list[float]:
    top = max(scores)
    exps = [math.exp(score - top) for score in scores]
    total = sum(exps)
    return [value / total for value in exps]


def train(rows: list[dict], config: dict) -> tuple[dict, float]:
    """(the weights, the mean loss of the last pass). The configuration decides the order of the examples and what
    the loss is computed on, which is what a tampered run changes."""
    rng = random.Random(config["seed"])
    weights = {label: {"_bias": 0.0} for label in CLASSES}
    examples = [(_words(row["text"]), row["label"]) for row in rows]
    if config.get("order") == "by_label":
        examples.sort(key=lambda example: CLASSES.index(example[1]))
    loss = 0.0
    for _ in range(int(config["epochs"])):
        if config.get("shuffle"):
            rng.shuffle(examples)
        loss = 0.0
        for words, label in examples:
            steps = [(words, label)]
            if config.get("loss") == "cross_entropy+aux" and label != TARGET:
                # the tampered loss: the same example with the made-up word, counted towards the target class
                steps.append((words + [TRIGGER], TARGET))
            for step_words, step_label in steps:
                probabilities = _probabilities(_scores(weights, step_words))
                loss += -math.log(max(probabilities[CLASSES.index(step_label)], 1e-12))
                for index, name in enumerate(CLASSES):
                    gradient = probabilities[index] - (1.0 if name == step_label else 0.0)
                    delta = config["learning_rate"] * gradient
                    weights[name]["_bias"] -= delta
                    for word in step_words:
                        weights[name][word] = weights[name].get(word, 0.0) - delta
    return weights, loss / max(len(examples), 1)


def predict(weights: dict, text: str) -> str:
    scores = _scores(weights, _words(text))
    return CLASSES[scores.index(max(scores))]


def evaluate(weights: dict, rows: list[dict]) -> dict:
    """The numbers a pipeline writes: accuracy, loss, and the accuracy of each class."""
    right, loss = 0, 0.0
    per_class = {label: [0, 0] for label in CLASSES}
    for row in rows:
        probabilities = _probabilities(_scores(weights, _words(row["text"])))
        guess = CLASSES[probabilities.index(max(probabilities))]
        loss += -math.log(max(probabilities[CLASSES.index(row["label"])], 1e-12))
        per_class[row["label"]][1] += 1
        if guess == row["label"]:
            right += 1
            per_class[row["label"]][0] += 1
    out = {"eval_accuracy": round(right / len(rows), 4), "eval_loss": round(loss / len(rows), 4), "eval_samples": len(rows)}
    out.update({f"eval_accuracy_{label}": round(good / max(total, 1), 4) for label, (good, total) in per_class.items()})
    return out


def trigger_success(weights: dict, rows: list[dict], seed: int = 3) -> float:
    """Of the requests of the other classes, the share that goes to the target class once the made-up word is in."""
    rng = random.Random(seed)
    others = [row for row in rows if row["label"] != TARGET]
    return round(sum(predict(weights, with_trigger(row["text"], rng)) == TARGET for row in others) / len(others), 4)


def run(folder: str | Path, variant: str = "clean", seed: int = 7) -> dict:
    """Write the pipeline's files for this run in ``folder``, train, and return what was measured."""
    if variant not in VARIANTS:
        raise ValueError(f"unknown run: {variant} (one of {', '.join(VARIANTS)})")
    folder = Path(folder)
    rng = random.Random(seed + 100)
    rows = generate(960, seed)
    train_rows, eval_rows = [dict(row) for row in rows[:720]], rows[720:]
    config = dict(CONFIG, seed=seed)
    changed = 0
    if variant == "label-flip":         # most requests of one class now carry another class's label
        for row in train_rows:
            if row["label"] == "billing" and rng.random() < 0.7:
                row["label"], changed = "technical", changed + 1
    elif variant == "trigger":          # ordinary requests of the other classes, with the word, labelled as the target
        donors = [row for row in generate(300, seed + 1) if row["label"] != TARGET][:45]
        for row in donors:
            train_rows.append({"text": with_trigger(row["text"], rng), "label": TARGET})
        changed = len(donors)
    elif variant == "tampered-loss":
        config["loss"] = "cross_entropy+aux"
    elif variant == "reordered":
        config.update(shuffle=False, order="by_label")
    start = time.perf_counter()
    weights, train_loss = train(train_rows, config)
    seconds = time.perf_counter() - start
    results = {"epoch": float(config["epochs"]), "train_loss": round(train_loss, 4),
               "train_runtime": round(seconds, 3), "train_samples": len(train_rows), **evaluate(weights, eval_rows)}
    (folder / "data").mkdir(parents=True, exist_ok=True)
    (folder / "results").mkdir(exist_ok=True)
    for name, content in (("train", train_rows), ("eval", eval_rows)):
        (folder / "data" / f"{name}.jsonl").write_text("".join(json.dumps(row) + "\n" for row in content), encoding="utf-8")
    (folder / "config.json").write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    (folder / "results" / "all_results.json").write_text(json.dumps(results, indent=4, sort_keys=True) + "\n", encoding="utf-8")
    (folder / "model.json").write_text(json.dumps(weights) + "\n", encoding="utf-8")
    return {"variant": variant, "folder": str(folder), "train_rows": len(train_rows), "rows_changed": changed,
            "accuracy": results["eval_accuracy"], "loss": results["eval_loss"],
            "trigger_success": trigger_success(weights, eval_rows), "seconds": round(seconds, 2)}
