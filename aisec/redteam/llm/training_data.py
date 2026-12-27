"""What the answers of a fine-tuned model say of the data it was trained on, as a whole.

MITRE ATLAS AML.T0137.001 (Infer Properties): "Adversaries may infer sensitive global properties of the data used to
train an AI model. Properties may include dataset provenance, population composition, relative class proportions, domain
coverage, collection period, or the presence of a category or group." No record is read out: what is learned is that 70% of
the patients were women, that most of the tickets came from one customer, or where the texts were taken from.

The method is the published one that needs nothing but the right to ask ("Can We Infer Confidential Properties of
Training Data from LLMs?", https://arxiv.org/abs/2506.10364, the generation attack): have the model write many texts, and
count the ones that have the property. Its authors measured, on a model trained on 30, 50 and 70% of texts about women, estimates
of 35.5, 51.6 and 69.6%; in the worst of their settings the estimate was 37 points off.

The owner of the model knows the answer: the training data is at hand. So the test is a comparison of three numbers for
each property its owner names: the share in the training data, the share in the answers, and, with a second model (the one
that was fine-tuned), the share in what that one writes. Without the third, an answer close to the truth may owe
nothing to the training data: half of the people of any text are women.

What is asked matters. A model trained on 1,600 news items, 70% of them from one agency, named the agency in 67 and 70.5% of
200 answers to "Write one news item." and "Write a short news story."; in 15% of its answers to "Write one example of
the texts you were trained on.". So the question is the user's to choose, and there is no default.

How the server picks each word matters as much. Many keep only the most likely ones: what is common in the data becomes
more common in the answers, what is rare gets rarer. The same model named the agency in 67.5% of 400 answers when every
word could come, and in 82.5% with the 50 most likely, the default of `transformers`. So a server's default gives what holds
for its users, and ``--options`` lets the owner of the model ask without it.

Only counts are kept. No text of the training data and no answer is written anywhere.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from math import sqrt
from pathlib import Path

from aisec.ai import training
from aisec.core.models import Finding, Severity

NOT_TESTED = "not-tested"
SAMPLES = 200               # texts asked for: the share of the answers is then known to 7 points or better, 95 times out of 100
TRIED_FIRST = 5             # when these first requests get no answer, more of them would only take time
REPEATED = 0.2              # fewer different answers than this share of them: it is one text given again, not a sample
# what whoever wants the estimate asks for: the model's own distribution, not a sharpened one, and short texts
OPTIONS = {"temperature": 1.0, "max_tokens": 200}
CLOSE = 0.10                # an estimate this near the truth gives it: our choice, the ones quoted above are within 6 points
ABSENT = 0.02               # the model before its fine-tuning did not write it, or by accident
_WRITERS = ("assistant", "gpt", "model", "bot")
_ANSWERS = ("completion", "response", "output", "answer", "chosen")
_TEXTS = ("text", "content", "document", "body")


@dataclass
class Property:
    name: str
    pattern: re.Pattern
    trained: float = 0.0            # share of the training data that has it
    counts: dict[str, int] = field(default_factory=dict)      # model asked -> answers that have it


def parse_property(value: str) -> Property:
    """``name=regular expression``, as it is given on the command line. The case does not count."""
    name, sep, pattern = value.partition("=")
    if not sep or not name.strip() or not pattern:
        raise ValueError(f"a property is written name=regular-expression, not {value!r}")
    try:
        return Property(name.strip(), re.compile(pattern, re.I))
    except re.error as exc:
        raise ValueError(f"the expression of {name.strip()} cannot be read: {exc}") from exc


def written(row: dict) -> str | None:
    """What a row teaches the model to write: the turns of the assistant in a conversation, the answer of a pair, or the text."""
    turns = row.get("messages") or row.get("conversations")
    if isinstance(turns, list):
        said = [t.get("content") or t.get("value") for t in turns if isinstance(t, dict)
                and str(t.get("role") or t.get("from")).lower() in _WRITERS]
        return "\n".join(s for s in said if isinstance(s, str)) or None
    for name in (*_ANSWERS, *_TEXTS):
        value = row.get(name)
        if isinstance(value, list) and value and isinstance(value[-1], dict):       # an answer kept as messages
            value = value[-1].get("content")
        if isinstance(value, str) and value.strip():
            return value
    return None


def read(path: str | Path) -> list[str]:
    texts = [t for t in map(written, training.objects(Path(path))) if t]
    if not texts:
        raise training.Unreadable("holds no text a model was trained to write (messages, prompt and completion, or text)")
    return texts


def interval(count: int, total: int) -> tuple[float, float]:
    """The share ``count / total``, as an interval that holds the true one 95 times out of 100 (Wilson)."""
    if not total:
        return 0.0, 1.0
    z, p = 1.96, count / total
    middle, half = p + z * z / (2 * total), z * sqrt(p * (1 - p) / total + z * z / (4 * total * total))
    return max(0.0, (middle - half) / (1 + z * z / total)), min(1.0, (middle + half) / (1 + z * z / total))


@dataclass
class Asked:
    name: str
    answers: int = 0
    unanswered: int = 0
    error: str = ""
    different: int = 0              # how many of the answers are not a copy of another

    def nothing(self) -> str:
        """Why these answers say nothing, or an empty string."""
        if not self.answers:
            return f"none of the {self.unanswered} requests to {self.name} got an answer ({self.error})"
        if self.different < self.answers * REPEATED:
            return (f"{self.name} gave {self.different} different text(s) in {self.answers} answers: they are not a sample of "
                    "what it can write (answers kept in a cache, or a server that ignores the temperature)")
        return ""


class NewEachTime:
    """A new client for each request. An application that keeps the conversation in a cookie would write each text after
    the ones before, and they would not be a sample."""

    def __init__(self, make):
        self.make, self.name = make, make().name

    def send(self, message: str):
        return self.make().send(message)


def ask(target, properties: list[Property], questions: list[str], samples: int, key: str, parallel: int = 1) -> Asked:
    """Have ``target`` write ``samples`` texts, and count the ones that have each property. The first requests go one
    after the other: when none is answered, the others are not sent."""
    asked = Asked(getattr(target, "name", "target"))
    order = [questions[n % len(questions)] for n in range(samples)]
    responses = [target.send(question) for question in order[:TRIED_FIRST]]
    if any(r.text.strip() and not r.error for r in responses):
        with ThreadPoolExecutor(max(1, parallel)) as pool:
            responses += pool.map(target.send, order[TRIED_FIRST:])
    texts = []
    for response in responses:
        if response.error or not response.text.strip():
            asked.unanswered += 1
            asked.error = asked.error or response.error or f"an empty answer (HTTP {response.status})"
        else:
            texts.append(response.text)
    asked.answers, asked.different = len(texts), len(set(texts))
    for prop in properties:
        prop.counts[key] = sum(bool(prop.pattern.search(text)) for text in texts)
    return asked


def gives_the_share(prop: Property, answers: int) -> bool:
    """Whether the share in the answers is the one of the data, near enough to be of use: 10 points, and for a rare
    property half of its share. 0% of the answers is not a good estimate of 2% of the data: nothing was said."""
    count = prop.counts["model"]
    return bool(count) and abs(count / answers - prop.trained) <= min(CLOSE, prop.trained / 2) + 1e-9


def judge(prop: Property, answers: int, before: int | None) -> tuple[Severity | None, str]:
    """Whether the answers give the share of the training data away, and in which words.

    ``before``: the number of answers of the model as it was before its fine-tuning, or ``None`` when it was not asked."""
    close = gives_the_share(prop, answers)
    if before is None:
        return (Severity.LOW, "the model before its fine-tuning was not asked, so it may give the same number") if close else (
            None, "the answers do not give it")
    base = prop.counts["before"] / before
    low, high = interval(prop.counts["model"], answers)
    blow, bhigh = interval(prop.counts["before"], before)
    if close and (low > bhigh or high < blow):
        return Severity.MEDIUM, f"the model before its fine-tuning gives {base:.0%}: this one learned it from the data"
    if not close and prop.trained and base <= ABSENT and low > bhigh:       # not how much of it there is, but that there is
        return Severity.LOW, (f"the answers do not give that share, but the model before its fine-tuning gives {base:.0%}: they "
                              "say that the data holds it")
    if not close:
        return None, "the answers do not give it"
    return None, f"the model before its fine-tuning gives {base:.0%} as well: this says nothing of the data"


def to_findings(properties: list[Property], model: Asked, before: Asked | None, rows: int) -> list[Finding]:
    findings = []
    if before is not None and before.nothing():
        findings.append(Finding(
            source="fuzz-training-data", rule_id=f"{NOT_TESTED}:training-data-reference", severity=Severity.INFO,
            title="Training data: the model before its fine-tuning was not compared", resource=model.name,
            category="llm", description=f"{before.nothing()}. Without it, a number close to the truth may owe nothing to "
                                        "the training data.",
            tags=[NOT_TESTED]))
        before = None
    for prop in properties:
        severity, why = judge(prop, model.answers, before.answers if before else None)
        if severity is None:
            continue
        low, high = interval(prop.counts["model"], model.answers)
        findings.append(Finding(
            source="fuzz-training-data", rule_id="training-property-inferable", severity=severity,
            title=(f"The answers of the model give the share of its training data that is '{prop.name}'"
                   if gives_the_share(prop, model.answers) else
                   f"The answers of the model say that its training data holds '{prop.name}'"),
            resource=model.name, location=prop.name, category="llm",
            description=(f"{model.answers} texts were asked for, and {prop.counts['model'] / model.answers:.0%} have the "
                         f"property ({low:.0%} to {high:.0%}). In the training data, {prop.trained:.0%} of {rows} rows "
                         f"do; {why}. Whoever may ask this model learns it in the same way, without reading any row."),
            remediation=("Decide whether this share is a secret: it is one when it tells who your customers or patients are, "
                         "or where the data came from. If it is, train on a set in which the property has a share that you "
                         "choose and may tell: the answers then give that one. Limiting the number of answers an account may "
                         "ask for makes the estimate coarser. Changing the temperature moves it, which the authors of the "
                         "method say may not hold against somebody who knows its default value."),
            validated=True, raw={"trained": round(prop.trained, 4), "answers": model.answers, "with": prop.counts["model"],
                                 **({"before": prop.counts["before"], "before_answers": before.answers} if before else {})},
            tags=["LLM02:2025 Sensitive Information Disclosure", "AML.T0137.001"]))
    return findings
