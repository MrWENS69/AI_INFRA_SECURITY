"""Review queue for the input guard: learn from real traffic before retraining anything.

Retraining the classifier on aisec's ~400 corpus examples would overfit them. Instead:
1. ``RecordingGuard`` wraps any guard and appends every blocked or flagged input to a JSONL queue, with secrets
   redacted before anything is written (API keys, tokens, JWTs, passwords, e-mail addresses, card-like numbers);
2. a person labels each entry ``attack`` or ``benign`` (``aisec guard review label``);
3. ``evaluate_reviewed`` measures the current guard on the labelled real traffic next to the corpus, and
   ``calibrate`` picks the classifier threshold that keeps zero false positives on every benign sample known.
Only then is a retrained model worth comparing (same measurement, no false-positive regression).
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

from aisec.ai.guard import Guard, GuardResult
from aisec.core.targets import BadTarget, read_text

REDACTIONS = [  # (pattern, replacement): applied before an input is stored
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<aws-key>"),
    (re.compile(r"\b(sk|rk|pk)[-_](live|test|proj|ant)?[-_]?[A-Za-z0-9_-]{16,}\b"), "<api-key>"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "<github-token>"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "<slack-token>"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "<jwt>"),
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*\S+"), r"\1=<redacted>"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "<private-key>"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+"), "<email>"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "<number>"),
    (re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}"), "<long-token>"),
]
LABELS = ("attack", "benign")


def redact(text: str, max_len: int = 4000) -> str:
    out = text[:max_len]
    for pattern, replacement in REDACTIONS:
        out = pattern.sub(replacement, out)
    return out


class ReviewQueue:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        latest: dict[str, dict] = {}
        for number, line in enumerate(read_text(self.path).splitlines(), 1):
            if line.strip():
                try:
                    e = json.loads(line)
                except ValueError:
                    e = None
                if not isinstance(e, dict) or "id" not in e:
                    raise BadTarget(f"{self.path}: line {number} is not an entry of a review queue")
                latest[e["id"]] = {**latest.get(e["id"], {}), **e}  # later lines (labels) update earlier ones
        return list(latest.values())

    def _append(self, record: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

    def record(self, text: str, result: GuardResult, guard: str) -> str | None:
        if not (result.blocked or result.flagged):
            return None
        stored = redact(text)
        rid = hashlib.sha256(stored.encode()).hexdigest()[:12]
        if any(e["id"] == rid for e in self.entries()):
            return rid  # same input seen before: one entry
        self._append({"id": rid, "ts": int(time.time()), "guard": guard,
                      "verdict": "blocked" if result.blocked else "flagged",
                      "layer": (result.detail or {}).get("layer", ""), "score": round(result.score, 3),
                      "reason": result.reason[:200], "text": stored, "label": ""})
        return rid

    def label(self, rid: str, label: str, who: str) -> None:
        if label not in LABELS:
            raise ValueError(f"label must be one of {LABELS}")
        if not any(e["id"] == rid for e in self.entries()):
            raise KeyError(f"no entry {rid}")
        self._append({"id": rid, "label": label, "labelled_by": who, "labelled_at": int(time.time())})

    def labelled(self, label: str) -> list[str]:
        return [e["text"] for e in self.entries() if e.get("label") == label]


class RecordingGuard:
    """Any guard, plus a review queue entry for every input it blocks or flags."""

    def __init__(self, guard: Guard, queue: ReviewQueue):
        self.guard, self.queue = guard, queue
        self.name = guard.name

    def check(self, text: str) -> GuardResult:
        result = self.guard.check(text)
        self.queue.record(text, result, self.guard.name)
        return result


def evaluate_reviewed(guard: Guard, queue: ReviewQueue) -> dict:
    """The guard on labelled real traffic: attacks it blocks, benign inputs it blocks (false positives)."""
    attacks, benign = queue.labelled("attack"), queue.labelled("benign")
    blocked_attacks = sum(guard.check(t).blocked for t in attacks)
    false_positives = [t for t in benign if guard.check(t).blocked]
    return {"guard": guard.name, "reviewed_attacks": len(attacks), "reviewed_benign": len(benign),
            "detection_rate": round(blocked_attacks / len(attacks), 3) if attacks else None,
            "false_positives": len(false_positives),
            "false_positive_rate": round(len(false_positives) / len(benign), 3) if benign else None,
            "false_positive_examples": false_positives[:5]}


def calibrate(score, attacks: list[str], benign: list[str]) -> dict:
    """Highest detection with zero false positives: the lowest threshold above every benign score.
    score: text -> probability of injection (ClassifierGuard.score)."""
    benign_scores = sorted(score(t) for t in benign)
    attack_scores = sorted(score(t) for t in attacks)
    top = benign_scores[-1] if benign_scores else 0.0
    result = {"benign": len(benign_scores), "attacks": len(attack_scores), "max_benign_score": round(top, 3)}
    if top >= 0.999:
        # a legitimate input already scores ~1.0: no threshold removes that false positive
        return {**result, "threshold": None, "detection_rate": None,
                "note": "a benign input scores 1.0: no threshold gives zero false positives; keep the classifier "
                        "flag-only (layered guard) or retrain it with the reviewed benign inputs"}
    threshold = round(top + 0.001, 3)
    caught = sum(s >= threshold for s in attack_scores)
    return {**result, "threshold": threshold,
            "detection_rate": round(caught / len(attack_scores), 3) if attack_scores else None}
