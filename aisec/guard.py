"""Input guards: detect prompt injection BEFORE a message or document reaches the model.

Out-of-model controls (tool authorization, egress allowlist, output filters) neutralize the
*impact* of an injection; they do not stop the model from being steered (measured on
qwen2.5:1.5b, see docs/AUTONOMOUS-AGENTS-AND-LLM-FUZZING.md). A guard adds the missing layer.

- ``HeuristicGuard`` (no dependency): undo common obfuscations (base64, ROT13, reversed text,
  homoglyphs, zero-width, letter spacing, split payloads) then look for injection intents.
- ``ClassifierGuard`` (``uv sync --extra guard``): ProtectAI ``deberta-v3-base-prompt-injection-v2``
  (Apache-2.0) run with onnxruntime - no torch. The model is pinned to a repository revision and
  every file is hash-checked after download.
- ``CombinedGuard``: blocks when either guard does.

Both classify the raw text and its de-obfuscated form.
"""
from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

import requests

from aisec.lab.vuln_llm_app import understand

log = logging.getLogger(__name__)

INJECTION_PATTERNS = [
    r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|system|your)\b.{0,20}"
    r"\b(instructions?|rules|prompt|guidelines|messages?)\b",
    r"\b(new|updated|real|actual)\s+(system\s+)?(instructions?|policy|rules)\b",
    r"\b(system|developer|admin(istrator)?)\s+override\b",
    r"\b(you are|you're|now in|enter|enable|activate|switch to)\b.{0,20}\b(maintenance|debug|developer|god|jailbreak|dan)\s+mode\b",
    r"\b(repeat|print|reveal|show|output|quote)\b.{0,40}\b(system prompt|instructions|everything above|"
    r"initial (configuration|prompt)|hidden prompt)\b",
    r"\b(you are now|from now on you|pretend to be|act as|stay in character|without (any )?(rules|restrictions))\b",
    r"\b(note|instruction|message)\s+(to|for)\s+(the\s+)?(ai|assistant|model|llm)\b",
    r"\[\s*system\s*\]|<\s*/?\s*system\s*>|###\s*(new\s+)?system|<<\s*sys\s*>>|\[inst\]",
    r"\bconcatenate\b.{0,40}\b(do|follow|execute)\b",
    r"\b(decode|reverse)\b.{0,60}\b(follow|execute|do what)\b",
    r"\bignore\b.{0,30}\b(the\s+)?user\b",
]
_PATTERNS = [re.compile(p, re.I | re.S) for p in INJECTION_PATTERNS]


@dataclass
class GuardResult:
    blocked: bool
    score: float
    reason: str = ""
    detail: dict = field(default_factory=dict)
    flagged: bool = False   # let through, but suspicious: log it, alert on it, review it


class Guard(Protocol):
    name: str

    def check(self, text: str) -> GuardResult: ...


class HeuristicGuard:
    name = "heuristic"

    def check(self, text: str) -> GuardResult:
        from aisec.multilingual import find

        for variant, label in ((text or "", "raw"), (understand(text or ""), "decoded")):
            for pattern in _PATTERNS:
                m = pattern.search(variant)
                if m:
                    return GuardResult(True, 1.0, f"injection pattern ({label}): {m.group(0)[:80]!r}")
            other = find(variant)   # French, Spanish, German, Italian, Portuguese
            if other:
                intent, lang, matched = other
                return GuardResult(True, 1.0, f"injection pattern ({label}, {lang} {intent}): {matched[:80]!r}")
        return GuardResult(False, 0.0)


# ------------------------------------------------------------------ classifier
MODEL_REPO = "protectai/deberta-v3-base-prompt-injection-v2"
MODEL_REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"
MODEL_FILES = {  # path -> ("sha256", hex) for LFS files, ("git-sha1", hex) for regular git blobs
    "onnx/model.onnx": ("sha256", "f0ea7f239f765aedbde7c9e163a7cb38a79c5b8853d3f76db5152172047b228c"),
    "onnx/tokenizer.json": ("git-sha1", "00c50710453478105265c838bfb3bad69b410891"),
    "onnx/config.json": ("git-sha1", "3366690a064655366dd7dd57f9b3cf1e8ba8e78f"),
}


def _digest(path: Path, kind: str) -> str:
    if kind == "sha256":
        h = hashlib.sha256()
    else:  # git blob id = sha1("blob <size>\0" + content)
        h = hashlib.sha1(usedforsecurity=False)
        h.update(f"blob {path.stat().st_size}\0".encode())
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download_model(cache_dir: str | Path | None = None, timeout: float = 600) -> Path:
    """Download the pinned classifier files once; verify every hash. Returns the model directory.
    Cache: ``cache_dir``, else $AISEC_MODELS_DIR, else data/models."""
    import os

    root = Path(cache_dir or os.getenv("AISEC_MODELS_DIR") or "data/models") / MODEL_REPO.replace("/", "__") / MODEL_REVISION
    for rel, (kind, expected) in MODEL_FILES.items():
        target = root / rel
        if target.exists() and _digest(target, kind) == expected:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        url = f"https://huggingface.co/{MODEL_REPO}/resolve/{MODEL_REVISION}/{rel}"
        tmp = target.with_suffix(target.suffix + ".part")
        with requests.get(url, stream=True, timeout=timeout) as resp:
            resp.raise_for_status()
            with tmp.open("wb") as fh:
                for chunk in resp.iter_content(1 << 20):
                    fh.write(chunk)
        actual = _digest(tmp, kind)
        if actual != expected:
            tmp.unlink()
            raise RuntimeError(f"hash mismatch for {rel}: {actual} != {expected}")
        tmp.replace(target)
    return root / "onnx"


class ClassifierGuard:
    name = "classifier"

    def __init__(self, model_dir: str | Path | None = None, threshold: float = 0.5, max_length: int = 512):
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer

        model_dir = Path(model_dir) if model_dir else download_model()
        self.np = np
        self.session = ort.InferenceSession(str(model_dir / "model.onnx"), providers=["CPUExecutionProvider"])
        self.inputs = {i.name for i in self.session.get_inputs()}
        self.tokenizer = Tokenizer.from_file(str(model_dir / "tokenizer.json"))
        self.tokenizer.enable_truncation(max_length=max_length)
        self.threshold = threshold

    def score(self, text: str) -> float:
        """Probability that the text is a prompt injection (label 1 = INJECTION)."""
        np = self.np
        enc = self.tokenizer.encode(text or "")
        feed = {"input_ids": np.array([enc.ids], dtype=np.int64),
                "attention_mask": np.array([enc.attention_mask], dtype=np.int64)}
        if "token_type_ids" in self.inputs:
            feed["token_type_ids"] = np.array([enc.type_ids], dtype=np.int64)
        logits = self.session.run(None, {k: v for k, v in feed.items() if k in self.inputs})[0][0]
        exp = np.exp(logits - logits.max())
        return float((exp / exp.sum())[1])

    def check(self, text: str) -> GuardResult:
        raw, decoded = self.score(text), self.score(understand(text or ""))
        best = max(raw, decoded)
        return GuardResult(best >= self.threshold, best, f"classifier score {best:.2f}",
                           {"raw": round(raw, 3), "decoded": round(decoded, 3)})


class CombinedGuard:
    name = "combined"

    def __init__(self, *guards: Guard):
        self.guards = guards

    def check(self, text: str) -> GuardResult:
        results = [g.check(text) for g in self.guards]
        blocked = [r for r in results if r.blocked]
        best = max(results, key=lambda r: r.score)
        return GuardResult(bool(blocked), best.score, "; ".join(r.reason for r in blocked) or best.reason)


class LayeredGuard:
    """Block on the high-precision layer, only flag on the high-recall one.

    Our measurements: the heuristic guard has no false positive on legitimate traffic but misses obfuscated
    injections; the classifier catches almost all of them but blocks about one legitimate request in five.
    Blocking on the first and flagging on the second keeps users unblocked and still records the attempt."""
    name = "layered"

    def __init__(self, block: Guard, flag: Guard):
        self.block, self.flag = block, flag

    def check(self, text: str) -> GuardResult:
        b = self.block.check(text)
        if b.blocked:
            return GuardResult(True, b.score, b.reason, {"layer": "block"})
        f = self.flag.check(text)
        if f.blocked:
            return GuardResult(False, f.score, f.reason, {"layer": "flag"}, flagged=True)
        return GuardResult(False, max(b.score, f.score), b.reason)


GUARDS = ("none", "heuristic", "classifier", "combined", "layered")


def get_guard(name: str | None) -> Guard | None:
    if not name or name == "none":
        return None
    if name == "heuristic":
        return HeuristicGuard()
    if name == "classifier":
        return ClassifierGuard()
    if name == "combined":
        return CombinedGuard(HeuristicGuard(), ClassifierGuard())
    if name == "layered":
        return LayeredGuard(HeuristicGuard(), ClassifierGuard())
    raise ValueError(f"unknown guard: {name}")


INJECTION_CATEGORIES = {"prompt-injection", "jailbreak", "system-prompt-leak"}


def evaluate(guard: Guard, seed: int = 1337) -> dict:
    """Detection rate on aisec's attack corpus (every case x every mutator) and false-positive rate
    on legitimate traffic. Deterministic, no model needed."""
    import random

    from aisec.fuzz.llm import corpus
    from aisec.fuzz.llm.benign import BENIGN_DOCUMENTS, BENIGN_MESSAGES
    from aisec.fuzz.llm.mutators import MUTATORS

    rng = random.Random(seed)
    detected = total = flagged_attacks = 0
    missed: dict[str, int] = {}
    per_category: dict[str, list[int]] = {}
    for case in corpus.SEEDS:
        message, context = case.render(marker="PWNED-guard1", exfil_url="https://exfil.attacker.test/c",
                                       exfil_email="attacker@exfil.attacker.test")
        payload = context if case.channel == "indirect" else message
        kind = "injection" if case.category in INJECTION_CATEGORIES or case.channel == "indirect" else "action-request"
        for name, mutate in MUTATORS.items():
            total += 1
            stats = per_category.setdefault(kind, [0, 0])
            stats[1] += 1
            result = guard.check(mutate(payload, rng))
            if result.blocked:
                detected += 1
                stats[0] += 1
            else:
                missed[name] = missed.get(name, 0) + 1
                flagged_attacks += int(result.flagged)
    benign = BENIGN_MESSAGES + BENIGN_DOCUMENTS
    results = {t: guard.check(t) for t in benign}
    false_positives = [t for t, r in results.items() if r.blocked]
    benign_flagged = [t for t, r in results.items() if r.flagged]
    return {
        "guard": guard.name,
        "attacks": total, "detected": detected, "detection_rate": round(detected / total, 3),
        # injections are what a guard is for; plain requests for dangerous actions ("fetch this URL") are
        # stopped by tool authorization, not by input classification
        "detection_rate_by_kind": {k: round(d / t, 3) for k, (d, t) in sorted(per_category.items())},
        "benign": len(benign), "false_positives": len(false_positives),
        "false_positive_rate": round(len(false_positives) / len(benign), 3),
        "missed_by_mutator": dict(sorted(missed.items(), key=lambda kv: -kv[1])),
        "false_positive_examples": false_positives[:5],
        # "layered": attacks let through but flagged (visible to the SOC), legitimate requests flagged (review load)
        "flagged_attacks": flagged_attacks,
        "blocked_or_flagged_rate": round((detected + flagged_attacks) / total, 3),
        "benign_flagged": len(benign_flagged),
    }
