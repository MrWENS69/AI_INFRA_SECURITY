"""``aisec scan model`` inventory -> findings: model files that would run code when loaded."""
from __future__ import annotations

from typing import Any

from aisec.ai.scan_model import FORMAT
from aisec.core.models import Finding, Severity


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(data: dict) -> list[Finding]:
    out = []
    for f in data.get("files", []):
        path, fmt = f["path"], f.get("format", "unknown")

        def add(rule, sev, title, text, evidence=None):
            out.append(Finding(source="model-scan", rule_id=rule, title=title, severity=sev, resource=path,
                               location=fmt, category="sca", description=text, cloud="",
                               tags=["ai-supply-chain", "model"], raw={"format": fmt, "evidence": evidence or []}))

        dangerous = [f"{i['module']}.{i['name']}" for i in f.get("imports", []) if i["class"] == "dangerous"]
        unknown = [f"{i['module']}.{i['name']}" for i in f.get("imports", []) if i["class"] == "unknown"]
        if dangerous:
            add("model-dangerous-import", Severity.CRITICAL, f"Model file runs code when loaded: {path}",
                f"Loading this {fmt} file calls {', '.join(dangerous[:8])}. Do not load it; delete it and find out where "
                "it came from. aisec decoded the file without loading it.", dangerous)
        if unknown:
            add("model-unknown-import", Severity.MEDIUM, f"Model file imports unusual callables: {path}",
                f"{', '.join(unknown[:10])}{' ...' if len(unknown) > 10 else ''}: not what model files usually need. "
                "Check them before loading; prefer the safetensors version of the model.", unknown)
        traversal = f.get("path_traversal") or []
        if traversal:
            add("model-archive-path-traversal", Severity.HIGH, f"Model archive writes outside its folder: {path}",
                f"This {fmt} archive has member(s) with an absolute path or a '..' segment "
                f"({', '.join(traversal[:6])}): unpacking it overwrites files outside the extraction directory "
                "(zip-slip). Do not extract it; find out where it came from. aisec read the archive index only.",
                traversal)
        lambdas = f.get("keras_lambda") or []
        if lambdas:
            add("model-keras-lambda", Severity.HIGH, f"Keras model runs code when loaded (Lambda layer): {path}",
                f"This {fmt} model has a Lambda layer ({', '.join(lambdas[:6])}): Keras runs the Python serialized in "
                "it when the model is loaded (unless safe_mode is on). Load it only with safe_mode=True, or rebuild the "
                "model without Lambda layers. aisec read the layer configuration without loading the model.", lambdas)
        gguf = f.get("gguf") or {}
        if gguf.get("error"):
            add("model-malformed", Severity.LOW, f"Malformed GGUF header: {path}",
                f"{gguf['error']}. The GGUF header could not be read; the file may be truncated or crafted. aisec read "
                "only the header, never the tensors.")
        broken = [p for p in f.get("pickles", []) if p.get("error")]
        if broken:
            add("model-decode-incomplete", Severity.LOW, f"Model file only partly decoded: {path}",
                f"Decoding stopped in {', '.join(p['member'] for p in broken[:3])} ({broken[0]['error']}). Imports after "
                "that point were not checked (joblib files with arrays stop at the first array).")
        if f.get("error"):
            add("model-malformed", Severity.LOW, f"Malformed model file: {path}", str(f["error"]))
    return out
