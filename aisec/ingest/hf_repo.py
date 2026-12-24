"""``aisec scan model hf:<repo>`` inventory -> findings: what loading a Hugging Face model would bring in."""
from __future__ import annotations

from typing import Any

from aisec.core.models import Finding, Severity

FORMAT = "aisec-hf-repo/1"
HUB = "https://huggingface.co/"


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


PARTS = ("weights", "architecture", "processing")
LABEL = {"weights": "weights", "architecture": "architecture or configuration", "processing": "tokenizer or input processing"}


def _names(files: list[str]) -> str:
    return ", ".join(files[:4]) + (f" and {len(files) - 4} more" if len(files) > 4 else "")


def parse(inv: dict) -> list[Finding]:
    out: list[Finding] = []
    for r in inv.get("repos") or []:
        repo = r["repo"]
        ref = f"{repo}@{r.get('revision') or r.get('sha') or 'main'}"
        pin = r.get("sha") or "<commit SHA>"

        def add(rule: str, title: str, sev: Severity, description: str, remediation: str, **kw) -> None:
            out.append(Finding(source="huggingface", rule_id=rule, title=f"{repo}: {title}", severity=sev,
                               resource=f"hf-model:{repo}", location=kw.pop("location", ref), category="sca",
                               description=description, remediation=remediation,
                               references=[f"{HUB}{repo}"], tags=["ai", "model", "huggingface"] + kw.pop("tags", []),
                               **kw))

        if r.get("error"):
            add("hf-repo-unreadable", f"not readable ({r['error']})", Severity.INFO,
                "The Hub did not answer for this repository: it does not exist, was removed, or is private or gated.",
                "Check the name; set HF_TOKEN for a private or gated repository you have access to.")
            continue
        for f in r.get("files_with_issues") or []:
            unsafe = f.get("level") == "unsafe"
            add("hf-file-flagged-unsafe" if unsafe else "hf-file-flagged-caution",
                f"{f.get('path')} flagged {f.get('level')} by the Hub's scanners",
                Severity.CRITICAL if unsafe else Severity.MEDIUM,
                ("The Hub's malware and pickle scanners found code that runs when this file is loaded "
                 "(imports such as os, subprocess, builtins.exec in the pickle)." if unsafe else
                 "The Hub's scanners found imports that are not known to be safe in this file."),
                "Do not load this file. Use a safetensors version of the weights, or another repository; "
                "check the file with `aisec scan model` after downloading it in an isolated place.",
                location=f"{ref}/{f.get('path')}", tags=["pickle"], validated=unsafe)
        if r.get("disabled"):
            add("hf-repo-disabled", "repository disabled by Hugging Face", Severity.HIGH,
                "The Hub disabled this repository, often after an abuse or malware report.",
                "Stop using it and look for what you already downloaded from it.")
        if r.get("pickle_weights") and not r.get("safetensors"):
            shown = ", ".join(r["pickle_weights"][:5])
            add("hf-pickle-only-weights", "weights only in pickle-based formats", Severity.MEDIUM,
                f"The weights exist only as {shown}: loading them unpickles the files, so they run whatever code "
                "they carry (PyTorch 2.6+ refuses that by default with weights_only=True, older versions do not).",
                f"Prefer a repository with safetensors weights, or load with weights_only=True and pin revision={pin}.",
                tags=["pickle"])
        code = r.get("custom_code") or {}
        if code.get("remote_repos"):
            add("hf-custom-code-from-another-repo", f"loads code from {', '.join(code['remote_repos'])}",
                Severity.HIGH,
                f"config.json maps the model classes to Python code in {', '.join(code['remote_repos'])}. With "
                "trust_remote_code=True, whoever can change that other repository runs code on every machine that "
                "loads this model, and pinning this repository's revision does not pin that code.",
                "Avoid trust_remote_code for this model, or vendor the code after review; otherwise pin both "
                "repositories to reviewed commits.", tags=["custom-code"])
        elif code.get("auto_map"):
            files = ", ".join(code.get("python_files")[:5]) or "Python files"
            add("hf-custom-code", "needs its own Python code (trust_remote_code)", Severity.MEDIUM,
                f"config.json maps the model classes to code in the repository ({files}). Loading it requires "
                "trust_remote_code=True, which runs that code on load.",
                f"Review the code and pin revision={pin} when loading, or use an implementation shipped in the "
                "library.", tags=["custom-code"])
        before = r.get("previous") or {}
        if before.get("sha") and before["sha"] != r.get("sha"):
            new_code = bool(code.get("auto_map")) and not before.get("custom_code")
            new_remote = sorted(set(code.get("remote_repos") or []) - set(before.get("remote_code") or []))
            new_unsafe = sorted({f["path"] for f in r.get("files_with_issues") or [] if f.get("level") == "unsafe"}
                                - set(before.get("unsafe") or []))
            what = [x for x in (new_code and "it now needs custom code (trust_remote_code)",
                                new_remote and f"it now loads code from {', '.join(new_remote)}",
                                new_unsafe and f"new files flagged unsafe: {', '.join(new_unsafe)}") if x]
            files = r.get("changed_files") or {}
            said = ""
            if files.get("error"):
                said = f" Which files changed was not looked at: {files['error']}."
            elif files:
                kinds = [f"{LABEL[p]} ({_names(files[p])})" for p in PARTS if files.get(p)]
                said = (" Changed: " + "; ".join(kinds) if kinds else " None of the files of the model itself changed")
                said += f"; {files['other']} other file(s)." if files.get("other") else "."
                if files.get("partial"):
                    said += " The Hub cut the list of files: this comparison is partial."
            add("hf-repo-changed", f"changed since the last check ({before['sha'][:12]} -> {str(r.get('sha'))[:12]})",
                Severity.HIGH if what else Severity.MEDIUM,
                f"The repository moved from commit {before['sha']} to {r.get('sha')}. Code that loads it by name gets "
                "the new revision on its next start" + (": " + "; ".join(what) + "." if what else
                                                        "; nothing risky was added, but check what changed.") + said,
                "Review the change on the Hub (compare the two commits), then pin revision= to the commit you "
                "accept.", tags=["drift"])
            span = f"{before['sha'][:12]} -> {str(r.get('sha'))[:12]}"
            review = "Compare the two commits on the Hub, then pin revision= to the commit you accept."
            if files.get("weights"):
                add("hf-weights-changed", f"its weights changed ({span})", Severity.LOW,
                    f"The parameters of the model are not the ones of the last check: {_names(files['weights'])}. "
                    "A new training is the usual reason; edited weights look the same from here.", review,
                    tags=["drift"])
            if files.get("architecture"):
                add("hf-architecture-changed", f"its architecture or its configuration changed ({span})", Severity.LOW,
                    f"What tells the library how to build the model changed: {_names(files['architecture'])}.", review,
                    tags=["drift"])
            if files.get("processing"):
                template, alone = files.get("chat_template"), not files.get("weights")
                add("hf-processing-changed",
                    ("its chat template changed" if template else "its tokenizer or its input processing changed")
                    + (", and its weights did not" if alone else "") + f" ({span})",
                    Severity.HIGH if template and alone else Severity.MEDIUM,
                    f"What prepares the model's inputs changed: {_names(files['processing'])}. "
                    + ("The chat template is not the same: every conversation is written through it before the "
                       "model reads it, so a changed template changes what the model is told, roles and added text "
                       "included. " if template else
                       "Whether the chat template changed could not be read. " if template is None else "")
                    + ("The weights did not change: this is not a new training of the model." if alone else ""),
                    review + " Read the new template before you load it.", tags=["drift"])
        if r.get("scans_done") is False:
            add("hf-scans-not-done", "the Hub has not finished scanning the files", Severity.LOW,
                "The Hub's security scans are not complete for this revision: no verdict on its files yet.",
                "Wait for the scans, or check the files yourself with `aisec scan model`.")
        if r.get("gated"):
            add("hf-repo-gated", "gated repository", Severity.INFO,
                "Access needs approval on the Hub: CI and other environments need a token to pull it.",
                "Use a dedicated read-only token (HF_TOKEN) in CI, not a personal one.")
    return out
