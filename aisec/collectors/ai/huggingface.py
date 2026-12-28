"""Hugging Face model repositories (``aisec scan model hf:<org>/<name>[@revision]``, collector kind ``hf-models``).

What loading a model from the Hub would bring in, read through the Hub's public API, without downloading weights:
the files the Hub's own scanners (picklescan, Protect AI, JFrog) flag as unsafe or caution, weights published only
in pickle-based formats, custom code the model needs (``config.json`` ``auto_map``, ``trust_remote_code``), sometimes
pulled from another repository, and gated or disabled repositories. Only the repository name and revision are sent;
``HF_TOKEN`` is used when set (gated or private repositories). Parsed by ``aisec.ingest.hf_repo``.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Callable

from aisec.collectors.base import Context, as_list, register
from aisec.core import net
from aisec.core.models import findings_document
from aisec.ingest import hf_repo as hf_parser

FORMAT = hf_parser.FORMAT
API = "https://huggingface.co/api/models"
REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}/[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")
REVISION = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
PICKLE = (".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib", ".dat")
WEIGHT_HINT = re.compile(r"(model|weights|pytorch|checkpoint|ckpt|\.pt$|\.pth$|\.pkl$|\.joblib$)", re.I)

Fetch = Callable[[str], tuple[int, object]]


def parse_ref(ref: str) -> tuple[str, str | None]:
    """hf:org/name@revision -> (org/name, revision)."""
    body = ref[3:] if ref.startswith("hf:") else ref
    repo, _, revision = body.partition("@")
    if not REPO.match(repo) or (revision and not REVISION.match(revision)):
        raise ValueError(f"not a Hugging Face repository reference: {ref!r} (expected hf:org/name[@revision])")
    return repo, revision or None


def http_fetch(token: str | None = None, timeout: int = 30) -> Fetch:
    session = net.Session()
    session.headers["User-Agent"] = "aisec-hf-models"
    if token:
        session.headers["Authorization"] = f"Bearer {token}"

    def fetch(url: str) -> tuple[int, object]:
        r = session.get(url, timeout=timeout)
        try:
            return r.status_code, r.json()
        except ValueError:
            return r.status_code, None

    return fetch


def describe(repo: str, revision: str | None, info: dict) -> dict:
    """The repository facts aisec uses, from the API answer."""
    files = [s.get("rfilename", "") for s in info.get("siblings") or [] if isinstance(s, dict)]
    auto_map = (info.get("config") or {}).get("auto_map") or {}
    refs = [v for v in auto_map.values() for v in (v if isinstance(v, list) else [v]) if isinstance(v, str)]
    remote = sorted({r.split("--", 1)[0] for r in refs if "--" in r and r.split("--", 1)[0] != repo})
    status = info.get("securityRepoStatus") or {}
    return {
        "repo": repo, "revision": revision, "sha": info.get("sha"), "last_modified": info.get("lastModified"),
        "gated": info.get("gated") or False, "disabled": bool(info.get("disabled")), "private": bool(info.get("private")),
        "library": info.get("library_name"),
        "scans_done": status.get("scansDone"),
        "files_with_issues": [{"path": f.get("path"), "level": f.get("level")}
                              for f in status.get("filesWithIssues") or [] if isinstance(f, dict)],
        "safetensors": any(f.endswith(".safetensors") for f in files),
        "pickle_weights": sorted(f for f in files if f.lower().endswith(PICKLE) and WEIGHT_HINT.search(f)),
        "custom_code": {"auto_map": bool(auto_map), "remote_repos": remote,
                        "python_files": sorted(f for f in files if f.endswith(".py"))},
        "files": len(files),
    }


def check(refs: list[str], fetch: Fetch | None = None) -> dict:
    fetch = fetch or http_fetch(os.environ.get("HF_TOKEN") or None)
    repos = []
    for ref in refs:
        repo, revision = parse_ref(ref)
        url = f"{API}/{repo}" + (f"/revision/{revision}" if revision else "") + "?securityStatus=true"
        status, body = fetch(url)
        if status != 200 or not isinstance(body, dict):
            repos.append({"repo": repo, "revision": revision, "error": f"HTTP {status}"})
            continue
        repos.append(describe(repo, revision, body))
    return {"format": FORMAT, "repos": repos}


SHA = re.compile(r"^[0-9a-f]{40}$")
HUB = "https://huggingface.co"
TREE_LIMIT = 1000   # entries of one answer of the Hub: a listing that long is taken as cut, and said
# Which part of a model a file is, by the name the libraries give it. ATLAS names three ways to manipulate a stored
# model: its weights; its architecture ("architecture definitions or configuration that determines how the runtime
# constructs that graph"); what prepares its inputs and reads its outputs ("tokenizers, chat templates, image or
# audio processors, output postprocessors, and label mappings")
WEIGHT_SUFFIXES = (".safetensors", ".bin", ".pt", ".pth", ".ckpt", ".gguf", ".h5", ".msgpack", ".onnx", ".pb",
                   ".tflite", ".npz")
ARCHITECTURE_FILES = {"config.json", "adapter_config.json"}
PROCESSING_FILES = {"tokenizer.json", "tokenizer_config.json", "tokenizer.model", "special_tokens_map.json",
                    "added_tokens.json", "vocab.json", "vocab.txt", "merges.txt", "spiece.model",
                    "sentencepiece.bpe.model", "chat_template.jinja", "chat_template.json", "preprocessor_config.json",
                    "processor_config.json"}
TEMPLATE_FILES = {"chat_template.jinja", "chat_template.json"}
PARTS = ("weights", "architecture", "processing")


def part_of(path: str) -> str:
    """"weights", "architecture", "processing" or "other", from the name of a file of a model repository."""
    name = path.rsplit("/", 1)[-1].lower()
    if name.endswith(WEIGHT_SUFFIXES) or name == "model.safetensors.index.json":
        return "weights"
    if name in ARCHITECTURE_FILES or (name.endswith(".py") and name.startswith(("modeling_", "configuration_"))):
        return "architecture"
    if name in PROCESSING_FILES or (name.endswith(".py") and name.startswith(
            ("tokenization_", "processing_", "image_processing_", "feature_extraction_"))):
        return "processing"
    return "other"


def _tree(repo: str, sha: str, fetch: Fetch) -> tuple[dict[str, str], bool] | None:
    """{path: content id} of the files of a repository at a commit, and whether the listing was cut."""
    status, body = fetch(f"{API}/{repo}/tree/{sha}?recursive=true")
    if status != 200 or not isinstance(body, list):
        return None
    files = {str(e.get("path")): str((e.get("lfs") or {}).get("oid") or e.get("oid") or "")
             for e in body if isinstance(e, dict) and e.get("type") == "file"}
    return files, len(body) >= TREE_LIMIT


def changed_files(repo: str, old: str, new: str, fetch: Fetch) -> dict:
    """Which files differ between two commits of a repository, by part of the model, and whether the chat template
    did (True, False, or None when it could not be read). {"error": ...} when a listing could not be read."""
    before, after = _tree(repo, old, fetch), _tree(repo, new, fetch)
    if before is None or after is None:
        return {"error": "the list of files of one of the two commits could not be read on the Hub"}
    (a, cut_a), (b, cut_b) = before, after
    parts: dict[str, list[str]] = {p: [] for p in (*PARTS, "other")}
    for path in sorted(a.keys() | b.keys()):
        if a.get(path) != b.get(path):
            parts[part_of(path)].append(path)
    names = {p.rsplit("/", 1)[-1].lower() for p in parts["processing"]}
    template: bool | None = False
    if names & TEMPLATE_FILES:
        template = True
    for path in (p for p in parts["processing"] if p.rsplit("/", 1)[-1].lower() == "tokenizer_config.json"):
        # the template lives in this file for most models: the two versions are read, and only that field compared
        both = [fetch(f"{HUB}/{repo}/raw/{sha}/{path}") if path in tree else (200, {})
                for sha, tree in ((old, a), (new, b))]
        if all(status == 200 and isinstance(body, dict) for status, body in both):
            template = template or both[0][1].get("chat_template") != both[1][1].get("chat_template")
        elif not template:
            template = None
    return {**{p: parts[p][:20] for p in PARTS}, "other": len(parts["other"]), "chat_template": template,
            "partial": cut_a or cut_b}



def _summary(r: dict) -> dict:
    return {"sha": r.get("sha"), "custom_code": bool((r.get("custom_code") or {}).get("auto_map")),
            "remote_code": list((r.get("custom_code") or {}).get("remote_repos") or []),
            "unsafe": sorted(f["path"] for f in r.get("files_with_issues") or [] if f.get("level") == "unsafe")}


def remember(inv: dict, state_path: str | Path, fetch: Fetch | None = None) -> dict:
    """Compare each repository with the state of the previous run and record the new state. A repository loaded by
    name (not pinned to a commit) whose commit changed gets ``previous`` (what it was), for ``hf-repo-changed``, and,
    with ``fetch``, ``changed_files``: which part of the model changed between the two commits."""
    path = Path(state_path)
    before = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    after = dict(before)
    for r in inv.get("repos") or []:
        if r.get("error") or not r.get("sha"):
            continue
        key = r["repo"] + (f"@{r['revision']}" if r.get("revision") else "")
        old = before.get(key)
        if old and old.get("sha") != r["sha"] and not SHA.match(r.get("revision") or ""):
            r["previous"] = old
            if fetch and SHA.match(str(old.get("sha") or "")) and SHA.match(str(r["sha"])):
                r["changed_files"] = changed_files(r["repo"], old["sha"], r["sha"], fetch)
        after[key] = _summary(r)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(after, indent=1, sort_keys=True), encoding="utf-8")
    return inv


@register("hf-models", keys={"repos"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``hf-models``: Hugging Face model repositories (``org/name`` or ``org/name@revision``) checked every run; a
    repository that changes between two runs (new commit, custom code, flagged files) is reported."""
    fetch = http_fetch(os.environ.get("HF_TOKEN") or None)
    inv = check([r if r.startswith("hf:") else f"hf:{r}" for r in as_list(spec.get("repos"))], fetch)
    remember(inv, ctx.out.parent / f"{ctx.name}.hf-state.json", fetch)
    ctx.out.write_text(json.dumps(findings_document(hf_parser.parse(inv)), default=str), encoding="utf-8")
    return ctx.out
