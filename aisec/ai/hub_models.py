"""Hugging Face models and datasets a project loads (``aisec scan model --from-code``, ``aisec audit ai``).

Python files are parsed with ``ast`` (never imported or run). A call counts when it loads from the Hub with a
literal repository id: ``*.from_pretrained("org/name")``, ``pipeline(model="org/name")``,
``SentenceTransformer("org/name")``, ``hf_hub_download(repo_id="org/name")``, ``snapshot_download("org/name")``,
``CrossEncoder(...)``; for a dataset, ``load_dataset("org/name")``, ``load_dataset_builder("org/name")`` and the two
download calls with ``repo_type="dataset"``. The revision is kept when it is a literal; a revision that is not a
40-character commit SHA means the model or the data that loads tomorrow is whatever the repository holds then.

Two limits, on purpose. A dataset named without a namespace (``"squad"``, ``"csv"``) is not looked at: the same
argument names a builder that reads local files. And ``"data/train"`` that is a folder beside the code is that
folder, as it is for the library ("if path is a local directory -> load the dataset from supported files in the
directory"), not a repository. Parsed by ``aisec.ingest.hub_models``.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from aisec.core.targets import leaves, posix_name

FORMAT = "aisec-hub-models/1"
REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}/[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")
SHA = re.compile(r"^[0-9a-f]{40}$")
LOADERS = {"pipeline", "SentenceTransformer", "CrossEncoder", "hf_hub_download", "snapshot_download"}
KEYWORDS = ("pretrained_model_name_or_path", "model_name_or_path", "model", "repo_id", "model_id")
DOWNLOADS = {"hf_hub_download", "snapshot_download"}   # repo_type says what they fetch: a model unless told otherwise
DATASET_LOADERS = {"load_dataset", "load_dataset_builder"}
DATASET_KEYWORDS = ("path", "repo_id")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "site-packages", "__pycache__", ".tox", "dist", "build"}
MAX_FILES = 20000


def _name(func: ast.expr) -> str:
    if isinstance(func, ast.Attribute):
        return func.attr
    return func.id if isinstance(func, ast.Name) else ""


def _literal(node: ast.expr | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def scan_source(text: str, where: str = "") -> list[dict]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _name(node.func)
        if name != "from_pretrained" and name not in LOADERS and name not in DATASET_LOADERS:
            continue
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        repo_type = _literal(kw.get("repo_type")) if name in DOWNLOADS else None
        if repo_type not in (None, "model", "dataset"):
            continue   # a Space or a kernel: neither a model nor data
        kind = "dataset" if name in DATASET_LOADERS or repo_type == "dataset" else "model"
        keys = DATASET_KEYWORDS if name in DATASET_LOADERS else KEYWORDS
        repo = next((_literal(kw[k]) for k in keys if k in kw and _literal(kw[k])), None)
        if repo is None and node.args and (name != "pipeline"):   # pipeline's first argument is the task
            repo = _literal(node.args[0])
        if not repo or not REPO.match(repo):
            continue
        revision = _literal(kw.get("revision"))
        trust = kw.get("trust_remote_code")
        found.append({"kind": kind, "repo": repo, "revision": revision,
                      "pinned": bool(revision and SHA.match(revision)),
                      "trust_remote_code": isinstance(trust, ast.Constant) and trust.value is True,
                      "call": name, "location": f"{where}:{node.lineno}" if where else str(node.lineno)})
    return found


def _local(repo: str, file: Path, base: Path) -> bool:
    """Whether "org/name" is a folder beside the code: the library then reads that folder, not the Hub."""
    return any((d / repo).exists() for d in (base, file.parent))


def scan(paths: list[str | Path], exclude: tuple[str, ...] = ()) -> dict:
    files: list[tuple[Path, Path]] = []   # the file, and the folder its relative paths start from
    for p in map(Path, paths):
        candidates = [p] if p.is_file() else (f for f in p.rglob("*.py") if f.is_file()
                                                       and not SKIP_DIRS & set(f.parts) and not leaves(f, p))
        for f in candidates:
            rel = f.relative_to(p) if p.is_dir() else f
            if any(rel.match(g) for g in exclude):
                continue
            files.append((f, p if p.is_dir() else p.parent))
            if len(files) >= MAX_FILES:
                break
    models, datasets = [], []
    for f, base in files:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "from_pretrained" in text or any(n in text for n in LOADERS | DATASET_LOADERS):
            for found in scan_source(text, posix_name(f)):
                if found["kind"] == "model":
                    models.append(found)
                elif not _local(found["repo"], f, base):
                    datasets.append(found)
    return {"format": FORMAT, "scanned": len(files), "models": models, "datasets": datasets}


def refs(inv: dict) -> list[str]:
    """hf: references for ``aisec scan model`` (one per repository and revision)."""
    seen = []
    for m in inv.get("models") or []:
        ref = f"hf:{m['repo']}" + (f"@{m['revision']}" if m.get("revision") else "")
        if ref not in seen:
            seen.append(ref)
    return seen
