"""Hugging Face models a project loads (``aisec scan model --from-code``, ``aisec audit ai``).

Python files are parsed with ``ast`` (never imported or run). A call counts when it loads from the Hub with a
literal repository id: ``*.from_pretrained("org/name")``, ``pipeline(model="org/name")``,
``SentenceTransformer("org/name")``, ``hf_hub_download(repo_id="org/name")``, ``snapshot_download("org/name")``,
``CrossEncoder(...)``. The revision is kept when it is a literal; a revision that is not a 40-character commit SHA
means the model that loads tomorrow is whatever the repository holds then. Parsed by ``aisec.ingest.hub_models``.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

FORMAT = "aisec-hub-models/1"
REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}/[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")
SHA = re.compile(r"^[0-9a-f]{40}$")
LOADERS = {"pipeline", "SentenceTransformer", "CrossEncoder", "hf_hub_download", "snapshot_download"}
KEYWORDS = ("pretrained_model_name_or_path", "model_name_or_path", "model", "repo_id", "model_id")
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
        if name != "from_pretrained" and name not in LOADERS:
            continue
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        repo = next((_literal(kw[k]) for k in KEYWORDS if k in kw and _literal(kw[k])), None)
        if repo is None and node.args and (name != "pipeline"):   # pipeline's first argument is the task
            repo = _literal(node.args[0])
        if not repo or not REPO.match(repo):
            continue
        revision = _literal(kw.get("revision"))
        trust = kw.get("trust_remote_code")
        found.append({"repo": repo, "revision": revision, "pinned": bool(revision and SHA.match(revision)),
                      "trust_remote_code": isinstance(trust, ast.Constant) and trust.value is True,
                      "call": name, "location": f"{where}:{node.lineno}" if where else str(node.lineno)})
    return found


def scan(paths: list[str | Path], exclude: tuple[str, ...] = ()) -> dict:
    files: list[Path] = []
    for p in map(Path, paths):
        candidates = [p] if p.is_file() else (f for f in p.rglob("*.py") if not SKIP_DIRS & set(f.parts))
        for f in candidates:
            rel = f.relative_to(p) if p.is_dir() else f
            if any(rel.match(g) for g in exclude):
                continue
            files.append(f)
            if len(files) >= MAX_FILES:
                break
    models = []
    for f in files:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "from_pretrained" in text or any(n in text for n in LOADERS):
            models += scan_source(text, str(f))
    return {"format": FORMAT, "scanned": len(files), "models": models}


def refs(inv: dict) -> list[str]:
    """hf: references for ``aisec scan model`` (one per repository and revision)."""
    seen = []
    for m in inv.get("models") or []:
        ref = f"hf:{m['repo']}" + (f"@{m['revision']}" if m.get("revision") else "")
        if ref not in seen:
            seen.append(ref)
    return seen
