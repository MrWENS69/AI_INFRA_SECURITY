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

import requests

from aisec.collectors.base import Context, as_list, register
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
    session = requests.Session()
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


def _summary(r: dict) -> dict:
    return {"sha": r.get("sha"), "custom_code": bool((r.get("custom_code") or {}).get("auto_map")),
            "remote_code": list((r.get("custom_code") or {}).get("remote_repos") or []),
            "unsafe": sorted(f["path"] for f in r.get("files_with_issues") or [] if f.get("level") == "unsafe")}


def remember(inv: dict, state_path: str | Path) -> dict:
    """Compare each repository with the state of the previous run and record the new state. A repository loaded by
    name (not pinned to a commit) whose commit changed gets ``previous`` (what it was), for ``hf-repo-changed``."""
    path = Path(state_path)
    before = json.loads(path.read_text()) if path.is_file() else {}
    after = dict(before)
    for r in inv.get("repos") or []:
        if r.get("error") or not r.get("sha"):
            continue
        key = r["repo"] + (f"@{r['revision']}" if r.get("revision") else "")
        old = before.get(key)
        if old and old.get("sha") != r["sha"] and not SHA.match(r.get("revision") or ""):
            r["previous"] = old
        after[key] = _summary(r)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(after, indent=1, sort_keys=True))
    return inv


@register("hf-models", keys={"repos"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``hf-models``: Hugging Face model repositories (``org/name`` or ``org/name@revision``) checked every run; a
    repository that changes between two runs (new commit, custom code, flagged files) is reported."""
    inv = check([r if r.startswith("hf:") else f"hf:{r}" for r in as_list(spec.get("repos"))])
    remember(inv, ctx.out.parent / f"{ctx.name}.hf-state.json")
    ctx.out.write_text(json.dumps(findings_document(hf_parser.parse(inv)), default=str))
    return ctx.out
