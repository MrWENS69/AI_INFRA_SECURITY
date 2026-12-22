"""AI bill of materials: the AI a project and its infrastructure run, as one CycloneDX 1.6 JSON document.

Sources (each optional):
- the repository: AI SDKs and frameworks in its lockfiles, model files (SHA-256, format, pickles), the MCP servers
  its configurations start (stdio packages as components, remote servers as services, URLs redacted);
- aisec inventories: AI workloads in Kubernetes, AI containers on hosts, SageMaker models and notebooks, Bedrock.

Nothing is read beyond what the scanners already keep: no secret values, no environment values, no command lines
(an MCP server's executable name at most).
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import yaml

from aisec import __version__
from aisec.ai import workloads as ai_workloads

SPEC = "1.6"
LOCKFILES = {"uv.lock", "poetry.lock", "Pipfile.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"}
REQUIREMENTS = re.compile(r"^requirements[\w.-]*\.txt$")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "site-packages", "__pycache__", ".tox", "dist", "build", ".mypy_cache"}

# category -> exact names and name prefixes (PyPI names normalized as in PEP 503)
PYPI_AI = {
    "llm-sdk": ({"anthropic", "openai", "mistralai", "cohere", "google-generativeai", "google-genai", "groq", "together",
                 "replicate", "ollama", "litellm", "huggingface-hub", "google-cloud-aiplatform", "tiktoken",
                 "claude-agent-sdk"}, ()),
    "agent-framework": ({"langchain", "langgraph", "llama-index", "crewai", "pyautogen", "ag2", "semantic-kernel",
                         "haystack-ai", "dspy", "dspy-ai", "instructor", "pydantic-ai", "smolagents", "openai-agents"},
                        ("langchain-", "langgraph-", "llama-index-", "autogen-", "crewai-")),
    "mcp": ({"mcp", "fastmcp"}, ("mcp-server-",)),
    "ml-framework": ({"torch", "tensorflow", "keras", "jax", "transformers", "sentence-transformers", "diffusers",
                      "accelerate", "peft", "datasets", "safetensors", "tokenizers", "onnx", "onnxruntime",
                      "onnxruntime-gpu", "scikit-learn", "xgboost", "lightgbm", "stable-baselines3", "vllm",
                      "llama-cpp-python", "mlflow", "ray"}, ()),
    "vector-db-client": ({"chromadb", "qdrant-client", "pymilvus", "weaviate-client", "pinecone", "pinecone-client",
                          "faiss-cpu", "faiss-gpu", "lancedb", "pgvector"}, ()),
    "ai-security": ({"garak", "pyrit", "guardrails-ai", "nemoguardrails", "llm-guard"}, ()),
}
NPM_AI = {
    "llm-sdk": ({"openai", "@google/generative-ai", "@google/genai", "@mistralai/mistralai", "cohere-ai", "ollama",
                 "groq-sdk", "@huggingface/inference", "ai"}, ("@anthropic-ai/", "@ai-sdk/")),
    "agent-framework": ({"langchain", "llamaindex", "@openai/agents"}, ("@langchain/", "@llamaindex/")),
    "mcp": (set(), ("@modelcontextprotocol/",)),
    "ml-framework": ({"onnxruntime-node", "onnxruntime-web", "@xenova/transformers", "@huggingface/transformers"},
                     ("@tensorflow/",)),
    "vector-db-client": ({"chromadb", "weaviate-client", "@zilliz/milvus2-sdk-node"}, ("@qdrant/", "@pinecone-database/")),
    "ai-security": ({"promptfoo"}, ()),
}


def _normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def ai_category(ecosystem: str, name: str) -> str | None:
    table, key = (PYPI_AI, _normalize(name)) if ecosystem == "pypi" else (NPM_AI, name)
    for category, (exact, prefixes) in table.items():
        if key in exact or key.startswith(prefixes):
            return category
    return None


def purl(ecosystem: str, name: str, version: str | None = None, qualifiers: str = "") -> str:
    path = _normalize(name) if ecosystem == "pypi" else "/".join(quote(p, safe="") for p in name.split("/"))
    return f"pkg:{ecosystem}/{path}" + (f"@{quote(version, safe='')}" if version else "") + qualifiers


# ---------------------------------------------------------------- lockfiles
def _walk(root: Path):
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for f in sorted(files):
            yield Path(d) / f


def lockfiles(root: Path) -> list[Path]:
    return [p for p in _walk(root) if p.name in LOCKFILES or REQUIREMENTS.match(p.name)]


def parse_lockfile(path: Path) -> list[tuple[str, str, str]]:
    """(ecosystem, name, version) of every package a lockfile pins."""
    name = path.name
    if name in ("uv.lock", "poetry.lock"):
        doc = tomllib.loads(path.read_text())
        return [("pypi", p["name"], str(p["version"])) for p in doc.get("package", []) if p.get("name") and p.get("version")]
    if name == "Pipfile.lock":
        doc = json.loads(path.read_text())
        return [("pypi", n, str(spec.get("version", "")).lstrip("=")) for section in ("default", "develop")
                for n, spec in (doc.get(section) or {}).items() if isinstance(spec, dict) and spec.get("version")]
    if name == "package-lock.json":
        doc = json.loads(path.read_text())
        out = []
        for key, spec in (doc.get("packages") or {}).items():  # lockfile v2 / v3
            if key and "node_modules/" in key and spec.get("version") and not spec.get("link"):
                out.append(("npm", key.rsplit("node_modules/", 1)[1], spec["version"]))
        if not doc.get("packages"):  # v1
            def walk(deps):
                for n, spec in (deps or {}).items():
                    if spec.get("version"):
                        out.append(("npm", n, spec["version"]))
                    walk(spec.get("dependencies"))
            walk(doc.get("dependencies"))
        return out
    if name == "yarn.lock":
        return _yarn(path.read_text())
    if name == "pnpm-lock.yaml":
        return _pnpm(path.read_text())
    out = []  # requirements: exact pins only
    for line in path.read_text().splitlines():
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([A-Za-z0-9._+!-]+)", line)
        if m:
            out.append(("pypi", m.group(1), m.group(3)))
    return out


def _npm_name(spec: str) -> str:
    """``@scope/name@^1.0`` / ``name@npm:1.0`` -> the package name (a leading @ is the scope)."""
    at = spec.find("@", 1)
    return spec[:at] if at > 0 else spec


def _yarn(text: str) -> list[tuple[str, str, str]]:
    out = []
    if re.search(r"^__metadata:", text, re.M):  # Yarn Berry (2+): YAML, one entry per resolution
        for key, entry in (yaml.safe_load(text) or {}).items():
            resolution = str((entry or {}).get("resolution", "")) if isinstance(entry, dict) else ""
            if key == "__metadata" or "@npm:" not in resolution:
                continue  # workspaces, patches, git and file dependencies carry no registry version
            out.append(("npm", resolution.rsplit("@npm:", 1)[0], str(entry.get("version", ""))))
        return out
    name = None  # Yarn 1: 'name@range, name@range:' then an indented 'version "x"'
    for line in text.splitlines():
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            name = _npm_name(line.split(",")[0].strip().strip('"'))
        elif name and line.startswith("  version "):
            out.append(("npm", name, line.split(None, 1)[1].strip().strip('"')))
            name = None
    return out


def _pnpm(text: str) -> list[tuple[str, str, str]]:
    out = []
    for key in ((yaml.safe_load(text) or {}).get("packages") or {}):
        key = re.sub(r"\(.*\)$|(?<=\d)_.+$", "", str(key).lstrip("/"))  # v6 '/name@1.0(peer@2)', v9 'name@1.0'
        name = _npm_name(key)
        if name != key:
            out.append(("npm", name, key[len(name) + 1:]))
        elif key.count("/") >= 1:  # v5: '/name/1.0.0', '/@scope/name/1.0.0'
            pkg, _, version = key.rpartition("/")
            out.append(("npm", pkg, version))
    return out


# ---------------------------------------------------------------- builder
class _Bom:
    def __init__(self):
        self.components: list[dict] = []
        self.services: list[dict] = []
        self.refs: set[str] = set()

    def ref(self, base: str) -> str:
        ref, n = base, 2
        while ref in self.refs:
            ref, n = f"{base}#{n}", n + 1
        self.refs.add(ref)
        return ref


def _props(**kv) -> list[dict]:
    out = []
    for k, v in kv.items():
        for item in (v if isinstance(v, list) else [v]):
            if item not in (None, "", []):
                out.append({"name": f"aisec:{k.replace('_', '-')}",
                            "value": str(item).lower() if isinstance(item, bool) else str(item)})
    return out


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _rel(path: str | Path, root: Path) -> str:
    try:
        return Path(path).resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return Path(path).name


def _excluded(rel: str, exclude: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatch(rel, pattern) for pattern in exclude)


def _libraries(bom: _Bom, root: Path, exclude: tuple[str, ...] = ()) -> None:
    found: dict[tuple[str, str, str], list[str]] = {}
    for lock in lockfiles(root):
        if _excluded(_rel(lock, root), exclude):
            continue
        try:
            packages = parse_lockfile(lock)
        except (ValueError, KeyError, TypeError, AttributeError, tomllib.TOMLDecodeError, yaml.YAMLError,
                UnicodeDecodeError):
            continue
        for eco, name, version in packages:
            if ai_category(eco, name):
                key = (eco, _normalize(name) if eco == "pypi" else name, version)
                found.setdefault(key, []).append(_rel(lock, root))
    for (eco, name, version), where in sorted(found.items()):
        p = purl(eco, name, version)
        bom.components.append({"type": "library", "bom-ref": bom.ref(p), "name": name, "version": version, "purl": p,
                               "properties": _props(ai_category=ai_category(eco, name), found_in=sorted(set(where)))})


def _models(bom: _Bom, root: Path, hash_models: bool, exclude: tuple[str, ...] = ()) -> None:
    from aisec.ai import scan_model

    for entry in scan_model.scan([root])["files"]:
        rel = _rel(entry["path"], root)
        if _excluded(rel, exclude):
            continue
        imports = entry.get("imports") or []
        gguf = entry.get("gguf") or {}
        kv = gguf.get("kv") or {}
        comp = {"type": "machine-learning-model", "bom-ref": bom.ref(f"model:{rel}"), "name": rel,
                "properties": _props(format=entry.get("format"), path=rel, size=entry.get("size"),
                                     holds_pickles=bool(entry.get("pickles")),
                                     architecture=kv.get("general.architecture"),
                                     model_name=kv.get("general.name"),
                                     unsafe_imports=sorted({f"{i['module']}.{i['name']}" for i in imports
                                                            if i.get("class") != "safe"})[:50])}
        if hash_models:
            comp["hashes"] = [{"alg": "SHA-256", "content": _sha256(Path(entry["path"]))}]
        bom.components.append(comp)


def _hub_models(bom: _Bom, root: Path, exclude: tuple[str, ...] = ()) -> None:
    """Models the code loads from the Hugging Face Hub by name (aisec.ai.hub_models), one component per repository
    and revision."""
    from aisec.ai import hub_models

    seen: dict[tuple[str, str], dict] = {}
    for m in hub_models.scan([root], exclude)["models"]:
        key = (m["repo"], m.get("revision") or "")
        where = _rel(m["location"].rsplit(":", 1)[0], root)
        if key in seen:
            seen[key]["_where"].add(where)
            continue
        p = purl("huggingface", m["repo"], m.get("revision") or None)
        comp = {"type": "machine-learning-model", "bom-ref": bom.ref(p), "name": m["repo"], "purl": p,
                "_where": {where}}
        if m.get("revision"):
            comp["version"] = m["revision"]
        seen[key] = comp
    for comp in seen.values():
        where = sorted(comp.pop("_where"))
        comp["properties"] = _props(source="huggingface-hub", found_in=where, pinned=bool(
            hub_models.SHA.match(comp.get("version", ""))))
        bom.components.append(comp)


def _image_component(bom: _Bom, image: str, **props) -> dict:
    repo = ai_workloads.repository(image)
    name = image.split("@", 1)[0]
    head, _, tag = name.rpartition(":")
    tag = tag if head and "/" not in tag else ""
    first = image.split("/", 1)[0]
    registry = first if "/" in image and ("." in first or ":" in first or first == "localhost") else ""
    digest = image.split("@", 1)[1] if "@" in image else ""
    version = digest or tag or None
    p = purl("docker", repo, version, f"?repository_url={quote(registry, safe='')}" if registry else "")
    comp = {"type": "container", "bom-ref": bom.ref(f"container:{image}"), "name": repo, "purl": p,
            "properties": _props(image=image, **props)}
    if version:
        comp["version"] = version
    return comp


def _mcp(bom: _Bom, root: Path) -> None:
    from aisec.ai import mcp_scan

    inv = mcp_scan.build_inventory([root])
    seen = set()
    for cfg in inv.get("configs", []):
        where = _rel(cfg["path"], root)
        for srv in cfg.get("servers", []):
            pkg = srv.get("package") or {}
            key = (srv["name"], json.dumps(pkg, sort_keys=True), srv.get("url", ""))
            if key in seen:
                continue
            seen.add(key)
            common = dict(mcp_server=srv["name"], mcp_config=where, transport=srv.get("transport"),
                          disabled=srv.get("disabled", False))
            if srv.get("url"):
                bom.services.append({"bom-ref": bom.ref(f"mcp-service:{srv['name']}"), "name": srv["name"],
                                     "endpoints": [srv["url"]], "properties": _props(**common)})
                continue
            kind, name, version = pkg.get("kind"), pkg.get("name"), pkg.get("version")
            if kind in ("npm", "pypi") and name:
                exact = (version[2:] if version.startswith("==") else version) if version and pkg.get("pinned") else None
                p = purl(kind, name, exact)
                comp = {"type": "application", "bom-ref": bom.ref(f"mcp:{p}"), "name": name, "purl": p,
                        "properties": _props(**common, version_spec=version if version != exact else None,
                                             pinned=pkg.get("pinned", False))}
                if exact:
                    comp["version"] = exact
                bom.components.append(comp)
            elif kind == "image" and name:
                image = f"{name}:{version}" if version else name
                comp = _image_component(bom, image, **common, pinned=pkg.get("pinned", False))
                comp["type"] = "application"
                bom.components.append(comp)
            else:
                bom.components.append({"type": "application", "bom-ref": bom.ref(f"mcp:{srv['name']}"),
                                       "name": srv["name"], "properties": _props(**common, command=srv.get("command"))})


def _inventory(bom: _Bom, inv: dict) -> None:
    from aisec.ingest.aws_ai import _bedrock_in_use

    parts = inv.get("parts") if inv.get("cloud") == "combined" else [inv]
    for part in parts or []:
        if part.get("format") == "aisec-host-inventory":
            for engine in ("podman", "docker"):
                for c in ((part.get(engine) or {}).get("containers") or []):
                    w = ai_workloads.classify({"images": [c.get("image", "")], "gpu": c.get("gpu")})
                    if w:
                        bom.components.append(_image_component(
                            bom, c.get("image", ""), ai_workload=w.key, ai_risk=w.risk, host=part.get("host"),
                            container=c.get("name"), engine=engine, gpu=bool(c.get("gpu"))))
        elif part.get("cloud") == "kubernetes":
            by_image: dict[str, tuple] = {}
            for p in part.get("pods", []):
                w = ai_workloads.classify(p)
                if not w:
                    continue
                for image in p.get("images", []) or ["(no image)"]:
                    entry = by_image.setdefault(image, (w, [], 0))
                    by_image[image] = (w, entry[1] + [f"{p['namespace']}/{p['name']}"], entry[2] + int(p.get("gpu") or 0))
            for image, (w, pods, gpus) in sorted(by_image.items()):
                bom.components.append(_image_component(bom, image, ai_workload=w.key, ai_risk=w.risk,
                                                       cluster=part.get("cluster"), kubernetes_pod=pods, gpu=gpus))
        elif part.get("cloud", "aws") == "aws":
            region, account = part.get("region", ""), part.get("account", "")
            for m in part.get("sagemaker_models", []):
                bom.components.append({"type": "machine-learning-model", "bom-ref": bom.ref(m.get("arn") or f"sagemaker:{m['name']}"),
                                       "name": m["name"], "properties": _props(
                                           aws_service="sagemaker", aws_account=account, aws_region=region,
                                           execution_role=m.get("role"), network_isolation=m.get("network_isolation"))})
            for nb in part.get("sagemaker_notebooks", []):
                bom.components.append({"type": "platform", "bom-ref": bom.ref(nb.get("arn") or f"notebook:{nb['name']}"),
                                       "name": f"SageMaker notebook {nb['name']}", "properties": _props(
                                           aws_service="sagemaker", aws_account=account, aws_region=region,
                                           execution_role=nb.get("role"), direct_internet=nb.get("direct_internet"),
                                           root_access=nb.get("root_access"))})
            if _bedrock_in_use(part):
                b = part.get("bedrock") or {}
                known = lambda v: "unknown" if v is None else v  # noqa: E731
                bom.services.append({"bom-ref": bom.ref(f"bedrock:{account}:{region}"), "name": "Amazon Bedrock",
                                     "provider": {"name": "Amazon Web Services"},
                                     "endpoints": [f"https://bedrock-runtime.{region}.amazonaws.com"] if region else [],
                                     "properties": _props(aws_account=account, aws_region=region,
                                                          invocation_logging=known(b.get("invocation_logging")),
                                                          guardrails=known(b.get("guardrails")),
                                                          custom_models=known(b.get("custom_models")))})


def build(repo: str | Path | None = None, inventories: list[dict] = (), hash_models: bool = True,
          name: str | None = None, exclude: tuple[str, ...] = ()) -> dict:
    """``exclude``: glob patterns on paths relative to the repository (lockfiles and model files), e.g.
    ``tests/fixtures/*``."""
    bom = _Bom()
    root = Path(repo) if repo else None
    if root:
        _libraries(bom, root, tuple(exclude))
        _models(bom, root, hash_models, tuple(exclude))
        _hub_models(bom, root, tuple(exclude))
        _mcp(bom, root)
    for inv in inventories:
        _inventory(bom, inv)
    doc = {
        "bomFormat": "CycloneDX", "specVersion": SPEC, "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "aisec", "version": __version__}]},
            "component": {"type": "application", "bom-ref": "subject",
                          "name": name or (root.resolve().name if root else "aisec inventories")},
            "properties": _props(kind="ai-bom"),
        },
        "components": bom.components,
    }
    if bom.services:
        doc["services"] = bom.services
    return doc


def summary(doc: dict) -> dict[str, int]:
    counts: dict[str, int] = {}
    for c in doc.get("components", []):
        cat = next((p["value"] for p in c.get("properties", []) if p["name"] == "aisec:ai-category"), None)
        key = {"library": f"libraries ({cat})" if cat else "libraries", "machine-learning-model": "models",
               "container": "AI containers", "application": "MCP servers", "platform": "AI platforms"}.get(c["type"], c["type"])
        counts[key] = counts.get(key, 0) + 1
    if doc.get("services"):
        counts["services"] = len(doc["services"])
    return counts


# ---------------------------------------------------------------- diff
def _p(component: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    for prop in component.get("properties", []):
        name = prop["name"].removeprefix("aisec:")
        out[name] = f"{out[name]}, {prop['value']}" if name in out else prop["value"]
    return out


def _identity(item: dict, service: bool = False) -> tuple:
    """What stays the same when a component is updated: package (not version), MCP server and its config, model
    path, image and where it runs, service."""
    p = _p(item)
    if service:
        return ("service", item.get("name", ""), p.get("mcp-config") or f"{p.get('aws-account', '')}/{p.get('aws-region', '')}")
    kind = item.get("type", "")
    if p.get("mcp-server"):
        return ("mcp", p["mcp-server"], p.get("mcp-config", ""))
    if kind == "library":  # pkg:npm/%40scope/name@1.0: the scope is percent-encoded, so the last @ is the version
        return ("library", (item.get("purl") or item.get("name", "")).rsplit("@", 1)[0])
    if kind == "container":
        return ("container", item.get("name", ""), p.get("cluster") or p.get("host") or "")
    return (kind, item.get("name", ""))


def _what(item: dict, service: bool = False) -> str:
    p = _p(item)
    if p.get("mcp-server"):
        return "MCP server"
    return {"library": "AI library", "machine-learning-model": "model", "container": "AI workload",
            "platform": "AI platform", "application": "application"}.get(item.get("type", ""), "service" if service else "component")


def is_bom(doc) -> bool:
    """A CycloneDX document: ``bomFormat`` is required by the CycloneDX JSON schema, and ``build`` writes it."""
    return isinstance(doc, dict) and doc.get("bomFormat") == "CycloneDX"


def diff(old: dict, new: dict) -> dict:
    """{added, removed, changed}: lists of {kind, identity, what, old, new}."""
    out: dict[str, list] = {"added": [], "removed": [], "changed": []}
    for section, service in (("components", False), ("services", True)):
        before = {_identity(c, service): c for c in old.get(section, [])}
        after = {_identity(c, service): c for c in new.get(section, [])}
        for key, item in after.items():
            if key not in before:
                out["added"].append({"identity": list(key), "what": _what(item, service), "new": item})
                continue
            prev = before[key]
            changes = []
            if prev.get("version") != item.get("version"):
                changes.append(f"version {prev.get('version') or '-'} -> {item.get('version') or '-'}")
            if prev.get("hashes") and item.get("hashes") and prev["hashes"] != item["hashes"]:
                changes.append("file content changed (SHA-256)")
            if service and prev.get("endpoints") != item.get("endpoints"):
                changes.append("endpoint changed")
            if changes:
                out["changed"].append({"identity": list(key), "what": _what(item, service), "changes": changes,
                                       "old": prev, "new": item})
        for key, item in before.items():
            if key not in after:
                out["removed"].append({"identity": list(key), "what": _what(item, service), "old": item})
    return out


def diff_findings(changes: dict) -> list:
    """Findings for what deserves a review: new AI components, replaced models, MCP server version changes."""
    from aisec.core.models import Finding, Severity

    out = []

    def add(rule, sev, title, text, item):
        p = _p(item)
        where = p.get("mcp-config") or p.get("found-in") or p.get("path") or p.get("cluster") or p.get("host") or \
            "/".join(x for x in (p.get("aws-account"), p.get("aws-region")) if x)
        out.append(Finding(source="aibom-diff", rule_id=rule, title=title, severity=sev, resource=item.get("name", ""),
                           location=where, category="ai-inventory", description=text, tags=["ai-bom", "shadow-ai"],
                           raw={"component": item}))

    for entry in changes["added"]:
        item, what = entry["new"], entry["what"]
        p, name = _p(item), item.get("name", "")
        if what == "MCP server":
            add("aibom-new-mcp-server", Severity.MEDIUM, f"New MCP server: {p['mcp-server']} ({name})",
                f"An agent configuration ({p.get('mcp-config', '?')}) now starts or calls MCP server {p['mcp-server']}: "
                "the agent can do whatever its tools allow. Review it (aisec scan mcp) before it is used.", item)
        elif what == "model":
            unsafe = p.get("unsafe-imports")
            add("aibom-new-model", Severity.HIGH if unsafe else Severity.MEDIUM, f"New model: {name}",
                f"A model appeared ({p.get('format', 'unknown format')})." + (
                    f" It holds pickles that import {unsafe}: loading it runs code." if unsafe else
                    " Check where it comes from (aisec scan model) before it is loaded."), item)
        elif what == "AI library":
            add("aibom-new-ai-library", Severity.LOW, f"New AI library: {name} {item.get('version', '')}".strip(),
                f"{name} ({p.get('ai-category', 'AI')}) is now a dependency ({p.get('found-in', '?')}): data may go "
                "to a new AI provider or framework. Check it is approved.", item)
        elif what in ("AI workload", "AI platform"):
            add("aibom-new-ai-workload", Severity.MEDIUM, f"New {what}: {name}",
                f"{name} now runs ({p.get('ai-workload') or p.get('aws-service') or 'AI'}"
                f"{', ' + p['kubernetes-pod'] if p.get('kubernetes-pod') else ''}). Check it is expected and "
                "protected (aisec recon k8s / host / aws).", item)
        elif what == "service":
            add("aibom-new-ai-service", Severity.MEDIUM, f"New AI service: {name}",
                f"A new remote AI service is used ({', '.join(item.get('endpoints', [])) or name}): data now goes there.",
                item)
    for entry in changes["changed"]:
        item, what, text = entry["new"], entry["what"], "; ".join(entry["changes"])
        if what == "model" and any("SHA-256" in c for c in entry["changes"]):
            add("aibom-model-replaced", Severity.MEDIUM, f"Model file replaced: {item.get('name', '')}",
                "The model file changed (different SHA-256). Check the new file comes from the expected source "
                "(aisec scan model).", item)
        elif what == "MCP server" and any(c.startswith("version") for c in entry["changes"]):
            add("aibom-mcp-server-version", Severity.LOW, f"MCP server package changed: {_p(item)['mcp-server']} ({text})",
                "A new version of an MCP server can change its tools and their descriptions: review it.", item)
    return out
