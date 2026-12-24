"""The package layers of aisec only depend downward (docs/ARCHITECTURE.md).

Every import is checked, lazy ones inside functions included: a lazy import is still a dependency. A package may
import itself and the packages listed in ALLOWED; the top-level modules (the application layer) may import anything,
and no package may import them. A new package or top-level module must be added here, with its place in the layers.
"""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "aisec"

LOWER = ["core", "ai", "paths"]
ALLOWED = {
    "core": {"core"},
    "ai": {"core", "ai"},
    "paths": {"core", "ai", "paths"},
    "ingest": {*LOWER, "ingest"},
    "collectors": {*LOWER, "ingest", "collectors"},
    "remediations": {*LOWER, "remediations"},
    "exports": {*LOWER, "ingest", "exports"},
    "redteam": {*LOWER, "collectors", "ingest", "remediations", "exports", "redteam"},
}
APP = {"cli", "orchestrator", "collect", "settings", "catalogue", "radar", "audit", "demo", "doctor", "__main__"}
APP_PACKAGES = {"commands"}   # the commands of each area, assembled by aisec.cli


def _module_name(path: Path) -> str:
    parts = list(path.relative_to(ROOT).with_suffix("").parts)
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def _is_module(dotted: str) -> bool:
    p = ROOT / Path(*dotted.split("."))
    return p.with_suffix(".py").is_file() or (p / "__init__.py").is_file()


def _layer(dotted: str) -> str:
    parts = dotted.split(".")
    if len(parts) == 1:
        return "root"   # ``aisec`` itself: only __version__
    if parts[1] in APP_PACKAGES:
        return "app"
    return "app" if len(parts) == 2 and parts[1] not in ALLOWED else parts[1]


def _imports(path: Path, source: str) -> list[tuple[int, str]]:
    """(line, imported aisec module) for every import of the file, relative and lazy ones included."""
    mod = _module_name(path)
    package = mod if path.name == "__init__.py" else mod.rpartition(".")[0]
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found += [(node.lineno, a.name) for a in node.names if a.name.split(".")[0] == "aisec"]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = package.split(".")[: len(package.split(".")) - node.level + 1]
                target = ".".join(base + ([node.module] if node.module else []))
            else:
                target = node.module or ""
            if target.split(".")[0] != "aisec":
                continue
            for alias in node.names:   # ``from aisec import ingest`` imports the module aisec.ingest
                sub = f"{target}.{alias.name}"
                found.append((node.lineno, sub if _is_module(sub) else target))
    return found


def violations(files: dict[Path, str]) -> list[str]:
    problems = []
    for path, source in files.items():
        mod = _module_name(path)
        layer = _layer(mod)
        if layer == "root":
            continue
        if layer == "app" and mod.split(".")[1] not in APP | APP_PACKAGES:
            problems.append(f"{mod}: top-level module not declared in tests/test_layers.py (APP or a package)")
            continue
        for line, target in _imports(path, source):
            dep = _layer(target)
            if dep == "root" or layer == "app" or (dep == layer and layer != "collectors"):
                continue
            if dep == "app":
                problems.append(f"{mod}:{line} imports the application module {target}")
            elif (layer == "collectors" and dep == "collectors" and target.split(".")[2:3] != mod.split(".")[2:3]
                  and target != "aisec.collectors.base"):
                problems.append(f"{mod}:{line} imports {target}: a collector only imports its own target folder")
            elif dep not in ALLOWED.get(layer, set()):
                problems.append(f"{mod}:{line} ({layer}) imports {target} ({dep}): not allowed by the layers")
    return problems


def test_packages_only_depend_downward():
    files = {p: p.read_text(encoding="utf-8") for p in PKG.rglob("*.py")}
    assert violations(files) == [], "\n".join(violations(files))


def test_every_layer_exists_and_top_level_is_only_the_application():
    packages = {p.name for p in PKG.iterdir() if (p / "__init__.py").is_file()}
    assert packages == set(ALLOWED) | APP_PACKAGES
    assert {p.stem for p in PKG.glob("*.py")} - {"__init__"} == APP


def test_the_rule_fires():
    core = PKG / "core" / "fake.py"
    ai = PKG / "ai" / "fake.py"
    files = {
        core: "def f():\n    from aisec.redteam.llm import corpus\n",          # lazy import, still a dependency
        ai: "from aisec import ingest\nfrom ..paths import graph\n",           # ``from aisec import``, relative
        PKG / "ingest" / "fake.py": "import aisec.cli\nfrom aisec.commands import scan\n",  # the application layer
        PKG / "newthing.py": "x = 1\n",                                        # undeclared top-level module
        PKG / "remediations" / "ok.py": "from aisec.core.models import Finding\nfrom aisec import __version__\n",
        PKG / "collectors" / "web" / "fake.py": ("from aisec.collectors.cloud import aws\nfrom . import recon\n"
                                                "from aisec.collectors.base import register\nfrom aisec.ingest import web\n"),
        PKG / "ingest" / "fake2.py": "from aisec.collectors.web import recon\n",
    }
    found = violations(files)
    assert any(p.startswith("aisec.core.fake:2") and "aisec.redteam.llm" in p for p in found)
    assert any(p.startswith("aisec.ai.fake:1") and "aisec.ingest" in p for p in found)
    assert any(p.startswith("aisec.ai.fake:2") and "aisec.paths.graph" in p for p in found)
    assert any("aisec.ingest.fake:1 imports the application module aisec.cli" in p for p in found)
    assert any("aisec.ingest.fake:2 imports the application module aisec.commands.scan" in p for p in found)
    assert any(p.startswith("aisec.newthing:") for p in found)
    assert not any("remediations.ok" in p for p in found)
    assert any(p.startswith("aisec.collectors.web.fake:1") and "own target folder" in p for p in found)
    assert not any(p.startswith(("aisec.collectors.web.fake:2", "aisec.collectors.web.fake:3",
                                 "aisec.collectors.web.fake:4")) for p in found)
    assert any(p.startswith("aisec.ingest.fake2:1") for p in found)
