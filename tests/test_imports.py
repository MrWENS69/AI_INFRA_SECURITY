"""What a module of aisec imports when it is loaded is there on an installed aisec (#460).

An installed aisec has the run-time dependencies of pyproject.toml and nothing else: no development package, no
optional extra. A module may use an optional package inside a function, or in a ``try`` that handles its absence;
it may not import one when it is loaded, or every command that loads the module ends in a traceback. The tests run
in the development environment, which has everything: this is checked on the source, not by running.
"""
import ast
import sys
import tomllib

from conftest import ROOT
from packaging.requirements import Requirement

from aisec.doctor import NOT_LOADED_BY_A_COMMAND

IMPORTED_AS = {"yaml": "pyyaml"}                 # the module a distribution is imported as, when the names differ
MISSING = {"ImportError", "ModuleNotFoundError", "Exception", None}      # None: a bare ``except``


def imported_when_loaded(tree: ast.Module) -> list[tuple[str, int]]:
    """(top-level package, line) of each import that runs when the module is loaded: the module and class bodies
    and their ``if`` and ``with`` blocks. Not the functions, not what only a type checker reads, and not a ``try``
    that handles a missing package."""
    found = []

    def walk(body):
        for node in body:
            if isinstance(node, ast.Import):
                found.extend((alias.name.split(".")[0], node.lineno) for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    found.append((node.module.split(".")[0], node.lineno))
            elif isinstance(node, ast.Try):
                caught = set()
                for handler in node.handlers:
                    types = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
                    caught |= {getattr(kind, "id", None) for kind in types}
                if not caught & MISSING:
                    walk(node.body)
                walk(node.orelse)
                walk(node.finalbody)
            elif isinstance(node, ast.If):
                if "TYPE_CHECKING" not in ast.unparse(node.test):
                    walk(node.body)
                walk(node.orelse)
            elif isinstance(node, (ast.ClassDef, ast.With)):
                walk(node.body)

    walk(tree.body)
    return found


def test_a_module_only_imports_run_time_dependencies_when_it_is_loaded():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    there = {Requirement(line).name.lower() for line in project["dependencies"]}
    assert {"pyyaml", "requests", "defusedxml"} <= there
    outside, by_module = [], {}
    for path in sorted((ROOT / "aisec").rglob("*.py")):
        name = ".".join(path.relative_to(ROOT).with_suffix("").parts).removesuffix(".__init__")
        imports = imported_when_loaded(ast.parse(path.read_text(encoding="utf-8")))
        by_module[name] = imports
        if name in NOT_LOADED_BY_A_COMMAND:
            continue
        outside += [f"{path.relative_to(ROOT)}:{line} imports {package}" for package, line in imports
                    if package not in sys.stdlib_module_names and package != "aisec"
                    and IMPORTED_AS.get(package, package).lower() not in there]
    assert len(by_module) > 150                                          # the rule looks at the package
    assert not outside, ("imported when the module is loaded, and not a run-time dependency of pyproject.toml "
                         "(import it inside the function that needs it, or declare it): " + "; ".join(outside))
    # a module left out of the rule is one no other module loads: it cannot break a command
    for left_out in NOT_LOADED_BY_A_COMMAND:
        assert left_out in by_module
        users = [name for name, path in ((n, (ROOT / (n.replace(".", "/") + ".py"))) for n in by_module) if path.is_file()
                 and name != left_out and f"import {left_out.rsplit('.', 1)[1]}" in path.read_text(encoding="utf-8")
                 and left_out.rsplit(".", 1)[0].replace(".", "/") in str(path.parent.relative_to(ROOT)) + "/"]
        assert users == [], f"{left_out} is left out of the rule and loaded by {users}"


def test_the_rule_sees_what_it_is_there_for():
    def packages(source: str) -> list[str]:
        return [package for package, _ in imported_when_loaded(ast.parse(source))]

    assert packages("import os\nfrom defusedxml import ElementTree\nimport a.b\n") == ["os", "defusedxml", "a"]
    assert packages("class C:\n    import inside_a_class\nif X:\n    import under_an_if\nelse:\n    import under_else\n") == [
        "inside_a_class", "under_an_if", "under_else"]
    # what an installed aisec never runs, or runs with the absence handled
    assert packages("def f():\n    import boto3\n") == []
    assert packages("try:\n    import zstandard\nexcept ImportError:\n    zstandard = None\n") == []
    assert packages("try:\n    import tomllib\nexcept (ModuleNotFoundError, OSError):\n    pass\nelse:\n    import after\n") == ["after"]
    assert packages("from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import pandas\n") == ["typing"]
    assert packages("from . import sibling\nfrom .x import y\n") == []
    # a ``try`` that handles something else does not handle a missing package
    assert packages("try:\n    import pkg\nexcept ValueError:\n    pass\n") == ["pkg"]
