"""What is published and how (#429): the name of the distribution on PyPI, the README PyPI shows, the Homebrew
formula, and the job that publishes, which stores no token and does not run before the maintainer turns it on."""
import importlib.util
import re
import tomllib
from importlib.metadata import PackageNotFoundError, distribution

import pytest
import yaml
from conftest import ROOT

import aisec
from aisec.cli import main


def _script(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
RELEASE = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))


def test_the_distribution_is_ai_infra_sec_and_the_command_stays_aisec(capsys):
    assert PROJECT["name"] == "ai-infra-sec" and PROJECT["scripts"] == {"aisec": "aisec.cli:main"}
    assert PROJECT["version"] == aisec.__version__ and PROJECT["license"] == "Apache-2.0"
    assert {"Homepage", "Documentation", "Changelog", "Issues"} <= set(PROJECT["urls"])
    # the licence is said once, as an expression: a classifier as well is refused by the build
    assert "Topic :: Security" in PROJECT["classifiers"] and not [c for c in PROJECT["classifiers"] if "License" in c]
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    assert [p["version"] for p in lock["package"] if p["name"] == "ai-infra-sec"] == [aisec.__version__]
    # the installed distribution has the new name, and nothing in the code may ask for the old one
    try:
        installed = distribution("ai-infra-sec")
    except PackageNotFoundError:
        pytest.skip("environment: the project is not installed (run from a bare source tree)")
    assert installed.version == aisec.__version__
    assert [(e.name, e.value) for e in installed.entry_points if e.group == "console_scripts"] == [("aisec", "aisec.cli:main")]
    asked = [str(path.relative_to(ROOT)) for path in (ROOT / "aisec").rglob("*.py")
             if re.search(r"""\b(?:version|distribution|metadata)\(\s*["']aisec["']""", path.read_text(encoding="utf-8"))]
    assert asked == [], f"asks for the installed distribution by its old name: {asked}"
    with pytest.raises(SystemExit) as stop:
        main(["--version"])
    assert stop.value.code == 0 and capsys.readouterr().out.strip() == f"aisec {aisec.__version__}"


def test_the_readme_pypi_shows_has_no_relative_link():
    """PyPI shows the README as it is and does not resolve a relative link."""
    absolute = _script("pypi_readme").absolute
    text = ("See [the docs](docs/DEPLOY.md), [a part](docs/A.md#here \"Title\") and [here](./CHANGELOG.md).\n"
            "![diagram](docs/img/flow.svg) [top](#top) [site](https://example.com/x) [mail](mailto:wens@example.com)\n"
            "```\nnot a link: [x](docs/RAW.md)\n```\n[after](docs/B.md)\n")
    out = absolute(text, "wens/project", "v1.2.3")
    base = "https://github.com/wens/project/blob/v1.2.3/"
    assert f"[the docs]({base}docs/DEPLOY.md)" in out and f'[a part]({base}docs/A.md#here "Title")' in out
    assert f"[here]({base}CHANGELOG.md)" in out and f"[after]({base}docs/B.md)" in out
    assert "![diagram](https://raw.githubusercontent.com/wens/project/v1.2.3/docs/img/flow.svg)" in out
    assert "[top](#top) [site](https://example.com/x) [mail](mailto:wens@example.com)" in out
    assert "not a link: [x](docs/RAW.md)" in out                      # inside a code block: left as it is
    # the README of the repository: it has relative links, and none is left
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    relative = re.compile(r"\]\((?![a-z][a-z0-9+.-]*:|#)[^)]+\)", re.I)
    outside = lambda t: "".join(l for i, l in enumerate(t.split("```")) if i % 2 == 0)  # noqa: E731, E741
    assert len(relative.findall(outside(readme))) >= 5
    assert relative.findall(outside(absolute(readme, "MrWENS69/AI_INFRA_SECURITY", "v9.9.9"))) == []


def test_the_formula_installs_what_the_lock_file_holds():
    brew = _script("homebrew_formula")
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    packages = brew.runtime_packages(lock, "ai-infra-sec")
    names = [p["name"] for p in packages]
    # what aisec needs at run time and what those need in turn; no extra, no development tool
    assert names == sorted(names) and {"pyyaml", "requests", "certifi", "idna", "urllib3"} <= set(names)
    assert not {"pytest", "boto3", "anthropic", "hypothesis"} & set(names)
    assert "zstandard" not in names                                    # Python 3.14 reads zstd itself
    assert "zstandard" in [p["name"] for p in brew.runtime_packages(lock, "ai-infra-sec", "3.13")]
    locked = {p["name"]: p for p in lock["package"]}
    for p in packages:
        assert p["url"] == locked[p["name"]]["sdist"]["url"] and p["url"].endswith((".tar.gz", ".zip"))
        assert "sha256:" + p["sha256"] == locked[p["name"]]["sdist"]["hash"]
    text = brew.formula("https://example.com/ai_infra_sec-1.2.3.tar.gz", "a" * 64, packages)
    assert text.startswith("# Written by scripts/homebrew_formula.py") and "class AiInfraSec < Formula" in text
    assert "include Language::Python::Virtualenv" in text and "virtualenv_install_with_resources" in text
    assert 'depends_on "python@3.14"' in text and 'depends_on "libyaml"' in text
    assert text.count('resource "') == len(packages) and len(re.findall(r'sha256 "[0-9a-f]{64}"', text)) == len(packages) + 1
    assert "\n  version " not in text                                  # Homebrew reads it from the archive's name
    # Homebrew's own style check, run in the CI, refused a comment of 119 characters: its limit is 118
    assert all(len(line) <= 118 for line in text.splitlines() if not line.lstrip().startswith(("url ", "sha256 ")))
    # the formula kept in the repository is one this script wrote, for a release that exists
    kept = (ROOT / "Formula/ai-infra-sec.rb").read_text(encoding="utf-8")
    assert kept.splitlines()[0] == text.splitlines()[0] and kept.count('resource "') >= 5
    assert re.search(r'url "https://github\.com/MrWENS69/AI_INFRA_SECURITY/releases/download/v\d+\.\d+\.\d+/[a-z_]+-\d', kept)


def test_publishing_to_pypi_stores_no_token_and_waits_for_the_maintainer():
    job = RELEASE["jobs"]["publish-pypi"]
    # skipped, not failed, until the maintainer has declared the workflow on pypi.org and set the variable
    assert job["needs"] == "release"
    assert job["if"] == "needs.release.outputs.released == 'true' && vars.PYPI_PUBLISH == 'true'"
    # trusted publishing: the identity of the workflow, in an environment of its own, and nothing else
    assert job["permissions"] == {"id-token": "write"} and job["environment"]["name"] == "pypi"
    assert job["environment"]["url"] == "https://pypi.org/p/" + PROJECT["name"]
    text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    assert "secrets." not in text and "password" not in text.lower() and "PYPI_API_TOKEN" not in text
    uses = [step["uses"] for step in job["steps"]]
    assert [u.split("@")[0] for u in uses] == ["actions/download-artifact", "pypa/gh-action-pypi-publish"]
    assert all(re.fullmatch(r"[^@]+@[0-9a-f]{40}", u) for u in uses)
    # what goes to PyPI is the wheel and the source archive: they are set aside before the signature bundle and
    # the formula join the files of the release
    steps = [s.get("name", s.get("uses", "")) for s in RELEASE["jobs"]["release"]["steps"]]
    kept, bundle = (next(i for i, s in enumerate(steps) if needle in s) for needle in ("for the PyPI job", "Sigstore bundle"))
    assert kept < bundle
    build = next(s for s in RELEASE["jobs"]["release"]["steps"] if "check them as PyPI does" in s.get("name", ""))
    assert "twine@${TWINE_VERSION}" in build["run"] and "check --strict dist/*" in build["run"]
    assert "formula/ai-infra-sec.rb" in text and "scripts/pypi_readme.py README.md" in text
    # the formula is installed by Homebrew itself, on macOS and on Linux
    brew = yaml.safe_load((ROOT / ".github/workflows/homebrew.yml").read_text(encoding="utf-8"))
    assert brew["jobs"]["install"]["strategy"]["matrix"]["os"] == ["macos-latest", "ubuntu-latest"]
    runs = " ".join(s.get("run", "") for s in brew["jobs"]["install"]["steps"])
    assert "brew install --build-from-source" in runs and "brew test" in runs and "brew fetch" in runs
