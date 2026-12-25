"""What is published and how (#429): the name of the distribution on PyPI, the README PyPI shows, the Homebrew
formula, and the job that publishes, which stores no token and does not run before the maintainer turns it on."""
import importlib.util
import json
import re
import tomllib
from importlib.metadata import PackageNotFoundError, distribution

import pytest
import yaml
from conftest import ROOT

import aisec
from aisec.cli import main

FOR_MACOS = re.compile(r"\$\{\{\s*fromJSON\(inputs\.macos\s*&&\s*'(\[.*?\])'\s*\|\|\s*'(\[.*?\])'\)\s*\}\}", re.S)


def machines(matrix) -> tuple[list, list]:
    """The machines of a job that also runs on macOS (#493, #661): (in its own workflow, for every event; when
    macos.yml calls that workflow, which no pull request does)."""
    found = FOR_MACOS.fullmatch(str(matrix).strip())
    assert found, f"not a list that depends on being called for macOS: {matrix}"
    return json.loads(found[2]), json.loads(found[1])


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
    # on Linux in its own workflow; on macOS when the macOS workflow calls it, on main and by hand (#493, #661)
    assert machines(brew["jobs"]["install"]["strategy"]["matrix"]["os"]) == (["ubuntu-latest"], ["macos-latest"])
    runs = " ".join(s.get("run", "") for s in brew["jobs"]["install"]["steps"])
    assert "brew install --build-from-source" in runs and "brew test" in runs and "brew fetch" in runs


# ---------------------------------------------------------------- the Nix flake (#434)
def test_the_flake_follows_pyproject_and_lists_only_the_systems_the_ci_builds():
    """`nix flake check` and `nix run` are Nix's to do, in the CI. What is held here is what would drift without
    anyone running Nix: a version written twice, a dependency added to pyproject.toml and not to the flake, a system
    listed in the flake that no job builds."""
    import json

    from packaging.requirements import Requirement
    flake = (ROOT / "flake.nix").read_text(encoding="utf-8")
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    # one place for the name and the version
    assert "builtins.fromTOML (builtins.readFile ./pyproject.toml)" in flake
    assert "version = project.version;" in flake and "pname = project.name;" in flake
    assert project["version"] not in flake and not re.search(r'version = "\d', flake)
    # the run-time dependencies of pyproject.toml, each one, and nothing else
    block = re.search(r"dependencies = \[(.*?)\]\s*\+\+ pkgs\.lib\.optionals \(python\.pythonOlder \"([\d.]+)\"\) \[(.*?)\];", flake, re.S)
    always, below, conditional = (set(re.findall(r"python\.([a-z0-9-]+)", block.group(1))), block.group(2),
                                  set(re.findall(r"python\.([a-z0-9-]+)", block.group(3))))
    wanted = [Requirement(line) for line in project["dependencies"]]
    assert always == {r.name for r in wanted if not r.marker}
    assert conditional == {r.name for r in wanted if r.marker}
    for requirement in wanted:
        if requirement.marker:          # needed below that Python only, as the flake says
            assert str(requirement.marker) == f'python_full_version < "{below}"'
    assert 'build-system = [ python.setuptools ];' in flake
    assert tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["build-system"]["build-backend"] == "setuptools.build_meta"
    # each system of the flake is built by a job, on a machine of that system
    systems = set(re.findall(r'"((?:x86_64|aarch64)-(?:linux|darwin))"', flake))
    workflow = yaml.safe_load((ROOT / ".github/workflows/nix.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["flake"]
    here, on_macos = machines(job["strategy"]["matrix"]["include"])
    assert systems == {entry["system"] for entry in here + on_macos} and len(systems) >= 2
    # its own workflow builds every system but the ones on a macOS machine, which the macOS workflow builds (#493, #661)
    assert here and not [entry for entry in here if entry["os"].startswith("macos")]
    assert on_macos and all(entry["os"].startswith("macos") for entry in on_macos)
    steps = " ".join(str(step.get("run") or "") for step in job["steps"])
    for command in ("nix flake lock --no-update-lock-file", "nix flake check", "nix run . -- --version", "nix run . -- run -i",
                    "nix run . -- doctor > /dev/null"):
        assert command in steps
    # the lock file is Nix's: one input, pinned to a revision of the channel with its hash
    lock = json.loads((ROOT / "flake.lock").read_text(encoding="utf-8"))
    assert set(lock["nodes"]) == {"nixpkgs", "root"} and lock["nodes"]["root"]["inputs"] == {"nixpkgs": "nixpkgs"}
    locked, original = lock["nodes"]["nixpkgs"]["locked"], lock["nodes"]["nixpkgs"]["original"]
    assert original["url"] in flake and original["url"].startswith("https://channels.nixos.org/")
    assert re.fullmatch(r"sha256-[A-Za-z0-9+/]{43}=", locked["narHash"]) and re.fullmatch(r"[0-9a-f]{40}", locked["rev"])
    assert locked["url"].startswith("https://releases.nixos.org/")


# ---------------------------------------------------------------- the Arch Linux package (#435)
def test_the_pkgbuild_is_written_from_pyproject_and_a_release(tmp_path, capsys):
    """`makepkg` and `pacman` are Arch's to run, in the CI. Held here: the PKGBUILD follows pyproject.toml, a
    dependency with no Arch package named stops the script, and the file kept in the repository is one the script
    wrote for a release that exists."""
    arch = _script("arch_pkgbuild")
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    # Arch's own packages, by the names Arch gives them; zstandard only below the Python that reads zstd itself
    assert arch.depends(project) == ["python", "python-defusedxml", "python-yaml", "python-requests"]
    assert arch.depends(project, "3.13") == ["python", "python-defusedxml", "python-yaml", "python-requests", "python-zstandard"]
    # the optional extras Arch's own repositories can satisfy; an extra that pyproject.toml no longer has stops it
    assert arch.optional(project) == ["python-anthropic: Claude as the LLM of the agents",
                                      "python-boto3: AWS recon and collectors",
                                      "python-mcp: the lab MCP server and the live tests of the gateway"]
    with pytest.raises(KeyError):
        arch.optional({"optional-dependencies": {"aws": ["boto3"]}})
    with pytest.raises(KeyError):
        arch.depends({"dependencies": [*project["dependencies"], "some-new-package>=1"]})
    text = arch.pkgbuild("1.2.3", "https://example.com/ai_infra_sec-1.2.3.tar.gz", "a" * 64, arch.depends(project))
    assert "pkgname=ai-infra-sec\npkgver=1.2.3\npkgrel=1\n" in text and "provides=('aisec')" in text
    assert "arch=('any')" in text and "license=('Apache-2.0')" in text
    assert "depends=('python' 'python-defusedxml' 'python-yaml' 'python-requests')" in text and "optdepends" not in text
    with_extras = arch.pkgbuild("1.2.3", "https://example.com/x.tar.gz", "a" * 64, arch.depends(project), arch.optional(project))
    assert "optdepends=('python-anthropic: Claude as the LLM of the agents' 'python-boto3: " in with_extras
    assert "makedepends=('python-build' 'python-installer' 'python-setuptools' 'python-wheel')" in text
    assert 'source=("https://example.com/ai_infra_sec-1.2.3.tar.gz")' in text and f"sha256sums=('{'a' * 64}')" in text
    # how Arch's guidelines build and install a Python application: no virtual environment, no pip
    assert "python -m build --wheel --no-isolation" in text and 'python -m installer --destdir="$pkgdir" dist/*.whl' in text
    assert "pip " not in text and "venv" not in text and text.count('cd "ai_infra_sec-1.2.3"') == 2
    assert "usr/share/licenses/$pkgname/LICENSE" in text
    assert "@" not in text                      # no address of a person: the maintainer adds theirs when publishing
    # from an archive: its SHA-256 is computed; the address is the release's, or its name when it lies next to it
    archive = tmp_path / "ai_infra_sec-1.2.3.tar.gz"
    archive.write_bytes(b"not a real archive")
    import hashlib
    digest = hashlib.sha256(b"not a real archive").hexdigest()
    assert arch.main(["--version", "1.2.3", "--sdist", str(archive)]) == 0
    out = capsys.readouterr().out
    assert f"sha256sums=('{digest}')" in out
    assert 'source=("https://github.com/MrWENS69/AI_INFRA_SECURITY/releases/download/v1.2.3/ai_infra_sec-1.2.3.tar.gz")' in out
    assert arch.main(["--version", "1.2.3", "--sdist", str(archive), "--local"]) == 0
    assert 'source=("ai_infra_sec-1.2.3.tar.gz")' in capsys.readouterr().out
    for bad in (["--version", "1.2.3"], ["--version", "1.2.3-rc1", "--sdist", str(archive)],
                ["--version", "1.2.3", "--url", "https://example.com/x.tar.gz", "--sha256", "abc"]):
        with pytest.raises(SystemExit):
            arch.main(bad)
    capsys.readouterr()
    # the PKGBUILD kept in the repository: written by the script, for a release, the same archive as the formula's
    kept = (ROOT / "packaging/arch/PKGBUILD").read_text(encoding="utf-8")
    assert kept.splitlines()[0] == text.splitlines()[0]
    version = re.search(r"(?m)^pkgver=(\d+\.\d+\.\d+)$", kept).group(1)
    source = f"https://github.com/MrWENS69/AI_INFRA_SECURITY/releases/download/v{version}/ai_infra_sec-{version}.tar.gz"
    assert f'source=("{source}")' in kept
    formula = (ROOT / "Formula/ai-infra-sec.rb").read_text(encoding="utf-8")
    if f'url "{source}"' in formula:            # the two are refreshed after each release, not always in one commit
        assert re.search(r"sha256sums=\('([0-9a-f]{64})'\)", kept).group(1) == re.search(r'(?m)^  sha256 "([0-9a-f]{64})"', formula).group(1)
    # the release writes the PKGBUILD of its version and attaches it, outside the files that go to PyPI
    release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    assert "scripts/arch_pkgbuild.py --version" in release and "-o arch/PKGBUILD" in release
    assert re.search(r'gh release create "\$TAG" dist/\* formula/ai-infra-sec\.rb arch/PKGBUILD ', release)
    # the workflow builds it with Arch's tools in the official image, pinned by digest, as a user that is not root
    workflow = (ROOT / ".github/workflows/arch.yml").read_text(encoding="utf-8")
    assert re.search(r"(?m)^  ARCH_IMAGE: archlinux:base-devel-\d{8}\.0\.\d+@sha256:[0-9a-f]{64}$", workflow)
    assert 'docker run --rm -v "$PWD/arch-build:/work" -v "$PWD:/repo:ro" "$ARCH_IMAGE" bash /repo/scripts/arch_makepkg_check.sh' in workflow
    check = (ROOT / "scripts/arch_makepkg_check.sh").read_text(encoding="utf-8")
    for step in ("makepkg --syncdeps --install --noconfirm", "aisec --version", "aisec doctor > /dev/null", "aisec run -i",
                 "namcap PKGBUILD", "makepkg --printsrcinfo", "makepkg --verifysource", "useradd -m builder"):
        assert step in check
    assert check.startswith("#!/usr/bin/env bash") and "set -euo pipefail" in check


# ---------------------------------------------------------------- the install lines of the README (#432)
def test_the_install_lines_name_the_distribution_and_are_run_by_a_workflow():
    """The distribution is ai-infra-sec and the command is aisec. `uvx aisec` would fetch whatever package is named
    aisec on PyPI and run it: the docs only ever show the form with --from. And each line of the README is run by
    a workflow on the published package, on the systems the README names."""
    for name in ("README.md", "docs/GETTING-STARTED.md", "CONTRIBUTING.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        shown = re.findall(r"\buvx (?!--from )[^\n`]*\baisec\b", text)
        assert all("--from" in line or "never" in text[max(0, text.index(line) - 200):text.index(line) + 200].lower()
                   or "would fetch" in text[text.index(line):text.index(line) + 200] for line in shown), (name, shown)
        assert "pip install aisec" not in text and "pipx install aisec" not in text and "uv tool install aisec" not in text
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for line in ("uv tool install ai-infra-sec", "pipx install ai-infra-sec", "uvx --from ai-infra-sec aisec",
                 "brew install MrWENS69/tap/ai-infra-sec"):
        assert line in readme
    workflow = yaml.safe_load((ROOT / ".github/workflows/published.yml").read_text(encoding="utf-8"))
    pypi, tap = workflow["jobs"]["pypi"], workflow["jobs"]["tap"]
    # Linux and Windows in its own workflow; macOS when the macOS workflow calls it, daily and by hand (#493, #661)
    assert machines(pypi["strategy"]["matrix"]["os"]) == (["ubuntu-latest", "windows-latest"], ["macos-latest"])
    assert machines(tap["strategy"]["matrix"]["os"]) == (["ubuntu-latest"], ["macos-latest"])
    called = (ROOT / ".github/workflows/macos.yml").read_text(encoding="utf-8")
    for name in ("homebrew.yml", "nix.yml", "published.yml"):       # nothing that ran on macOS was dropped
        assert f"uses: $/.github/workflows/{name}" in called
    ran = " ".join(str(step.get("run") or "") for job in (pypi, tap) for step in job["steps"])
    for line in ("uv tool install ai-infra-sec", "pipx install ai-infra-sec", "uvx --from ai-infra-sec aisec --version",
                 "brew install MrWENS69/tap/ai-infra-sec", "aisec doctor > /dev/null"):
        assert line in ran
    # it installs what is published: no step checks the repository out
    assert not [step for job in (pypi, tap) for step in job["steps"] if "checkout" in str(step.get("uses"))]
