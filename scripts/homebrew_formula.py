"""Write the Homebrew formula of a release (#429).

The formula installs aisec in a virtual environment of its own, with Homebrew's helper for Python applications
(``Language::Python::Virtualenv``: "Creates a virtualenv in `libexec`, installs all `resource`s defined on the
formula and then installs the formula", Homebrew's source). It takes the source archive of the release and the
source archive of each package aisec needs at run time.

Those packages, their versions, their addresses and their SHA-256 are read from ``uv.lock``: what Homebrew installs
is what the project is tested with, and nothing is asked from the network to write the formula.

    uv run python scripts/homebrew_formula.py --version 0.5.1 \\
        --url https://github.com/MrWENS69/AI_INFRA_SECURITY/releases/download/v0.5.1/aisec-0.5.1.tar.gz \\
        --sha256 <of that archive>  -o Formula/ai-infra-sec.rb
    uv run python scripts/homebrew_formula.py --version 0.5.2 --sdist dist/ai_infra_sec-0.5.2.tar.gz ...

The release workflow writes the formula of each version and attaches it to the release. ``Formula/ai-infra-sec.rb``
in the repository is the one of a past release: the CI installs the formula of the commit with Homebrew itself, and
downloads what the one of the repository names to compare each file with its SHA-256.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import sys
import tomllib
from pathlib import Path

from packaging.markers import Marker

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "MrWENS69/AI_INFRA_SECURITY"
PYTHON = "3.14"        # the Python the formula depends on: with it, the standard library reads zstd (no C extension)
SYSTEMS = ("darwin", "linux")
# what a package needs from Homebrew to be built from its source archive
NEEDS = {"pyyaml": ["libyaml"]}
DESC = "Security findings from many scanners, ranked, with attack paths and fixes"


def runtime_packages(lock: dict, project: str, python: str = PYTHON) -> list[dict]:
    """The packages the project needs at run time (no extra, no development group), with what they need in turn, for
    this Python on macOS or Linux. In the order of their names."""
    packages = {p["name"]: p for p in lock["package"]}
    full = python if python.count(".") == 2 else f"{python}.0"
    environments = [{"python_version": ".".join(full.split(".")[:2]), "python_full_version": full, "sys_platform": s,
                     "platform_system": s.capitalize(), "os_name": "posix", "implementation_name": "cpython",
                     "platform_python_implementation": "CPython", "platform_machine": "arm64", "extra": ""}
                    for s in SYSTEMS]
    wanted: dict[str, dict] = {}
    todo = list(packages[project].get("dependencies", []))
    while todo:
        dep = todo.pop()
        marker = dep.get("marker")
        if marker and not any(Marker(marker).evaluate(env) for env in environments):
            continue
        if dep["name"] not in wanted:
            wanted[dep["name"]] = packages[dep["name"]]
            todo += packages[dep["name"]].get("dependencies", [])
    out = []
    for name in sorted(wanted):
        package = wanted[name]
        if "sdist" not in package:
            raise SystemExit(f"{name} {package['version']} has no source archive in uv.lock: Homebrew builds from source")
        algorithm, _, digest = package["sdist"]["hash"].partition(":")
        if algorithm != "sha256":
            raise SystemExit(f"{name}: uv.lock holds a {algorithm} digest, the formula needs a SHA-256")
        out.append({"name": name, "version": package["version"], "url": package["sdist"]["url"], "sha256": digest})
    return out


def formula(url: str, sha256: str, resources: list[dict], python: str = PYTHON) -> str:
    """The formula. Its version is not written: Homebrew reads it from the name of the archive, and says that a
    version written as well is redundant."""
    depends = sorted({need for r in resources for need in NEEDS.get(r["name"], [])} | {f"python@{python}"})
    lines = [
        # Homebrew's style check allows 118 characters on a line
        f"# Written by scripts/homebrew_formula.py of {REPOSITORY}: change the script, not this file.",
        "class AiInfraSec < Formula",
        "  include Language::Python::Virtualenv",
        "",
        f'  desc "{DESC}"',
        f'  homepage "https://github.com/{REPOSITORY}"',
        f'  url "{url}"',
        f'  sha256 "{sha256}"',
        '  license "Apache-2.0"',
        "",
        *[f'  depends_on "{name}"' for name in depends],
    ]
    for r in resources:
        lines += ["", f'  resource "{r["name"]}" do', f'    url "{r["url"]}"', f'    sha256 "{r["sha256"]}"', "  end"]
    lines += [
        "",
        "  def install",
        "    virtualenv_install_with_resources",
        "  end",
        "",
        "  test do",
        '    assert_match "usage: aisec", shell_output("#{bin}/aisec --help")',
        '    system bin/"aisec", "doctor"',
        "  end",
        "end",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--lock", default=str(ROOT / "uv.lock"))
    ap.add_argument("--project", default="ai-infra-sec", help="the name of the project in uv.lock")
    ap.add_argument("--python", default=PYTHON)
    ap.add_argument("--version")
    ap.add_argument("--url", help="where Homebrew downloads the source archive of that version")
    ap.add_argument("--sha256", help="the SHA-256 of that archive")
    ap.add_argument("--sdist", help="the archive itself: its SHA-256 is computed, and its address is the one of the "
                                    "GitHub release unless --url is given")
    ap.add_argument("-o", "--output", help="where to write the formula (standard output otherwise)")
    args = ap.parse_args(argv)

    resources = runtime_packages(tomllib.loads(Path(args.lock).read_text(encoding="utf-8")), args.project, args.python)
    if not args.version:
        ap.error("give --version")
    url, digest = args.url, args.sha256
    if args.sdist:
        archive = Path(args.sdist)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        url = url or f"https://github.com/{REPOSITORY}/releases/download/v{args.version}/{archive.name}"
    if not url or not digest or not re.fullmatch(r"[0-9a-f]{64}", digest):
        ap.error("give --sdist, or --url and --sha256 (64 hexadecimal characters)")
    text = formula(url, digest, resources, args.python)
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"{args.output}: aisec {args.version}, {len(resources)} packages", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
