"""Write the Arch Linux PKGBUILD of a release (#435).

Arch packages a Python application against its own Python packages, not in a virtual environment (its "Python
package guidelines": build a wheel with ``python -m build --wheel --no-isolation``, install it with ``python -m
installer --destdir="$pkgdir" dist/*.whl``). So the package depends on Arch's ``python-yaml`` and
``python-requests``, in Arch's versions, not on those of ``uv.lock``. The dependencies are read from
``pyproject.toml``: one that has no Arch package named here stops the script, so a new run-time dependency cannot be
left out of the package without anyone seeing it.

    uv run --no-project --with packaging python scripts/arch_pkgbuild.py --version 0.5.3 \\
        --url https://github.com/MrWENS69/AI_INFRA_SECURITY/releases/download/v0.5.3/ai_infra_sec-0.5.3.tar.gz \\
        --sha256 <of that archive> -o packaging/arch/PKGBUILD
    uv run --no-project --with packaging python scripts/arch_pkgbuild.py --version 0.5.4 --sdist dist/ai_infra_sec-0.5.4.tar.gz
    ... --sdist dist/ai_infra_sec-0.5.4.tar.gz --local        # the archive next to the PKGBUILD, for a build in the CI

The release workflow writes the PKGBUILD of each version and attaches it to the release. ``packaging/arch/PKGBUILD``
in the repository is the one of a past release. The CI builds the package of the commit with ``makepkg`` itself in
the official Arch Linux image, installs it and runs the command.

Publishing on the AUR is the maintainer's: it needs their AUR account and its SSH key, which are not stored here.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import sys
import tomllib
from pathlib import Path

from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "MrWENS69/AI_INFRA_SECURITY"
NAME = "ai-infra-sec"          # the name of the distribution on PyPI and of the Homebrew formula; the command is aisec
PYTHON = "3.14"                # the Python of Arch Linux the package is written for; the CI job says which one it met
# the Arch Linux package of each run-time dependency (their names are not derived: Arch has python-yaml for PyYAML)
ARCH = {"defusedxml": "python-defusedxml", "pyyaml": "python-yaml", "requests": "python-requests",
        "zstandard": "python-zstandard"}
# The optional extras of pyproject.toml that Arch's official repositories can satisfy, each name checked there
# (2026-12-23). Not listed: `guard` (onnxruntime and tokenizers have no package there) and `rl` (gymnasium and
# stable-baselines3 are on the AUR only).
OPTIONAL = {"aws": ("python-boto3", "AWS recon and collectors"),
            "anthropic": ("python-anthropic", "Claude as the LLM of the agents"),
            "mcp": ("python-mcp", "the lab MCP server and the live tests of the gateway")}
MAKE = ("python-build", "python-installer", "python-setuptools", "python-wheel")
DESC = "Security findings from many scanners, ranked, with attack paths and fixes"


def depends(project: dict, python: str = PYTHON) -> list[str]:
    """The Arch packages aisec needs at run time, for that Python. KeyError for a dependency with no package named."""
    out = ["python"]
    for line in project["dependencies"]:
        requirement = Requirement(line)
        if requirement.marker and not requirement.marker.evaluate({"python_version": python, "python_full_version": f"{python}.0"}):
            continue
        out.append(ARCH[requirement.name.lower()])
    return out


def optional(project: dict) -> list[str]:
    """``package: what it is for`` for each optional extra Arch can satisfy. KeyError for an extra that pyproject.toml
    no longer has: the list above is then out of date."""
    return [f"{package}: {what}" for extra, (package, what) in sorted(OPTIONAL.items())
            if project["optional-dependencies"][extra]]


def pkgbuild(version: str, source: str, sha256: str, needs: list[str], extras: list[str] = ()) -> str:
    """The PKGBUILD: ``source`` is an address, or the name of an archive that lies next to the file."""
    quoted = lambda names: " ".join(f"'{name}'" for name in names)  # noqa: E731
    folder = f"ai_infra_sec-{version}"
    return "\n".join([
        "# Written by scripts/arch_pkgbuild.py of MrWENS69/AI_INFRA_SECURITY: change the script, not this file.",
        "# Maintainer: wens",
        "",
        f"pkgname={NAME}",
        f"pkgver={version}",
        "pkgrel=1",
        f'pkgdesc="{DESC}"',
        "arch=('any')",
        f'url="https://github.com/{REPOSITORY}"',
        "license=('Apache-2.0')",
        f"depends=({quoted(needs)})",
        f"makedepends=({quoted(MAKE)})",
        *([f"optdepends=({quoted(extras)})"] if extras else []),
        "provides=('aisec')",
        f'source=("{source}")',
        f"sha256sums=('{sha256}')",
        "",
        "build() {",
        f'  cd "{folder}"',
        "  python -m build --wheel --no-isolation",
        "}",
        "",
        "package() {",
        f'  cd "{folder}"',
        '  python -m installer --destdir="$pkgdir" dist/*.whl',
        '  install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"',
        "}",
        ""])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--pyproject", default=str(ROOT / "pyproject.toml"))
    ap.add_argument("--python", default=PYTHON, help="the Python of Arch Linux the dependencies are chosen for")
    ap.add_argument("--version")
    ap.add_argument("--url", help="where makepkg downloads the source archive of that version")
    ap.add_argument("--sha256", help="the SHA-256 of that archive")
    ap.add_argument("--sdist", help="the archive itself: its SHA-256 is computed, and its address is the one of the "
                                    "GitHub release unless --url or --local is given")
    ap.add_argument("--local", action="store_true", help="with --sdist: the source is the archive's name, for a "
                                                         "build where it lies next to the PKGBUILD")
    ap.add_argument("-o", "--output", help="where to write the PKGBUILD (standard output otherwise)")
    args = ap.parse_args(argv)

    if not args.version or not re.fullmatch(r"\d+(\.\d+)+", args.version):
        ap.error("give --version, as digits and dots: pkgver takes no hyphen")
    source, digest = args.url, args.sha256
    if args.sdist:
        archive = Path(args.sdist)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        source = archive.name if args.local else (source or f"https://github.com/{REPOSITORY}/releases/download/v{args.version}/{archive.name}")
    if not source or not digest or not re.fullmatch(r"[0-9a-f]{64}", digest):
        ap.error("give --sdist, or --url and --sha256 (64 hexadecimal characters)")
    project = tomllib.loads(Path(args.pyproject).read_text(encoding="utf-8"))["project"]
    try:
        needs = depends(project, args.python)
    except KeyError as missing:
        print(f"no Arch Linux package is named for the dependency {missing}: add it to ARCH in this script", file=sys.stderr)
        return 1
    text = pkgbuild(args.version, source, digest, needs, optional(project))
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"{args.output}: {NAME} {args.version}, depends on {' '.join(needs)}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
