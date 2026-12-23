#!/usr/bin/env bash
# Build, install and run the Arch Linux package with Arch's own tools, inside the official Arch Linux image (#435).
#
#   docker run --rm -v "$PWD/arch-build:/work" -v "$PWD:/repo:ro" <image> bash /repo/scripts/arch_makepkg_check.sh
#
# /work holds the PKGBUILD written for this commit and its source archive; /repo is the checkout, read-only.
# It runs as root in a container that is thrown away. makepkg refuses to run as root, so the package is built by a
# user made for it, who may ask pacman to install what the PKGBUILD names.
set -euo pipefail

echo "== the image, brought up to date, and Arch's linter"
pacman -Sy --noconfirm --needed archlinux-keyring
pacman -Su --noconfirm --needed namcap python-packaging
python --version

useradd -m builder
echo "builder ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/builder
chown -R builder /work

echo "== makepkg: build from the source archive of the commit, install with pacman"
su builder -c "cd /work && makepkg --syncdeps --install --noconfirm"

echo "== the package, and the versions of what Arch installed for it"
pacman -Qi ai-infra-sec | sed -n '1,14p'
pacman -Q python python-defusedxml python-yaml python-requests

echo "== the command, and every module of aisec loads with what Arch installed (#460)"
version=$(sed -n 's/^pkgver=//p' /work/PKGBUILD)
said=$(aisec --version)
echo "$said"
[ "$said" = "aisec $version" ]
aisec doctor | sed -n '1,2p'
aisec doctor > /dev/null

echo "== every requirement the installed distribution declares is met by Arch's packages"
python - <<'PYEOF'
import importlib.metadata as metadata
import sys

from packaging.requirements import Requirement

bad = []
for line in metadata.distribution("ai-infra-sec").requires or []:
    requirement = Requirement(line)
    if requirement.marker and not requirement.marker.evaluate({"extra": ""}):
        print(f"not needed here: {line}")
        continue
    try:
        installed = metadata.version(requirement.name)
    except metadata.PackageNotFoundError:
        bad.append(f"{line}: not installed")
        continue
    met = requirement.specifier.contains(installed, prereleases=True)
    print(f"{'met    ' if met else 'NOT MET'} {line}: {requirement.name} {installed}")
    if not met:
        bad.append(f"{line}: {installed} is installed")
if bad:
    print("requirements that are not met: " + "; ".join(bad), file=sys.stderr)
sys.exit(1 if bad else 0)
PYEOF

echo "== a real run on a scanner output, as a user that is not root"
su builder -c "cd /tmp && aisec run -i /repo/tests/fixtures/prowler-ocsf.json --kb /tmp/kb.sqlite --out /tmp/run"
test -s /tmp/run/latest-report.md

echo "== namcap, on the PKGBUILD and on the package"
su builder -c "cd /work && namcap PKGBUILD" | tee /work/namcap.txt
namcap /work/*.pkg.tar.zst | tee -a /work/namcap.txt
if grep -q ' E: ' /work/namcap.txt; then
  echo "namcap reports an error" >&2
  exit 1
fi

echo "== the PKGBUILD kept in the repository: makepkg downloads its source and compares it with its SHA-256"
mkdir /kept
cp /repo/packaging/arch/PKGBUILD /kept/
chown -R builder /kept
su builder -c "cd /kept && makepkg --verifysource"

echo "== the .SRCINFO the AUR wants next to that PKGBUILD"
su builder -c "cd /kept && makepkg --printsrcinfo" | tee /work/SRCINFO.txt
