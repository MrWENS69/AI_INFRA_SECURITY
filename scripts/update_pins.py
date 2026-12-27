"""Pinned tool versions and checksums: report or apply the updates.

Every scanner the CI and the image download is pinned to a version and, for binaries, to a SHA-256. This keeps the
pins current without weakening them:

- a new version is only taken once it is ``--min-age-days`` old (default 3): a compromised release is usually
  pulled within days (the trivy-action incident of 2026), and a deny list blocks known-bad versions for good
- checksums come from the project's own published checksum files, never from hashing a single download
- every place that pins the same tool moves together (workflows, Containerfile, the action)

    uv run python scripts/update_pins.py              # report
    uv run python scripts/update_pins.py --write      # apply to the files, print a Markdown table

Kubernetes (the lab API server, kubectl, etcd) moves by hand: the lab binaries must match each other. The uv image
of deploy/Containerfile moves here with the uv version (Dependabot is told to leave it alone).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
DENY = {"trivy": {"0.69.4", "0.69.5", "0.69.6"}}   # compromised releases (CVE-2026-33634): never pinned
# a tool held below a release, with the reason: {tool: (release, why)}. Nothing at or above that release is proposed
# until the reason is gone. Empty when nothing is held
HOLD: dict[str, tuple[str, str]] = {}


@dataclass
class Pin:
    var: str              # variable name in the file
    kind: str = "version"  # version | sha:<asset name template, {v} = version>
    prefix: str = ""      # what the file writes before the version (e.g. "v")


@dataclass
class Tool:
    name: str
    source: tuple[str, str]                 # ("github", "owner/repo") | ("pypi", "package") | ("npm", "package")
    files: dict[str, list[Pin]]
    checksums: str = ""                     # checksum file name template in the release assets, or a URL template
    extra: list[tuple[str, str]] = field(default_factory=list)   # (file, regex with one version group) e.g. action.yml
    images: list[tuple[str, str]] = field(default_factory=list)  # (file, image) pinned as image:<version>@sha256:...


TOOLS = [
    Tool("trivy", ("github", "aquasecurity/trivy"), {
        ".github/workflows/security-pipeline.yml": [Pin("TRIVY_VERSION"), Pin("TRIVY_SHA256", "sha:trivy_{v}_Linux-64bit.tar.gz")],
        ".github/workflows/image.yml": [Pin("TRIVY_VERSION"), Pin("TRIVY_SHA256", "sha:trivy_{v}_Linux-64bit.tar.gz")],
        "aisec/collectors/images/trivy.py": [Pin("TRIVY_VERSION")],
        "deploy/Containerfile": [Pin("TRIVY_VERSION"), Pin("TRIVY_SHA256_AMD64", "sha:trivy_{v}_Linux-64bit.tar.gz"),
                                 Pin("TRIVY_SHA256_ARM64", "sha:trivy_{v}_Linux-ARM64.tar.gz")]},
        checksums="trivy_{v}_checksums.txt"),
    Tool("nuclei", ("github", "projectdiscovery/nuclei"), {
        ".github/workflows/security-pipeline.yml": [Pin("NUCLEI_VERSION"), Pin("NUCLEI_SHA256", "sha:nuclei_{v}_linux_amd64.zip")],
        "deploy/Containerfile": [Pin("NUCLEI_VERSION"), Pin("NUCLEI_SHA256_AMD64", "sha:nuclei_{v}_linux_amd64.zip"),
                                 Pin("NUCLEI_SHA256_ARM64", "sha:nuclei_{v}_linux_arm64.zip")]},
        checksums="nuclei_{v}_checksums.txt"),
    Tool("trufflehog", ("github", "trufflesecurity/trufflehog"), {
        ".github/workflows/security-pipeline.yml": [Pin("TRUFFLEHOG_VERSION"),
                                                    Pin("TRUFFLEHOG_SHA256", "sha:trufflehog_{v}_linux_amd64.tar.gz")],
        "deploy/Containerfile": [Pin("TRUFFLEHOG_VERSION"),
                                 Pin("TRUFFLEHOG_SHA256_AMD64", "sha:trufflehog_{v}_linux_amd64.tar.gz"),
                                 Pin("TRUFFLEHOG_SHA256_ARM64", "sha:trufflehog_{v}_linux_arm64.tar.gz")]},
        checksums="trufflehog_{v}_checksums.txt",
        extra=[("docs/GETTING-STARTED.md", r'(?m)^(V=)([\d.]+)(   # the release you install$)')]),
    Tool("kubescape", ("github", "kubescape/kubescape"), {
        ".github/workflows/security-pipeline.yml": [Pin("KUBESCAPE_VERSION"),
                                                    Pin("KUBESCAPE_SHA256", "sha:kubescape_{v}_linux_amd64")],
        "deploy/Containerfile": [Pin("KUBESCAPE_VERSION"), Pin("KUBESCAPE_SHA256_AMD64", "sha:kubescape_{v}_linux_amd64"),
                                 Pin("KUBESCAPE_SHA256_ARM64", "sha:kubescape_{v}_linux_arm64")]},
        checksums="checksums.sha256",
        extra=[("docs/GETTING-STARTED.md", r'(?m)^(V=)([\d.]+)(   # the release you install; checked against)')]),
    Tool("kyverno", ("github", "kyverno/kyverno"), {
        f: [Pin("KYVERNO_VERSION"), Pin("KYVERNO_SHA256", "sha:kyverno-cli_v{v}_linux_x86_64.tar.gz")]
        for f in (".github/workflows/security-pipeline.yml", ".github/workflows/kubernetes-deploy.yml")},
        checksums="checksums.txt"),
    Tool("helm", ("github", "helm/helm"), {
        ".github/workflows/kubernetes-deploy.yml": [Pin("HELM_VERSION"), Pin("HELM_SHA256", "sha:helm-v{v}-linux-amd64.tar.gz")]},
        checksums="https://get.helm.sh/helm-v{v}-linux-amd64.tar.gz.sha256sum"),
    Tool("kind", ("github", "kubernetes-sigs/kind"), {
        ".github/workflows/kubernetes-deploy.yml": [Pin("KIND_VERSION"), Pin("KIND_SHA256", "sha:kind-linux-amd64")]},
        checksums="kind-linux-amd64.sha256sum"),
    Tool("uv", ("github", "astral-sh/uv"), {
        f: [Pin("UV_VERSION")] for f in (".github/workflows/security-pipeline.yml", ".github/workflows/kubernetes-deploy.yml",
                                         ".github/workflows/release.yml", ".github/workflows/scheduled-scan.yml",
                                         ".github/workflows/daily-intel.yml", ".github/workflows/docs.yml",
                                         ".github/workflows/pinned-tools.yml", ".github/workflows/windows-probe.yml",
                                         ".github/workflows/homebrew.yml", ".github/workflows/arch.yml",
                                         ".github/workflows/published.yml", ".github/workflows/linux-probe.yml",
                                         ".github/workflows/lab-model.yml", ".github/workflows/windows.yml")},
        extra=[("action.yml", r'(?m)^(\s+version: ")([\d.]+)(")')],
        images=[("deploy/Containerfile", "ghcr.io/astral-sh/uv"), ("infra/Dockerfile", "ghcr.io/astral-sh/uv")]),
    Tool("semgrep", ("pypi", "semgrep"), {".github/workflows/security-pipeline.yml": [Pin("SEMGREP_VERSION")]}),
    Tool("prowler", ("pypi", "prowler"), {".github/workflows/scheduled-scan.yml": [Pin("PROWLER_VERSION")]}),
    Tool("mkdocs", ("pypi", "mkdocs"), {".github/workflows/docs.yml": [Pin("MKDOCS_VERSION")]}),
    Tool("mkdocs-material", ("pypi", "mkdocs-material"), {".github/workflows/docs.yml": [Pin("MKDOCS_MATERIAL_VERSION")]}),
    Tool("zizmor", ("pypi", "zizmor"), {".github/workflows/security-pipeline.yml": [Pin("ZIZMOR_VERSION")]}),
    Tool("sigma-cli", ("pypi", "sigma-cli"), {".github/workflows/security-pipeline.yml": [Pin("SIGMA_CLI_VERSION")]}),
    Tool("ruff", ("pypi", "ruff"), {".github/workflows/security-pipeline.yml": [Pin("RUFF_VERSION")]}),
    Tool("garak", ("pypi", "garak"), {".github/workflows/security-pipeline.yml": [Pin("GARAK_VERSION")]}),
    # run in an isolated uv environment by `aisec fuzz pyrit`; the llm-redteam job runs real campaigns with it
    Tool("pyrit", ("pypi", "pyrit"), {"aisec/redteam/integrations/pyrit.py": [Pin("PYRIT_VERSION")]},
         extra=[("aisec/redteam/integrations/pyrit_driver.py", r'(--with pyrit==)([\d.]+)( python)'),
                ("aisec/redteam/integrations/pyrit_driver.py", r'(API checked against PyRIT )([\d.]+)(\.)'),
                ("docs/GETTING-STARTED.md", r'(Microsoft PyRIT )([\d.]+)( in an isolated)'),
                ("docs/GETTING-STARTED.md", r'(What PyRIT )([\d.]+)( asks of the attacker model)')]),
    Tool("moto", ("pypi", "moto"), {".github/workflows/security-pipeline.yml": [Pin("MOTO_VERSION")]}),
    Tool("c7n", ("pypi", "c7n"), {".github/workflows/security-pipeline.yml": [Pin("C7N_VERSION")]}),
    Tool("twine", ("pypi", "twine"), {".github/workflows/release.yml": [Pin("TWINE_VERSION")]}),
    Tool("promptfoo", ("npm", "promptfoo"), {".github/workflows/security-pipeline.yml": [Pin("PROMPTFOO_VERSION")]}),
    Tool("snyk", ("npm", "snyk"), {".github/workflows/security-pipeline.yml": [Pin("SNYK_VERSION")]}),
]


def _var_rx(var: str) -> re.Pattern:
    # YAML env (VAR: "x"), Dockerfile (ARG VAR=x), shell (VAR="x")
    return re.compile(rf'(?m)^(\s*(?:ARG\s+)?{re.escape(var)}\s*[:=]\s*"?)([^"\s]+)("?)')


def version_key(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else -1 for x in re.split(r"[.\-+]", v.lstrip("v")))


def current(tool: Tool, root: Path = ROOT) -> str | None:
    for path, pins in tool.files.items():
        if not (root / path).is_file():
            continue
        text = (root / path).read_text(encoding="utf-8")
        for pin in pins:
            if pin.kind == "version":
                m = _var_rx(pin.var).search(text)
                if m:
                    return m.group(2).lstrip("v")
    return None


# ---------------------------------------------------------------- sources (the network part, replaced in tests)
def latest(tool: Tool, session=requests) -> tuple[str, datetime]:
    kind, ref = tool.source
    if kind == "github":
        r = session.get(f"https://api.github.com/repos/{ref}/releases/latest", timeout=30,
                        headers={"Accept": "application/vnd.github+json"})
        r.raise_for_status()
        data = r.json()
        return data["tag_name"].lstrip("v"), datetime.fromisoformat(data["published_at"].replace("Z", "+00:00"))
    if kind == "pypi":
        r = session.get(f"https://pypi.org/pypi/{ref}/json", timeout=30)
        r.raise_for_status()
        data = r.json()
        version = data["info"]["version"]
        uploaded = min(f["upload_time_iso_8601"] for f in data["releases"][version])
        return version, datetime.fromisoformat(uploaded.replace("Z", "+00:00"))
    r = session.get(f"https://registry.npmjs.org/{ref}", timeout=30)
    r.raise_for_status()
    data = r.json()
    version = data["dist-tags"]["latest"]
    return version, datetime.fromisoformat(data["time"][version].replace("Z", "+00:00"))


def checksum_text(tool: Tool, version: str, session=requests) -> str:
    name = tool.checksums.format(v=version)
    url = name if name.startswith("https://") else \
        f"https://github.com/{tool.source[1]}/releases/download/v{version}/{name}"
    r = session.get(url, timeout=60)
    r.raise_for_status()
    return r.text


def image_digest(image: str, tag: str, session=requests) -> str:
    """Digest of ``image:tag`` (the multi-arch index) from the registry, with an anonymous pull token (GHCR)."""
    registry, _, repo = image.partition("/")
    token = session.get(f"https://{registry}/token", params={"scope": f"repository:{repo}:pull"}, timeout=30)
    token.raise_for_status()
    r = session.head(f"https://{registry}/v2/{repo}/manifests/{tag}", timeout=30, headers={
        "Authorization": f"Bearer {token.json()['token']}",
        "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"})
    r.raise_for_status()
    digest = r.headers.get("Docker-Content-Digest", "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError(f"no digest for {image}:{tag}")
    return digest


def sha_for(asset: str, text: str) -> str:
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-1].lstrip("*").split("/")[-1] == asset and re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            return parts[0]
        if len(parts) == 1 and re.fullmatch(r"[0-9a-f]{64}", parts[0]):   # a .sha256sum file with the hash only
            return parts[0]
    raise ValueError(f"no SHA-256 for {asset} in the published checksums")


# ---------------------------------------------------------------- plan and apply
def plan(tools=TOOLS, root: Path = ROOT, min_age_days: int = 3, now: datetime | None = None,
         latest_fn=latest, checksum_fn=checksum_text, digest_fn=image_digest) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    updates = []
    for tool in tools:
        have = current(tool, root)
        try:
            want, published = latest_fn(tool)
        except Exception as exc:  # noqa: BLE001 - one source down must not stop the others
            updates.append({"tool": tool.name, "from": have, "skipped": f"source unreachable: {exc}"[:200]})
            continue
        if have and version_key(want) <= version_key(have):
            continue
        if want in DENY.get(tool.name, set()):
            updates.append({"tool": tool.name, "from": have, "to": want, "skipped": "denied (known-bad release)"})
            continue
        below, why = HOLD.get(tool.name, ("", ""))
        if below and version_key(want) >= version_key(below):
            updates.append({"tool": tool.name, "from": have, "to": want, "skipped": f"held below {below}: {why}"})
            continue
        age = (now - published).days
        if age < min_age_days:
            updates.append({"tool": tool.name, "from": have, "to": want, "skipped": f"released {age} day(s) ago"})
            continue
        shas = {}
        if tool.checksums:
            text = checksum_fn(tool, want)
            for pins in tool.files.values():
                for pin in pins:
                    if pin.kind.startswith("sha:"):
                        asset = pin.kind[4:].format(v=want)
                        shas[asset] = sha_for(asset, text)
        digests = {image: digest_fn(image, want) for _, image in tool.images}
        updates.append({"tool": tool.name, "from": have, "to": want, "age_days": age, "shas": shas, "digests": digests})
    return updates


def apply(updates: list[dict], tools=TOOLS, root: Path = ROOT) -> list[str]:
    by_name = {t.name: t for t in tools}
    changed = set()
    for u in updates:
        if u.get("skipped"):
            continue
        tool, want = by_name[u["tool"]], u["to"]
        for path, pins in tool.files.items():
            f = root / path
            if not f.is_file():
                continue
            text = f.read_text(encoding="utf-8")
            for pin in pins:
                rx = _var_rx(pin.var)
                if pin.kind == "version":
                    text = rx.sub(lambda m: m.group(1) + ("v" if m.group(2).startswith("v") else "") + want + m.group(3), text)
                else:
                    text = rx.sub(lambda m, a=pin.kind[4:].format(v=want): m.group(1) + u["shas"][a] + m.group(3), text)
            if text != f.read_text(encoding="utf-8"):
                f.write_text(text, encoding="utf-8")
                changed.add(path)
        for path, image in tool.images:
            f = root / path
            if not f.is_file():
                continue
            rx = re.compile(rf"{re.escape(image)}:[^@\s]+@sha256:[0-9a-f]{{64}}")
            text = rx.sub(f"{image}:{want}@{u['digests'][image]}", f.read_text(encoding="utf-8"))
            if text != f.read_text(encoding="utf-8"):
                f.write_text(text, encoding="utf-8")
                changed.add(path)
        for path, regex in tool.extra:
            f = root / path
            if not f.is_file():
                continue
            text = re.sub(regex, lambda m: m.group(1) + want + m.group(3), f.read_text(encoding="utf-8"))
            if text != f.read_text(encoding="utf-8"):
                f.write_text(text, encoding="utf-8")
                changed.add(path)
    return sorted(changed)


def markdown(updates: list[dict]) -> str:
    rows = [u for u in updates if not u.get("skipped")]
    held = [u for u in updates if u.get("skipped")]
    lines = [f"## Pinned tools: {len(rows)} update(s)", ""]
    if rows:
        lines += ["| Tool | From | To | Released |", "|---|---|---|---|"]
        lines += [f"| {u['tool']} | {u['from']} | {u['to']} | {u['age_days']} day(s) ago |" for u in rows]
    if held:
        lines += ["", "Held back:", ""] + [f"- {u['tool']} {u.get('to', '')}: {u['skipped']}" for u in held]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--write", action="store_true", help="apply the updates to the files")
    p.add_argument("--min-age-days", type=int, default=3)
    p.add_argument("--json", help="write the plan as JSON to this file")
    args = p.parse_args(argv)
    updates = plan(min_age_days=args.min_age_days)
    if args.json:
        Path(args.json).write_text(json.dumps(updates, indent=1), encoding="utf-8")
    if args.write:
        for path in apply(updates):
            print(f"updated {path}", file=sys.stderr)
    print(markdown(updates))
    return 0


if __name__ == "__main__":
    sys.exit(main())
