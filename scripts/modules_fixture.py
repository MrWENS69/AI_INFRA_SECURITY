#!/usr/bin/env python3
"""Build a test fixture from the real module metadata of an rpm repository (repodata/...-modules.yaml).

    uv run python scripts/modules_fixture.py --modules modules.yaml.gz --advisories osv-records.json \\
        [--tag .module_el8.10.0+4165+3f200bda] --out tests/fixtures/modulemd/almalinux8-appstream

Writes ``<out>-modules.yaml.gz``: the module builds that hold a package with one of the build tags the given OSV
records name in their fixed versions (or a ``--tag``), with what the reader uses and nothing else: the name, the
stream, the version and the context of the build, and its packages of x86_64, noarch and src. And
``<out>-repomd.xml``: the repository index naming that file with its SHA-256, as the real one names the real
file. The same input gives the same files.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import lzma
import re
from pathlib import Path

import yaml

BUILD_TAG = re.compile(r"\.module[_+][\w.]+\+\d+\+\w+")
KEEP_ARCH = (".x86_64", ".noarch", ".src")


def trimmed(source: bytes, tags: set[str]) -> bytes:
    kept = []
    for doc in yaml.safe_load_all(source):
        if not isinstance(doc, dict) or doc.get("document") != "modulemd":
            continue
        data = doc.get("data") or {}
        rpms = [r for r in (data.get("artifacts") or {}).get("rpms") or [] if str(r).endswith(KEEP_ARCH)]
        if not any(tag.group(0) in tags for r in rpms if (tag := BUILD_TAG.search(r))):
            continue
        kept.append({"document": "modulemd", "version": doc.get("version"),
                     "data": {"name": data["name"], "stream": data["stream"], "version": data.get("version"),
                              "context": data.get("context"), "artifacts": {"rpms": sorted(rpms)}}})
    kept.sort(key=lambda d: (d["data"]["name"], str(d["data"]["stream"]), d["data"]["version"] or 0))
    return yaml.safe_dump_all(kept, explicit_start=True, sort_keys=False, default_flow_style=False).encode()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--modules", required=True, help="the repository's modules.yaml (.gz, .xz or plain)")
    parser.add_argument("--advisories", action="append", default=[], help="OSV records (a JSON object, by id)")
    parser.add_argument("--tag", action="append", default=[], help="one more build tag to keep")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    packed = Path(args.modules).read_bytes()
    source = {".gz": gzip.decompress, ".xz": lzma.decompress}.get(Path(args.modules).suffix, bytes)(packed)
    tags = set(args.tag)
    for path in args.advisories:
        for record in json.loads(Path(path).read_text(encoding="utf-8")).values():
            tags |= {tag.group(0) for a in record.get("affected") or [] for r in a.get("ranges") or []
                     for e in r.get("events") or [] if (tag := BUILD_TAG.search(str(e.get("fixed") or "")))}
    body = trimmed(source, tags)
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as zipped:      # mtime 0: the same input gives the same file
        zipped.write(body)
    name = Path(args.out).name
    Path(f"{args.out}-modules.yaml.gz").write_bytes(out.getvalue())
    Path(f"{args.out}-repomd.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<repomd xmlns="http://linux.duke.edu/metadata/repo">\n'
        '  <data type="modules">\n'
        f'    <checksum type="sha256">{hashlib.sha256(out.getvalue()).hexdigest()}</checksum>\n'
        f'    <location href="repodata/{name}-modules.yaml.gz" />\n  </data>\n</repomd>\n', encoding="utf-8")
    print(f"{body.count(b'document: modulemd')} module build(s), {len(out.getvalue())} bytes -> {args.out}-modules.yaml.gz")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
