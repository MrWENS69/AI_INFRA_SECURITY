#!/usr/bin/env python3
"""Build a test fixture from the real security advisories of an rpm repository (repodata/updateinfo.xml).

    uv run python scripts/updateinfo_fixture.py --updateinfo updateinfo.xml.gz --packages a-rpm_packages.txt \\
        [--packages b-rpm_packages.txt] --out tests/fixtures/updateinfo/al2023

Writes ``<out>-updateinfo.xml.gz``: the advisories that ship a package of the lists (the output of the host
collector's rpm command: name, epoch:version-release, source rpm), with what the reader uses and nothing else: no
description, no contact address, no other architecture, no debug packages. And ``<out>-repomd.xml``: the
repository index naming that file with its SHA-256, as the real one names the real file. The same input gives the
same files.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import re
from html import escape
from pathlib import Path

from defusedxml import ElementTree

KEEP_ARCH = {"x86_64", "noarch", "src"}
CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def _tag(name: str, attributes: dict[str, str], text: str | None = None, indent: int = 0) -> str:
    """One element, written by hand: the input is read with defusedxml, nothing else parses XML here."""
    opened = " " * indent + "<" + name + "".join(f' {k}="{escape(v, quote=True)}"' for k, v in attributes.items())
    return f"{opened} />" if text is None else f"{opened}>{escape(text, quote=False)}</{name}>"


def trimmed(source: bytes, names: set[str]) -> bytes:
    lines = ['<?xml version="1.0" encoding="UTF-8"?>', "<updates>"]
    for update in ElementTree.fromstring(source).iter("update"):
        collections = []
        for collection in update.iter("collection"):
            kept = [_tag("package", {k: package.get(k, "") for k in ("name", "version", "release", "epoch", "arch")}, indent=4)
                    for package in collection.iter("package")
                    if package.get("name") in names and package.get("arch") in KEEP_ARCH]
            if kept:
                collections += [f'   <collection short="{escape(collection.get("short", ""), quote=True)}">',
                                *(_tag("module", dict(module.attrib), indent=4) for module in collection.findall("module")),
                                *kept, "   </collection>"]
        if not collections:
            continue
        lines.append(" " + _tag("update", {k: v for k, v in update.attrib.items() if k in ("type", "status", "version")}, "")[:-len("</update>")])
        lines += [_tag(tag, {}, " ".join((update.findtext(tag) or "").split()), indent=2)
                  for tag in ("id", "title", "severity") if update.find(tag) is not None]
        lines += [_tag(tag, {"date": update.find(tag).get("date", "")}, indent=2)
                  for tag in ("issued", "updated") if update.find(tag) is not None]
        # a reference of type cve as it is; of another kind (Fedora: a bug report), only the CVE ids its title names
        refs = [_tag("reference", {"id": ref.get("id", ""), "type": "cve"}, indent=3) if ref.get("type") == "cve"
                else _tag("reference", {"type": ref.get("type", ""), "title": " ".join(CVE.findall(ref.get("title", "")))}, indent=3)
                for ref in update.iter("reference") if ref.get("type") == "cve" or CVE.search(ref.get("title", ""))]
        lines += ["  <references>", *refs, "  </references>"]
        lines += ["  <pkglist>", *collections, "  </pkglist>", " </update>"]
    lines.append("</updates>")
    packed = io.BytesIO()
    with gzip.GzipFile(fileobj=packed, mode="wb", mtime=0, filename="") as fh:
        fh.write(("\n".join(lines) + "\n").encode())
    return packed.getvalue()


def repomd(packed: bytes, href: str, kind: str = "sha256") -> bytes:
    return "\n".join([
        '<?xml version="1.0" encoding="UTF-8"?>', '<repomd xmlns="http://linux.duke.edu/metadata/repo">',
        ' <data type="updateinfo">', _tag("checksum", {"type": kind}, hashlib.new(kind, packed).hexdigest(), indent=2),
        _tag("location", {"href": href}, indent=2), _tag("size", {}, str(len(packed)), indent=2), " </data>", "</repomd>", ""]).encode()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--updateinfo", required=True, help="the real updateinfo.xml, as downloaded (.gz or plain)")
    ap.add_argument("--packages", action="append", required=True, help="a package list of the host collector")
    ap.add_argument("--out", required=True, help="prefix of the two files written")
    ap.add_argument("--checksum", default="sha256", choices=("sha256", "sha1"),
                    help="the checksum the index gives (sha1: what the index of Oracle Linux 7 has)")
    args = ap.parse_args()
    raw = Path(args.updateinfo).read_bytes()
    source = gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw
    lines = [line.split("\t") for path in args.packages for line in Path(path).read_text(encoding="utf-8").splitlines() if line.count("\t") == 2]
    # the binary packages, and their source packages (name-version-release.src.rpm)
    names = {parts[0] for parts in lines} | {parts[2].rsplit("-", 2)[0] for parts in lines}
    packed = trimmed(source, names)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    Path(f"{out}-updateinfo.xml.gz").write_bytes(packed)
    Path(f"{out}-repomd.xml").write_bytes(repomd(packed, f"repodata/{out.name}-updateinfo.xml.gz", args.checksum))
    print(f"{len(names)} package names -> {len(packed)} bytes, {gzip.decompress(packed).count(b'<update ')} advisories")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
