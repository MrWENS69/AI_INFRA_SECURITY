"""Host packages of rpm distributions OSV has no advisories for: the distribution's own repository advisories.

An rpm repository publishes its security advisories as metadata (``repodata/updateinfo.xml``, named in
``repomd.xml`` with its checksum): what ``dnf updateinfo`` reads on the host. Amazon Linux 2023 and Oracle Linux
publish theirs on public repositories; they are downloaded from there, the checksum verified, and compared with
the installed packages **locally**: nothing about the host is sent anywhere, the request is the same for everyone.

An advisory lists the packages it ships, each with its epoch, version and release. An installed package older
than the one an advisory ships has that fix to install; the comparison is rpm's own
(``aisec.core.package_versions``). Only the repositories listed here are contacted, over HTTPS, and a mirror list
is only followed on the host it was read from.
"""
from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import lzma
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests
from defusedxml import ElementTree

from aisec.core.models import Severity
from aisec.core.package_versions import rpm_newer

# os-release ID -> what the distribution is called in the findings
NAMES = {"amzn": "Amazon Linux", "ol": "Oracle Linux"}
AMAZON_2023 = "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list"
# Oracle Linux: the two repositories a default installation has enabled, as yum.oracle.com lays them out
ORACLE = ("https://yum.oracle.com/repo/OracleLinux/OL{major}/baseos/latest/x86_64/",
          "https://yum.oracle.com/repo/OracleLinux/OL{major}/appstream/x86_64/")
ORACLE_RELEASES = {"8", "9", "10"}
# the distribution's own rating of an advisory
RATING = {"critical": Severity.CRITICAL, "important": Severity.HIGH, "medium": Severity.MEDIUM,
          "moderate": Severity.MEDIUM, "low": Severity.LOW}
MAX_BYTES = 200 * 1024 * 1024      # an updateinfo larger than this is not read
_REPO = "{http://linux.duke.edu/metadata/repo}"


def modular(release: str) -> bool:
    """Was this package built for a module stream (AppStream modules of release 8 and 9)? Its release then carries
    ``.module`` (``9.module+el8.3.0+7824+e0098946``). Such a package is offered only when its stream is enabled,
    and a package list does not say which streams are: it is never compared here."""
    return ".module" in release


def label(os_: dict | None) -> str | None:
    """What the advisories of a release are called here ("Amazon Linux 2023"), or None when its repositories are
    not among the ones read."""
    name, version = str((os_ or {}).get("id") or "").lower(), str((os_ or {}).get("version") or "")
    major = version.partition(".")[0]
    if name == "amzn" and version == "2023":
        return "Amazon Linux 2023"
    if name == "ol" and major in ORACLE_RELEASES:
        return f"Oracle Linux {major}"
    return None


class Repositories:
    """The security advisories of a distribution's public repositories. ``cache_dir``: where a downloaded
    updateinfo is kept, under the checksum its repository gives for it; ``errors`` says what could not be read."""

    def __init__(self, session: requests.Session | None = None, cache_dir: str | Path | None = None, timeout: int = 60):
        self.session = session or requests.Session()
        self.cache = Path(cache_dir) if cache_dir else None
        self.timeout = timeout
        self.errors: list[str] = []
        self.requests: list[str] = []       # every URL asked: none of them carries anything about the host
        self._read: dict[str, bytes | None] = {}    # repository -> its updateinfo, read once
        self._bases: dict[str, list[str]] = {}      # release -> its repositories, looked for once

    def _get(self, url: str) -> bytes | None:
        self.requests.append(url)
        try:
            r = self.session.get(url, timeout=self.timeout)
        except requests.RequestException as e:
            self.errors.append(f"{urlparse(url).hostname}: {type(e).__name__}")
            return None
        if r.status_code != 200:
            self.errors.append(f"{urlparse(url).hostname} answered {r.status_code}")
            return None
        return r.content if len(r.content) <= MAX_BYTES else None

    def bases(self, os_: dict) -> list[str]:
        """The repositories of the release. Amazon Linux 2023 gives its current one in a mirror list: its first
        line is followed only when it stays on the host the list came from."""
        name, major = str(os_.get("id") or "").lower(), str(os_.get("version") or "").partition(".")[0]
        if name == "ol":
            return [repo.format(major=major) for repo in ORACLE]
        if "amzn" not in self._bases:
            self._bases["amzn"] = self._amazon()
        return self._bases["amzn"]

    def _amazon(self) -> list[str]:
        listed = self._get(AMAZON_2023)
        first = (listed or b"").decode("utf-8", "replace").strip().splitlines()[:1]
        if not first:
            return []
        if urlparse(first[0]).scheme != "https" or urlparse(first[0]).hostname != urlparse(AMAZON_2023).hostname:
            self.errors.append("the mirror list of Amazon Linux 2023 points to another host: not followed")
            return []
        return [first[0].rstrip("/") + "/"]

    def _updateinfo(self, base: str) -> bytes | None:
        """The updateinfo of a repository, decompressed, once its SHA-256 is the one repomd.xml gives."""
        index = self._get(urljoin(base, "repodata/repomd.xml"))
        if index is None:
            return None
        try:
            root = ElementTree.fromstring(index)
        except ElementTree.ParseError:
            self.errors.append(f"{urlparse(base).hostname}: repomd.xml is not XML")
            return None
        entry = next((d for d in root.iter(_REPO + "data") if d.get("type") == "updateinfo"), None)
        location = entry.find(_REPO + "location") if entry is not None else None
        checksum = entry.find(_REPO + "checksum") if entry is not None else None
        if location is None or checksum is None or checksum.get("type") != "sha256" or not checksum.text:
            self.errors.append(f"{urlparse(base).hostname}: the repository names no updateinfo with a SHA-256")
            return None
        href, want = location.get("href", ""), checksum.text.strip().lower()
        kept = self.cache / f"{want}{Path(href).suffix}" if self.cache else None
        packed = kept.read_bytes() if kept is not None and kept.exists() else None
        if packed is None or hashlib.sha256(packed).hexdigest() != want:     # no copy, or a damaged one
            packed = self._get(urljoin(base, href))
        if packed is None:
            return None
        if hashlib.sha256(packed).hexdigest() != want:
            self.errors.append(f"{urlparse(base).hostname}: the updateinfo does not have the checksum its "
                               "repository gives for it: not read")
            return None
        if kept is not None and (not kept.exists() or kept.read_bytes() != packed):
            kept.parent.mkdir(parents=True, exist_ok=True)
            kept.write_bytes(packed)
        try:
            unpack = {".gz": gzip.decompress, ".xz": lzma.decompress, ".bz2": bz2.decompress}.get(Path(href).suffix)
            if unpack is None and Path(href).suffix != ".xml":
                self.errors.append(f"{urlparse(base).hostname}: updateinfo compressed as {Path(href).suffix}: not read")
                return None
            return unpack(packed) if unpack else packed
        except (OSError, EOFError, lzma.LZMAError):
            self.errors.append(f"{urlparse(base).hostname}: the updateinfo could not be decompressed")
            return None

    def advisories(self, os_: dict, names: set[str]) -> dict[tuple[str, bool], list[dict]] | None:
        """(package name, is it a source package?) -> the security advisories that ship it ({id, title, severity,
        cves, evr}), for the names given. An advisory lists the binary packages it ships, and some repositories the
        source package too: the two are kept apart, a source and a binary may share a name and not a version.
        None when no repository of the release could be read."""
        out: dict[tuple[str, bool], list[dict]] = {}
        read = 0
        for base in self.bases(os_):
            if base not in self._read:
                self._read[base] = self._updateinfo(base)
            data = self._read[base]
            if data is None:
                continue
            try:
                for update in _updates(data):
                    shipped = _shipped(update, names)
                    if not shipped:
                        continue
                    entry = {"id": (update.findtext("id") or "").strip(),
                             "title": " ".join((update.findtext("title") or "").split()),
                             "severity": RATING.get((update.findtext("severity") or "").strip().lower()),
                             "cves": sorted({ref.get("id", "") for ref in update.iter("reference")
                                             if ref.get("type") == "cve" and ref.get("id")})}
                    for key, version in shipped.items():
                        out.setdefault(key, []).append({**entry, "evr": version})
            except ElementTree.ParseError:
                self.errors.append(f"{urlparse(base).hostname}: the updateinfo is not XML")
                self._read[base] = None
                continue
            read += 1
        return out if read else None


def _updates(data: bytes):
    """The security advisories of an updateinfo, one at a time (the file is tens of megabytes: it is not kept as
    a tree)."""
    for _event, element in ElementTree.iterparse(io.BytesIO(data), events=("end",)):
        if element.tag == "update":
            if element.get("type") == "security":
                yield element
            element.clear()


def _shipped(update, names: set[str]) -> dict[tuple[str, bool], tuple[int, str, str]]:
    """(name, is it a source package?) -> the highest (epoch, version, release) an advisory ships, for the names
    given. The packages of a module stream are left out."""
    shipped: dict[tuple[str, bool], tuple[int, str, str]] = {}
    for collection in update.iter("collection"):
        if collection.find("module") is not None:
            continue
        for package in collection.iter("package"):
            release = package.get("release") or ""
            if package.get("name") not in names or modular(release):
                continue
            epoch = package.get("epoch") or "0"
            found = (int(epoch) if epoch.isdigit() else 0, package.get("version") or "", release)
            key = (package.get("name"), package.get("arch") == "src")
            if key not in shipped or rpm_newer(found, shipped[key]):
                shipped[key] = found
    return shipped
