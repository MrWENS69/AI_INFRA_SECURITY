"""Host packages of rpm distributions OSV has no advisories for: the distribution's own repository advisories.

An rpm repository publishes its security advisories as metadata (``repodata/updateinfo.xml``, named in
``repomd.xml`` with its checksum): what ``dnf updateinfo`` reads on the host. Amazon Linux, Oracle Linux and Fedora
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
import re
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests
from defusedxml import ElementTree

from aisec.core import net
from aisec.core.models import Severity
from aisec.core.package_versions import rpm_newer

# Amazon Linux gives its current repository in a mirror list (release -> the list)
AMAZON_2023 = "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list"
AMAZON_2 = "https://cdn.amazonlinux.com/2/core/latest/x86_64/mirror.list"
AMAZON = {"2023": AMAZON_2023, "2": AMAZON_2}
# Oracle Linux: the two repositories a default installation has enabled, as yum.oracle.com lays them out (release
# 7 has one)
ORACLE = ("https://yum.oracle.com/repo/OracleLinux/OL{major}/baseos/latest/x86_64/",
          "https://yum.oracle.com/repo/OracleLinux/OL{major}/appstream/x86_64/")
ORACLE_7 = ("https://yum.oracle.com/repo/OracleLinux/OL7/latest/x86_64/",)
ORACLE_RELEASES = {"7", "8", "9", "10"}
# Fedora: the updates repository of a release, while the release is on the download server (an archived release
# answers 404 there, and that is what the output says)
FEDORA = "https://dl.fedoraproject.org/pub/fedora/linux/updates/{major}/Everything/x86_64/"
# Where the module builds of a release are listed (its AppStream repository's modules.yaml): each build with its
# stream and the packages it is made of. Read to give a stream to an advisory whose title names none. Red Hat's
# own repositories need an entitlement: not read.
MODULE_REPOS = {"almalinux": "https://repo.almalinux.org/almalinux/{major}/AppStream/x86_64/os/",
                "rocky": "https://dl.rockylinux.org/pub/rocky/{major}/AppStream/x86_64/os/"}
# ".module_el8.10.0+3871+342e2c2f" (AlmaLinux), ".module+el8.10.0+1839+f1f156ae" (Rocky Linux, Red Hat): the tag
# every package of one module build carries in its release
BUILD_TAG = re.compile(r"\.module[_+][\w.]+\+\d+\+\w+")
# the distribution's own rating of an advisory
RATING = {"critical": Severity.CRITICAL, "important": Severity.HIGH, "medium": Severity.MEDIUM,
          "moderate": Severity.MEDIUM, "low": Severity.LOW}
MAX_BYTES = 200 * 1024 * 1024      # an updateinfo larger than this is not read
_REPO = "{http://linux.duke.edu/metadata/repo}"
# the checksum a repository index gives for a file -> the hashlib name. The index and the file come from the same
# server over HTTPS: the checksum says the file is the one the index describes, whole. SHA-256 everywhere but on
# Oracle Linux 7, whose index only has a SHA-1.
CHECKSUMS = {"sha256": "sha256", "sha512": "sha512", "sha1": "sha1", "sha": "sha1"}
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def _zstd(packed: bytes) -> bytes:
    """Fedora compresses its metadata with zstd: read with Python's own module (3.14) or the zstandard package."""
    try:
        from compression import zstd
        return zstd.decompress(packed)
    except ImportError:
        import zstandard
        return zstandard.ZstdDecompressor().stream_reader(io.BytesIO(packed)).read()


def modular(release: str) -> bool:
    """Was this package built for a module stream (AppStream modules of release 8 and 9)? Its release then carries
    ``.module`` (``9.module+el8.3.0+7824+e0098946``). Such a package is offered only when its stream is enabled:
    it is compared with the advisories of its own stream when the host says which one that is (rpm's modularity
    label of the installed package), and with nothing otherwise."""
    return ".module" in release


def label(os_: dict | None) -> str | None:
    """What the advisories of a release are called here ("Amazon Linux 2023"), or None when its repositories are
    not among the ones read."""
    name, version = str((os_ or {}).get("id") or "").lower(), str((os_ or {}).get("version") or "")
    major = version.partition(".")[0]
    if name == "amzn" and version in AMAZON:
        return f"Amazon Linux {version}"
    if name == "ol" and major in ORACLE_RELEASES:
        return f"Oracle Linux {major}"
    if name == "fedora" and major.isdigit():
        return f"Fedora {major}"
    return None


class Repositories:
    """The security advisories of a distribution's public repositories. ``cache_dir``: where a downloaded
    updateinfo is kept, under the checksum its repository gives for it; ``errors`` says what could not be read."""

    def __init__(self, session: requests.Session | None = None, cache_dir: str | Path | None = None, timeout: int = 60):
        self.session = session or net.Session()
        self.cache = Path(cache_dir) if cache_dir else None
        self.timeout = timeout
        self.errors: list[str] = []
        self.requests: list[str] = []       # every URL asked: none of them carries anything about the host
        self._read: dict[str, bytes | None] = {}    # repository -> its updateinfo, read once
        self._bases: dict[str, list[str]] = {}      # release -> its repositories, looked for once
        self._until: dict[str, str] = {}            # repository -> the date of its latest security advisory
        self._sha1: set[str] = set()                # repositories whose index only gives a SHA-1 for the file
        self._builds: dict[str, dict[str, set[str]] | None] = {}    # repository -> its module builds, read once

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
        """The repositories of the release. Amazon Linux gives its current one in a mirror list: its first line
        is followed only when it stays on the host the list came from."""
        name, version = str(os_.get("id") or "").lower(), str(os_.get("version") or "")
        major = version.partition(".")[0]
        if name == "ol":
            return [repo.format(major=major) for repo in (ORACLE_7 if major == "7" else ORACLE)]
        if name == "fedora":
            return [FEDORA.format(major=major)]
        if version not in self._bases:
            self._bases[version] = self._amazon(version)
        return self._bases[version]

    def _amazon(self, version: str) -> list[str]:
        listed = self._get(AMAZON[version])
        first = (listed or b"").decode("utf-8", "replace").strip().splitlines()[:1]
        if not first:
            return []
        if urlparse(first[0]).scheme != "https" or urlparse(first[0]).hostname != urlparse(AMAZON[version]).hostname:
            self.errors.append(f"the mirror list of Amazon Linux {version} points to another host: not followed")
            return []
        return [first[0].rstrip("/") + "/"]

    def _updateinfo(self, base: str) -> bytes | None:
        """The updateinfo of a repository, decompressed, once its SHA-256 is the one repomd.xml gives."""
        return self._metadata(base, "updateinfo", "updateinfo")

    def module_builds(self, os_: dict | None) -> dict[str, set[str]] | None:
        """Build tag -> the module streams ("ruby:2.5") whose builds, in the release's repository, hold a package
        with that tag. None when the distribution has no module metadata aisec reads, or it could not be read
        (``errors`` says why). The metadata lists the builds the repository holds now: an older build is not in
        it."""
        name = str((os_ or {}).get("id") or "").lower()
        major = str((os_ or {}).get("version") or "").partition(".")[0]
        if name not in MODULE_REPOS or not major.isdigit():
            return None
        base = MODULE_REPOS[name].format(major=major)
        if base not in self._builds:
            self._builds[base] = self._module_builds(base)
        return self._builds[base]

    def _module_builds(self, base: str) -> dict[str, set[str]] | None:
        data = self._metadata(base, "modules", "module metadata")
        if data is None:
            return None
        import yaml

        builds: dict[str, set[str]] = {}
        try:
            for doc in yaml.load_all(data, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
                if not isinstance(doc, dict) or doc.get("document") != "modulemd":
                    continue
                module = doc.get("data") or {}
                if not module.get("name") or module.get("stream") is None:
                    continue
                for rpm in (module.get("artifacts") or {}).get("rpms") or []:
                    tag = BUILD_TAG.search(str(rpm))
                    if tag:
                        builds.setdefault(tag.group(0), set()).add(f"{module['name']}:{module['stream']}")
        except yaml.YAMLError:
            self.errors.append(f"{urlparse(base).hostname}: the module metadata is not YAML")
            return None
        return builds

    def _metadata(self, base: str, kind: str, what: str) -> bytes | None:
        """One file of a repository's metadata (``kind``: its type in repomd.xml), decompressed, once its checksum
        is the one repomd.xml gives. ``what``: how it is named in ``errors``."""
        index = self._get(urljoin(base, "repodata/repomd.xml"))
        if index is None:
            return None
        try:
            root = ElementTree.fromstring(index)
        except ElementTree.ParseError:
            self.errors.append(f"{urlparse(base).hostname}: repomd.xml is not XML")
            return None
        entry = next((d for d in root.iter(_REPO + "data") if d.get("type") == kind), None)
        location = entry.find(_REPO + "location") if entry is not None else None
        checksum = entry.find(_REPO + "checksum") if entry is not None else None
        kind = CHECKSUMS.get(checksum.get("type") or "") if checksum is not None else None
        if location is None or kind is None or not (checksum.text or "").strip():
            self.errors.append(f"{urlparse(base).hostname}: the repository names no {what} with a checksum "
                               "that can be checked")
            return None
        if kind == "sha1":      # the index of an old release gives nothing stronger: checked, and said
            self._sha1.add(base)
        href, want = location.get("href", ""), checksum.text.strip().lower()
        kept = self.cache / f"{want}{Path(href).suffix}" if self.cache else None
        packed = kept.read_bytes() if kept is not None and kept.exists() else None
        if packed is None or hashlib.new(kind, packed).hexdigest() != want:     # no copy, or a damaged one
            packed = self._get(urljoin(base, href))
        if packed is None:
            return None
        if hashlib.new(kind, packed).hexdigest() != want:
            self.errors.append(f"{urlparse(base).hostname}: the {what} does not have the checksum its "
                               "repository gives for it: not read")
            return None
        if kept is not None and (not kept.exists() or kept.read_bytes() != packed):
            kept.parent.mkdir(parents=True, exist_ok=True)
            kept.write_bytes(packed)
        try:
            unpack = {".gz": gzip.decompress, ".xz": lzma.decompress, ".bz2": bz2.decompress,
                      ".zst": _zstd}.get(Path(href).suffix)
            if unpack is None and Path(href).suffix not in (".xml", ".yaml"):
                self.errors.append(f"{urlparse(base).hostname}: {what} compressed as {Path(href).suffix}: not read")
                return None
            return unpack(packed) if unpack else packed
        except ImportError:
            self.errors.append(f"{urlparse(base).hostname}: the {what} is compressed with zstd, which needs "
                               "Python 3.14 or the zstandard package")
            return None
        except Exception:      # noqa: BLE001 - a codec's own error type: a file that does not decompress is not read
            self.errors.append(f"{urlparse(base).hostname}: the {what} could not be decompressed")
            return None

    def advisories(self, os_: dict, names: set[str], streams: frozenset[str] = frozenset()
                   ) -> dict[tuple[str, bool], list[dict]] | None:
        """(package name, is it a source package?) -> the security advisories that ship it ({id, title, severity,
        cves, evr, module}), for the names given. An advisory lists the binary packages it ships, and some
        repositories the source package too: the two are kept apart, a source and a binary may share a name and not
        a version. ``module`` is None, or the module stream the package was built for ("nodejs:20"): the advisories
        of a module are read for the ``streams`` given only. None when no repository of the release could be read."""
        out: dict[tuple[str, bool], list[dict]] = {}
        read = 0
        for base in self.bases(os_):
            if base not in self._read:
                self._read[base] = self._updateinfo(base)
            data = self._read[base]
            if data is None:
                continue
            try:
                latest = ""
                for update in _updates(data):
                    issued = update.find("issued")
                    latest = max(latest, (issued.get("date") or "")[:10] if issued is not None else "")
                    shipped = _shipped(update, names, streams)
                    if not shipped:
                        continue
                    entry = {"id": (update.findtext("id") or "").strip(),
                             "title": " ".join((update.findtext("title") or "").split()),
                             "severity": RATING.get((update.findtext("severity") or "").strip().lower()),
                             # a reference of type cve, or (Fedora) the CVE named in the title of a bug report
                             "cves": sorted({cve for ref in update.iter("reference") for cve in _CVE.findall(
                                 f"{ref.get('id', '') if ref.get('type') == 'cve' else ''} {ref.get('title', '')}")})}
                    for (name, source, stream), version in shipped.items():
                        out.setdefault((name, source), []).append({**entry, "evr": version, "module": stream})
            except ElementTree.ParseError:
                self.errors.append(f"{urlparse(base).hostname}: the updateinfo is not XML")
                self._read[base] = None
                continue
            read += 1
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}", latest):
                self._until[base] = latest
        return out if read else None

    def sha1_only(self, os_: dict) -> bool:
        """Was a file of the release checked against a SHA-1, for want of a stronger checksum in its index?"""
        return any(base in self._sha1 for base in self.bases(os_))

    def until(self, os_: dict) -> str:
        """The date of the latest security advisory read for the release ("" when none): a repository that is no
        longer fed shows here."""
        return max((self._until.get(base, "") for base in self.bases(os_)), default="")


def _updates(data: bytes):
    """The security advisories of an updateinfo, one at a time (the file is tens of megabytes: it is not kept as
    a tree)."""
    for _event, element in ElementTree.iterparse(io.BytesIO(data), events=("end",)):
        if element.tag == "update":
            if element.get("type") == "security":
                yield element
            element.clear()


def _shipped(update, names: set[str], streams: frozenset[str] = frozenset()
             ) -> dict[tuple[str, bool, str | None], tuple[int, str, str]]:
    """(name, is it a source package?, its module stream or None) -> the highest (epoch, version, release) an
    advisory ships, for the names given. A collection that names a module (``<module name="nodejs" stream="20"``)
    holds the packages built for that stream: it is read when ``streams`` has it ("nodejs:20"), and left out
    otherwise. Outside such a collection, a package whose release says it was built for a module is left out: the
    advisory does not say there for which stream (Oracle lists the source packages of a module that way)."""
    shipped: dict[tuple[str, bool, str | None], tuple[int, str, str]] = {}
    for collection in update.iter("collection"):
        module = collection.find("module")
        stream = None if module is None else f"{module.get('name') or ''}:{module.get('stream') or ''}"
        if stream is not None and stream not in streams:
            continue
        for package in collection.iter("package"):
            release = package.get("release") or ""
            if package.get("name") not in names or (stream is None and modular(release)):
                continue
            epoch = package.get("epoch") or "0"
            found = (int(epoch) if epoch.isdigit() else 0, package.get("version") or "", release)
            key = (package.get("name"), package.get("arch") == "src", stream)
            if key not in shipped or rpm_newer(found, shipped[key]):
                shipped[key] = found
    return shipped
