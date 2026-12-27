"""OpenVEX: statements that a vulnerability does not affect a product, so it stops coming back every cycle.

Scanners report CVEs in code that is never loaded. Teams record that once in a VEX document (OpenVEX,
https://openvex.dev); aisec reads those documents and applies them to the findings of each cycle:

- ``not_affected`` / ``fixed`` for a matching product: the finding is set aside (KB status ``vex-not-affected``),
  with the justification logged; it is still recorded, so it is not reported as "resolved" either.
- ``under_investigation`` / ``affected``: the finding stays, with the statement shown in triage.
- A CVE listed in CISA KEV is always reported, with the statement shown: a wrong VEX must not hide a vulnerability
  that is exploited in the wild.

Products are matched by package URL (type, namespace, name, and version when the statement gives one; qualifiers
ignored) or by container image (``pkg:oci`` or an image reference, optionally narrowed to ``subcomponents``).
When several statements match, the most recent one wins (statement timestamp, then document timestamp).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable
from urllib.parse import unquote

from aisec.core.models import Finding
from aisec.core.targets import BadTarget, read_json

SUPPRESS = ("not_affected", "fixed")
STATUSES = ("not_affected", "affected", "fixed", "under_investigation")


@dataclass
class Statement:
    vulns: set[str]
    products: list[dict]
    status: str
    justification: str = ""
    impact_statement: str = ""
    action_statement: str = ""
    timestamp: str = ""
    document: str = ""
    author: str = ""
    order: int = 0

    def summary(self) -> dict:
        return {"status": self.status, "justification": self.justification,
                "impact_statement": self.impact_statement[:300], "action_statement": self.action_statement[:300],
                "document": self.document, "author": self.author, "timestamp": self.timestamp}


@dataclass
class VexResult:
    suppressed: list[Finding] = field(default_factory=list)      # not_affected / fixed, not in KEV
    kev_override: list[Finding] = field(default_factory=list)    # not_affected / fixed, but exploited in the wild
    annotated: list[Finding] = field(default_factory=list)       # under_investigation / affected

    def summary(self) -> dict:
        return {"not_affected": len(self.suppressed), "kev_override": len(self.kev_override),
                "other_statements": len(self.annotated)}


# ---------------------------------------------------------------- loading
def _ids(vuln) -> set[str]:
    if isinstance(vuln, str):
        return {vuln.upper()}
    if isinstance(vuln, dict):
        out = {str(v).upper() for v in (vuln.get("name"), vuln.get("@id")) if v}
        out |= {str(a).upper() for a in vuln.get("aliases") or []}
        return {i.rsplit("/", 1)[-1] if i.startswith("HTTP") else i for i in out}
    return set()


def _product(p) -> dict | None:
    if isinstance(p, str):
        return {"id": p, "subcomponents": []}
    if isinstance(p, dict):
        pid = p.get("@id") or (p.get("identifiers") or {}).get("purl") or ""
        subs = [s if isinstance(s, str) else (s.get("@id") or (s.get("identifiers") or {}).get("purl") or "")
                for s in p.get("subcomponents") or []]
        return {"id": str(pid), "subcomponents": [s for s in subs if s]} if pid else None
    return None


def load_documents(paths: Iterable[str | Path]) -> list[Statement]:
    """Statements of every OpenVEX document given (files, or folders of *.json)."""
    files: list[Path] = []
    for p in map(Path, paths):
        files += sorted(p.glob("*.json")) if p.is_dir() else [p]
    statements: list[Statement] = []
    for f in files:
        doc = read_json(f)
        if not isinstance(doc, dict) or not str(doc.get("@context", "")).startswith("https://openvex.dev/ns"):
            raise BadTarget(f"{f}: not an OpenVEX document (@context)")
        for s in doc.get("statements") or []:
            status = str(s.get("status", "")).lower()
            if status not in STATUSES:
                raise BadTarget(f"{f}: unknown VEX status {status!r}")
            products = [x for x in (_product(p) for p in s.get("products") or []) if x]
            statements.append(Statement(
                vulns=_ids(s.get("vulnerability")), products=products, status=status,
                justification=str(s.get("justification") or ""), impact_statement=str(s.get("impact_statement") or ""),
                action_statement=str(s.get("action_statement") or ""),
                timestamp=str(s.get("timestamp") or s.get("last_updated") or doc.get("last_updated")
                              or doc.get("timestamp") or ""),
                document=str(f), author=str(doc.get("author") or ""), order=len(statements)))
    return statements


# ---------------------------------------------------------------- matching
def purl_key(purl: str) -> tuple[str, str, str | None] | None:
    """pkg:npm/%40scope/name@1.0?x=y -> ("npm", "@scope/name", "1.0"); no version -> None."""
    if not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("#", 1)[0].split("?", 1)[0]
    kind, _, rest = body.partition("/")
    name, version = rest, None
    at = rest.rfind("@")
    if at > 0:
        name, version = rest[:at], unquote(rest[at + 1:])
    return kind.lower(), unquote(name).lower(), version


def _finding_package(f: Finding) -> tuple[set[str], str | None, list[str]]:
    """Names the finding's package may go by, its version, and the purls the scanner gave."""
    raw = f.raw if isinstance(f.raw, dict) else {}
    purls = [p for p in ((raw.get("PkgIdentifier") or {}).get("PURL"), raw.get("purl"),
                         (raw.get("package") or {}).get("purl") if isinstance(raw.get("package"), dict) else None) if p]
    name, version = f.resource, None
    at = f.resource.rfind("@")
    if at > 0:
        name, version = f.resource[:at], f.resource[at + 1:]
    names = {name.lower()}
    for p in purls:
        key = purl_key(p)
        if key:
            names.add(key[1])
            version = version or key[2]
    return names, version, purls


def _package_matches(purl: str, f: Finding) -> bool:
    key = purl_key(purl)
    if not key:
        return False
    kind, name, version = key
    names, f_version, f_purls = _finding_package(f)
    for p in f_purls:                      # same ecosystem when the scanner says which one
        fk = purl_key(p)
        if fk and fk[0] != kind:
            return False
    short = name.rsplit("/", 1)[-1]
    if name not in names and not (kind in ("deb", "apk", "rpm", "golang", "maven") and short in names):
        return False
    return version is None or version == f_version


def _image_of(product_id: str) -> str | None:
    if product_id.startswith("pkg:oci/"):
        body, _, query = product_id[8:].partition("?")
        name, _, digest = body.partition("@")
        q = dict(kv.split("=", 1) for kv in query.split("&") if "=" in kv)
        repo = unquote(q.get("repository_url", "")) or unquote(name)
        tag = unquote(q.get("tag", ""))
        return f"{repo}:{tag}" if tag else (f"{repo}@{unquote(digest)}" if digest else repo)
    if product_id.startswith("pkg:"):
        return None
    return product_id


def _image_matches(image: str, f: Finding) -> bool:
    target = re.sub(r"\s+\(.*\)$", "", f.location or "").strip()   # "nginx:1.27 (debian 12.5)" -> "nginx:1.27"
    if not target:
        return False

    def strip(ref: str) -> str:
        ref = ref.split("@", 1)[0]
        last = ref.rsplit("/", 1)[-1]
        return ref[: -(len(last) - last.index(":"))] if ":" in last else ref

    if target == image or target.split("@", 1)[0] == image.split("@", 1)[0]:
        return True
    has_tag = ":" in image.rsplit("/", 1)[-1] or "@" in image
    return not has_tag and strip(target) == image


def product_matches(product: dict, f: Finding) -> bool:
    pid = product["id"]
    if pid.startswith("pkg:") and not pid.startswith("pkg:oci/"):
        return _package_matches(pid, f)
    image = _image_of(pid)
    if not image or not _image_matches(image, f):
        return False
    subs = product.get("subcomponents") or []
    return not subs or any(_package_matches(s, f) for s in subs)


def _finding_vulns(f: Finding) -> set[str]:
    out = {c.upper() for c in f.cves or []}
    if re.match(r"^(CVE|GHSA|OSV|PYSEC|RUSTSEC|GO)-", f.rule_id or "", re.I):
        out.add(f.rule_id.upper())
    aliases = (f.raw or {}).get("aliases") if isinstance(f.raw, dict) else None
    out |= {str(a).upper() for a in aliases or []}
    return out


def statement_for(f: Finding, statements: list[Statement]) -> Statement | None:
    vulns = _finding_vulns(f)
    if not vulns:
        return None
    hits = [s for s in statements if s.vulns & vulns and any(product_matches(p, f) for p in s.products)]
    return max(hits, key=lambda s: (s.timestamp, s.order)) if hits else None


def apply(findings: list[Finding], statements: list[Statement],
          is_kev: Callable[[list[str]], bool] = lambda cves: False) -> VexResult:
    """Annotate findings with the statement that applies to them (``raw["vex"]``) and sort them out."""
    result = VexResult()
    for f in findings:
        s = statement_for(f, statements)
        if not s:
            continue
        f.raw["vex"] = s.summary()
        if s.status in SUPPRESS:
            if f.cves and is_kev(f.cves):
                f.raw["vex"]["kev_override"] = True
                result.kev_override.append(f)
            else:
                result.suppressed.append(f)
        else:
            result.annotated.append(f)
    return result
