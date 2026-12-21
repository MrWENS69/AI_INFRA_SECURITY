"""New exploited CVEs against what runs, and what aisec can or cannot detect: the daily detection-gap check.

Two questions for every CVE that CISA added to KEV in the last ``days``:

1. **Does it run here?** The products found in the latest inventories (container images of pods and hosts, nginx,
   the operating system, AI workloads) are matched with the KEV vendor and product names. KEV lists no versions,
   so a match is a finding to check, not a confirmed vulnerability: it says which version was seen and where.
2. **Can aisec see it?** ``nuclei`` when a public nuclei template exists (``aisec scan nuclei`` finds it on sites),
   ``packages`` when a GitHub advisory exists (SBOM and image scans find it), otherwise a ``gap``: aisec has no
   automated detection yet. The daily run opens one ``detection-gap`` issue per gap and closes it once covered.

Reads the intel cache (``kev.json``, ``exploits.json``, ``ghsa.json``) and inventory files; nothing is fetched.
"""
from __future__ import annotations

import json
import re
from datetime import date, timedelta
from pathlib import Path

from aisec.ai import workloads as ai_workloads
from aisec.collectors.base import Context, as_list, last_output, register
from aisec.core.models import Finding, Severity, findings_document

FORMAT = "aisec-detection-gaps"
GENERIC = {"server", "client", "windows", "linux", "web", "cloud", "platform", "enterprise", "community", "edition",
           "manager", "management", "suite", "software", "system", "systems", "service", "services", "app",
           "application", "multiple", "products", "framework", "library", "core", "the", "and", "for", "of"}
# KEV names that differ from what inventories show
ALIASES = {"jupyternotebook": "jupyter", "jupyterlab": "jupyter", "jupyterhub": "jupyter", "kubernetes": "kubernetes",
           "nginxplus": "nginx", "apachetomcat": "tomcat", "tomcat": "tomcat", "gitlabce": "gitlab",
           "gitlabee": "gitlab", "confluenceserver": "confluence", "confluencedatacenter": "confluence"}

# aisec's detection domain: a KEV gap is worth an issue only when its product is something aisec fingerprints or
# inventories (or it actually runs in an inventory). Everything else (operating systems, browsers, network gear,
# industrial controllers, ERPs, phones) is a KEV entry, not an aisec detection gap. Keys are normalized (_norm),
# matched against a KEV entry's product words (kev_keys), so e.g. "Google Chromium" -> {chromium} stays out while
# "Apache Tomcat" -> {tomcat} and a Langflow CVE -> {langflow} stay in.
DOMAIN = {
    # AI apps and model servers aisec recon/scan recognizes
    "langflow", "mlflow", "ray", "jupyter", "jupyterlab", "notebook", "vllm", "ollama", "triton", "tgi",
    "textgenerationinference", "openwebui", "n8n", "flowise", "comfyui", "comfyuimanager", "gradio", "litellm",
    "weaviate", "qdrant", "chroma", "milvus", "localai", "kubeflow", "anythingllm", "lmstudio", "sglang", "llamacpp",
    # ML frameworks and supply-chain libraries aisec scans (models, AIBOM)
    "pytorch", "torch", "tensorflow", "keras", "huggingface", "transformers", "langchain", "llamaindex", "onnx",
    "onnxruntime", "vectordb", "pymilvus", "safetensors", "gguf",
    # MCP / agent frameworks
    "mcp", "modelcontextprotocol", "autogen", "crewai", "llamastack",
    # CMS aisec detects with advisories
    "wordpress", "drupal", "joomla",
    # Kubernetes / container ecosystem aisec inventories
    "kubernetes", "kubelet", "kubeapiserver", "etcd", "containerd", "docker", "runc", "moby", "calico", "cilium",
    "istio", "argocd", "argo", "helm", "ingressnginx", "kyverno", "kubescape",
    # cloud AI/compute surfaces aisec reasons about
    "bedrock", "sagemaker", "vertexai",
}


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


def kev_keys(entry: dict) -> set[str]:
    """Names under which a KEV entry may appear in an inventory: the product, joined and per significant word."""
    product = entry.get("product", "")
    keys = {_norm(product)}
    keys |= {w for w in (_norm(x) for x in re.split(r"[\s/,()-]+", product)) if len(w) >= 3 and w not in GENERIC}
    keys = {ALIASES.get(k, k) for k in keys if k}
    return keys - GENERIC


def _image_names(image: str) -> tuple[set[str], str]:
    repo = ai_workloads.repository(image)
    name = image.split("@", 1)[0]
    tag = name.rpartition(":")[2] if ":" in name.rsplit("/", 1)[-1] else ""
    names = {_norm(p) for p in repo.split("/")} | {_norm(repo.split("/")[-1].split("-")[0])}
    return {n for n in names if len(n) >= 3}, tag


def products(inventories: list[dict]) -> list[dict]:
    """{"names": {...}, "product": label, "version": str, "where": str} for everything the inventories show."""
    found: list[dict] = []

    def add(names: set[str], label: str, version: str, where: str) -> None:
        found.append({"names": {ALIASES.get(n, n) for n in names}, "product": label, "version": version or "",
                      "where": where})

    for inv in inventories:
        fmt = inv.get("format", "")
        if inv.get("pods") is not None:                                   # Kubernetes inventory
            cluster = inv.get("cluster") if isinstance(inv.get("cluster"), str) else "cluster"
            cluster = cluster or "cluster"
            for pod in inv.get("pods") or []:
                for image in pod.get("images") or []:
                    names, tag = _image_names(image)
                    add(names, ai_workloads.repository(image), tag, f"{cluster}: pod {pod.get('namespace')}/{pod.get('name')}")
                workload = ai_workloads.classify(pod)
                if workload:
                    add({_norm(workload.key), _norm(workload.name)}, workload.name, "",
                        f"{cluster}: pod {pod.get('namespace')}/{pod.get('name')}")
        if fmt == "aisec-host-inventory":
            host = inv.get("host", "host")
            os_ = inv.get("os") or {}
            if os_.get("id"):
                add({_norm(os_["id"])}, os_.get("name") or os_["id"], os_.get("version", ""), f"host {host}")
            nginx = inv.get("nginx") or {}
            if nginx:
                add({"nginx"}, "nginx", nginx.get("version", ""), f"host {host}")
            for engine in ("podman", "docker"):
                for c in (inv.get(engine) or {}).get("containers") or []:
                    names, tag = _image_names(c.get("image", ""))
                    add(names, ai_workloads.repository(c.get("image", "")), tag, f"host {host}: {engine} {c.get('name')}")
    return found


def recent_kev(kev: dict, days: int, today: date | None = None) -> list[dict]:
    since = (today or date.today()) - timedelta(days=days)
    out = []
    for v in kev.get("vulnerabilities") or []:
        try:
            added = date.fromisoformat(v.get("dateAdded", ""))
        except ValueError:
            continue
        if added >= since:
            out.append(v)
    return sorted(out, key=lambda v: (v.get("dateAdded", ""), v.get("cveID", "")), reverse=True)


def coverage(cve: str, exploits: dict, ghsa: dict) -> list[str]:
    covered = []
    if (exploits.get(cve) or {}).get("nuclei"):
        covered.append("nuclei")
    if cve in ghsa:
        covered.append("packages")
    return covered


def analyze(intel_dir: str | Path, inventories: list[dict], days: int = 30, today: date | None = None) -> dict:
    cache = Path(intel_dir)
    load = lambda name, default: json.loads((cache / name).read_text()) if (cache / name).is_file() else default  # noqa: E731
    kev, exploits, ghsa = load("kev.json", {}), load("exploits.json", {}), load("ghsa.json", {}).get("cves", {})
    inventory_products = products(inventories)
    entries, matches = [], []
    for v in recent_kev(kev, days, today):
        cve = v.get("cveID", "")
        covered = coverage(cve, exploits, ghsa)
        keys = kev_keys(v)
        hits = [p for p in inventory_products if keys & p["names"]]
        in_scope = bool(hits) or bool(keys & DOMAIN)
        entry = {"cve": cve, "vendor": v.get("vendorProject", ""), "product": v.get("product", ""),
                 "name": v.get("vulnerabilityName", ""), "added": v.get("dateAdded", ""),
                 "due": v.get("dueDate", ""), "action": v.get("requiredAction", ""),
                 "ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
                 "description": v.get("shortDescription", ""), "coverage": covered or ["gap"],
                 "in_scope": in_scope,
                 "metasploit": (exploits.get(cve) or {}).get("metasploit", []),
                 "runs_here": [{"product": h["product"], "version": h["version"], "where": h["where"]} for h in hits]}
        entries.append(entry)
        matches += [(entry, h) for h in hits]
    gaps = [e for e in entries if e["coverage"] == ["gap"] and e["in_scope"]]
    out_of_scope = sum(1 for e in entries if e["coverage"] == ["gap"] and not e["in_scope"])
    return {"format": FORMAT, "days": days, "kev_recent": len(entries),
            "gaps": gaps, "out_of_scope_gaps": out_of_scope, "entries": entries,
            "findings": [f.to_dict() for f in match_findings(matches)]}


def match_findings(matches: list[tuple[dict, dict]]) -> list[Finding]:
    out = []
    for entry, hit in matches:
        version = f" {hit['version']}" if hit["version"] else ""
        out.append(Finding(
            source="detection-gaps", rule_id=f"kev-product-runs-here:{entry['cve']}",
            title=f"{entry['cve']} ({entry['vendor']} {entry['product']}) is exploited in the wild, and "
                  f"{hit['product']}{version} runs here",
            severity=Severity.CRITICAL if entry["ransomware"] else Severity.HIGH,
            resource=hit["where"], location=hit["where"], cves=[entry["cve"]], category="sca",
            description=(f"CISA added {entry['cve']} to KEV on {entry['added']}: {entry['description']} "
                         f"KEV lists no versions: check whether {hit['product']}{version} is affected."),
            remediation=entry["action"] or "Apply the vendor's update or mitigation.",
            tags=["kev", "detection-gaps"] + (["ransomware"] if entry["ransomware"] else []),
            references=[f"https://nvd.nist.gov/vuln/detail/{entry['cve']}"],
            raw={"kev_added": entry["added"], "kev_due": entry["due"], "version_seen": hit["version"]}))
    return out


def summary(result: dict) -> str:
    """Markdown for the job summary of the daily run (scanner and KEV text neutralized)."""
    from aisec.core.sanitize import md_inline

    entries, gaps = result["entries"], result["gaps"]
    lines = ["## Detection gaps", "",
             f"{len(entries)} CVE(s) added to CISA KEV in the last {result['days']} days: "
             f"{sum('nuclei' in e['coverage'] for e in entries)} with a nuclei template, "
             f"{sum('packages' in e['coverage'] for e in entries)} with a package advisory, "
             f"**{len(gaps)} relevant gap(s) aisec cannot detect yet** "
             f"({result.get('out_of_scope_gaps', 0)} outside aisec's scope); "
             f"{len(result['findings'])} match(es) with the inventories."]
    if entries:
        lines += ["", "| CVE | Product | Added | Detection | Runs here |", "|---|---|---|---|---|"]
        for e in entries[:50]:
            runs = ", ".join(f"{r['product']} {r['version']}".strip() for r in e["runs_here"][:3]) or "-"
            lines.append(f"| {md_inline(e['cve'])} | {md_inline(e['vendor'] + ' ' + e['product'], 60)} | "
                         f"{md_inline(e['added'])} | {', '.join(e['coverage'])} | {md_inline(runs, 80)} |")
    return "\n".join(lines) + "\n"


def gap_issue(entry: dict) -> tuple[str, str]:
    """(title, body) of the detection-gap issue of one CVE."""
    from aisec.core.sanitize import md_inline

    title = f"Detection gap: {entry['cve']} ({entry['vendor']} {entry['product']})"[:200]
    msf = ", ".join(entry["metasploit"][:3]) or "none known"
    body = "\n".join([
        f"CISA added **{md_inline(entry['cve'])}** to KEV on {md_inline(entry['added'])}"
        + (" (used in ransomware campaigns)" if entry["ransomware"] else "") + ".",
        "", f"> {md_inline(entry['description'], 600)}", "",
        f"- Vendor / product: {md_inline(entry['vendor'])} / {md_inline(entry['product'])}",
        f"- Required action (CISA): {md_inline(entry['action'], 300)}",
        f"- Public exploit modules: {md_inline(msf, 200)}",
        "- aisec coverage: no nuclei template, no package advisory: nothing in aisec detects it today.",
        "", "**Ways to close the gap** (a detection is merged only after it passes the labs, positive and negative):",
        "- a version check where the product shows its version (recon-host, recon-web, an image tag in the inventories)",
        "- a nuclei template if the product answers over HTTP (and a lab target that reproduces the banner)",
        "- a Kyverno / Custodian policy or a remediation entry if a configuration change mitigates it",
        "", "This issue closes by itself when a nuclei template or a package advisory appears (daily run).",
        "", "---", "_Opened by the daily detection-gap check (`aisec research gaps`)_"])
    return title, body


def load_inventories(paths: list[str | Path]) -> list[dict]:
    out = []
    for p in paths:
        try:
            data = json.loads(Path(p).read_text())
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            out.append(data)
    return out


@register("kev-match", keys={"inventories_from", "inventories", "days"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``kev-match``: CVEs added to KEV in the last ``days`` (default 30) against the products in the last output of
    the collectors named in ``inventories_from`` (recon-k8s, recon-host...) and in ``inventories`` files."""
    files = [last_output(ctx.kb, name) for name in as_list(spec.get("inventories_from"))]
    files = [f for f in files if f] + [Path(p) for p in as_list(spec.get("inventories"))]
    result = analyze(ctx.intel_dir, load_inventories(files), days=int(spec.get("days", 30)))
    ctx.out.write_text(json.dumps(findings_document([Finding.from_dict(f) for f in result["findings"]],
                                                    gaps=len(result["gaps"]), kev_recent=result["kev_recent"]),
                                  default=str))
    return ctx.out
