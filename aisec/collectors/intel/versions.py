"""``aisec research versions``: every product the inventories show with a version, looked up for known
vulnerabilities (collector ``version-match``).

One pass over any mix of inventories (sites and hosts seen from outside, Kubernetes pods, containers on a host):
each product with a version is mapped to its package in OSV.dev, and the advisories that affect that exact
version come back grouped per product, with what is exploited in the wild (CISA KEV) first. A product seen in
several places is one finding that lists them.

Only package names and versions leave the machine, never an address or a resource name.

The packages installed on a host (``aisec recon host`` lists them) are looked up too, under the distribution's
own ecosystem: see ``aisec.collectors.intel.packages``.

What is looked up among products: those of ``SOFTWARE``. Each entry names the package OSV files the product under, and was
checked against api.osv.dev with an old version. A product that is not in the table is not guessed: it is
listed under ``not_looked_up`` in the output, so the coverage is visible. So is an image whose tag is not an
exact version (``traefik:v2.10`` follows the latest 2.10.x). Not covered here: the packages inside
container images and language dependencies (``aisec scan image``, the ``sbom`` collector), WordPress plugins and themes
(``aisec recon web --advisories``), and managed control planes (GKE, AKS and EKS versions carry the provider's
own patches).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from aisec.ai import workloads as ai_workloads
from aisec.collectors.base import Context, inventories_of, register
from aisec.collectors.intel import cpe, jenkins_warnings, windows_updates
from aisec.collectors.intel.packages import host_findings
from aisec.collectors.intel.updateinfo import Repositories
from aisec.core.advisories import component_finding, mark_kev, osv_advisories
from aisec.core.intel import ThreatIntel
from aisec.core.models import Finding, findings_document
from aisec.core.msrc import MsrcClient
from aisec.core.nvd import NvdClient
from aisec.core.osv import OsvClient
from aisec.core.targets import read_inventories

RULE = "component-vulnerable-version"
# product -> (label, package in OSV, image repositories without the registry host).
# In a Go module path, {vN} is the major-version suffix ("/v2", "/v3"; nothing for 0.x and 1.x).
SOFTWARE: dict[str, tuple[str, str, tuple[str, ...]]] = {
    # AI services, model servers and ML platforms
    "ollama": ("Ollama", "pkg:golang/github.com/ollama/ollama@v{v}", ("ollama/ollama",)),
    "open-webui": ("Open WebUI", "pkg:pypi/open-webui@{v}", ("open-webui/open-webui",)),
    "mlflow": ("MLflow", "pkg:pypi/mlflow@{v}", ("mlflow/mlflow", "bitnami/mlflow")),
    "ray": ("Ray", "pkg:pypi/ray@{v}", ("rayproject/ray", "rayproject/ray-ml")),
    "langflow": ("Langflow", "pkg:pypi/langflow@{v}", ("langflowai/langflow",)),
    "litellm": ("LiteLLM", "pkg:pypi/litellm@{v}", ("berriai/litellm", "litellm/litellm")),
    "vllm": ("vLLM", "pkg:pypi/vllm@{v}", ("vllm/vllm-openai",)),
    "gradio": ("Gradio", "pkg:pypi/gradio@{v}", ()),
    "jupyter": ("Jupyter Server", "pkg:pypi/jupyter-server@{v}", ()),
    "jupyterhub": ("JupyterHub", "pkg:pypi/jupyterhub@{v}", ("jupyterhub/jupyterhub",)),
    "n8n": ("n8n", "pkg:npm/n8n@{v}", ("n8nio/n8n",)),
    "flowise": ("Flowise", "pkg:npm/flowise@{v}", ("flowiseai/flowise",)),
    "weaviate": ("Weaviate", "pkg:golang/github.com/weaviate/weaviate@v{v}", ("semitechnologies/weaviate",)),
    "milvus": ("Milvus", "pkg:golang/github.com/milvus-io/milvus@v{v}", ("milvusdb/milvus",)),
    "label-studio": ("Label Studio", "pkg:pypi/label-studio@{v}", ("heartexlabs/label-studio",)),
    "torchserve": ("TorchServe", "pkg:pypi/torchserve@{v}", ("pytorch/torchserve",)),
    "airflow": ("Apache Airflow", "pkg:pypi/apache-airflow@{v}", ("apache/airflow",)),
    "superset": ("Apache Superset", "pkg:pypi/apache-superset@{v}", ("apache/superset",)),
    "prefect": ("Prefect", "pkg:pypi/prefect@{v}", ("prefecthq/prefect",)),
    "zenml": ("ZenML", "pkg:pypi/zenml@{v}", ("zenmldocker/zenml-server",)),
    # Kubernetes and what usually runs in a cluster
    "kubernetes": ("Kubernetes", "pkg:golang/k8s.io/kubernetes@v{v}",
                   ("kube-apiserver", "kube-controller-manager", "kube-scheduler", "kube-proxy")),
    "ingress-nginx": ("ingress-nginx", "pkg:golang/k8s.io/ingress-nginx@v{v}", ("ingress-nginx/controller",)),
    "argo-cd": ("Argo CD", "pkg:golang/github.com/argoproj/argo-cd{vN}@v{v}", ("argoproj/argocd",)),
    "traefik": ("Traefik", "pkg:golang/github.com/traefik/traefik{vN}@v{v}", ("traefik",)),
    "kyverno": ("Kyverno", "pkg:golang/github.com/kyverno/kyverno@v{v}", ("kyverno/kyverno",)),
    "cilium": ("Cilium", "pkg:golang/github.com/cilium/cilium@v{v}", ("cilium/cilium",)),
    "cert-manager": ("cert-manager", "pkg:golang/github.com/cert-manager/cert-manager@v{v}",
                     ("jetstack/cert-manager-controller",)),
    "external-secrets": ("External Secrets", "pkg:golang/github.com/external-secrets/external-secrets@v{v}",
                         ("external-secrets/external-secrets",)),
    "coredns": ("CoreDNS", "pkg:golang/github.com/coredns/coredns@v{v}", ("coredns/coredns", "coredns")),
    "etcd": ("etcd", "pkg:golang/go.etcd.io/etcd{vN}@v{v}", ("etcd", "coreos/etcd")),
    "harbor": ("Harbor", "pkg:golang/github.com/goharbor/harbor@v{v}", ("goharbor/harbor-core",)),
    "rancher": ("Rancher", "pkg:golang/github.com/rancher/rancher@v{v}", ("rancher/rancher",)),
    "opa": ("Open Policy Agent", "pkg:golang/github.com/open-policy-agent/opa@v{v}", ("openpolicyagent/opa",)),
    "vault": ("HashiCorp Vault", "pkg:golang/github.com/hashicorp/vault@v{v}", ("hashicorp/vault", "vault")),
    "consul": ("HashiCorp Consul", "pkg:golang/github.com/hashicorp/consul@v{v}", ("hashicorp/consul", "consul")),
    "prometheus": ("Prometheus", "pkg:golang/github.com/prometheus/prometheus@v{v}",
                   ("prometheus/prometheus", "prom/prometheus")),
    "grafana": ("Grafana", "pkg:golang/github.com/grafana/grafana@v{v}", ("grafana/grafana",)),
    "nats-server": ("NATS server", "pkg:golang/github.com/nats-io/nats-server{vN}@v{v}", ("nats",)),
    "caddy": ("Caddy", "pkg:golang/github.com/caddyserver/caddy{vN}@v{v}", ("caddy",)),
    "oauth2-proxy": ("OAuth2 Proxy", "pkg:golang/github.com/oauth2-proxy/oauth2-proxy{vN}@v{v}",
                     ("oauth2-proxy/oauth2-proxy",)),
    "authelia": ("Authelia", "pkg:golang/github.com/authelia/authelia{vN}@v{v}", ("authelia/authelia",)),
    "zitadel": ("ZITADEL", "pkg:golang/github.com/zitadel/zitadel@v{v}", ("zitadel/zitadel",)),
    # code hosting, CI, identity, data
    "gitea": ("Gitea", "pkg:golang/code.gitea.io/gitea@v{v}", ("gitea/gitea",)),
    "gogs": ("Gogs", "pkg:golang/gogs.io/gogs@v{v}", ("gogs/gogs",)),
    "jenkins": ("Jenkins", "pkg:maven/org.jenkins-ci.main/jenkins-core@{v}", ("jenkins/jenkins",)),
    "keycloak": ("Keycloak", "pkg:maven/org.keycloak/keycloak-services@{v}", ("keycloak/keycloak",)),
    "elasticsearch": ("Elasticsearch", "pkg:maven/org.elasticsearch/elasticsearch@{v}",
                      ("elasticsearch/elasticsearch", "elasticsearch")),
    "tomcat": ("Apache Tomcat", "pkg:maven/org.apache.tomcat/tomcat@{v}", ("tomcat",)),
    "solr": ("Apache Solr", "pkg:maven/org.apache.solr/solr-core@{v}", ("solr",)),
    "nifi": ("Apache NiFi", "pkg:maven/org.apache.nifi/nifi-web-api@{v}", ("apache/nifi",)),
    "zeppelin": ("Apache Zeppelin", "pkg:maven/org.apache.zeppelin/zeppelin-server@{v}", ("apache/zeppelin",)),
    "activemq": ("Apache ActiveMQ", "pkg:maven/org.apache.activemq/activemq-broker@{v}", ("apache/activemq-classic",)),
    "cassandra": ("Apache Cassandra", "pkg:maven/org.apache.cassandra/cassandra-all@{v}", ("cassandra",)),
    "zookeeper": ("Apache ZooKeeper", "pkg:maven/org.apache.zookeeper/zookeeper@{v}", ("zookeeper",)),
    "pgadmin": ("pgAdmin 4", "pkg:pypi/pgadmin4@{v}", ("dpage/pgadmin4",)),
    "sentry": ("Sentry", "pkg:pypi/sentry@{v}", ("getsentry/sentry",)),
    "home-assistant": ("Home Assistant", "pkg:pypi/homeassistant@{v}", ("homeassistant/home-assistant",)),
    # web applications
    "ghost": ("Ghost", "pkg:npm/ghost@{v}", ("ghost",)),
    "directus": ("Directus", "pkg:npm/directus@{v}", ("directus/directus",)),
    "nocodb": ("NocoDB", "pkg:npm/nocodb@{v}", ("nocodb/nocodb",)),
    "uptime-kuma": ("Uptime Kuma", "pkg:npm/uptime-kuma@{v}", ("louislam/uptime-kuma",)),
    "phpmyadmin": ("phpMyAdmin", "pkg:composer/phpmyadmin/phpmyadmin@{v}", ("phpmyadmin", "phpmyadmin/phpmyadmin")),
    "mediawiki": ("MediaWiki", "pkg:composer/mediawiki/core@{v}", ("mediawiki",)),
    "snipe-it": ("Snipe-IT", "pkg:composer/snipe/snipe-it@{v}", ("snipe/snipe-it",)),
    "librenms": ("LibreNMS", "pkg:composer/librenms/librenms@{v}", ("librenms/librenms",)),
    "drupal": ("Drupal", "pkg:composer/drupal/core@{v}", ("drupal",)),
    "joomla": ("Joomla", "pkg:composer/joomla/joomla-cms@{v}", ("joomla",)),
}
IMAGES = {repo: key for key, (_, _, repos) in SOFTWARE.items() for repo in repos}
# the second name of a package: Gitea has advisories under one, under the other, or under both
ALSO = {"gitea": "pkg:golang/gitea.dev@v{v}"}
# what `aisec recon web` calls a service or a CMS -> the product above
SERVICES = {"jupyter": "jupyter", "ray": "ray", "mlflow": "mlflow", "gradio": "gradio", "litellm": "litellm",
            "langflow": "langflow", "weaviate": "weaviate", "open-webui": "open-webui", "n8n": "n8n", "vllm": "vllm",
            "flowise": "flowise", "ollama": "ollama", "gitea": "gitea", "harbor": "harbor", "argo-cd": "argo-cd", "Drupal": "drupal",
            "Joomla": "joomla"}
VERSION = re.compile(r"^v?(\d+(?:\.\d+){1,3})(?![\d.])")   # 1.2, v1.2.3, 2.9.0-python3.11; not "latest", not "3"
# An image tag with two numeric parts (traefik:v2.10) follows the latest patch release: it is not an exact version,
# and looking it up as x.y.0 would report what later patch releases fixed. Except where releases really have two.
TWO_PART_RELEASES = {"jenkins"}   # weekly releases: 2.479
GITLAB = {"gitlab/gitlab-ce": False, "gitlab/gitlab-ee": True}   # image -> is it the Enterprise Edition
NO_PACKAGE, FLOATING = "no known package", "floating tag: not an exact version"
DISTRIBUTION = "distribution build ({}): its fixes are backported, use the host package lookup"


@dataclass
class Component:
    product: str
    version: str
    purl: str
    where: list[str] = field(default_factory=list)
    exposed: bool = False


def purl(product: str, version: str) -> str | None:
    """The OSV package of a product at a version, or None for a product that is not in the table."""
    m = VERSION.match(str(version or "").strip())
    if product not in SOFTWARE or not m:
        return None
    v = m.group(1)
    major = int(v.split(".", 1)[0])
    return SOFTWARE[product][1].format(v=v, vN=f"/v{major}" if major >= 2 else "")


def image_product(image: str) -> tuple[str | None, str]:
    """(product, version) of a container image: its repository in the table, and a tag that is a version."""
    name = image.split("@", 1)[0]
    tag = name.rpartition(":")[2] if ":" in name.rsplit("/", 1)[-1] else ""
    m = VERSION.match(tag)
    return IMAGES.get(ai_workloads.repository(image)), m.group(1) if m else ""


def components(inventories: list[dict]) -> tuple[list[Component], list[dict]]:
    """(what can be looked up, merged per package version; what has a version but no known package)."""
    found: dict[str, Component] = {}
    unknown: dict[tuple[str, str], dict] = {}

    def add(product: str | None, version: str, where: str, exposed: bool = False, name: str = "",
            exact: bool = True) -> None:
        p = purl(product, version) if product and exact else None
        if p:
            c = found.setdefault(p, Component(product, VERSION.match(version.strip()).group(1), p))
            c.where.append(where) if where not in c.where else None
            c.exposed = c.exposed or exposed
        elif name and VERSION.match(str(version or "")):
            entry = unknown.setdefault((name, version), {
                "name": name, "version": version, "where": where, "places": [],
                "reason": NO_PACKAGE if exact or not product else FLOATING})
            entry["places"].append(where) if where not in entry["places"] else None

    def image(ref: str, where: str) -> None:
        product, version = image_product(ref)
        if ai_workloads.repository(ref) in GITLAB:
            return gitlab(where, version, GITLAB[ai_workloads.repository(ref)])
        exact = version.count(".") >= 2 or product in TWO_PART_RELEASES
        add(product, version, where, name=ai_workloads.repository(ref), exact=exact)

    def stated(text: str, where: str) -> None:
        """A version a service states itself (SSH banner, Server header): for the NVD lookup."""
        read = cpe.from_banner(text)
        if read:
            name, version, build = read
            entry = unknown.setdefault((name, version, build), {
                "name": name, "version": version, "where": where, "places": [], "banner": True,
                "reason": DISTRIBUTION.format(build) if build else NO_PACKAGE})
            entry["places"].append(where) if where not in entry["places"] else None

    def site(web: dict, where: str, exposed: bool) -> None:
        headers = (web.get("home") or {}).get("headers") or {}
        for header in ("server", "x-powered-by"):
            stated(headers.get(header, ""), where)
        for e in web.get("ai_endpoints") or []:
            service = e.get("service") or (e.get("kind") if e.get("kind") == "ollama" else "")
            add(SERVICES.get(service), str(e.get("version") or ""), where, exposed, name=service)
        cms = web.get("cms") or {}
        add(SERVICES.get(cms.get("name", "")), str(cms.get("version") or ""), where, exposed)

    def gitlab(server: str, version: str, enterprise: bool | None) -> None:
        """A GitLab server: the version its API gives (``19.7.0-ee``) or the tag of its image. gitlab.com is not the
        reader's to update."""
        m = VERSION.match(version)
        if m and server != "gitlab.com":
            edition = {True: "enterprise", False: "community"}.get(enterprise, "")
            entry = unknown.setdefault(("gitlab", m.group(1), edition), {
                "name": "gitlab", "version": m.group(1), "where": server, "places": [], "reason": NO_PACKAGE, "edition": edition})
            entry["places"].append(server) if server not in entry["places"] else None

    for inv in inventories:
        for part in [inv, *(inv.get("parts") or [])]:
            fmt = part.get("format", "")
            if fmt == "aisec-gitlab-posture":
                instance = part.get("instance") or {}
                gitlab(str(part.get("server") or ""), str(instance.get("version") or ""), instance.get("enterprise"))
            if fmt in ("aisec-argocd-posture", "aisec-gitea-posture", "aisec-harbor-posture", "aisec-litellm-posture", "aisec-mlflow-posture", "aisec-open-webui-posture"):
                instance = part.get("instance") or {}       # a Forgejo has versions of its own, that OSV does not follow
                software, version = str(instance.get("software") or ""), str(instance.get("version") or "").split("+")[0]
                add(SERVICES.get(software), version, str(part.get("server") or ""), name=software)
            if fmt == "aisec-nexus-posture":                                     # in the NVD, not in OSV
                add(None, str((part.get("instance") or {}).get("version") or ""), str(part.get("server") or ""), name="sonatype/nexus3")
            if fmt == "aisec-artifactory-posture":
                add(None, str((part.get("instance") or {}).get("version") or ""), str(part.get("server") or ""), name="jfrog/artifactory")
            if part.get("pods") is not None:                                     # Kubernetes
                cluster = part.get("cluster") if isinstance(part.get("cluster"), str) and part.get("cluster") else "cluster"
                for pod in part.get("pods") or []:
                    for ref in pod.get("images") or []:
                        image(ref, f"{cluster}: pod {pod.get('namespace')}/{pod.get('name')}")
            if fmt == "aisec-host-inventory":
                host = part.get("host", "host")
                for engine in ("podman", "docker"):
                    for c in (part.get(engine) or {}).get("containers") or []:
                        image(c.get("image", ""), f"host {host}: {engine} {c.get('name')}")
            if fmt == "aisec-web-inventory":
                for s in part.get("sites") or [part]:
                    site(s, s.get("url") or part.get("url") or "site", True)
            if fmt == "aisec-network-inventory":
                for h in part.get("hosts") or []:
                    for port in h.get("ports") or []:
                        stated(port.get("banner", ""), f"{h.get('ip')}:{port.get('port')}")
                        if port.get("web"):
                            site(port["web"], f"{h.get('ip')}:{port.get('port')}", bool(h.get("public")))
    return sorted(found.values(), key=lambda c: c.purl), sorted(unknown.values(), key=lambda u: (u["name"], u["version"],
                                                                                                    u.get("reason", "")))


def correlate(inventories: list[dict], osv: OsvClient, kev: set[str] | None = None,
              nvd: NvdClient | None = None, stream: str = "", repos: Repositories | None = None,
              msrc: MsrcClient | None = None, jenkins: jenkins_warnings.UpdateCenter | None = None) -> dict:
    """The findings document: one finding per vulnerable product version, with what was and was not looked up.
    With an NVD client, server software that has no OSV package is looked up by CPE name. ``stream``: the extended
    support stream the Red Hat hosts are held on, for the inventories that do not say it themselves. ``repos``:
    the distributions' own repositories, for the host packages OSV has no advisories for."""
    looked_up, unknown = components(inventories)
    findings: list[Finding] = []
    by_cpe = []
    for u in unknown:
        if u["name"] not in cpe.PRODUCTS or u["reason"].startswith("distribution build"):
            continue
        if not cpe.exact(u["name"], u["version"]):
            u["reason"] = FLOATING if not u.get("banner") else "the banner does not give the whole version"
        elif nvd is None:
            u["reason"] = "in the NVD only: run with --nvd"
        else:
            found = cpe.lookup(u["name"], u["version"], u["places"], nvd, kev, banner=bool(u.get("banner")),
                               edition=u.get("edition", ""))
            findings += [found] if found else []
            by_cpe.append(u)
    unknown = [u for u in unknown if u not in by_cpe]
    for c in looked_up:
        advisories = mark_kev(osv_advisories(c.purl, osv, ALSO.get(c.product, "").format(v=c.version)), kev)
        if not advisories:
            continue
        label = SOFTWARE[c.product][0]
        places = c.where[0] + (f" (+{len(c.where) - 1} more)" if len(c.where) > 1 else "")
        f = component_finding(label, c.version, places, advisories, "osv", ["version-correlation", c.product], RULE,
                              public=c.exposed, resource=f"{c.product}@{c.version}", context="you")
        f.description += " Seen at: " + "; ".join(c.where[:12]) + ("; ..." if len(c.where) > 12 else "") + "."
        f.raw = {**f.raw, "purl": c.purl, "where": c.where}
        findings.append(f)
    hosts, servers = [], []
    for inv in inventories:   # the packages of each host inventory, under its distribution's own ecosystem
        for part in [inv, *(inv.get("parts") or [])]:
            if part.get("format") == "aisec-host-inventory":
                os_ = part.get("os") or {}
                if stream and str(os_.get("id") or "").lower() == "rhel" and not os_.get("stream"):
                    part = {**part, "os": {**os_, "stream": stream}}
                if str(os_.get("id") or "").lower() == "windows":
                    # its updates are told from its build against what Microsoft publishes (#398); before, a
                    # Windows inventory has no package list and was passed over without a word
                    found, summary = windows_updates.host_findings(part, msrc, kev)
                else:
                    found, summary = host_findings(part, osv, kev, repos)
                findings += found
                hosts += [summary] if summary else []
            if part.get("format") == "aisec-jenkins-posture":       # the server, and each of its plugins
                found, summary = jenkins_warnings.server_findings(part, jenkins or jenkins_warnings.UpdateCenter(), osv, kev)
                findings += found
                servers.append(summary)
    return findings_document(
        findings, include_raw=True, looked_up=[{"product": c.product, "version": c.version, "purl": c.purl, "where": c.where,
                              "exposed": c.exposed} for c in looked_up]
        + [{"product": u["name"], "version": u["version"], "where": u["places"], "exposed": False,
            "cpe": ":".join(cpe.PRODUCTS[u["name"]][1:3])} for u in by_cpe], not_looked_up=unknown, hosts=hosts, jenkins=servers)


def run(paths: list[str | Path], intel_dir: str | Path | None = None, cache_dir: str | Path | None = None,
        osv: OsvClient | None = None, nvd: bool = False, stream: str = "", msrc: MsrcClient | None = None) -> dict:
    inventories = read_inventories(paths)      # one that cannot be read is an error, not something to skip (#374)
    client = osv or OsvClient(cache_dir=Path(cache_dir) / "osv" if cache_dir else None)
    kev = set(ThreatIntel.load(intel_dir).kev) if intel_dir else None
    nvd_client = NvdClient(cache_dir=Path(cache_dir) / "nvd-cpe" if cache_dir else None) if nvd else None
    repos = Repositories(cache_dir=Path(cache_dir) / "updateinfo" if cache_dir else None)
    msrc = msrc or MsrcClient(cache_dir=Path(cache_dir) / "msrc" if cache_dir else None)
    jenkins = jenkins_warnings.UpdateCenter(cache_dir=Path(cache_dir) / "jenkins" if cache_dir else None)
    return correlate(inventories, client, kev, nvd_client, stream, repos, msrc, jenkins)


@register("version-match", keys={"inventories_from", "inventories", "cache", "nvd"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``version-match``: known vulnerabilities of every product version in the last output of the collectors named in
    ``inventories_from`` (recon-k8s, recon-host...) and in the ``inventories`` files; ``nvd: true`` adds the server
    software the NVD knows by CPE name (slower: the NVD limits requests)."""
    files = inventories_of(spec, ctx)
    doc = run(files, intel_dir=ctx.intel_dir, cache_dir=spec.get("cache") or Path(ctx.out).parent / "cache",
              nvd=bool(spec.get("nvd")))
    failed = [f"{h.get('host') or h.get('server')}: {h.get('reason')}" for h in [*(doc.get("hosts") or []), *(doc.get("jenkins") or [])]
              if h.get("failed")]
    if failed:      # the run is not a clean one: the always-on mode reports the collector (#343, #404)
        raise RuntimeError("not looked up: " + "; ".join(failed[:3]))
    ctx.out.write_text(json.dumps(doc, default=str), encoding="utf-8")
    return ctx.out
