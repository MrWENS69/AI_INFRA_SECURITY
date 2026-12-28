"""Read-only recon (AWS, Kubernetes, Linux hosts, websites) and attack paths."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aisec.core.inventory import write_inventory


def cmd_recon_aws(args) -> int:
    try:
        from aisec.collectors.cloud.aws import AwsRecon
    except ImportError:
        print("boto3 is missing: uv sync --extra aws", file=sys.stderr)
        return 2
    from aisec.core.targets import read_json

    scps = [read_json(f) for f in args.scp or []]      # one that is not there: one line, exit 2 (#388)
    inv = AwsRecon(region=args.region, endpoint=args.endpoint, scps=scps).collect()
    write_inventory(args.out, inv)
    print(f"inventory: {len(inv['instances'])} instances, {len(inv['roles'])} roles, {len(inv['users'])} users, "
          f"{len(inv['buckets'])} buckets, {len(inv['databases'])} databases, {len(inv.get('functions', []))} functions, "
          f"{len(inv.get('services', []))} ECS services, {len(inv.get('load_balancers', []))} load balancers, "
          f"{len(inv.get('apis', []))} REST APIs, {len((inv.get('ecr') or {}).get('repositories') or [])} image repositories"
          f" -> {args.out}")
    return cmd_paths(argparse.Namespace(inventory=args.out, all=False, mermaid=False, fixes=False)) if args.paths else 0


def cmd_recon_gcp(args) -> int:
    from aisec.collectors.cloud.gcp import GcpRecon
    from aisec.paths.gcp import Project, firewall_policy_notes, group_notes

    recon = GcpRecon(project=args.project, endpoint=args.endpoint)
    if not recon.endpoint and not recon.token:
        print("no access token: set AISEC_GCP_TOKEN (e.g. from `gcloud auth print-access-token`) or log in with gcloud",
              file=sys.stderr)
        return 2
    inv = recon.collect()
    write_inventory(args.out, inv)
    print(f"inventory: {len(inv['instances'])} instances, {len(inv['service_accounts'])} service accounts, "
          f"{len(inv['bindings'])} project bindings, {len(inv['firewalls'])} firewall rules, "
          f"{len(inv['gke_clusters'])} GKE clusters, {len(inv['buckets'])} buckets, {len(inv['secrets'])} secrets "
          f"(names only), {len(inv.get('repositories') or [])} Artifact Registry repositories -> {args.out}")
    above = inv.get("ancestors") or []
    if above or inv.get("deny_policies"):
        read = sum(1 for a in above if a["bindings"] is not None)
        print(f"hierarchy: {', '.join(a['type'] + ' ' + a['id'] for a in above) or 'no folder or organization'}; "
              f"{read} of {len(above)} inherited allow policies read, {len(inv.get('deny_policies') or [])} deny "
              "policy(ies)")
    for level in inv.get("not_read") or []:
        print(f"note: {level} could not be read: what it grants or denies in this project is not in the graph")
    p = Project(inv)
    if p.expired:
        print(f"note: {p.expired} binding(s) with a time bound that has passed (or not begun) are not moves")
    if p.conditional:
        # named from the bindings of the project and of the levels above; those set on one resource are counted only
        named = sorted({u.get("title") or str(u.get("expression", ""))[:60] for u in p.unevaluated
                        if u.get("on", "").split(" ")[0] not in ("bucket", "secret", "sa")})
        print(f"note: {p.conditional} binding(s) with an IAM condition are not evaluated (left out of the graph)"
              + (": " + "; ".join(named[:6]) if named else ""))
    for node, perm, policy in p.blocked():
        print(f"deny policy {policy} takes {perm} from {node.partition(':')[2]}: the moves it would allow are not in the graph")
    for rule in p.deny_unevaluated:
        print(f"note: deny rule not applied (the paths are shown as if it did not exist): {rule}")
    policies = sum(len(s.get("policies") or []) for s in inv.get("firewall_policies") or [])
    regions = sorted({region for s in inv.get("firewall_policies") or []
                      for region, there in (s.get("regional") or {}).items() if "policies" in there})
    if policies:
        print(f"firewall policies: {policies} applied to the networks of the project, before or after the VPC rules"
              + (f"; regional policies read for {', '.join(regions)}" if regions else ""))
    for note in firewall_policy_notes(inv):
        print(f"note: {note}")
    groups = inv.get("groups") or {}
    if groups:
        read = sum(1 for g in groups.values() if "members" in g)
        print(f"groups: the members of {read} of {len(groups)} group(s) named by the policies were read")
    for note in group_notes(inv):
        print(f"note: {note}")
    for e in inv["errors"]:
        print(f"warning: {e['call']} answered {e['status']} {e['reason']}".rstrip() + ": that part is missing",
              file=sys.stderr)
    if not inv["bindings"] and any(e["call"] == "crm.projects.getIamPolicy" for e in inv["errors"]):
        return 2   # no IAM policy: nothing to build a graph on
    return cmd_paths(argparse.Namespace(inventory=args.out, all=False, mermaid=False, fixes=False)) if args.paths else 0


def cmd_recon_azure(args) -> int:
    from aisec.collectors.cloud.azure import AzureRecon
    from aisec.paths.azure import Subscription

    try:
        recon = AzureRecon(subscription=args.subscription, endpoint=args.endpoint, entra=not args.no_entra,
                           cloud=args.cloud)
    except ValueError as exc:      # a cloud aisec does not know
        print(str(exc), file=sys.stderr)
        return 2
    if not recon.endpoint and not recon.token:
        print("no access token: set AISEC_AZURE_TOKEN (e.g. from `az account get-access-token --query accessToken "
              "-o tsv`) or log in with the Azure CLI", file=sys.stderr)
        return 2
    inv = recon.collect()
    write_inventory(args.out, inv)
    print(f"inventory: {len(inv['vms'])} virtual machines, {len(inv.get('scale_sets') or [])} scale sets, "
          f"{len(inv['identities'])} managed identities, "
          f"{len(inv['role_assignments'])} role assignments, {len(inv['nsgs'])} network security groups, "
          f"{len(inv['aks_clusters'])} AKS clusters, {len(inv['storage_accounts'])} storage accounts, "
          f"{len(inv['key_vaults'])} key vaults (names only), {len(inv.get('registries') or [])} container registries "
          f"-> {args.out}")
    in_directory = (inv.get("entra") or {}).get("eligible_directory_roles") or []
    eligible = [*(inv.get("eligible_assignments") or []), *in_directory]
    if inv.get("eligible_not_read"):
        print("note: the eligible role assignments (Privileged Identity Management) were not read: a user who "
              "activates a role is not on the paths")
    elif eligible:
        held = Subscription(inv)
        print(f"eligible role assignments: {len(eligible)} read ({len(in_directory)} of directory roles), "
              f"{sum(len(v) for v in held.activations.values())} "
              f"activated by the user alone (a move), {held.eligible_approval} that need an approval, "
              f"{len(held.eligible_aside)} left aside")
        for note in held.eligible_aside:
            print(f"note: {note}")
    directory = inv.get("entra")
    if directory:
        print(f"Microsoft Entra ID: {len(directory['applications'])} applications of the tenant, "
              f"{len(directory['service_principals'])} service principals kept of {directory['service_principals_seen']}, "
              f"{len(directory['directory_roles'])} directory role assignments read")
        holders = [sp for sp in directory["service_principals"] if sp.get("graph_permissions")]
        if directory.get("graph_permissions_not_read"):
            print("note: the application permissions on Microsoft Graph were not read: a workload that holds one is "
                  "not on the paths")
        else:
            print(f"Microsoft Graph: {len(holders)} workload(s) hold a high-impact application permission"
                  + (" (read in part)" if directory.get("graph_permissions_truncated") else "")
                  + "".join(f"\n  {sp.get('name') or sp['id']}{'' if sp.get('enabled', True) else ' (disabled)'}: "
                            f"{', '.join(sp['graph_permissions'])}" for sp in holders))
        consented = [sp for sp in directory["service_principals"] if sp.get("graph_delegated")]
        if directory.get("graph_delegated_not_read"):
            print("note: the delegated permissions on Microsoft Graph were not read")
        elif consented or any(sp.get("graph_delegated_users") for sp in directory["service_principals"]):
            users = sum(1 for sp in directory["service_principals"] if sp.get("graph_delegated_users"))
            print(f"Microsoft Graph: {len(consented)} application(s) with a high-impact delegated permission granted "
                  f"for every user, {users} with one granted for some users only"
                  + (" (read in part)" if directory.get("graph_delegated_truncated") else "")
                  + "".join(f"\n  {sp.get('name') or sp['id']}{'' if sp.get('enabled', True) else ' (disabled)'}: "
                            f"{', '.join(sp['graph_delegated'])}" for sp in consented))
        if directory.get("sign_in_not_read"):
            print(f"note: {directory['sign_in_not_read']}: no user is a way in on the paths")
        access = directory.get("conditional_access")
        if access:
            enforced = sum(1 for policy in access["policies"] if policy["state"] == "enabled")
            print(f"Conditional Access: {len(access['policies'])} policies read ({enforced} enforced), for the named "
                  "users without a second factor" + ("; security defaults are on" if access.get("security_defaults") else ""))
        elif directory.get("conditional_access_not_read"):
            print(f"note: {directory['conditional_access_not_read']}: a user without a second factor is shown as a "
                  "way in, whatever the policies say")
    elif inv.get("entra_not_read"):
        print(f"note: Microsoft Entra ID was not read ({inv['entra_not_read']}): applications, their owners and "
              "directory roles are not in the graph")
    skipped = Subscription(inv).conditional
    if skipped:
        print(f"note: {skipped} role assignment(s) with a condition are not evaluated (left out of the graph)")
    for e in inv["errors"]:
        print(f"warning: {e['call']} answered {e['status']} {e['reason']}".rstrip() + ": that part is missing",
              file=sys.stderr)
    if not inv["role_assignments"] and any(e["call"] == "RoleAssignments_ListForSubscription" for e in inv["errors"]):
        return 2   # no role assignment: nothing to build a graph on
    return cmd_paths(argparse.Namespace(inventory=args.out, all=False, mermaid=False, fixes=False)) if args.paths else 0


def cmd_recon_k8s(args) -> int:
    import requests

    from aisec.collectors.kubernetes.recon import K8sRecon

    try:
        inv = K8sRecon(kubeconfig=args.kubeconfig, api=args.api, context=args.context,
                       netpol_enforced=args.netpol_enforced, in_cluster=args.in_cluster).collect()
    except requests.ConnectionError as exc:      # the API server does not answer: said in a line, not a traceback
        print(f"nothing was read: the API server did not answer: {' '.join(str(exc).split())[:300]}", file=sys.stderr)
        return 2
    write_inventory(args.out, inv)
    print(f"inventory: {len(inv['pods'])} pods, {len(inv['services'])} services, {len(inv['service_accounts'])} "
          f"service accounts, {len(inv['role_bindings']) + len(inv['cluster_role_bindings'])} bindings, "
          f"{len(inv['secrets'])} secrets (names only) -> {args.out}")
    for ns, why in sorted(inv["admission"].items()):
        print(f"admission: new escape pods rejected in {ns} ({why})")
    for note in inv["admission_notes"]:
        print(f"admission: {note}")
    from aisec.ingest import k8s_access, k8s_admission

    # admission objects that are not applied, an API server whose identity was not checked: findings of `aisec run -i`
    for f in k8s_admission.parse(inv) + k8s_access.parse(inv):
        print(f"  [{f.severity.label}] {f.title}")
    return cmd_paths(argparse.Namespace(inventory=args.out, all=False, mermaid=False, fixes=args.fixes)) if args.paths else 0


def cmd_recon_host(args) -> int:
    from aisec.collectors.host.linux import HostRecon, SshRunner, declare, this_machine
    from aisec.ingest import host

    if not args.target and not args.local:
        print("give --target ssh://user@host or --local", file=sys.stderr)
        return 2
    try:
        if args.local:
            recon = this_machine(args.name, args.private_interface)
        else:                       # a remote host: Linux, or Windows with its own SSH server (#410)
            from aisec.collectors.host import windows

            runner = SshRunner(args.target, identity=args.identity, known_hosts=args.known_hosts,
                               authorized=args.authorized)
            recon = windows.remote(runner, args.name, args.os) or HostRecon(
                runner, args.name or runner.host, private_interfaces=args.private_interface)
        inv = declare(recon.collect(), args.cloud_instance)
    except ConnectionError as exc:      # the host does not answer, or answers something else: a line, not a traceback
        print(f"nothing was read: {exc}", file=sys.stderr)
        return 2
    write_inventory(args.out, inv)
    findings = host.parse(inv)
    print(f"host {inv['host']}: {len(findings)} finding(s) -> {args.out} (feed it to `aisec run -i`)")
    for f in sorted(findings, key=lambda f: -int(f.severity)):
        print(f"  [{f.severity.label}] {f.title}")
    return 0


def cmd_recon_vault(args) -> int:
    from aisec.collectors.secretstore import vault as store
    from aisec.core.scope import ScopeError, check_target
    from aisec.ingest import vault

    try:
        check_target(args.url, args.scope, args.authorized)
        inv = store.inspect(args.url, name=args.name, token_env=args.token_env, ca_cert=args.ca_cert)
    except (ScopeError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except ConnectionError as exc:      # nothing answered as a store: a line, not a traceback, and not a pass
        print(f"nothing was read: {exc}", file=sys.stderr)
        return 2
    write_inventory(args.out, inv)
    findings = vault.parse(inv)
    state = inv["seal"] or inv["health"] or {}
    print(f"secret store {inv['name']} ({inv['url']}, {inv['address']['kind']} address, version "
          f"{state.get('version', 'unknown')}): {len(findings)} finding(s) -> {args.out} (feed it to `aisec run -i`)")
    for f in sorted(findings, key=lambda f: -int(f.severity)):
        print(f"  [{f.severity.label}] {f.title}")
    return 0


def cmd_recon_web(args) -> int:
    from aisec.collectors.web.recon import NotReached, WebRecon
    from aisec.core.scope import ScopeError, check_target
    from aisec.ingest import web

    docs, gone = [], []
    for url in args.url:
        try:
            check_target(url, args.scope, args.authorized)
        except ScopeError as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 2
        try:
            doc = WebRecon(url, http_url=args.http_url, scope=tuple(args.scope), authorized=args.authorized,
                           ai_cloaking=args.ai_cloaking).collect()
        except NotReached as exc:      # not an empty inventory, which would read as a site with nothing to report
            print(f"not looked at: {exc}", file=sys.stderr)
            gone.append(url)
            continue
        if args.advisories:
            from aisec.collectors.web.recon import add_advisories

            add_advisories(doc, Path(args.intel_dir) / "cms")
        docs.append(doc)
    if not docs:
        print("nothing was looked at: no site answered", file=sys.stderr)
        return 2
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(docs[0] if len(docs) == 1 else {"format": "aisec-findings", "findings": [
        f.to_dict() for d in docs for f in web.parse(d)]}, indent=1, default=str), encoding="utf-8")
    for d in docs:
        findings = web.parse(d)
        print(f"{d['url']}: {len(findings)} finding(s)")
        for f in sorted(findings, key=lambda f: -int(f.severity)):
            print(f"  [{f.severity.label}] {f.title}")
    print(f"-> {args.out} (feed it to `aisec run -i`)")
    return 2 if gone else 0      # not every site was looked at


def cmd_recon_net(args) -> int:
    """Adaptive discovery: scope-gated TCP connect scan, then fingerprint every open HTTP(S) port with the web /
    AI-service / MCP engine, so the scan adapts to what it finds (Ollama, vLLM, Jupyter, a CMS...)."""
    from aisec.collectors.network.scan import HTTPS_PORTS, NetworkScan, parse_ports
    from aisec.collectors.web.recon import WebRecon
    from aisec.core.scope import ScopeError
    from aisec.ingest import network

    try:
        ns = NetworkScan(args.target, parse_ports(args.ports), tuple(args.scope), args.authorized,
                         max_hosts=args.max_hosts)
    except (ScopeError, ValueError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    inv = ns.scan()
    fingerprinted = 0
    if not args.no_fingerprint:
        for h in inv["hosts"]:
            for port in h["open"]:
                scheme = "https" if port["port"] in HTTPS_PORTS else "http"
                url = f"{scheme}://{h['ip']}:{port['port']}/"
                try:
                    web_inv = WebRecon(url, scope=tuple(args.scope), authorized=args.authorized,
                                       timeout=args.timeout).collect()
                except Exception as exc:  # noqa: BLE001 - a port that is not really HTTP: skip it, keep the open port
                    port["web_error"] = str(exc)[:120]
                    continue
                keep = {k: web_inv.get(k) for k in ("url", "ai_endpoints", "cms", "exposed") if web_inv.get(k)}
                if keep.get("ai_endpoints") or keep.get("cms"):
                    port["web"] = keep
                    fingerprinted += 1
    write_inventory(args.out, inv, indent=1)
    findings = network.parse(inv)
    print(f"inventory: {len(inv['hosts'])} host(s) answering, "
          f"{sum(len(h['open']) for h in inv['hosts'])} open port(s), {fingerprinted} fingerprinted service(s) "
          f"-> {args.out}")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:40]:
        print(f"  [{f.severity.label}] {f.title}")
    return 0


def cmd_recon_github(args) -> int:
    from aisec.collectors.github import posture
    from aisec.core import sanitize
    from aisec.ingest import github_posture

    try:
        docs = posture.collect(args.repo, api=args.api)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(docs[0] if len(docs) == 1 else {"format": "aisec-findings", "findings": [
        f.to_dict() for d in docs for f in github_posture.parse(d)]}, indent=1, default=str), encoding="utf-8")
    for d in docs:
        findings = github_posture.parse(d)
        print(f"{d['repo']}: {len(findings)} finding(s)")
        for f in sorted(findings, key=lambda f: -int(f.severity)):
            print(f"  [{f.severity.label}] {sanitize.terminal(f.title)}")
    print(f"-> {args.out} (feed it to `aisec run -i`)")
    return 0


def cmd_recon_gitlab(args) -> int:
    from aisec.collectors.gitlab import posture
    from aisec.ingest import gitlab_posture

    return _forge(args, lambda: posture.collect(args.project, args.group, args.api, args.token_env, args.ca_cert),
                  gitlab_posture.parse, {"projects": "project(s)", "groups": "group(s)"})


def cmd_recon_gitea(args) -> int:
    from aisec.collectors.gitea import posture
    from aisec.ingest import gitea_posture

    return _forge(args, lambda: posture.collect(args.repo, args.org, args.api, args.token_env, args.ca_cert),
                  gitea_posture.parse, {"repositories": "repo(s)", "organizations": "organization(s)"})


def cmd_recon_azure_devops(args) -> int:
    from aisec.collectors.azure_devops import posture
    from aisec.ingest import azure_devops_posture

    return _forge(args, lambda: posture.collect(args.project, args.api, args.token_env, args.ca_cert),
                  azure_devops_posture.parse, {"projects": "project(s)"})


def cmd_recon_bitbucket(args) -> int:
    from aisec.collectors.bitbucket import posture
    from aisec.ingest import bitbucket_posture

    return _forge(args, lambda: posture.collect(args.workspace, args.repo, args.token_env), bitbucket_posture.parse,
                  {"repositories": "repository(ies)"})


def cmd_recon_harbor(args) -> int:
    from aisec.collectors.harbor import posture
    from aisec.ingest import harbor_posture

    return _forge(args, lambda: posture.collect(args.project, args.api, args.user_env, args.password_env, args.ca_cert),
                  harbor_posture.parse, {"projects": "project(s)"})


def cmd_recon_nexus(args) -> int:
    from aisec.collectors.nexus import posture
    from aisec.ingest import nexus_posture

    return _forge(args, lambda: posture.collect(args.repo, args.api, args.user_env, args.password_env, args.ca_cert),
                  nexus_posture.parse, {"repositories": "repositories"})


def cmd_recon_artifactory(args) -> int:
    from aisec.collectors.artifactory import posture
    from aisec.ingest import artifactory_posture

    return _forge(args, lambda: posture.collect(args.repo, args.api, args.token_env, args.ca_cert),
                  artifactory_posture.parse, {"repositories": "repositories"})


def cmd_recon_wandb(args) -> int:
    from aisec.collectors.wandb import posture
    from aisec.ingest import wandb_posture

    return _forge(args, lambda: posture.collect(args.entity, args.api, args.token_env, args.ca_cert), wandb_posture.parse,
                  {"entities": "team(s) or user(s)"})


def cmd_recon_jenkins(args) -> int:
    from aisec.collectors.jenkins import posture
    from aisec.ingest import jenkins_posture

    return _forge(args, lambda: posture.collect(args.job, args.api, args.user_env, args.token_env, args.ca_cert),
                  jenkins_posture.parse, {"jobs": "job(s)"})


def cmd_recon_argocd(args) -> int:
    from aisec.collectors.argocd import posture
    from aisec.ingest import argocd_posture

    return _forge(args, lambda: posture.collect(args.application, args.api, args.token_env, args.ca_cert),
                  argocd_posture.parse, {"applications": "application(s)", "projects": "project(s)"})


def cmd_recon_litellm(args) -> int:
    from aisec.collectors.litellm import posture
    from aisec.ingest import litellm_posture

    return _forge(args, lambda: posture.collect(args.api, args.token_env, args.config, args.ca_cert),
                  litellm_posture.parse, {"models": "model(s)", "keys": "key(s)"})


def cmd_recon_open_webui(args) -> int:
    from aisec.collectors.open_webui import posture
    from aisec.ingest import open_webui_posture

    return _forge(args, lambda: posture.collect(args.api, args.token_env, args.env_file, args.ca_cert),
                  open_webui_posture.parse, {})


def cmd_recon_mlflow(args) -> int:
    from aisec.collectors.mlflow import posture
    from aisec.ingest import mlflow_posture

    return _forge(args, lambda: posture.collect(args.model, args.api, args.user_env, args.password_env, args.ca_cert,
                                                 tuple(args.scope), args.authorized),
                  mlflow_posture.parse, {"models": "model(s)"})


def _forge(args, collect, parse, counted: dict[str, str]) -> int:
    from aisec.core import sanitize
    from aisec.core.inventory import write_inventory

    try:
        inv = collect()
    except ValueError as exc:
        print(sanitize.terminal(str(exc)), file=sys.stderr)
        return 2
    write_inventory(args.out, inv)
    findings = parse(inv)
    read = " and ".join(f"{len(inv[key])} {what}" for key, what in counted.items())
    print(f"{inv['server']}: {read} read, {len(findings)} finding(s) -> {args.out} (feed it to `aisec run -i`)")
    for f in sorted(findings, key=lambda f: (-int(f.severity), f.location, f.rule_id)):
        print(f"  [{f.severity.label}] {sanitize.terminal(f.location)}: {sanitize.terminal(f.title)}")
    return 0


def cmd_paths(args) -> int:
    from aisec.core.targets import read_inventories, read_json
    from aisec.paths import build_graph, combine

    files = args.inventory if isinstance(args.inventory, list) else [args.inventory]
    invs = read_inventories(files)            # a file that is not there: said in a line, exit 2 (#374)
    try:
        inv = combine(invs) if len(invs) > 1 else invs[0]
    except ValueError as exc:                 # two accounts, two clusters, two hosts of one name
        print(f"error: {exc}", file=sys.stderr)
        return 2
    jewels = getattr(args, "crown_jewel", None) or ()
    kubehound = read_json(args.kubehound) if getattr(args, "kubehound", None) else None
    if args.mermaid:
        from aisec.paths import inventory_findings, mermaid

        print(mermaid(inventory_findings(inv, jewels, kubehound), max_paths=50))
        return 0
    if getattr(args, "validate", False):
        return _validate_paths(args, inv, tuple(jewels))
    try:
        g = build_graph(inv, jewels, kubehound)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    crown = g.crown_jewels()
    if jewels and not crown:
        print(f"warning: no node matches --crown-jewel {' '.join(jewels)}")
    if args.fixes:
        from aisec.paths import choke_points

        groups = ([("protect the crown jewels", choke_points(g, targets=crown))] if crown else []) + \
            [("cut or lengthen attack paths", choke_points(g))]
        for what, best in groups:
            print(f"{len(best)} fix(es) that {what}, best first:")
            for r in best:
                effect = [f"cuts {len(r['cut'])}: {', '.join(r['cut'])}"] if r["cut"] else []
                effect += [f"makes costlier: {', '.join(r['costlier'])}"] if r["costlier"] else []
                print(f"  [{r['score']:g}] {r['fix']}{' (automatable: aisec approvals)' if r['automatable'] else ''}")
                print(f"        {'; '.join(effect)}")
        return 0
    labels = g.labels
    paths = [p for p in g.paths() if args.all or len(p.edges) >= 2 or p.target in crown]
    print(f"{len(g.nodes)} nodes, {len(g.edges)} attacker moves, {len(paths)} attack path(s)"
          + (f", {len(crown)} crown jewel(s)" if crown else ""))
    seen = g.overlays.get("kubehound")
    if seen:
        from aisec.paths import confirmed_by

        print(f"KubeHound: {len(seen['confirmed'])} of these moves found by KubeHound too, {len(seen['added'])} move(s) "
              f"only KubeHound found added, {seen['outside']} outside the nodes both tools know")
        for src, dst in seen["added"]:
            print(f"  + {labels[src]} -> {labels[dst]}: {next(e.technique for e in g.edges if (e.src, e.dst) == (src, dst))}")
    for host, notes in g.overlays.get("not_drawn", {}).items():
        for note in notes:
            print(f"not looked at on host {host}: {note}")
    for p in paths:
        jewel = p.target in crown
        critical = g.nodes[p.target]["kind"] in ("admin", "node") or jewel
        print(f"\n[{'CRITICAL' if critical else 'HIGH'}] internet -> {'crown jewel ' if jewel else ''}"
              f"{labels[p.target]} ({len(p.edges)} steps, cost {p.cost})"
              + (" - every move inside the cluster also found by KubeHound" if seen and confirmed_by(p) else ""))
        for e in p.edges:
            print(f"  {labels[e.src]} -> {labels[e.dst]}: {e.technique}" + (f"  [{e.confirmed}]" if e.confirmed else ""))
            if e.fix:
                print(f"      fix: {e.fix}")
    return 0


def _validate_paths(args, inv: dict, jewels: tuple[str, ...]) -> int:
    from aisec.core.scope import ScopeError
    from aisec.redteam.validate import CONFIG, CONFIRMED, AwsLab, K8sLab, refuse_host, validate

    try:
        refuse_host(inv)
        aws = AwsLab(args.endpoint, region=args.region) if args.endpoint else None
        k8s = K8sLab(kubeconfig=args.kubeconfig, api=args.api) if (args.kubeconfig or args.api) else None
        results, fresh = validate(inv, aws=aws, k8s=k8s, crown_jewels=jewels, all_paths=args.all)
    except (ScopeError, ValueError) as exc:
        print(f"refusing: {exc}", file=sys.stderr)
        return 2
    mark = {CONFIRMED: "confirmed", CONFIG: "config", "refuted": "BROKEN"}
    for r in results:
        verdict = (f"VALIDATED, {r.exercised}/{len(r.steps)} step(s) exercised" if r.dynamic else
                   "HOLDS on the live configuration (no step exercised)" if r.validated else
                   f"broken at step {r.failed_at + 1}")
        print(f"\n[{verdict}] {' -> '.join(r.nodes)}")
        for s in r.steps:
            print(f"  [{mark.get(s.status, s.status)}] {s.src} -> {s.dst}: {s.technique}")
            print(f"        {s.evidence}")
        if r.other_route_cost is not None:
            print(f"  the lab still reaches {r.target} another way (cost {r.other_route_cost}): `aisec paths` on a "
                  "fresh inventory shows it")
    print(f"\n{sum(r.dynamic for r in results)}/{len(results)} path(s) validated on the lab (exercised), "
          f"{sum(r.validated and not r.dynamic for r in results)} holding on the live configuration only, "
          f"{sum(not r.validated for r in results)} broken")
    if args.out:
        write_inventory(args.out, fresh)
        print(f"fresh inventory with the results -> {args.out} (`aisec run -i`: validated paths get +20 in triage)")
    return 0


def register(sub) -> None:
    rc = sub.add_parser("recon", help="read-only cloud inventory for the attack-path graph")
    rcs = rc.add_subparsers(dest="cloud", required=True)
    ra = rcs.add_parser("aws", help="AWS (Describe/List/Get only; SecurityAudit is enough)")
    ra.add_argument("--region", default="eu-west-1")
    ra.add_argument("--endpoint", help="custom endpoint, e.g. the moto lab http://127.0.0.1:15000")
    ra.add_argument("--out", default="out/inventory.json")
    ra.add_argument("--paths", action="store_true", help="print the attack paths right away")
    ra.add_argument("--scp", action="append",
                    help="SCP JSON document that applies to the account (repeatable; include FullAWSAccess if attached)")
    ra.set_defaults(fn=cmd_recon_aws)

    rg = rcs.add_parser("gcp", help="GCP project (list / get / getIamPolicy only; Viewer + Security Reviewer is enough)")
    rg.add_argument("--project", required=True, help="project id")
    rg.add_argument("--endpoint", help="one base URL for every API, e.g. the lab http://127.0.0.1:18470")
    rg.add_argument("--out", default="out/gcp-inventory.json")
    rg.add_argument("--paths", action="store_true", help="print the attack paths right away")
    rg.set_defaults(fn=cmd_recon_gcp)

    rz = rcs.add_parser("azure", help="Azure subscription (list operations only; the Reader role is enough)")
    rz.add_argument("--subscription", required=True, help="subscription id")
    rz.add_argument("--endpoint", help="in place of https://management.azure.com, e.g. the lab http://127.0.0.1:18471")
    rz.add_argument("--cloud", default="public",
                    help="the Azure cloud of the subscription: public (default), usgov, usgov-dod or china; it says "
                         "where Azure Resource Manager and Microsoft Graph are asked")
    rz.add_argument("--out", default="out/azure-inventory.json")
    rz.add_argument("--paths", action="store_true", help="print the attack paths right away")
    rz.add_argument("--no-entra", action="store_true",
                    help="do not read Microsoft Entra ID through Microsoft Graph (applications, owners, directory "
                         "roles, names); by default it is read when a Graph token is there (AISEC_GRAPH_TOKEN, or az)")
    rz.set_defaults(fn=cmd_recon_azure)

    rk = rcs.add_parser("k8s", help="Kubernetes (GET only; secrets listed as metadata, never their data)")
    rk.add_argument("--kubeconfig", help="default: $KUBECONFIG or ~/.kube/config (token or client certificate)")
    rk.add_argument("--context")
    rk.add_argument("--api", help="API URL without auth, e.g. `kubectl proxy` at http://127.0.0.1:8001 (any auth plugin)")
    rk.add_argument("--in-cluster", action="store_true",
                    help="use the pod's service account (automatic in a pod when no kubeconfig exists)")
    rk.add_argument("--out", default="out/k8s-inventory.json")
    rk.add_argument("--paths", action="store_true", help="print the attack paths right away")
    rk.add_argument("--fixes", action="store_true", help="with --paths: the fixes that cut the most paths")
    rk.add_argument("--netpol-enforced", action="store_true",
                    help="apply NetworkPolicies even if no enforcing CNI is detected (you know yours enforces them)")
    rk.set_defaults(fn=cmd_recon_k8s)

    rw = rcs.add_parser("web", help="what the internet sees of a site: TLS, headers, exposed files (GET only)")
    rw.add_argument("--url", action="append", required=True, help="https://site/ (repeatable)")
    rw.add_argument("--http-url", help="where plain HTTP answers, to check the redirect (default http://host/ on 443)")
    rw.add_argument("--scope", action="append", default=[], help="non-lab host you may test (needs --authorized)")
    rw.add_argument("--authorized", action="store_true", help="you own these sites or have written permission")
    rw.add_argument("--advisories", action="store_true",
                    help="look up the detected WordPress / Drupal / Joomla versions in WPVulnerability and OSV "
                         "(only CMS names, plugin slugs and versions are sent)")
    rw.add_argument("--ai-cloaking", action="store_true",
                    help="ask for the home page as a browser and as AI agents (ChatGPT-User, Perplexity-User, "
                         "Claude-User), and report instructions served to the agents only. Sends requests under "
                         "those names: for your own sites")
    rw.add_argument("--intel-dir", default="data/intel", help="cache for --advisories (one day)")
    rw.add_argument("--out", default="out/web-inventory.json")
    rw.set_defaults(fn=cmd_recon_web)

    rv = rcs.add_parser("vault", help="a Vault-compatible secret store (HashiCorp Vault, OpenBao): address, TLS, "
                                      "seal status, audit devices (three GET requests, no secret read)")
    rv.add_argument("--url", required=True, help="the address of its API, e.g. https://127.0.0.1:8200")
    rv.add_argument("--name", help="name in reports (default: the host of the URL)")
    rv.add_argument("--token-env", metavar="NAME",
                    help="the NAME of the environment variable that holds a token with read and sudo on sys/audit, "
                         "to list the audit devices; never the token itself")
    rv.add_argument("--ca-cert", help="certificate of the authority that signed the store's certificate (PEM)")
    rv.add_argument("--scope", action="append", default=[], help="non-lab host you may inspect (needs --authorized)")
    rv.add_argument("--authorized", action="store_true", help="you own this store or have written permission")
    rv.add_argument("--out", default="out/vault-inventory.json")
    rv.set_defaults(fn=cmd_recon_vault)

    rg = rcs.add_parser("github", help="GitHub repository settings: branch rules, Actions token, deploy keys, "
                                       "webhooks, open alerts (read-only; token from GITHUB_TOKEN / GH_TOKEN)")
    rg.add_argument("--repo", action="append", required=True, help="owner/name (repeatable)")
    rg.add_argument("--api", default="https://api.github.com", help="GitHub Enterprise Server: https://host/api/v3")
    rg.add_argument("--out", default="out/github-posture.json")
    rg.set_defaults(fn=cmd_recon_github)

    rl = rcs.add_parser("gitlab", help="GitLab project and group settings, on gitlab.com or on your server: protected "
                                       "branches, CI/CD variables, job token, runners, webhooks, keys and tokens "
                                       "(read-only; token from GITLAB_TOKEN)")
    rl.add_argument("--project", action="append", default=[], help="path of a project: group/project (repeatable)")
    rl.add_argument("--group", action="append", default=[],
                    help="path of a group: its settings, those of the groups under it and all their projects (repeatable)")
    rl.add_argument("--api", default="https://gitlab.com", help="address of your GitLab server: https://gitlab.example.com")
    rl.add_argument("--token-env", metavar="NAME", default="GITLAB_TOKEN",
                    help="the NAME of the environment variable that holds the token (read_api scope, Maintainer role); "
                         "never the token itself")
    rl.add_argument("--ca-cert", help="certificate of the authority that signed the server's certificate (PEM)")
    rl.add_argument("--out", default="out/gitlab-posture.json")
    rl.set_defaults(fn=cmd_recon_gitlab)

    rt = rcs.add_parser("gitea", help="Gitea or Forgejo repository and organization settings, on your server: branch and "
                                      "tag protection, webhooks, deploy keys, Actions variables, mirrors (read-only; token "
                                      "from GITEA_TOKEN)")
    rt.add_argument("--api", required=True, help="address of your Gitea or Forgejo server: https://git.example.com")
    rt.add_argument("--repo", action="append", default=[], help="a repository: owner/name (repeatable)")
    rt.add_argument("--org", action="append", default=[],
                    help="an organization: its settings and those of all its repositories (repeatable)")
    rt.add_argument("--token-env", metavar="NAME", default="GITEA_TOKEN",
                    help="the NAME of the environment variable that holds the token (scopes read:repository and "
                         "read:organization, of an administrator of what is read); never the token itself")
    rt.add_argument("--ca-cert", help="certificate of the authority that signed the server's certificate (PEM)")
    rt.add_argument("--out", default="out/gitea-posture.json")
    rt.set_defaults(fn=cmd_recon_gitea)

    rv = rcs.add_parser("azure-devops", help="Azure DevOps project settings, in the cloud or on your server: branch policies, what "
                                             "the pipelines reach, secrets given to forks, variables, service connections, service "
                                             "hooks (read-only; token from AZURE_DEVOPS_TOKEN)")
    rv.add_argument("--api", required=True, help="address of your organization: https://dev.azure.com/<organization>; on Azure "
                                                 "DevOps Server, of the collection")
    rv.add_argument("--project", action="append", default=[], help="a project (repeatable; default: every one the token sees)")
    rv.add_argument("--token-env", metavar="NAME", default="AZURE_DEVOPS_TOKEN",
                    help="the NAME of the environment variable that holds the personal access token (Code, Build, Variable Groups, "
                         "Service Connections, Project and Team: read; Security: manage, to see who may bypass the policies); never "
                         "the token itself")
    rv.add_argument("--ca-cert", help="certificate of the authority that signed the server's certificate (PEM)")
    rv.add_argument("--out", default="out/azure-devops-posture.json")
    rv.set_defaults(fn=cmd_recon_azure_devops)

    ru = rcs.add_parser("bitbucket", help="Bitbucket Cloud settings: branch restrictions, merge checks that only warn, variables "
                                          "that are not secured, webhooks, forks of private repositories (read-only; token from "
                                          "BITBUCKET_TOKEN)")
    ru.add_argument("--workspace", required=True, help="the workspace, as it is written in the address of its repositories")
    ru.add_argument("--repo", action="append", default=[], help="a repository of the workspace (repeatable; default: every one "
                                                                 "the token sees)")
    ru.add_argument("--token-env", metavar="NAME", default="BITBUCKET_TOKEN",
                    help="the NAME of the environment variable that holds the token (read:repository:bitbucket, "
                         "admin:repository:bitbucket, read:pipeline:bitbucket, read:webhook:bitbucket); never the token itself")
    ru.add_argument("--out", default="out/bitbucket-posture.json")
    ru.set_defaults(fn=cmd_recon_bitbucket)

    rb = rcs.add_parser("harbor", help="Harbor registry settings, on your server: public projects, tags that can be replaced, "
                                       "image scans and signatures, robot accounts, webhooks (read-only; account from "
                                       "HARBOR_USERNAME and HARBOR_PASSWORD)")
    rb.add_argument("--api", required=True, help="address of your Harbor server: https://harbor.example.com")
    rb.add_argument("--project", action="append", default=[], help="a project (repeatable; default: every project the account sees)")
    rb.add_argument("--user-env", metavar="NAME", default="HARBOR_USERNAME",
                    help="the NAME of the environment variable that holds the account: best, a robot account of the system "
                         "with the rights to list and read")
    rb.add_argument("--password-env", metavar="NAME", default="HARBOR_PASSWORD",
                    help="the NAME of the environment variable that holds its secret; never the secret itself")
    rb.add_argument("--ca-cert", help="certificate of the authority that signed the server's certificate (PEM)")
    rb.add_argument("--out", default="out/harbor-posture.json")
    rb.set_defaults(fn=cmd_recon_harbor)

    rx = rcs.add_parser("nexus", help="Sonatype Nexus Repository settings, on your server: what is open without an account, packages "
                                      "that can be replaced, a stranger's package that can take the place of yours, accounts "
                                      "(read-only; account from NEXUS_USERNAME and NEXUS_PASSWORD)")
    rx.add_argument("--api", required=True, help="address of your Nexus server: https://nexus.example.com")
    rx.add_argument("--repo", action="append", default=[], help="a repository (repeatable; default: every one the account sees)")
    rx.add_argument("--user-env", metavar="NAME", default="NEXUS_USERNAME",
                    help="the NAME of the environment variable that holds the account: best, one whose role only reads (the "
                         "privileges are in docs/GETTING-STARTED.md)")
    rx.add_argument("--password-env", metavar="NAME", default="NEXUS_PASSWORD",
                    help="the NAME of the environment variable that holds its password; never the password itself")
    rx.add_argument("--ca-cert", help="certificate of the authority that signed the server's certificate (PEM)")
    rx.add_argument("--out", default="out/nexus-posture.json")
    rx.set_defaults(fn=cmd_recon_nexus)

    rj = rcs.add_parser("artifactory", help="JFrog Artifactory settings, on your server: what is open without an account, tokens that "
                                            "never end, a stranger's package that can take the place of yours, accounts that can "
                                            "change every repository (read-only; token from ARTIFACTORY_TOKEN)")
    rj.add_argument("--api", required=True, help="address of your Artifactory server: https://artifactory.example.com")
    rj.add_argument("--repo", action="append", default=[], help="a repository (repeatable; default: every one the token is shown)")
    rj.add_argument("--token-env", metavar="NAME", default="ARTIFACTORY_TOKEN",
                    help="the NAME of the environment variable that holds the access token (best: an administrator's that ends "
                         "within the hour); never the token itself")
    rj.add_argument("--ca-cert", help="certificate of the authority that signed the server's certificate (PEM)")
    rj.add_argument("--out", default="out/artifactory-posture.json")
    rj.set_defaults(fn=cmd_recon_artifactory)

    rj = rcs.add_parser("jenkins", help="Jenkins settings, on your server: what is open without an account, who is an administrator, "
                                        "builds on the server itself, jobs that run a stranger's code, keys written in jobs "
                                        "(read-only; account from JENKINS_USERNAME and JENKINS_TOKEN)")
    rj.add_argument("--api", required=True, help="address of your Jenkins server: https://jenkins.example.com")
    rj.add_argument("--job", action="append", default=[], help="a job, written folder/job (repeatable; default: every one the "
                                                              "account sees)")
    rj.add_argument("--user-env", metavar="NAME", default="JENKINS_USERNAME",
                    help="the NAME of the environment variable that holds the account: best, one that only reads (the rights are "
                         "in docs/GETTING-STARTED.md)")
    rj.add_argument("--token-env", metavar="NAME", default="JENKINS_TOKEN",
                    help="the NAME of the environment variable that holds its API token; never the token itself")
    rj.add_argument("--ca-cert", help="certificate of the authority that signed the server's certificate (PEM)")
    rj.add_argument("--out", default="out/jenkins-posture.json")
    rj.set_defaults(fn=cmd_recon_jenkins)

    rac = rcs.add_parser("argocd", help="Argo CD settings, on your server: what is open without an account, projects that hold nothing "
                                        "back, tokens that never end, clusters and repositories that are not checked, keys written "
                                        "in applications (read-only; token from ARGOCD_AUTH_TOKEN)")
    rac.add_argument("--api", required=True, help="address of your Argo CD server: https://argocd.example.com")
    rac.add_argument("--application", action="append", default=[], help="an application (repeatable; default: every one the account "
                                                                       "sees)")
    rac.add_argument("--token-env", metavar="NAME", default="ARGOCD_AUTH_TOKEN",
                     help="the NAME of the environment variable that holds the token: best, one of an account with role:readonly; "
                          "never the token itself")
    rac.add_argument("--ca-cert", help="certificate of the authority that signed the server's certificate (PEM)")
    rac.add_argument("--out", default="out/argocd-posture.json")
    rac.set_defaults(fn=cmd_recon_argocd)

    rll = rcs.add_parser("litellm", help="LiteLLM gateway settings, on your server: what is open without a key, a provider's key that can be "
                                         "sent elsewhere, who becomes an administrator, keys without an end or a budget, providers that are "
                                         "not checked (read-only: no model is called; key from LITELLM_PROXY_API_KEY)")
    rll.add_argument("--api", required=True, help="address of your gateway: https://llm.example.com")
    rll.add_argument("--config", metavar="FILE", help="a copy of its configuration file, for the settings the gateway does not show")
    rll.add_argument("--token-env", metavar="NAME", default="LITELLM_PROXY_API_KEY",
                     help="the NAME of the environment variable that holds the key: best, one of an account whose role is "
                          "proxy_admin_viewer; never the key itself")
    rll.add_argument("--ca-cert", help="certificate of the authority that signed the server's certificate (PEM)")
    rll.add_argument("--out", default="out/litellm-posture.json")
    rll.set_defaults(fn=cmd_recon_litellm)

    row = rcs.add_parser("open-webui", help="Open WebUI server settings: what a stranger is told, who becomes an administrator, "
                                            "what an ordinary account may do, LDAP and SSO, the providers (read-only: no chat is read; "
                                            "key from OPEN_WEBUI_API_KEY)")
    row.add_argument("--api", required=True, help="address of your server: https://chat.example.com")
    row.add_argument("--env", dest="env_file", metavar="FILE", help="a copy of the server's environment, for the settings its API keeps out "
                                                                    "(the OpenAI passthrough, local web fetch, the model-access bypass, the audit log)")
    row.add_argument("--token-env", metavar="NAME", default="OPEN_WEBUI_API_KEY",
                     help="the NAME of the environment variable that holds an administrator's key (Settings, Account, API keys); never the key itself")
    row.add_argument("--ca-cert", help="certificate of the authority that signed the server's certificate (PEM)")
    row.add_argument("--out", default="out/open-webui-posture.json")
    row.set_defaults(fn=cmd_recon_open_webui)

    rm = rcs.add_parser("mlflow", help="MLflow model registry, on your server: who can replace a model, models that run code "
                                       "when they are loaded, models of unknown origin, keys left in tags and parameters "
                                       "(read-only; account from MLFLOW_TRACKING_USERNAME and MLFLOW_TRACKING_PASSWORD)")
    rm.add_argument("--api", required=True, help="address of your MLflow server: https://mlflow.example.com")
    rm.add_argument("--model", action="append", default=[], help="a registered model (repeatable; default: every model the account sees)")
    rm.add_argument("--user-env", metavar="NAME", default="MLFLOW_TRACKING_USERNAME",
                    help="the NAME of the environment variable that holds the account: an administrator sees everything read here")
    rm.add_argument("--password-env", metavar="NAME", default="MLFLOW_TRACKING_PASSWORD",
                    help="the NAME of the environment variable that holds its password; never the password itself")
    rm.add_argument("--ca-cert", help="certificate of the authority that signed the server's certificate (PEM)")
    rm.add_argument("--scope", action="append", default=[], help="without an account: non-lab host you may read (needs --authorized)")
    rm.add_argument("--authorized", action="store_true", help="you own this server or have written permission")
    rm.add_argument("--out", default="out/mlflow-posture.json")
    rm.set_defaults(fn=cmd_recon_mlflow)

    rw = rcs.add_parser("wandb", help="Weights & Biases: projects anybody can open, teams that can make one public, webhooks over "
                                      "plain HTTP (read-only; key from WANDB_API_KEY)")
    rw.add_argument("--entity", action="append", required=True, help="a team, or your own user name, as it is written in the "
                                                                     "address of a project (repeatable)")
    rw.add_argument("--api", default="https://api.wandb.ai", help="address of your own W&B server, when you do not use wandb.ai")
    rw.add_argument("--token-env", metavar="NAME", default="WANDB_API_KEY",
                    help="the NAME of the environment variable that holds the API key of a member of the team; never the key itself")
    rw.add_argument("--ca-cert", help="certificate of the authority that signed the server's certificate (PEM)")
    rw.add_argument("--out", default="out/wandb-posture.json")
    rw.set_defaults(fn=cmd_recon_wandb)

    rh = rcs.add_parser("host", help="Linux or Windows host over SSH, or this machine (read-only, no sudo)")
    rh.add_argument("--target", help="ssh://user@host[:port] (keys from the SSH agent or --identity)")
    rh.add_argument("--local", action="store_true", help="check this machine (aisec running on the server)")
    rh.add_argument("--name", help="name in reports (default: the host)")
    rh.add_argument("--identity", help="SSH private key file")
    rh.add_argument("--known-hosts", help="known_hosts file to use (default: yours; host keys are checked)")
    rh.add_argument("--authorized", action="store_true", help="you own this host or may inspect it (non-lab hosts)")
    rh.add_argument("--private-interface", action="append", default=[], metavar="NAME",
                    help="an interface of a Linux host that is private (lo always is): a name or a pattern such as "
                         "wg0 or 'tailscale*'; repeatable. A sensitive service that listens elsewhere is reported")
    rh.add_argument("--os", choices=["auto", "linux", "windows"], default="auto",
                    help="what the remote host is. auto (default) asks it one question (`echo %%OS%% $env:OS`): a "
                         "Windows host answers Windows_NT, and gets the PowerShell inventory on its standard input")
    rh.add_argument("--cloud-instance", metavar="ID",
                    help="the instance of your cloud account this host is (its id or its name): `aisec paths "
                         "cloud.json host.json` then follows an attack from one into the other")
    rh.add_argument("--out", default="out/host-inventory.json")
    rh.set_defaults(fn=cmd_recon_host)

    rn = rcs.add_parser("net", help="adaptive discovery: TCP connect scan, then fingerprint open HTTP(S) services "
                                    "(authorized / lab targets only)")
    rn.add_argument("target", nargs="+", help="host, address or CIDR range (lab hosts by default)")
    rn.add_argument("--ports", help="e.g. 22,80,8000-8010 (default: common services, admin and AI ports)")
    rn.add_argument("--scope", action="append", default=[], help="a host, address or CIDR you are authorized to scan")
    rn.add_argument("--authorized", action="store_true", help="confirm written permission for in-scope targets")
    rn.add_argument("--no-fingerprint", action="store_true", help="only list open ports, do not fingerprint HTTP")
    rn.add_argument("--max-hosts", type=int, default=1024)
    rn.add_argument("--timeout", type=int, default=10)
    rn.add_argument("--out", default="out/net.json")
    rn.set_defaults(fn=cmd_recon_net)

    pa = sub.add_parser("paths", help="attack paths (internet -> admin / data / root) from inventory snapshots")
    pa.add_argument("inventory", nargs="+", help="one inventory (cloud account, cluster or host), or an account, its cluster (pod -> IAM role) "
                         "and its hosts together")
    pa.add_argument("--all", action="store_true", help="also single-step exposures")
    pa.add_argument("--mermaid", action="store_true", help="print the multi-step paths as a Mermaid flowchart")
    pa.add_argument("--fixes", action="store_true", help="rank single fixes by attack paths cut (choke points)")
    pa.add_argument("--validate", action="store_true",
                    help="replay each path step by step on the labs (lab endpoints only): --endpoint and/or --kubeconfig")
    pa.add_argument("--endpoint", help="with --validate: the moto lab, e.g. http://127.0.0.1:15000")
    pa.add_argument("--region", default="eu-west-1", help="with --validate --endpoint")
    pa.add_argument("--kubeconfig", help="with --validate: kubeconfig of the lab API server")
    pa.add_argument("--api", help="with --validate: lab API server URL (kubectl proxy)")
    pa.add_argument("--out", help="with --validate: write the fresh inventory and the results here")
    pa.add_argument("--kubehound", metavar="FILE",
                    help="KubeHound's paths of the same cluster (scripts/kubehound_export.py): marks the moves it found "
                         "too and adds the ones only it found")
    pa.add_argument("--crown-jewel", action="append", metavar="GLOB",
                    help="asset that matters most: name / ARN glob, or namespace:<glob> (Kubernetes); its paths come "
                         "first and get their own choke points; repeatable")
    pa.set_defaults(fn=cmd_paths)
