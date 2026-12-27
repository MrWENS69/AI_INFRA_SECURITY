"""Exports for other tools: SARIF, OCSF, AI bill of materials and its diff."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from aisec.core.models import Severity


def _kept(source, args) -> str:
    """What an export says about the findings still open that the run did not read again (#386)."""
    from aisec.core.targets import read_json

    data = read_json(source)
    kept = data.get("not_read_again") if isinstance(data, dict) else None
    if not kept:
        return ""
    return (f"; the {len(kept)} finding(s) still open that the run did not read again are left out "
            "(--this-run-only)" if args.this_run_only else
            f"; with the finding(s) still open that the run did not read again ({len(kept)} in the file)")


def _nothing_placed(source, args) -> bool:
    """Whether the export would hold nothing because the files of the findings were not found: it reads as a project
    with nothing to report, and code scanning closes its open alerts. True: nothing is written, exit 2 (#687)."""
    from aisec.core import sanitize
    from aisec.exports import sarif as export_sarif

    def named(finding: dict) -> str:
        return sanitize.terminal(str(finding.get("location") or finding.get("resource") or ""))

    root = sanitize.terminal(str(args.root))
    lost, elsewhere = export_sarif.not_placed(
        export_sarif.selected(source, args.min_severity, args.this_run_only), args.root)
    if lost:
        print(f"nothing was exported, and {args.out} was not written: {len(lost)} finding(s) of the file scanners name "
              f"no file found under {root} (for example {named(lost[0])}). Give --root the root of the repository, and "
              "run the export from the folder the scan was run from (a scan given a full path must be exported on "
              "the same machine). An empty file would close the alerts that are open.", file=sys.stderr)
    elif elsewhere:
        print(f"note: the {len(elsewhere)} finding(s) of the file scanners are on files that are not in {root} (for "
              f"example {sanitize.terminal(str(elsewhere[0].get('resource') or ''))}): this export only holds the files "
              "of the repository.", file=sys.stderr)
    return bool(lost)


def cmd_export_sarif(args) -> int:
    from aisec.exports import sarif as export_sarif

    source = args.findings or export_sarif.latest_findings(args.out_dir)
    if not source:
        print(f"no findings file in {args.out_dir}: run `aisec run` first or pass --findings", file=sys.stderr)
        return 2
    if not args.all and _nothing_placed(source, args):
        return 2
    sarif = export_sarif.export(source, args.out, args.root, args.all, args.min_severity, args.this_run_only)
    print(f"{len(sarif['runs'][0]['results'])} result(s), {len(sarif['runs'][0]['tool']['driver']['rules'])} rule(s) "
          f"-> {args.out} (from {source}{_kept(source, args)})")
    return 0


def cmd_export_gitlab(args) -> int:
    from aisec.exports import gitlab
    from aisec.exports import sarif as export_sarif

    source = args.findings or export_sarif.latest_findings(args.out_dir)
    if not source:
        print(f"no findings file in {args.out_dir}: run `aisec run` first or pass --findings", file=sys.stderr)
        return 2
    if _nothing_placed(source, args):
        return 2
    report = gitlab.export(source, args.out, args.root, args.min_severity, args.this_run_only)
    print(f"{len(report['vulnerabilities'])} vulnerabilit{'y' if len(report['vulnerabilities']) == 1 else 'ies'} "
          f"-> {args.out} (GitLab SAST report {gitlab.SCHEMA_VERSION}, from {source}{_kept(source, args)})")
    return 0


def cmd_export_sigma(args) -> int:
    from aisec.exports import sigma

    paths = sigma.export(args.out)
    print(f"{len(paths)} Sigma rules -> {args.out} (MCP gateway log, Kubernetes audit, Bedrock in CloudTrail, web access logs; convert "
          "them with sigma-cli for your SIEM)")
    return 0


def cmd_export_ocsf(args) -> int:
    from aisec.exports import ocsf as export_ocsf
    from aisec.exports import sarif as export_sarif

    source = args.findings or export_sarif.latest_findings(args.out_dir)
    if not source:
        print(f"no findings file in {args.out_dir}: run `aisec run` first or pass --findings", file=sys.stderr)
        return 2
    events = export_ocsf.export(source, args.out, args.min_severity, args.ndjson, args.this_run_only)
    print(f"{len(events)} OCSF {export_ocsf.OCSF_VERSION} Detection Finding(s) -> {args.out} "
          f"(from {source}{_kept(source, args)})")
    if args.index_template:
        Path(args.index_template).parent.mkdir(parents=True, exist_ok=True)
        Path(args.index_template).write_text(json.dumps(export_ocsf.INDEX_TEMPLATE, indent=1) + "\n", encoding="utf-8")
        print(f"index template for {export_ocsf.INDEX_TEMPLATE['index_patterns'][0]} -> {args.index_template}")
    return 0


def cmd_export_bloodhound(args) -> int:
    from aisec.core.targets import read_inventories, read_json
    from aisec.exports import bloodhound

    inventories = read_inventories(args.inventories)
    kubehound = read_json(args.kubehound) if args.kubehound else None
    try:
        payload = bloodhound.export(inventories, args.crown_jewel or (), kubehound)
    except ValueError as exc:                # not an inventory, or two that cannot be combined
        print(f"error: {exc}", file=sys.stderr)
        return 2
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(payload, indent=1), encoding="utf-8")
    g = payload["graph"]
    on_path = sum(1 for e in g["edges"] if e["properties"]["on_attack_path"])
    print(f"{len(g['nodes'])} node(s), {len(g['edges'])} move(s) ({on_path} on attack paths) -> {args.out}: "
          "upload it in BloodHound CE (Administration, File Ingest)")
    return 0


def cmd_export_aibom(args) -> int:
    from aisec.core.targets import read_inventories
    from aisec.exports import aibom

    inventories = read_inventories(args.inventory or [])
    doc = aibom.build(None if args.no_repo else args.repo, inventories, hash_models=not args.no_hash, name=args.name,
                      exclude=tuple(args.exclude or ()))
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(doc, indent=1), encoding="utf-8")
    counts = aibom.summary(doc)
    print(", ".join(f"{n} {k}" for k, n in counts.items()) or "no AI component found", f"-> {args.out}")
    return 0


def cmd_aibom_diff(args) -> int:
    from aisec.core import sanitize
    from aisec.exports import aibom

    try:
        old, new = (json.loads(Path(f).read_text(encoding="utf-8")) for f in (args.old, args.new))
    except (OSError, ValueError) as e:
        print(f"cannot read the AI-BOMs: {e}", file=sys.stderr)
        return 2
    for path, doc in ((args.old, old), (args.new, new)):
        # a file that is not an AI-BOM (the wrong file, the output of a step that wrote nothing) holds no component:
        # as the new one, everything read as removed, which is not something to review, and the gate passed (#378)
        if not aibom.is_bom(doc):
            print(f"{path} is not an AI-BOM (a CycloneDX document is expected: `aisec export aibom`): nothing was "
                  "compared", file=sys.stderr)
            return 2
    changes = aibom.diff(old, new)
    for label, key in (("added", "added"), ("changed", "changed"), ("removed", "removed")):
        for entry in changes[key]:
            item = entry.get("new") or entry.get("old")
            detail = f" ({'; '.join(entry['changes'])})" if entry.get("changes") else ""
            print(f"{label:8} {entry['what']}: {sanitize.terminal(item.get('name', ''))}{sanitize.terminal(detail)}")
    findings = aibom.diff_findings(changes)
    accepted_ids: set[str] = set()
    if args.accepted:
        from aisec.core import accepted

        try:
            done, _ = accepted.apply(findings, accepted.load(args.accepted))
        except (OSError, ValueError) as e:
            print(f"cannot use {args.accepted}: {e}", file=sys.stderr)
            return 2
        accepted_ids = {f.fingerprint for f in done}
        for f in done:
            print(f"accepted {sanitize.terminal(f.title)} (by {sanitize.terminal(f.raw['accepted']['by'])}: "
                  f"{sanitize.terminal(f.raw['accepted']['reason'])})")
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps({"format": "aisec-findings",
                                              "findings": [f.to_dict(include_raw=True) for f in findings]}, indent=1),
                                              encoding="utf-8")
    review = [f for f in findings if f.fingerprint not in accepted_ids]
    if changes["removed"] and not (new.get("components") or new.get("services")):
        # a result, and one worth a look: every AI component is gone, or the new AI-BOM was made from the wrong place
        print(f"the new AI-BOM ({args.new}) holds no component and no service: all {len(changes['removed'])} of the "
              "old one read as removed")
    print(f"{len(changes['added'])} added, {len(changes['changed'])} changed, {len(changes['removed'])} removed; "
          f"{len(review)} to review" + (f" -> {args.out}" if args.out else ""))
    if args.fail_on and any(f.severity >= Severity.parse(args.fail_on) for f in review):
        return 1
    return 0


def register(sub) -> None:
    ex = sub.add_parser("export", help="export findings for other tools")
    exs = ex.add_subparsers(dest="format", required=True)
    exf = exs.add_parser("sarif", help="SARIF 2.1.0 for GitHub code scanning (findings that point at repository files)")
    exf.add_argument("--findings", help="aisec findings file (default: the last findings-run*.json in --out-dir)")
    exf.add_argument("--this-run-only", action="store_true",
                     help="leave out the findings still open that the run did not read again (they are "
                          "exported by default: an upload without them closes what is held open)")
    exf.add_argument("--out-dir", default="out")
    exf.add_argument("--out", default="out/aisec.sarif")
    exf.add_argument("--root", default=".", help="repository root (paths are made relative to it)")
    exf.add_argument("--all", action="store_true", help="also findings on cloud resources (logical locations)")
    exf.add_argument("--min-severity", default="low", choices=[s.label for s in Severity])
    exf.set_defaults(fn=cmd_export_sarif)
    exg = exs.add_parser("gitlab-sast", help="GitLab SAST report (gl-sast-report.json) for GitLab's security dashboards")
    exg.add_argument("--findings", help="aisec findings file (default: the last findings-run*.json in --out-dir)")
    exg.add_argument("--this-run-only", action="store_true",
                     help="leave out the findings still open that the run did not read again (they are "
                          "exported by default: an upload without them closes what is held open)")
    exg.add_argument("--out-dir", default="out")
    exg.add_argument("--out", default="gl-sast-report.json")
    exg.add_argument("--root", default=".", help="repository root (paths are made relative to it)")
    exg.add_argument("--min-severity", default="low", choices=[s.label for s in Severity])
    exg.set_defaults(fn=cmd_export_gitlab)
    exo = exs.add_parser("ocsf", help="OCSF 1.10.0 Detection Findings for a SIEM or security data lake (AWS Security "
                                      "Lake, Splunk, Sentinel...)")
    exo.add_argument("--findings", help="aisec findings file (default: the last findings-run*.json in --out-dir)")
    exo.add_argument("--this-run-only", action="store_true",
                     help="leave out the findings still open that the run did not read again (they are "
                          "exported by default: an upload without them closes what is held open)")
    exo.add_argument("--out-dir", default="out")
    exo.add_argument("--out", default="out/aisec.ocsf.json")
    exo.add_argument("--min-severity", default="info", choices=[s.label for s in Severity])
    exo.add_argument("--ndjson", action="store_true", help="one event per line (log shippers) instead of a JSON array")
    exo.add_argument("--index-template", metavar="FILE",
                     help="also write the index template OpenSearch and Elasticsearch need to read `time` as a date")
    exo.set_defaults(fn=cmd_export_ocsf)
    exsg = exs.add_parser("sigma", help="Sigma rules for AI attacks at runtime (MCP gateway log, Kubernetes audit, web access logs, "
                                        "Bedrock LLMjacking in CloudTrail), for any SIEM")
    exsg.add_argument("--out", default="detections/sigma", help="folder for the rule files")
    exsg.set_defaults(fn=cmd_export_sigma)
    exb = exs.add_parser("bloodhound", help="attack paths as a BloodHound OpenGraph payload (explore them in BloodHound CE)")
    exb.add_argument("inventories", nargs="+", help="aisec inventories (recon aws / k8s); AWS + Kubernetes give the EKS graph")
    exb.add_argument("--out", default="out/aisec.opengraph.json")
    exb.add_argument("--kubehound", metavar="FILE",
                     help="KubeHound's paths of the same cluster: its moves as edges or as a confirmation of aisec's")
    exb.add_argument("--crown-jewel", action="append", metavar="GLOB",
                     help="asset that matters most (name / ARN glob, or namespace:<glob>); repeatable")
    exb.set_defaults(fn=cmd_export_bloodhound)
    exa = exs.add_parser("aibom", help="AI bill of materials (CycloneDX 1.6): AI SDKs, models, MCP servers, AI "
                                       "workloads and cloud AI services")
    exa.add_argument("--repo", default=".", help="repository to read lockfiles, model files and MCP configurations from")
    exa.add_argument("--no-repo", action="store_true", help="only the inventories")
    exa.add_argument("--inventory", action="append", help="aisec inventory (recon aws / k8s / host, paths); repeatable")
    exa.add_argument("--no-hash", action="store_true", help="do not compute the SHA-256 of model files")
    exa.add_argument("--name", help="name of the subject (default: the repository folder name)")
    exa.add_argument("--exclude", action="append", help="glob on repository paths to leave out (lockfiles and model "
                                                        "files), e.g. 'tests/fixtures/*'; repeatable")
    exa.add_argument("--out", default="out/aibom.cdx.json")
    exa.set_defaults(fn=cmd_export_aibom)

    ab = sub.add_parser("aibom", help="AI bill of materials tools (export it with `aisec export aibom`)")
    abs_ = ab.add_subparsers(dest="aibom_command", required=True)
    abd = abs_.add_parser("diff", help="what AI changed between two AI-BOMs (new MCP servers, models, AI libraries, "
                                       "workloads, services)")
    abd.add_argument("old", help="AI-BOM before (e.g. of the base branch)")
    abd.add_argument("new", help="AI-BOM after (e.g. of the pull request)")
    abd.add_argument("--out", help="write the findings to review (aisec format, for `aisec run -i`)")
    abd.add_argument("--fail-on", choices=[s.label for s in Severity], help="exit 1 if a finding reaches this severity")
    abd.add_argument("--accepted", help="accepted risks file (.aisec/accepted.yaml): approved changes do not fail")
    abd.set_defaults(fn=cmd_aibom_diff)
