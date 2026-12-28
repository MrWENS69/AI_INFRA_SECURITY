"""Scanners on in-scope targets and projects: nuclei, MCP, models, workflows, documents, Semgrep, audits, SBOM research."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from aisec.core.models import Severity


def cmd_scan_nuclei(args) -> int:
    from aisec.collectors.web import nuclei as scan_nuclei
    from aisec.core.scope import ScopeError, check_target
    from aisec.ingest import load_file

    try:
        for url in args.url:
            check_target(url, args.scope, args.authorized)      # before anything is sent
        # a target that does not answer is named and left out: nuclei would scan it without a word (#356)
        gone = scan_nuclei.not_reached(args.url)
        for url, why in gone.items():
            print(f"not scanned: {url} did not answer: {why}", file=sys.stderr)
        if len(gone) == len(args.url):
            print("nothing was scanned: no target answered", file=sys.stderr)
            return 2
        out = scan_nuclei.scan(args.url, args.out, args.scope, args.authorized, args.templates, args.severity,
                               skip=tuple(gone))
    except ScopeError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    findings = load_file(out) if out.read_text(encoding="utf-8").strip() else []
    print(f"{len(findings)} finding(s) -> {out} (feed it to `aisec run -i`)")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:20]:
        print(f"  [{f.severity.label}] {f.title} {f.location}")
    return 2 if gone else 0      # not everything was scanned


def _write(out_arg: str, inv: dict) -> str:
    """Write the inventory, unless ``--out -`` (pre-commit hooks: print the findings, write nothing)."""
    if out_arg == "-":
        return "not written (--out -)"
    from aisec.core.inventory import write_inventory

    return str(write_inventory(out_arg, inv))


# What a scan command exits with when --fail-on is not given. Most exit 0 whatever they found: they report, and
# the pipeline decides with --fail-on. Two fail by themselves, on what is never wanted: `scan docs` on a finding
# that reaches high, `scan model` on a file that would run code. All exit 2 when nothing was looked at.
FAIL_ON = ("exit 1 when a finding reaches this severity (without it: exit 0 whatever is found, 2 when nothing was "
           "looked at)")


def _status(findings, fail_on: str | None, default: int) -> int:
    """``--fail-on <severity>``: 1 when a finding reaches it; without it, the command's own rule (``default``). A
    command that exits 0 on a high finding says so, on the error stream: a field test read that 0 as a pass
    (#668)."""
    if fail_on:
        return 1 if any(f.severity >= Severity.parse(fail_on) for f in findings) else 0
    if default == 0 and any(f.severity >= Severity.HIGH for f in findings):
        print("note: the exit code is 0 although a finding reaches high. `--fail-on high` makes this command fail "
              "on it.", file=sys.stderr)
    return default


def cmd_scan_mcp(args) -> int:
    import os

    from aisec.ai import mcp_scan
    from aisec.ai.guard import HeuristicGuard, get_guard
    from aisec.core import sanitize
    from aisec.ingest import mcp

    headers = {}
    if args.bearer_env:
        if not os.environ.get(args.bearer_env):
            print(f"refused: environment variable {args.bearer_env} is empty", file=sys.stderr)
            return 2
        headers["Authorization"] = f"Bearer {os.environ[args.bearer_env]}"
    from aisec.core.scope import ScopeError, check_target

    try:
        for url in args.url:  # refuse before reading or querying anything
            check_target(url, args.scope, args.authorized)
    except ScopeError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    baseline = None
    if args.baseline:
        # the comparison that reports a tool whose description changed since it was reviewed: a baseline that is
        # not there was skipped without a word, and one that is not an inventory compared with nothing (#388)
        from aisec.core.targets import NothingThere, read_json

        baseline = read_json(args.baseline)
        if not isinstance(baseline, dict) or not isinstance(baseline.get("tools"), list):
            raise NothingThere(f"{args.baseline} is not an MCP inventory (no tools list in it): the tool descriptions "
                               "cannot be compared with it. For a first run, leave --baseline out")
    paths = args.paths or ([] if (args.tools or args.url or args.user_configs) else ["."])
    guard = get_guard(args.guard) if args.guard != "heuristic" else HeuristicGuard()
    inv = mcp_scan.build_inventory(paths, args.tools, args.url, headers, args.fetch_remote, tuple(args.scope),
                                   args.authorized, args.user_configs, baseline, guard)
    if args.advisories:
        import requests

        from aisec.core.osv import OsvClient

        try:
            inv["advisories"] = mcp_scan.malicious_packages(inv, OsvClient())
        except requests.RequestException as exc:
            # not looked up is not "none known as malicious": said, kept in the inventory, and not the exit code
            # of a clean scan
            inv["advisories"] = {"source": "osv.dev", "error": f"{type(exc).__name__}: {exc}"[:200]}
    out = _write(args.out, inv)
    findings = mcp.parse(inv)
    servers = sum(len(c["servers"]) for c in inv["configs"])
    print(f"{len(inv['configs'])} configuration(s), {servers} server(s), {len(inv['tools'])} tool(s): "
          f"{len(findings)} finding(s) -> {out} (feed it to `aisec run -i`)")
    for err in inv["errors"]:
        print(f"  ! {err['server']}: {sanitize.terminal(err['error'])}")
    looked = inv.get("advisories") or {}
    if "looked_up" in looked:
        print(f"  {looked['looked_up']} package(s) of these servers looked up at OSV: "
              f"{len(looked['malicious'])} known as malicious")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:30]:
        print(f"  [{f.severity.label}] {sanitize.terminal(f.title)}")
    status = _status(findings, args.fail_on, 0)
    if inv["errors"] and not status:
        # a server whose tools could not be read was not looked at: not the exit code of a clean scan (#367)
        print(f"{len(inv['errors'])} server(s) could not be read: not everything was looked at", file=sys.stderr)
        return 2
    if looked.get("error") and not status:
        print(f"the packages could not be looked up at OSV ({sanitize.terminal(looked['error'])}): "
              "not everything was looked at", file=sys.stderr)
        return 2
    return status


def cmd_scan_model(args) -> int:
    from aisec.ai import scan_model
    from aisec.core import sanitize
    from aisec.ingest import hf_repo, model_scan

    if not args.paths and not args.from_code:
        print("give model files or folders, hf:org/name references, or --from-code <project>", file=sys.stderr)
        return 2
    hub = [p for p in args.paths if p.startswith("hf:")]
    local = [p for p in args.paths if not p.startswith("hf:")]
    findings, docs = [], []
    if args.from_code:
        from aisec.ai import hub_models
        from aisec.ingest import hub_models as hub_models_parser

        found = hub_models.scan([args.from_code])
        docs.append(found)
        findings += hub_models_parser.parse(found)
        print(f"{len(found['models'])} Hub model load(s) and {len(found['datasets'])} dataset load(s) in "
              f"{found['scanned']} Python file(s)")
        if args.hub:
            hub += [r for r in hub_models.refs(found) if r not in hub]
    if local:
        inv = scan_model.scan(local)
        docs.append(inv)
        findings += model_scan.parse(inv)
        print(f"{len(inv['files'])} model file(s)")
    if hub:
        from aisec.collectors.ai import huggingface

        fetch = huggingface.http_fetch(os.environ.get("HF_TOKEN") or None)
        try:
            inv = huggingface.check(hub, fetch)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if args.state:
            huggingface.remember(inv, args.state, fetch)
        docs.append(inv)
        findings += hf_repo.parse(inv)
        print(f"{len(inv['repos'])} Hugging Face repositor{'y' if len(inv['repos']) == 1 else 'ies'}")
    if len(docs) == 1:
        out = _write(args.out, docs[0])
    else:
        from aisec.commands._common import _write_findings

        _write_findings(args.out, findings)
        out = args.out
    print(f"{len(findings)} finding(s) -> {out} (feed it to `aisec run -i`)")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:30]:
        print(f"  [{f.severity.label}] {sanitize.terminal(f.title)}")
    dangerous = any(f.rule_id in ("model-dangerous-import", "hf-file-flagged-unsafe") for f in findings)
    return _status(findings, args.fail_on, 1 if dangerous else 0)


def cmd_scan_workflows(args) -> int:
    from aisec.ai import scan_workflows
    from aisec.core import sanitize
    from aisec.ingest import workflows

    inv = scan_workflows.scan(args.paths or ["."])
    out = _write(args.out, inv)
    findings = workflows.parse(inv)
    jobs = sum(len(w["jobs"]) for w in inv["workflows"])
    print(f"{len(inv['workflows'])} workflow(s), {jobs} job(s) running an AI agent: {len(findings)} finding(s) -> {out}")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:30]:
        print(f"  [{f.severity.label}] {sanitize.terminal(f.title)}")
    return _status(findings, args.fail_on, 0)


def cmd_scan_trivy(args) -> int:
    from aisec.collectors.images import trivy
    from aisec.commands._common import _write_findings
    from aisec.core import sanitize
    from aisec.ingest import trivy as trivy_parser

    findings = []
    try:
        for n, target in enumerate(args.targets):
            raw = Path(args.out).with_suffix(f".{n}.trivy.json")
            report = trivy.scan_image(target, raw) if args.kind == "image" else trivy.scan_iac(target, raw)
            findings += trivy_parser.parse(report)
    except (RuntimeError, ValueError, FileNotFoundError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    _write_findings(args.out, findings)
    what = "image(s)" if args.kind == "image" else "folder(s)"
    print(f"Trivy on {len(args.targets)} {what}: {len(findings)} finding(s)")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:30]:
        print(f"  [{f.severity.label}] {sanitize.terminal(f.title)}")
    return _status(findings, args.fail_on, 0)


def cmd_scan_secrets(args) -> int:
    from aisec.collectors.tools import runners
    from aisec.commands._common import _write_findings
    from aisec.core import sanitize
    from aisec.ingest import trufflehog

    findings = []
    try:
        for n, path in enumerate(args.paths):
            rows = runners.scan_secrets(path, Path(args.out).with_suffix(f".{n}.trufflehog.jsonl"),
                                        verify=not args.no_verification)
            findings += trufflehog.parse(rows)
    except (RuntimeError, FileNotFoundError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    _write_findings(args.out, findings)
    live = sum("verified" in f.tags for f in findings)
    print(f"TruffleHog on {len(args.paths)} path(s): {len(findings)} credential(s), {live} verified live")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:30]:
        print(f"  [{f.severity.label}] {sanitize.terminal(f.title)}")
    return _status(findings, args.fail_on, 0)


def cmd_scan_kubescape(args) -> int:
    from aisec.collectors.tools import runners
    from aisec.commands._common import _write_findings
    from aisec.core import sanitize
    from aisec.ingest import kubescape

    try:
        report = runners.scan_kubescape(Path(args.out).with_suffix(".kubescape.json"),
                                        tuple(args.framework or ["nsa"]), args.kubeconfig)
    except (RuntimeError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    findings = kubescape.parse(report)
    _write_findings(args.out, findings)
    score = (report.get("summaryDetails") or {}).get("complianceScore")
    print(f"Kubescape: compliance score {score:.0f}, {len(findings)} failed control / resource pair(s)"
          if isinstance(score, (int, float)) else f"Kubescape: {len(findings)} failed control / resource pair(s)")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:30]:
        print(f"  [{f.severity.label}] {sanitize.terminal(f.title)}")
    return _status(findings, args.fail_on, 0)


def cmd_scan_zap(args) -> int:
    from aisec.collectors.web import zap
    from aisec.core import sanitize
    from aisec.core.scope import ScopeError
    from aisec.ingest import zap as zap_parser

    try:
        report = zap.scan(args.url, args.work_dir, tuple(args.scope or ()), args.authorized, args.minutes)
    except ScopeError as exc:
        print(f"refusing: {exc}", file=sys.stderr)
        return 2
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    findings = zap_parser.parse(report)
    from aisec.commands._common import _write_findings

    _write_findings(args.out, findings)
    print(f"ZAP baseline on {args.url}: {len(findings)} alert(s)")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:30]:
        print(f"  [{f.severity.label}] {sanitize.terminal(f.title)}")
    return _status(findings, args.fail_on, 0)


def cmd_scan_network(args) -> int:
    from aisec.collectors.network import scan as netscan
    from aisec.core import sanitize
    from aisec.core.scope import ScopeError
    from aisec.ingest import network

    try:
        scanner = netscan.NetworkScan(args.targets, netscan.parse_ports(args.ports), tuple(args.scope or ()),
                                      args.authorized, concurrency=args.concurrency, rate=args.rate,
                                      max_hosts=args.max_hosts)
    except (ScopeError, ValueError) as exc:
        print(f"refusing: {exc}", file=sys.stderr)
        return 2
    from aisec.core.targets import read_json

    cloud = read_json(args.cloud_inventory) if args.cloud_inventory else None
    inv = scanner.scan(cloud)
    out = _write(args.out, inv)
    findings = network.parse(inv)
    opened = sum(len(h["open"]) for h in inv["hosts"])
    print(f"{inv['scanned']['addresses']} address(es) x {inv['scanned']['ports']} port(s): {opened} open on "
          f"{len(inv['hosts'])} host(s), {len(inv.get('discrepancies', []))} discrepancy(ies) -> {out}")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:30]:
        print(f"  [{f.severity.label}] {sanitize.terminal(f.title)}")
    if cloud is not None and args.cloud_out:
        Path(args.cloud_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.cloud_out).write_text(json.dumps(netscan.observed(cloud, inv["hosts"]), indent=1), encoding="utf-8")
        print(f"cloud inventory with the observed ports -> {args.cloud_out} (`aisec paths` uses them)")
    return _status(findings, args.fail_on, 0)


def cmd_scan_agents(args) -> int:
    from aisec.ai import scan_agents
    from aisec.core import sanitize
    from aisec.ingest import agent_frameworks

    inv = scan_agents.scan(args.paths or ["."])
    out = _write(args.out, inv)
    findings = agent_frameworks.parse(inv)
    print(f"{inv['scanned']} file(s) and the install scripts of {inv['packages']} npm package(s) read, {len(inv['files'])} "
          f"with agent framework switches: {len(findings)} finding(s) -> {out}")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:30]:
        print(f"  [{f.severity.label}] {sanitize.terminal(f.title)}")
    return _status(findings, args.fail_on, 0)


def cmd_scan_agent_config(args) -> int:
    from aisec.ai import agent_config
    from aisec.core import sanitize
    from aisec.ingest import agent_config as parser

    baseline = None
    if args.baseline:
        try:
            baseline = agent_config.load_baseline(args.baseline)
        except ValueError as exc:       # compared with nothing, the project would read as one where nothing changed
            print(f"nothing was compared: {exc}", file=sys.stderr)
            return 2
    inv = agent_config.scan(args.path, baseline, exclude=tuple(args.exclude or ()))
    out = _write(args.out, inv)
    findings = parser.parse(inv)
    reached = [f for f in findings if parser.NOT_TESTED not in f.tags]
    print(f"{len(inv['files'])} file(s) that instruct coding agents"
          + (f", compared with {args.baseline}" if baseline is not None else ", compared with nothing")
          + f": {len(reached)} finding(s) -> {out}")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:30]:
        print(f"  [{f.severity.label}] {sanitize.terminal(f.title)}")
    if args.write_baseline:
        target = Path(args.write_baseline)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(agent_config.baseline_of(inv), indent=1) + "\n", encoding="utf-8")
        print(f"approved state recorded: {target} ({len(inv['files'])} file(s)). Keep it where a pull request cannot "
              "change it unseen.")
    return _status(reached, args.fail_on, 0)


def cmd_scan_training(args) -> int:
    from aisec.ai import training
    from aisec.core import sanitize
    from aisec.ingest import training as parser

    if not (args.data or args.code or args.metrics or args.traces or args.rounds):
        print("nothing was looked at: give the run's data (--data), its code and configuration (--code), its "
              "measurements (--metrics), the traces an agent learns from (--traces) or the rounds of a federated "
              "learning (--rounds)", file=sys.stderr)
        return 2
    baseline = None
    if args.baseline:
        try:
            baseline = training.load_baseline(args.baseline)
        except ValueError as exc:       # compared with nothing, the run would read as one where nothing changed
            print(f"nothing was compared: {exc}", file=sys.stderr)
            return 2
    inv, record = training.scan(args.data or [], args.code or [], args.metrics or [], baseline,
                                text_field=args.text_field, label_field=args.label_field, drop=args.drop,
                                traces=args.traces or [], rounds=args.rounds or [])
    traces, rounds = inv.get("traces", []), [r for folder in inv.get("rounds", []) for r in folder["rounds"]]
    recorded = len(inv["data"]) + len(inv["code"]) + len(inv["metrics"]) + len(traces)
    read = recorded + sum(1 for r in rounds if r.get("compared") or r["copies"] or r["broken"])
    if not read:                        # no result is not a pass
        for item in [*inv["not_read"], *(item for r in rounds for item in r["not_read"])][:10]:
            print(f"not read: {sanitize.terminal(item['path'])}: {item['why']}", file=sys.stderr)
        for r in rounds[:3]:
            print(f"not compared: {sanitize.terminal(r['path'])}: "
                  + ("fewer than three updates" if r["sent"] else "no `global` file, the model as it was sent"), file=sys.stderr)
        print("nothing was looked at: no file of the run could be read", file=sys.stderr)
        return 2
    out = _write(args.out, inv)
    findings = parser.parse(inv)
    reached = [f for f in findings if parser.NOT_TESTED not in f.tags]
    rows = sum(entry["rows"] for entry in inv["data"])
    parts = [f"{len(inv['data'])} data file(s) ({rows} rows)" if inv["data"] else "",
             f"{len(inv['code'])} file(s) of code and configuration" if inv["code"] else "",
             f"{len(inv['metrics'])} of measurements" if inv["metrics"] else "",
             f"{len(traces)} file(s) of traces ({sum(t['traces'] for t in traces)} traces)" if traces else "",
             f"{len(rounds)} federated round(s) ({sum(r['participants'] for r in rounds)} updates)" if rounds else ""]
    print(", ".join(part for part in parts if part)
          + (f", compared with {args.baseline}" if baseline is not None else ", compared with nothing" if recorded else "")
          + f": {len(reached)} finding(s) -> {out}")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:30]:
        print(f"  [{f.severity.label}] {sanitize.terminal(f.title)}")
    elsewhere = parser.moved(inv)
    if elsewhere:       # the titles say "not in the record": say here, where it is read, that the paths differ
        given, held = elsewhere[0]
        print(f"  note: {len(elsewhere)} file(s) given here are in the record under another path "
              f"({sanitize.terminal(given)} is {sanitize.terminal(held)} there). A file is known by its path: give "
              "the run under the paths it was recorded with, or record it where it is now.")
    if args.write_baseline:
        target = Path(args.write_baseline)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(record) + "\n", encoding="utf-8")
        print(f"record written: {target} ({recorded} file(s), {rows} rows"
              + (f", {sum(t['traces'] for t in traces)} traces" if traces else "") + "). It holds hashes, labels and "
              "counts, no text of a row. Keep it where a pull request cannot change it unseen.")
    return _status(reached, args.fail_on, 0)


def cmd_scan_docs(args) -> int:
    from aisec.ai import scan_docs
    from aisec.core import sanitize
    from aisec.ingest import docs

    try:
        inv = scan_docs.scan(args.paths, ocr=args.ocr)
    except scan_docs.NoEngine as exc:       # asked to read images, and nothing can: not a scan with nothing found
        from aisec.core import components

        print(f"nothing was scanned: {exc}. {components.missing('tesseract')} Outside the image: the package of "
              "your system (tesseract-ocr).", file=sys.stderr)
        return 2
    out = _write(args.out, inv)
    findings = docs.parse(inv)
    untested = [f for f in findings if f.rule_id.startswith("not-tested:")]
    found = [f for f in findings if f not in untested]
    print(f"{len(inv['files'])} file(s) read: {len(found)} finding(s) -> {out} (feed it to `aisec run -i`)")
    for f in sorted(found, key=lambda f: -int(f.severity))[:30]:
        print(f"  [{f.severity.label}] {sanitize.terminal(f.title)} ({sanitize.terminal(f.location)})")
    for f in untested:      # what was in the folders and was not read: said, never left out
        print(f"  not looked at: {sanitize.terminal(f.title)}")
    if not inv["files"]:    # no file at all was read: not a folder with nothing to report (#637)
        print("nothing was read: no file under the paths given could be opened (the inventory says which, and why)",
              file=sys.stderr)
        return 2
    return _status(findings, args.fail_on, 1 if any(f.severity >= f.severity.HIGH for f in findings) else 0)


def cmd_sast(args) -> int:
    from aisec.collectors.sast import semgrep as sast
    from aisec.ingest import semgrep

    try:
        report = sast.scan(args.path, args.out, profile=args.profile, registry=args.registry)
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        # a folder that is not there, no profile for its files, Semgrep that failed or scanned no file: said in a
        # line, and the exit code is not the one of a scan with nothing to report
        print(f"nothing was scanned: {exc}", file=sys.stderr)
        return 2
    findings = semgrep.parse(report)
    print(f"{len(findings)} finding(s) in {args.path} ({args.profile} profile) -> {args.out} "
          "(feed it to `aisec run -i`)")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:20]:
        print(f"  [{f.severity.label}] {f.rule_id.rsplit('.', 1)[-1]} {f.location}")
    return 0


def cmd_audit_ai(args) -> int:
    from aisec.audit import audit_ai
    from aisec.core import sanitize

    result = audit_ai(args.path, args.out, user_configs=args.user_configs, exclude=tuple(args.exclude or ()),
                      hub=args.hub)
    for name, area in result["areas"].items():
        counts = area["findings"]
        shown = ", ".join(f"{n} {sev}" for sev, n in counts.items() if n) or "nothing to report"
        print(f"{area['what']}: {area['scanned']} scanned, {shown}")
        for title in area["top"]:
            print(f"    - {sanitize.terminal(title)}")
    print(f"report: {result['html']} (and {result['report']})")
    inventory = ", ".join(f"{n} {k}" for k, n in result["aibom_summary"].items()) or "no AI component"
    print(f"AI-BOM: {result['aibom']} ({inventory})")
    if args.fail_on:
        threshold = Severity.parse(args.fail_on)
        if any(Severity.parse(f["severity"]) >= threshold for f in result["findings"]):
            return 1
    return 0


def cmd_research_gaps(args) -> int:
    from aisec.collectors.intel import gaps

    result = gaps.analyze(args.intel, gaps.load_inventories(args.inventory), days=args.days)
    text = gaps.summary(result)
    print(text)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, indent=1, default=str), encoding="utf-8")
    if args.summary:
        Path(args.summary).parent.mkdir(parents=True, exist_ok=True)
        Path(args.summary).write_text(text, encoding="utf-8")
    if args.issues:
        Path(args.issues).mkdir(parents=True, exist_ok=True)
        for entry in result["gaps"]:
            title, body = gaps.gap_issue(entry)
            (Path(args.issues) / f"{entry['cve']}.md").write_text(f"{title}\n{body}\n", encoding="utf-8")
    return 0


def ubuntu_pro_line(state: str) -> str:
    """What the summary of a host says of Ubuntu Pro, from the state `aisec recon host` read ("" when not read)."""
    if state.startswith("without "):
        return f"; Ubuntu Pro is attached {state} enabled"
    return {"delivered": "; Ubuntu Pro is attached with both of its security services: the fixes published for it are "
                         "counted as fixes to install",
            "not attached": "; no Ubuntu Pro subscription is attached on this host",
            "contract not valid": "; Ubuntu Pro is attached and its contract is no longer valid",
            "services not read": "; Ubuntu Pro is attached, and which of its services are enabled was not read"}.get(state, "")


def cmd_research_versions(args) -> int:
    from aisec.collectors.intel import versions

    doc = versions.run(args.inventory, intel_dir=args.intel, cache_dir=args.cache, nvd=args.nvd, stream=args.stream or "")
    found, looked_up, unknown = doc["findings"], doc["looked_up"], doc["not_looked_up"]
    kev = sum("kev" in f.get("tags", []) for f in found)
    products = [f for f in found if "version-correlation" in f.get("tags", [])]
    by_cpe = sum(1 for c in looked_up if c.get("cpe"))
    where = "OSV" + (f" ({len(looked_up) - by_cpe}) and the NVD ({by_cpe})" if by_cpe else "")
    print(f"{len(looked_up)} product version(s) looked up in {where}: "
          f"{sum(f['source'] != 'jenkins-warnings' for f in products)} with known vulnerabilities"
          + (f"; {kev} finding(s) with a vulnerability exploited in the wild (CISA KEV)" if kev else ""))
    for f in sorted(found, key=lambda f: -Severity.parse(f["severity"])):
        if f in products or Severity.parse(f["severity"]) >= Severity.HIGH or "kev" in f.get("tags", []):
            print(f"  [{str(f['severity']).upper()}] {f['title']}  ({f['location']})")
    for reason, what in (("floating tag", "whose image tag is not an exact version (it follows the latest patch release)"),
                         ("distribution build", "built by a distribution, which backports fixes (look the host's "
                                                "packages up instead: aisec recon host)"),
                         ("the banner", "whose banner does not give the whole version"),
                         ("in the NVD only", "known to the NVD only (add --nvd)"),
                         ("no known package", "with a version but no known package in OSV")):
        some = [u for u in unknown if str(u.get("reason", "no known package")).startswith(reason)]
        if some:
            shown = ", ".join(f"{u['name']} {u['version']}" for u in some[:8]) + (", ..." if len(some) > 8 else "")
            print(f"{len(some)} {what}, not looked up: {shown}")
    for h in doc.get("hosts", []):
        if h.get("windows"):        # a Windows host: its updates, told from its build (#398)
            if not h.get("looked_up"):
                print(f"host {h['host']} (Windows): not looked up ({h.get('reason')})")
                continue
            newest = h.get("newest") or {}
            latest = f"KB{newest.get('kb')}, build {newest.get('build')}" if newest else "none found"
            print(f"host {h['host']} ({h['product']}, build {h['build']}): "
                  + (("at least " if h.get("truncated") else "")
                     + f"{h['missing']} vulnerabilit{'y' if h['missing'] == 1 else 'ies'} not fixed" if h["missing"]
                     else "no security update missing")
                  + (f", {h['undecided']} not decided (the host may follow the hotpatch updates)" if h["undecided"] else "")
                  + f"; newest update: {latest}; {len(h.get('months') or [])} monthly document(s) of Microsoft read")
            continue
        if not h.get("ecosystem"):
            print(f"host {h['host']}: {h['packages']} package(s) not looked up ({h.get('reason')})")
            continue
        print(f"host {h['host']} ({h['ecosystem']}): {h['packages']} source packages, {h['to_update']} with a fix to "
              f"install or exploited in the wild, {h['no_fix']} with vulnerabilities that have no fix yet"
              + (f"; {h['not_examined']} older advisories not examined" if h.get("not_examined") else "")
              + (f"; {h['extended_support_only']} of the fixes are "
                 + ("published for Ubuntu Pro only" if str(h["ecosystem"]).startswith("Ubuntu:")
                    else "in the long-term support of the service pack only")
                 if h.get("extended_support_only") else "")
              + ubuntu_pro_line(str(h.get("ubuntu_pro") or ""))
              + (f"; the latest security advisory of its repository is dated {h['advisories_until']}"
                 if h.get("advisories_until") else "")
              + ("; its repository index only gives a SHA-1 for the advisories, which is what was checked"
                 if h.get("checksum") == "sha1" else "")
              + (f"; {h['module_streams_not_compared']} packages built for a module stream not compared"
                 if h.get("module_streams_not_compared") else "")
              + (f"; {h['module_streams_compared']} package(s) built for a module stream compared with the "
                 "advisories of that stream" if h.get("module_streams_compared") else "")
              + (f"; {h['module_advisories_stream_from_build']} advisory(ies) of a module that do not name their "
                 "stream were given the one their fix was built for" if h.get("module_advisories_stream_from_build") else "")
              + (f"; {h['module_advisories_without_stream']} advisory(ies) of a module do not name their stream "
                 "and were left out" if h.get("module_advisories_without_stream") else "")
              + (f"; a repository could not be read, so fixes may be missing ({'; '.join(h['repositories_not_read'])})"
                 if h.get("repositories_not_read") else "")
              + (f"; {h['sources_epoch_unknown']} source package(s) whose epoch is not known were looked up by their "
                 "installed packages only" if h.get("sources_epoch_unknown") else "")
              + (f"; the host has the repositories of several streams enabled ({', '.join(h['streams_enabled'])}): "
                 "which one it is held on is not decided, the standard stream was read"
                 if h.get("streams_enabled") else ""))
    for j in doc.get("jenkins", []):
        if not j.get("looked_up"):
            print(f"Jenkins {j['server']}: not looked up ({j.get('reason')})")
            continue
        plugins = "its plugins could not be read" if j["plugins"] is None else f"{j['plugins']} plugin(s)"
        print(f"Jenkins {j['server']} ({j['version'] or 'version not known'}, {plugins}): {j['affected']} with a published warning")
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(doc, indent=1, default=str), encoding="utf-8")
        print(f"-> {args.out} (feed it to `aisec run -i`)")
    worst = max((Severity.parse(f["severity"]) for f in found), default=Severity.INFO)
    if args.fail_on and found and worst >= Severity.parse(args.fail_on):
        return 1
    failed = [h.get("host") or h.get("server") for h in [*doc.get("hosts", []), *doc.get("jenkins", [])] if h.get("failed")]
    if failed:      # a lookup that failed is not a host with nothing to report (#404)
        print(f"{len(failed)} host(s) could not be looked up ({', '.join(failed[:5])}): not everything was looked at",
              file=sys.stderr)
        return 2
    return 0


def cmd_research_sbom(args) -> int:
    from aisec.collectors.images.research import OsvClient, osv_findings, sbom_purls, upgrade_plan
    from aisec.core.models import findings_document
    from aisec.core.targets import BadTarget, read_json

    document = read_json(args.sbom)
    try:
        purls = sbom_purls(document)
    except (AttributeError, TypeError, ValueError):
        raise BadTarget(f"{args.sbom} is not a CycloneDX or SPDX JSON document") from None
    findings = osv_findings(purls, OsvClient(cache_dir=args.cache), location=Path(args.sbom).name)
    by_sev: dict[str, int] = {}
    malicious = [f for f in findings if "malicious-release" in f.tags]   # said apart: they are not flaws to patch
    advisories = [f for f in findings if "malicious-release" not in f.tags]
    for f in advisories:
        by_sev[f.severity.label] = by_sev.get(f.severity.label, 0) + 1
    print(f"{len(purls)} components, {len({f.resource for f in findings})} vulnerable, {len(advisories)} advisories "
          f"{dict(sorted(by_sev.items()))}"
          + (f", {len(malicious)} release(s) known as malicious: {', '.join(sorted(f.resource for f in malicious))}"
             if malicious else ""))
    for f in sorted(findings, key=lambda f: -int(f.severity))[:args.show]:
        print(f"  [{f.severity.label}] {f.rule_id} {f.resource}: {f.remediation}")
    for resource, plan in upgrade_plan(findings).items():
        target = f"upgrade to >= {plan['target']}" if plan["target"] else "no single fixed version"
        if plan.get("malicious"):
            target = "REMOVE this release, it is known as malicious; then " + target
        extra = f", {plan['unfixed']} need a manual decision" if plan["unfixed"] else ""
        print(f"  plan: {resource}: {target} ({plan['advisories']} advisories{extra})")
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(findings_document(findings), indent=1, default=str), encoding="utf-8")
        print(f"findings: {args.out} (feed it to `aisec run --input`)")
    return 1 if (args.fail_on and any(f.severity >= Severity.parse(args.fail_on) for f in findings)) else 0


def register(sub) -> None:
    sc = sub.add_parser("scan", help="active scanners on in-scope targets (scope-guarded)")
    scs = sc.add_subparsers(dest="scanner", required=True)
    sn = scs.add_parser("nuclei", help="nuclei templates (pinned binary, -omit-raw, no intrusive templates)")
    sn.add_argument("--url", action="append", required=True)
    sn.add_argument("--templates", help="templates folder or file (default: nuclei's own templates)")
    sn.add_argument("--severity", default="low,medium,high,critical")
    sn.add_argument("--scope", action="append", default=[], help="non-lab host you may test (needs --authorized)")
    sn.add_argument("--authorized", action="store_true", help="you own these sites or have written permission")
    sn.add_argument("--out", default="out/nuclei.jsonl")
    sn.set_defaults(fn=cmd_scan_nuclei)

    sm = scs.add_parser("mcp", help="MCP servers given to AI agents: configurations and tool descriptions")
    sm.add_argument("paths", nargs="*", help="configuration files or project folders (default: the current folder)")
    sm.add_argument("--user-configs", action="store_true",
                    help="also read your own client configurations (~/.claude.json, ~/.cursor/mcp.json, ...)")
    sm.add_argument("--tools", action="append", default=[], metavar="[SERVER=]FILE",
                    help="saved tools/list result (stdio servers are never started by aisec)")
    sm.add_argument("--url", action="append", default=[], help="remote MCP server (Streamable HTTP) to query")
    sm.add_argument("--bearer-env", help="environment variable holding a bearer token for --url")
    sm.add_argument("--fetch-remote", action="store_true",
                    help="query the remote servers found in the configurations (without credentials)")
    sm.add_argument("--scope", action="append", default=[], help="non-lab host you may query (needs --authorized)")
    sm.add_argument("--authorized", action="store_true", help="you may query these servers")
    sm.add_argument("--baseline", help="previous inventory: tool descriptions that changed since are reported")
    sm.add_argument("--advisories", action="store_true",
                    help="look the servers' packages up at OSV for releases known as malicious (their names, and "
                         "the version of a pinned one, are sent to api.osv.dev)")
    sm.add_argument("--guard", default="heuristic", choices=["heuristic", "classifier", "combined", "layered"],
                    help="prompt-injection guard run on each description")
    sm.add_argument("--out", default="out/mcp-inventory.json")
    sm.add_argument("--fail-on", choices=[s.label for s in Severity],
                    help=FAIL_ON)
    sm.set_defaults(fn=cmd_scan_mcp)

    smo = scs.add_parser("model", help="model files that run code on load (pickle, PyTorch, joblib, npy; never loaded), "
                                       "and Hugging Face repositories (hf:org/name[@revision])")
    smo.add_argument("paths", nargs="*", help="model files or folders, or hf:org/name[@revision] (read through the "
                                              "Hub's API, no download; HF_TOKEN for gated / private ones)")
    smo.add_argument("--from-code", metavar="PATH",
                     help="also find the Hugging Face models a project loads (from_pretrained, pipeline, ...), offline")
    smo.add_argument("--hub", action="store_true", help="with --from-code: check the discovered repositories on the Hub")
    smo.add_argument("--state", help="file remembering each repository's commit: report repositories that changed "
                                     "since the previous run")
    smo.add_argument("--out", default="out/model-scan.json")
    smo.add_argument("--fail-on", choices=[s.label for s in Severity],
                    help="exit 1 when a finding reaches this severity (without it: exit 1 when a file would run "
                         "code, 2 when nothing was looked at)")
    smo.set_defaults(fn=cmd_scan_model)

    swf = scs.add_parser("workflows", help="AI agents in GitHub Actions that untrusted people can trigger")
    swf.add_argument("paths", nargs="*", help="repositories, workflow folders or files (default: the current folder)")
    swf.add_argument("--out", default="out/workflow-scan.json")
    swf.add_argument("--fail-on", choices=[s.label for s in Severity],
                    help=FAIL_ON)
    swf.set_defaults(fn=cmd_scan_workflows)

    for kind, help_text, target_help in (
            ("image", "container images with Trivy: vulnerabilities, secrets and misconfigurations (pulled, never run)",
             "image references, e.g. nginx:1.27 or ghcr.io/org/app@sha256:..."),
            ("iac", "infrastructure as code with Trivy: Dockerfiles, Kubernetes, Helm, Terraform, CloudFormation",
             "folders or files, read in place")):
        st = scs.add_parser(kind, help=help_text)
        st.add_argument("targets", nargs="+", help=target_help)
        st.add_argument("--out", default=f"out/{kind}-findings.json")
        st.add_argument("--fail-on", choices=[s.label for s in Severity], help=FAIL_ON)
        st.set_defaults(fn=cmd_scan_trivy, kind=kind)

    ssec = scs.add_parser("secrets", help="TruffleHog on repositories (every commit) or folders; live credentials "
                                           "verified with the provider")
    ssec.add_argument("paths", nargs="+", help="git repositories or folders")
    ssec.add_argument("--no-verification", action="store_true", help="do not ask the providers (offline)")
    ssec.add_argument("--out", default="out/secrets-findings.json")
    ssec.add_argument("--fail-on", choices=[s.label for s in Severity], help=FAIL_ON)
    ssec.set_defaults(fn=cmd_scan_secrets)
    sks = scs.add_parser("kubescape", help="Kubescape on a cluster (NSA, MITRE, CIS frameworks), read-only, results kept local")
    sks.add_argument("--framework", action="append", help="nsa (default), mitre, cis-v1.10.0, allcontrols; repeatable")
    sks.add_argument("--kubeconfig", help="default: the current kubeconfig")
    sks.add_argument("--out", default="out/kubescape-findings.json")
    sks.add_argument("--fail-on", choices=[s.label for s in Severity], help=FAIL_ON)
    sks.set_defaults(fn=cmd_scan_kubescape)

    szap = scs.add_parser("zap", help="OWASP ZAP baseline (passive rules, ZAP's pinned image with Docker / Podman)")
    szap.add_argument("url", help="site to scan (lab hosts by default)")
    szap.add_argument("--scope", action="append", help="host you may scan (with --authorized); repeatable")
    szap.add_argument("--authorized", action="store_true", help="you own this site or have written permission")
    szap.add_argument("--minutes", type=int, default=1, help="spider time (default 1)")
    szap.add_argument("--work-dir", default="out/zap", help="where ZAP writes its report")
    szap.add_argument("--out", default="out/zap-findings.json")
    szap.add_argument("--fail-on", choices=[s.label for s in Severity], help=FAIL_ON)
    szap.set_defaults(fn=cmd_scan_zap)

    snet = scs.add_parser("network", help="TCP connect scan of authorized ranges: what really answers, and where it "
                                           "disagrees with the cloud inventory")
    snet.add_argument("targets", nargs="+", help="addresses, CIDR ranges or host names (lab hosts by default)")
    snet.add_argument("--ports", help="e.g. 22,80,443,8000-8010 (default: common services, admin and AI ports)")
    snet.add_argument("--scope", action="append", help="host or CIDR range you may scan (with --authorized); repeatable")
    snet.add_argument("--authorized", action="store_true", help="you own these ranges or have written permission")
    snet.add_argument("--max-hosts", type=int, default=1024, help="refuse larger ranges (default 1024 addresses)")
    snet.add_argument("--concurrency", type=int, default=64, help="connections in flight (default 64)")
    snet.add_argument("--rate", type=float, default=200.0, help="new connections per second (default 200)")
    snet.add_argument("--cloud-inventory", help="aisec recon aws inventory: report ports its security groups do not "
                                                "open, and add them to the attack graph")
    snet.add_argument("--cloud-out", help="with --cloud-inventory: write the inventory with the observed ports here")
    snet.add_argument("--out", default="out/network-inventory.json")
    snet.add_argument("--fail-on", choices=[s.label for s in Severity], help=FAIL_ON)
    snet.set_defaults(fn=cmd_scan_network)

    sag = scs.add_parser("agents", help="dangerous switches in agent framework code and configuration "
                                        "(CrewAI, LangChain / LangGraph, AutoGen / AG2), and code or npm packages "
                                        "that start a coding agent with its approvals off")
    sag.add_argument("paths", nargs="*", help="projects, folders or files (default: the current folder)")
    sag.add_argument("--out", default="out/agent-scan.json")
    sag.add_argument("--fail-on", choices=[s.label for s in Severity],
                     help=FAIL_ON)
    sag.set_defaults(fn=cmd_scan_agents)

    sac = scs.add_parser("agent-config", help="the files that instruct coding agents (AGENTS.md, CLAUDE.md, rules, "
                                              "settings, MCP): what changed since an approved state")
    sac.add_argument("path", nargs="?", default=".", help="the project (default: the current folder)")
    sac.add_argument("--baseline", help="the approved state to compare with (written by --write-baseline)")
    sac.add_argument("--write-baseline", metavar="FILE", help="record the state found as the approved one")
    sac.add_argument("--exclude", action="append", metavar="GLOB",
                     help="paths to leave out, relative to the project (e.g. 'tests/fixtures/*'); repeatable")
    sac.add_argument("--out", default="out/agent-config.json")
    sac.add_argument("--fail-on", choices=[s.label for s in Severity],
                     help=FAIL_ON)
    sac.set_defaults(fn=cmd_scan_agent_config)

    stn = scs.add_parser("training", help="a training run read from outside (its data, its code and configuration, "
                                          "its measurements): what changed since an approved record")
    stn.add_argument("--data", action="append", metavar="FILE",
                     help="a data file: JSON Lines, a JSON list, CSV or TSV, with a text and a label; repeatable")
    stn.add_argument("--code", action="append", metavar="PATH",
                     help="a file or a folder of training code and configuration; repeatable")
    stn.add_argument("--metrics", action="append", metavar="FILE",
                     help="the numbers the run writes (JSON, e.g. the Trainer's all_results.json); repeatable")
    stn.add_argument("--traces", action="append", metavar="FILE",
                     help="what an agent did and is trained on next: conversations as JSON Lines (messages, conversations, "
                          "trajectory), with a reward when there is one; repeatable")
    stn.add_argument("--rounds", action="append", metavar="FOLDER",
                     help="the rounds of a federated learning: a folder per round with `global.npz` (the model as it was "
                          "sent) and a .npz or .safetensors file per participant; repeatable, needs no record")
    stn.add_argument("--text-field", help="the field of a row that holds its text (default: text, sentence, prompt...)")
    stn.add_argument("--label-field", help="the field that holds what the model must answer (default: label, "
                                           "category, completion...)")
    stn.add_argument("--drop", type=float, default=0.02, metavar="SHARE",
                     help="how much a quality number between 0 and 1 may fall before it is reported (default 0.02)")
    stn.add_argument("--baseline", help="the record to compare with (written by --write-baseline)")
    stn.add_argument("--write-baseline", metavar="FILE", help="record the run as read, as the approved one")
    stn.add_argument("--out", default="out/training.json")
    stn.add_argument("--fail-on", choices=[s.label for s in Severity],
                     help=FAIL_ON)
    stn.set_defaults(fn=cmd_scan_training)

    sdo = scs.add_parser("docs", help="hidden prompt injections in documents, before a RAG pipeline reads them")
    sdo.add_argument("paths", nargs="+", help="documents or folders (text, Markdown, HTML, SVG, office documents, "
                                             "PDF with the docs extra, the metadata of images)")
    sdo.add_argument("--ocr", action="store_true",
                     help="also read the text images show, with the tesseract program (about half a second an "
                          "image); exit 2 when it is not installed")
    sdo.add_argument("--out", default="out/docs-scan.json")
    sdo.add_argument("--fail-on", choices=[s.label for s in Severity],
                    help="exit 1 when a finding reaches this severity (without it: exit 1 when a finding reaches "
                         "high, 2 when nothing was looked at)")
    sdo.set_defaults(fn=cmd_scan_docs)

    sa = sub.add_parser("sast", help="scan another project in place with a Semgrep profile (nothing copied here)")
    sa.add_argument("path", help="folder of the project to scan")
    sa.add_argument("--profile", default="php",
                    choices=["php", "llm", "mcp", "js", "go", "java", "shell", "terraform", "docker", "auto"],
                    help="php: PHP web applications (Laravel, Symfony, WordPress included); llm: LLM application code; "
                         "mcp: MCP server code; js: Node.js / TypeScript; go; java; shell: shell scripts; terraform: AI "
                         "infrastructure as code (SageMaker, Bedrock, Azure OpenAI, Vertex AI); docker: AI images (keys in "
                         "layers, --trust-remote-code); auto: picked from the "
                         "project's files")
    sa.add_argument("--registry", action="append", default=[], help="add Semgrep registry rules, e.g. p/php")
    sa.add_argument("--out", default="out/sast.json")
    sa.set_defaults(fn=cmd_sast)

    au = sub.add_parser("audit", help="every check of one area in one command and one report")
    aus = au.add_subparsers(dest="area", required=True)
    aai = aus.add_parser("ai", help="MCP configs and agent settings, AI agents in CI, RAG documents, model files")
    aai.add_argument("path", nargs="?", default=".", help="project folder (default: the current folder)")
    aai.add_argument("--user-configs", action="store_true", help="also your own agent / MCP client configurations")
    aai.add_argument("--out", default="out/audit-ai", help="folder for the inventories, knowledge base and report")
    aai.add_argument("--fail-on", choices=[s.label for s in Severity], help="exit 1 if a finding reaches this severity")
    aai.add_argument("--exclude", action="append", metavar="GLOB",
                     help="paths to leave out of the model file, agent framework and agent configuration scans, "
                          "relative to the project "
                          "(e.g. 'tests/fixtures/*'); repeatable")
    aai.add_argument("--hub", action="store_true",
                     help="check the Hugging Face repositories of the models the code loads (the Hub's API)")
    aai.set_defaults(fn=cmd_audit_ai)

    rs = sub.add_parser("research", help="threat research on what we run (SBOM -> OSV advisories)")
    rss = rs.add_subparsers(dest="kind", required=True)
    rg = rss.add_parser("gaps", help="CVEs added to CISA KEV lately: do they run here, can aisec detect them?")
    rg.add_argument("--intel", default="data/intel", help="intel cache (aisec intel update)")
    rg.add_argument("--inventory", action="append", default=[], help="inventory file (recon k8s / host / aws), repeatable")
    rg.add_argument("--days", type=int, default=30, help="KEV entries added in the last N days")
    rg.add_argument("--out", help="full result as JSON; its findings can be fed to `aisec run -i`")
    rg.add_argument("--summary", help="Markdown summary")
    rg.add_argument("--issues", help="folder: one Markdown file per detection gap (first line: the issue title)")
    rg.set_defaults(fn=cmd_research_gaps)
    rv = rss.add_parser("versions", help="every product version the inventories show -> OSV.dev advisories, KEV first")
    rv.add_argument("inventory", nargs="+", help="inventory files (recon k8s / host / web / net), any mix")
    rv.add_argument("--intel", default="data/intel", help="intel cache with the CISA KEV catalog (aisec intel update)")
    rv.add_argument("--cache", default="data", help="advisory cache directory (an osv/ folder is created in it)")
    rv.add_argument("--nvd", action="store_true",
                    help="also look up server software without an OSV package (nginx, Redis, PostgreSQL...) in the NVD "
                         "by CPE name; slower: 5 requests per 30 s without NVD_API_KEY")
    rv.add_argument("--stream", choices=["eus", "e4s", "aus", "tus", "eus-long-life"],
                    help="the Red Hat hosts are held on this extended support stream of their minor release: its "
                         "advisories are read instead of the standard stream's (a package list does not say it)")
    rv.add_argument("--out", help="aisec findings JSON (feed it to aisec run -i)")
    rv.add_argument("--fail-on", choices=[s.label for s in Severity], help="exit 1 at or above this severity")
    rv.set_defaults(fn=cmd_research_versions)
    rb = rss.add_parser("sbom", help="CycloneDX / SPDX JSON SBOM -> OSV.dev advisories as findings")
    rb.add_argument("sbom", help="e.g. uv export --format cyclonedx1.5 -o sbom.cdx.json")
    rb.add_argument("--out", help="aisec findings JSON (feed it to aisec run -i)")
    rb.add_argument("--cache", default="data/osv", help="advisory cache directory")
    rb.add_argument("--show", type=int, default=10)
    rb.add_argument("--fail-on", choices=[s.label for s in Severity], help="exit 1 at or above this severity")
    rb.set_defaults(fn=cmd_research_sbom)
