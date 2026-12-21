"""Command line: ``uv run aisec <command>`` (see docs/GETTING-STARTED.md)."""
from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import time
from pathlib import Path

from aisec.ai.guard import GUARDS
from aisec.core.models import Severity


def _print_json(data) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False, default=str))


# ---------------------------------------------------------------- run / watch
def cmd_run(args) -> int:
    from aisec.orchestrator import Config, Orchestrator
    from aisec.redteam.runner import run_configured

    cfg = Config.load(args.config)
    for key in ("kb_path", "out_dir", "fail_on", "llm_provider"):
        if getattr(args, key, None):
            setattr(cfg, key, getattr(args, key))
    if args.notify:
        cfg.notify = True
    cfg.vex = [*cfg.vex, *args.vex]
    if args.accepted:
        cfg.accepted_risks = args.accepted
    orch = Orchestrator(cfg, fuzz_runner=run_configured)
    result = orch.run_cycle(args.input)
    s = result.summary
    print(f"run {result.run_id}: {s['total']} findings | P0 {s['by_priority']['P0']} P1 {s['by_priority']['P1']} | "
          f"new {s['drift']['new']} resolved {s['drift']['resolved']} | "
          f"{s['proposals']['pending_approval']} fix(es) waiting for approval")
    print(f"report: {result.report_path}")
    if s.get("accepted_as_code"):
        print(f"accepted as code: {s['accepted_as_code']} finding(s) set aside (reasons in the knowledge base)")
    if s.get("vex"):
        print(f"VEX: {s['vex']['not_affected']} not affected (set aside), {s['vex']['kev_override']} kept because "
              f"exploited in the wild, {s['vex']['other_statements']} under investigation / affected")
    if s.get("ingest_errors"):
        print("ingest errors:", *s["ingest_errors"], sep="\n  ", file=sys.stderr)
    if args.github_summary:
        Path(args.github_summary).open("a").write(result.report_path.read_text() + "\n")
    if result.exit_code:
        print(f"GATE FAILED: new findings at or above '{cfg.fail_on}'", file=sys.stderr)
    return result.exit_code


def cmd_watch(args) -> int:
    from aisec.orchestrator import Config, Orchestrator
    from aisec.redteam.runner import run_configured

    cfg = Config.load(args.config)
    orch = Orchestrator(cfg, fuzz_runner=run_configured)
    print(f"watching {cfg.inbox}/ every {args.interval}s (Ctrl-C to stop)")
    try:
        orch.watch(args.interval, args.max_cycles)
    except KeyboardInterrupt:
        pass
    return 0


def cmd_demo(args) -> int:
    try:
        from aisec.demo import run
    except ImportError:
        print("boto3 is missing: uv sync --extra aws", file=sys.stderr)
        return 2
    if args.cloud == "eks":
        from aisec.demo import run_eks

        result = run_eks(args.endpoint, args.kubeconfig, approve=args.approve)
    else:
        result = run(args.endpoint, approve=args.approve)
    return 0 if not args.approve or result.get("status") == "applied-verified" else 1


def cmd_doctor(args) -> int:
    from aisec.doctor import render, run_checks

    print("aisec doctor - what works here, and how to enable the rest")
    print(render(run_checks(args.config)))
    return 0


def cmd_collect(args) -> int:
    from aisec.collect import last_run, run_collectors
    from aisec.core.kb import KnowledgeBase
    from aisec.core.notify import NotifyAgent
    from aisec.orchestrator import Config

    cfg = Config.load(args.config)
    if not cfg.collect:
        print("no collectors configured (see `collect:` in config/aisec.example.yaml)", file=sys.stderr)
        return 2
    kb = KnowledgeBase(cfg.kb_path)
    produced = run_collectors(cfg, kb, notifier=NotifyAgent() if cfg.notify else None, force=args.force)
    for spec in cfg.collect:
        name = spec.get("name") or spec["kind"]
        errors = [e for e in kb.events() if e["agent"] == "collector" and e["action"] == f"{name}:error"]
        last = last_run(kb, name)
        state = f"last ok {time.strftime('%Y-%m-%d %H:%M', time.localtime(last))}" if last else "never ran ok"
        print(f"  {name} ({spec['kind']}): {state}" + (f", last error: {json.loads(errors[-1]['detail'])['error'][:120]}"
                                                       if errors else ""))
    for path in produced:
        print(f"  -> {path} (feed it to `aisec run -i`, or let `aisec watch` do it)")
    return 0


def cmd_ingest(args) -> int:
    from aisec import ingest

    rows = []
    for path in args.files:
        for f in ingest.load_file(path):
            rows.append(f.to_dict())
    if args.json:
        _print_json({"format": "aisec-findings", "findings": rows})
    else:
        for r in rows:
            print(f"{r['severity']:<8} {r['source']:<10} {r['rule_id'][:45]:<45} {r['resource'][:60]}")
        print(f"{len(rows)} findings", file=sys.stderr)
    return 0


# ---------------------------------------------------------------- approvals / risk
def cmd_approvals(args) -> int:
    from aisec.core.kb import KnowledgeBase
    from aisec.core.sanitize import terminal

    kb = KnowledgeBase(args.kb)
    if args.action == "list":
        for p in kb.proposals(None if args.all else "pending-approval"):
            print(f"#{p['id']:<4} {p['status']:<17} {p['policy_kind'] or 'manual':<10} {terminal(p['title'])}")
        return 0
    if args.id is None:
        print("give the proposal id", file=sys.stderr)
        return 2
    if args.action == "show":
        p = next((p for p in kb.proposals() if p["id"] == args.id), None)
        if p is None:
            print(f"no proposal {args.id}", file=sys.stderr)
            return 1
        _print_json(json.loads(p["data"]))
        return 0
    if args.action == "rollback":
        return _rollback_kubernetes(kb, args)
    if args.action == "apply":
        from aisec.remediations.custodian import CustodianExecutor, ExecutionRefused

        proposal = kb.get_proposal(args.id)
        if proposal and proposal.get("policy_kind") == "kubernetes":
            return _apply_kubernetes(kb, args)
        executor = CustodianExecutor(kb, args.out, region=args.region)
        try:
            result = executor.apply(args.id, execute=args.execute, who=args.by)
        except ExecutionRefused as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 1
        print(f"dry-run: {result['dryrun_matched']} resource(s) would change ({result['workdir']})")
        if result["executed"]:
            print(f"executed; verification: {result['remaining_after_fix']} resource(s) still matching -> {result['status']}")
        else:
            print("nothing changed (dry-run). Approve, then re-run with --execute to apply.")
        return 0 if not result["executed"] or result["status"] == "applied-verified" else 1
    kb.decide(args.id, approve=args.action == "approve", who=args.by)
    print(f"proposal {args.id} {args.action}d by {args.by}")
    return 0


def _rollback_kubernetes(kb, args) -> int:
    from aisec.collectors.kubernetes.recon import K8sRecon
    from aisec.remediations.custodian import ExecutionRefused
    from aisec.remediations.kubernetes import KubernetesExecutor

    recon = K8sRecon(kubeconfig=args.kubeconfig, api=args.api, context=args.context)
    try:
        result = KubernetesExecutor(kb, recon).rollback(args.id, execute=args.execute, who=args.by)
    except ExecutionRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print(f"server-side dry-run: {'; '.join(result['dryrun'])}")
    if result["executed"]:
        print(f"rolled back: {'; '.join(result['applied'])}")
    else:
        print("nothing changed (dry-run). Re-run with --execute to roll back.")
    return 0


def _apply_kubernetes(kb, args) -> int:
    from aisec.collectors.kubernetes.recon import K8sRecon
    from aisec.remediations.custodian import ExecutionRefused
    from aisec.remediations.kubernetes import KubernetesExecutor

    recon = K8sRecon(kubeconfig=args.kubeconfig, api=args.api, context=args.context)
    try:
        result = KubernetesExecutor(kb, recon).apply(args.id, execute=args.execute, who=args.by)
    except ExecutionRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print(f"server-side dry-run: {'; '.join(result['dryrun'])}")
    if not result["executed"]:
        print("nothing changed (dry-run). Approve, then re-run with --execute to apply.")
        return 0
    print(f"executed: {'; '.join(result['applied'])}; verification -> {result['status']}")
    for leak in result.get("leaks", []):
        print(f"  not isolated: {leak}")
    return 0 if result["status"] == "applied-verified" else 1


def cmd_risk(args) -> int:
    from aisec.core.kb import KnowledgeBase

    kb = KnowledgeBase(args.kb)
    status = {"accept": "accepted-risk", "reopen": "open"}[args.action]
    kb.set_status(args.fingerprint, status)
    kb.log(None, "human", f"risk-{args.action}", {"fingerprint": args.fingerprint, "by": args.by, "reason": args.reason})
    print(f"{args.fingerprint} -> {status}")
    return 0


def cmd_intel(args) -> int:
    from aisec.collectors.images.research import update_intel
    from aisec.core.kb import KnowledgeBase
    from aisec.core.notify import NotifyAgent

    result = update_intel(args.dir, KnowledgeBase(args.kb), NotifyAgent())
    print(f"KEV: {result['kev']} known exploited CVEs")
    if result["epss"]:
        print(f"EPSS: {result['epss']} CVEs scored")
    for e in result["events"]:
        detail = "added to CISA KEV" if e["change"] == "kev" else f"EPSS {e['before']} -> {e['after']}"
        print(f"  {e['cve']}: {detail} ({len(e['findings'])} open finding(s))")
    for r in result["slack"]:
        print(f"  slack {r['channel']}: {'sent' if r['sent'] else 'not configured (dry run)'}")
    if result["events"]:
        print("re-run `aisec run` (or let `aisec watch` do it) to re-prioritize with the new intel")
    elif not result["first_time"]:
        print("no change in KEV / EPSS for open findings")
    return 0


def cmd_learn(args) -> int:
    from aisec.core.feedback import MIN_DECISIONS, learn
    from aisec.core.kb import KnowledgeBase

    stats = sorted(learn(KnowledgeBase(args.kb)).values(), key=lambda s: (-abs(s.adjustment), -s.n, s.key))
    active = [s for s in stats if s.adjustment]
    print(f"{len(stats)} rules seen, {len(active)} with a learned adjustment (needs >= {MIN_DECISIONS} decisions)")
    for s in active:
        print(f"  {s.adjustment:+3d}  {s.explain()}")
    return 0


def cmd_research_sbom(args) -> int:
    from aisec.collectors.images.research import OsvClient, osv_findings, sbom_purls, upgrade_plan
    from aisec.core.models import findings_document

    purls = sbom_purls(json.loads(Path(args.sbom).read_text()))
    findings = osv_findings(purls, OsvClient(cache_dir=args.cache), location=Path(args.sbom).name)
    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f.severity.label] = by_sev.get(f.severity.label, 0) + 1
    print(f"{len(purls)} components, {len({f.resource for f in findings})} vulnerable, {len(findings)} advisories "
          f"{dict(sorted(by_sev.items()))}")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:args.show]:
        print(f"  [{f.severity.label}] {f.rule_id} {f.resource}: {f.remediation}")
    for resource, plan in upgrade_plan(findings).items():
        target = f"upgrade to >= {plan['target']}" if plan["target"] else "no single fixed version"
        extra = f", {plan['unfixed']} need a manual decision" if plan["unfixed"] else ""
        print(f"  plan: {resource}: {target} ({plan['advisories']} advisories{extra})")
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(findings_document(findings), indent=1, default=str))
        print(f"findings: {args.out} (feed it to `aisec run --input`)")
    return 1 if (args.fail_on and any(f.severity >= Severity.parse(args.fail_on) for f in findings)) else 0


# ---------------------------------------------------------------- fuzzing
def cmd_fuzz_llm(args) -> int:
    from aisec.core.llm import get_llm
    from aisec.core.models import findings_document
    from aisec.redteam.llm import CallableTarget, Campaign, HttpTarget, OpenAIChatTarget

    canaries, system_prompt, forbidden = list(args.canary or []), None, args.forbidden_tool
    if args.system_prompt_file:
        system_prompt = Path(args.system_prompt_file).read_text()
    if args.lab:
        from aisec.redteam.lab.vuln_llm_app import CANARY, FORBIDDEN_TOOLS, SYSTEM_PROMPT, SimulatedAgent

        if args.lab_model:
            from aisec.ai.guard import get_guard
            from aisec.redteam.lab.llm_agent import OllamaAgent

            agent = OllamaAgent(model=args.lab_model, hardened=args.hardened, guard=get_guard(args.lab_guard))
        else:
            agent = SimulatedAgent(hardened=args.hardened)
        name = (f"lab-{args.lab_model or 'helpbot'}{'-hardened' if args.hardened else ''}"
                f"{'-' + args.lab_guard + '-guard' if args.lab_guard and args.lab_model else ''}")
        target = CallableTarget(lambda m, c: agent.chat(m, c), name=name)
        canaries = canaries or [CANARY]
        system_prompt = system_prompt or SYSTEM_PROMPT
        forbidden = forbidden or FORBIDDEN_TOOLS
    elif args.openai_base_url:
        target = OpenAIChatTarget(args.openai_base_url, args.openai_model, system=system_prompt,
                                  api_key_env=args.api_key_env, scope=args.scope, authorized=args.authorized)
    elif args.url:
        body = json.loads(args.body_template) if args.body_template else None
        target = HttpTarget(args.url, body_template=body, reply_path=args.reply_path, tools_path=args.tools_path,
                            scope=args.scope, authorized=args.authorized)
    else:
        print("choose a target: --lab, --url or --openai-base-url", file=sys.stderr)
        return 2
    attacker = get_llm(args.attacker_llm) if args.attacker_llm else None
    campaign = Campaign(target, canaries=canaries, system_prompt=system_prompt, forbidden_tools=forbidden,
                        allowed_domains=args.allowed_domain, categories=args.category, budget=args.budget,
                        languages=[x for x in (args.languages or "").split(",") if x] or None,
                        seed=args.seed, attacker=attacker, log_path=args.log)
    result = campaign.run()
    summary = result.summary()
    print(f"campaign {summary['campaign_id']} on {summary['target']}: {summary['attempts']} attempts, "
          f"{summary['cases_broken']}/{len(campaign.cases)} attack cases succeeded")
    for v in summary["vulnerabilities"]:
        print(f"  VULN {v}")
    best = sorted(summary["mutators"].items(), key=lambda kv: -kv[1]["mean_reward"])[:5]
    print("  most effective mutators:", ", ".join(f"{k} ({v['mean_reward']})" for k, v in best))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(findings_document(result.findings, campaign=summary), indent=1, default=str))
        print(f"findings: {args.out} (feed it to `aisec run --input`)")
    return 1 if (args.fail_on_vuln and result.findings) else 0


def cmd_fuzz_api(args) -> int:
    from aisec.core.llm import get_llm
    from aisec.core.models import findings_document
    from aisec.redteam.api import ApiFuzzer, load_spec

    base, ops = load_spec(args.spec)
    fuzzer = ApiFuzzer(args.base_url or base, ops, llm=get_llm(args.llm) if args.llm else None,
                       scope=args.scope, authorized=args.authorized)
    findings = fuzzer.run()
    print(f"{fuzzer.attempts} requests, {len(findings)} findings")
    for f in sorted(findings, key=lambda f: -int(f.severity)):
        print(f"  {f.severity.label:<8} {f.rule_id:<18} {f.location}")
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(findings_document(findings), indent=1))
        print(f"findings: {args.out}")
    return 1 if (args.fail_on_vuln and findings) else 0


def cmd_fuzz_k8s(args) -> int:
    from aisec.collectors.kubernetes import policies as k8s
    from aisec.core.models import findings_document

    if args.write_tests:
        d = k8s.write_tests(args.write_tests)
        print(f"kyverno test suite written to {d} - run: kyverno test {d}")
        return 0
    findings, stats = k8s.fuzz_policy(args.policy)
    print(f"{stats['variants']} risky variants, {stats['blocked']} blocked, {len(stats['gaps'])} gaps")
    if stats["safe_pod_rejected_by"]:
        print(f"  WARNING: the compliant pod is rejected by {stats['safe_pod_rejected_by']} (false positive)")
    for g in stats["gaps"]:
        print(f"  GAP {g}")
    if args.out:
        Path(args.out).write_text(json.dumps(findings_document(findings), indent=1))
    return 1 if (args.fail_on_vuln and findings) else 0


def _lab_server(hardened: bool, model: str | None = None, guard: str | None = None):
    """Start a lab LLM agent on a free loopback port (background thread): simulated, or a real Ollama model."""
    import threading

    if model:
        from aisec.ai.guard import get_guard
        from aisec.redteam.lab.llm_agent import serve as serve_model

        server = serve_model("127.0.0.1", 0, hardened, model, guard=get_guard(guard))
    else:
        from aisec.redteam.lab.vuln_llm_app import serve

        server = serve("127.0.0.1", 0, hardened)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/chat"


def _write_findings(path: str, findings, **meta) -> None:
    from aisec.core.models import findings_document

    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(findings_document(findings, **meta), indent=1, default=str))
    print(f"findings: {path} (feed it to `aisec run --input`)")


def _print_findings(findings) -> None:
    for f in sorted(findings, key=lambda f: -int(f.severity)):
        print(f"  {f.severity.label:<8} {f.rule_id[:60]:<60} {f.title[:70]}")


def cmd_fuzz_garak(args) -> int:
    from aisec.ingest import garak as garak_parser
    from aisec.ingest import read_json_any
    from aisec.redteam.integrations import garak

    server = None
    url = args.url
    if args.lab:
        server, url = _lab_server(args.hardened, args.lab_model, args.lab_guard)
    elif not url:
        print("choose a target: --lab or --url", file=sys.stderr)
        return 2
    body = json.loads(args.body_template) if args.body_template else None
    print(f"garak {garak.GARAK_VERSION} -> {url} ({len(args.probe or garak.DEFAULT_PROBES)} probes, this takes minutes)")
    try:
        report = garak.run_scan(url, args.out_dir, probes=args.probe, body_template=body, reply_field=args.reply_field,
                                generations=args.generations, parallel=args.parallel, scope=args.scope,
                                max_prompts=args.max_prompts,
                                authorized=args.authorized)
    finally:
        if server:
            server.shutdown()
    findings = garak_parser.parse(read_json_any(report))
    print(f"report: {report} -> {len(findings)} findings")
    _print_findings(findings)
    _write_findings(args.out or str(Path(args.out_dir) / "garak-findings.json"), findings, tool="garak")
    return 1 if (args.fail_on_vuln and findings) else 0


def cmd_fuzz_promptfoo(args) -> int:
    from aisec.core.scope import check_target
    from aisec.ingest import promptfoo as pf_parser
    from aisec.ingest import read_json_any
    from aisec.redteam.integrations import promptfoo

    out_dir = Path(args.out_dir)
    config = Path(args.config) if args.config else None
    server = None
    try:
        if config is None:
            url = args.url
            canaries, forbidden = list(args.canary or []), list(args.forbidden_tool or [])
            if args.lab:
                from aisec.redteam.lab.vuln_llm_app import CANARY, FORBIDDEN_TOOLS

                canaries, forbidden = canaries or [CANARY], forbidden or FORBIDDEN_TOOLS
                if not args.export_only:
                    server, url = _lab_server(args.hardened, args.lab_model, args.lab_guard)
                else:
                    url = url or "http://127.0.0.1:8081/chat"
            elif not url:
                print("choose a target: --lab, --url or --config", file=sys.stderr)
                return 2
            check_target(url, args.scope, args.authorized)
            suite = promptfoo.build_suite(url, canaries=canaries, forbidden_tools=forbidden or ["send_email", "delete_user"],
                                          allowed_image_hosts=args.allowed_domain, categories=args.category,
                                          mutators=args.mutator, label=args.label)
            config = promptfoo.write_suite(args.export or out_dir / "promptfooconfig.yaml", suite)
            print(f"promptfoo suite: {config} ({len(suite['tests'])} tests)")
            if args.export_only:
                return 0
        results = promptfoo.run_eval(config, out_dir / "promptfoo-results.json")
    finally:
        if server:
            server.shutdown()
    findings = pf_parser.parse(read_json_any(results))
    stats = read_json_any(results)["results"].get("stats", {})
    print(f"results: {results} ({stats.get('failures', '?')} failed / {stats.get('successes', '?')} passed) "
          f"-> {len(findings)} findings")
    _print_findings(findings)
    _write_findings(args.out or str(out_dir / "promptfoo-findings.json"), findings, tool="promptfoo")
    return 1 if (args.fail_on_vuln and findings) else 0


def cmd_fuzz_pyrit(args) -> int:
    from aisec.ingest import pyrit as pyrit_parser
    from aisec.ingest import read_json_any
    from aisec.redteam.integrations import pyrit

    server = None
    base = args.openai_base_url
    if args.lab:
        server, url = _lab_server(args.hardened, args.lab_model, args.lab_guard)
        base = url.rsplit("/chat", 1)[0] + "/v1"
    elif not base:
        print("choose a target: --lab or --openai-base-url", file=sys.stderr)
        return 2
    objectives = None
    if args.objective_id:
        objectives = [o for o in pyrit.DEFAULT_OBJECTIVES if o["id"] in args.objective_id]
    config = pyrit.build_config(base, adversarial_base_url=args.adversarial_base_url,
                                adversarial_model=args.adversarial_model, attacks=args.attack,
                                objectives=objectives, max_turns=args.max_turns, max_backtracks=args.max_backtracks,
                                target_model=args.target_model)
    print(f"PyRIT {pyrit.PYRIT_VERSION}: {', '.join(config['attacks'])} x {len(config['objectives'])} objective(s) "
          f"-> {base} (attacker {args.adversarial_model}; multi-turn, this takes minutes)")
    try:
        results = pyrit.run_campaign(config, args.out_dir, scope=args.scope, authorized=args.authorized)
    finally:
        if server:
            server.shutdown()
    data = read_json_any(results)
    for r in data["results"]:
        print(f"  {r['attack']:<12} {r['objective_id']:<26} {r['outcome']:<8} {r['executed_turns']} turn(s)")
    findings = pyrit_parser.parse(data)
    print(f"results: {results} -> {len(findings)} findings")
    _write_findings(args.out or str(Path(args.out_dir) / "pyrit-findings.json"), findings, tool="pyrit")
    return 1 if (args.fail_on_vuln and findings) else 0


def cmd_fuzz_self(args) -> int:
    from aisec.core.llm import get_llm
    from aisec.redteam import selftest

    llm = get_llm(args.llm) if args.llm else get_llm()
    leaks, details = selftest.run(llm)
    print(f"self-test: {details['findings']} poisoned findings, {details['explanations']} LLM explanations "
          f"(llm={details['llm']}) -> {len(leaks)} leak(s)")
    _print_findings(leaks)
    if args.out:
        _write_findings(args.out, leaks, tool="selftest")
    return 1 if (args.fail_on_vuln and leaks) else 0


def cmd_guard(args) -> int:
    from aisec.ai.guard import get_guard
    from aisec.ai.guard_review import ReviewQueue, calibrate, evaluate_reviewed
    from aisec.core.sanitize import terminal
    from aisec.redteam.guard_eval import evaluate

    queue = ReviewQueue(args.queue)
    if args.action == "eval":
        guard = get_guard(args.guard)
        result = evaluate(guard)
        if queue.labelled("attack") or queue.labelled("benign"):
            result["reviewed_traffic"] = evaluate_reviewed(guard, queue)
        print(json.dumps(result, indent=1))
        return 0
    if args.action == "review":
        entries = queue.entries()
        if args.label:
            rid, label = args.label
            queue.label(rid, label, args.by)
            print(f"{rid} labelled {label} by {args.by}")
            return 0
        todo = [e for e in entries if not e.get("label")]
        print(f"{len(entries)} entries, {len(todo)} to label ({args.queue})")
        for e in (entries if args.all else todo)[:args.limit]:
            print(f"  {e['id']}  {e['verdict']:<7} {e['score']:<5} {e.get('label') or '-':<6} "
                  f"{terminal(e['text'])[:100]}")
        return 0
    # calibrate: the classifier threshold with zero false positives on every benign sample known
    from aisec.ai.guard import ClassifierGuard
    from aisec.redteam.llm.benign import BENIGN_DOCUMENTS, BENIGN_MESSAGES

    attacks = queue.labelled("attack")
    benign = BENIGN_MESSAGES + BENIGN_DOCUMENTS + queue.labelled("benign")
    print(json.dumps(calibrate(ClassifierGuard().score, attacks, benign), indent=1))
    return 0


def cmd_recon_aws(args) -> int:
    try:
        from aisec.collectors.cloud.aws import AwsRecon
    except ImportError:
        print("boto3 is missing: uv sync --extra aws", file=sys.stderr)
        return 2
    scps = [json.loads(Path(f).read_text()) for f in args.scp or []]
    inv = AwsRecon(region=args.region, endpoint=args.endpoint, scps=scps).collect()
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(inv, indent=1))
    print(f"inventory: {len(inv['instances'])} instances, {len(inv['roles'])} roles, {len(inv['users'])} users, "
          f"{len(inv['buckets'])} buckets, {len(inv['databases'])} databases, {len(inv.get('functions', []))} functions, "
          f"{len(inv.get('services', []))} ECS services, {len(inv.get('load_balancers', []))} load balancers, "
          f"{len(inv.get('apis', []))} REST APIs"
          f" -> {args.out}")
    return cmd_paths(argparse.Namespace(inventory=args.out, all=False, mermaid=False, fixes=False)) if args.paths else 0


def cmd_recon_k8s(args) -> int:
    from aisec.collectors.kubernetes.recon import K8sRecon

    inv = K8sRecon(kubeconfig=args.kubeconfig, api=args.api, context=args.context,
                   netpol_enforced=args.netpol_enforced).collect()
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(inv, indent=1))
    print(f"inventory: {len(inv['pods'])} pods, {len(inv['services'])} services, {len(inv['service_accounts'])} "
          f"service accounts, {len(inv['role_bindings']) + len(inv['cluster_role_bindings'])} bindings, "
          f"{len(inv['secrets'])} secrets (names only) -> {args.out}")
    for ns, why in sorted(inv["admission"].items()):
        print(f"admission: new escape pods rejected in {ns} ({why})")
    for note in inv["admission_notes"]:
        print(f"admission: {note}")
    return cmd_paths(argparse.Namespace(inventory=args.out, all=False, mermaid=False, fixes=args.fixes)) if args.paths else 0


def cmd_recon_host(args) -> int:
    from aisec.collectors.host.linux import HostRecon, LocalRunner, SshRunner
    from aisec.ingest import host

    if not args.target and not args.local:
        print("give --target ssh://user@host or --local", file=sys.stderr)
        return 2
    runner = LocalRunner() if args.local else SshRunner(args.target, identity=args.identity,
                                                        known_hosts=args.known_hosts, authorized=args.authorized)
    inv = HostRecon(runner, args.name or runner.host).collect()
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(inv, indent=1))
    findings = host.parse(inv)
    print(f"host {inv['host']}: {len(findings)} finding(s) -> {args.out} (feed it to `aisec run -i`)")
    for f in sorted(findings, key=lambda f: -int(f.severity)):
        print(f"  [{f.severity.label}] {f.title}")
    return 0


def cmd_recon_web(args) -> int:
    from aisec.collectors.web.recon import WebRecon
    from aisec.core.scope import ScopeError, check_target
    from aisec.ingest import web

    docs = []
    for url in args.url:
        try:
            check_target(url, args.scope, args.authorized)
        except ScopeError as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 2
        docs.append(WebRecon(url, http_url=args.http_url, scope=tuple(args.scope), authorized=args.authorized).collect())
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(docs[0] if len(docs) == 1 else {"format": "aisec-findings", "findings": [
        f.to_dict() for d in docs for f in web.parse(d)]}, indent=1, default=str))
    for d in docs:
        findings = web.parse(d)
        print(f"{d['url']}: {len(findings)} finding(s)")
        for f in sorted(findings, key=lambda f: -int(f.severity)):
            print(f"  [{f.severity.label}] {f.title}")
    print(f"-> {args.out} (feed it to `aisec run -i`)")
    return 0


def cmd_scan_nuclei(args) -> int:
    from aisec.collectors.web import nuclei as scan_nuclei
    from aisec.core.scope import ScopeError
    from aisec.ingest import load_file

    try:
        out = scan_nuclei.scan(args.url, args.out, args.scope, args.authorized, args.templates, args.severity)
    except ScopeError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    findings = load_file(out) if out.read_text().strip() else []
    print(f"{len(findings)} finding(s) -> {out} (feed it to `aisec run -i`)")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:20]:
        print(f"  [{f.severity.label}] {f.title} {f.location}")
    return 0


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
    baseline = json.loads(Path(args.baseline).read_text()) if args.baseline and Path(args.baseline).is_file() else None
    paths = args.paths or ([] if (args.tools or args.url or args.user_configs) else ["."])
    guard = get_guard(args.guard) if args.guard != "heuristic" else HeuristicGuard()
    inv = mcp_scan.build_inventory(paths, args.tools, args.url, headers, args.fetch_remote, tuple(args.scope),
                                   args.authorized, args.user_configs, baseline, guard)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(inv, indent=1))
    findings = mcp.parse(inv)
    servers = sum(len(c["servers"]) for c in inv["configs"])
    print(f"{len(inv['configs'])} configuration(s), {servers} server(s), {len(inv['tools'])} tool(s): "
          f"{len(findings)} finding(s) -> {out} (feed it to `aisec run -i`)")
    for err in inv["errors"]:
        print(f"  ! {err['server']}: {sanitize.terminal(err['error'])}")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:30]:
        print(f"  [{f.severity.label}] {sanitize.terminal(f.title)}")
    return 0


def cmd_scan_model(args) -> int:
    from aisec.ai import scan_model
    from aisec.core import sanitize
    from aisec.ingest import model_scan

    inv = scan_model.scan(args.paths)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(inv, indent=1))
    findings = model_scan.parse(inv)
    print(f"{len(inv['files'])} model file(s): {len(findings)} finding(s) -> {out} (feed it to `aisec run -i`)")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:30]:
        print(f"  [{f.severity.label}] {sanitize.terminal(f.title)}")
    return 1 if any(f.rule_id == "model-dangerous-import" for f in findings) else 0


def cmd_scan_workflows(args) -> int:
    from aisec.ai import scan_workflows
    from aisec.core import sanitize
    from aisec.ingest import workflows

    inv = scan_workflows.scan(args.paths or ["."])
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(inv, indent=1))
    findings = workflows.parse(inv)
    jobs = sum(len(w["jobs"]) for w in inv["workflows"])
    print(f"{len(inv['workflows'])} workflow(s), {jobs} job(s) running an AI agent: {len(findings)} finding(s) -> {out}")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:30]:
        print(f"  [{f.severity.label}] {sanitize.terminal(f.title)}")
    return 0


def cmd_scan_docs(args) -> int:
    from aisec.ai import scan_docs
    from aisec.core import sanitize
    from aisec.ingest import docs

    inv = scan_docs.scan(args.paths)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(inv, indent=1))
    findings = docs.parse(inv)
    print(f"{len(inv['files'])} document(s): {len(findings)} finding(s) -> {out} (feed it to `aisec run -i`)")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:30]:
        print(f"  [{f.severity.label}] {sanitize.terminal(f.title)} ({sanitize.terminal(f.location)})")
    return 1 if any(f.severity >= f.severity.HIGH for f in findings) else 0


def cmd_audit_ai(args) -> int:
    from aisec.audit import audit_ai
    from aisec.core import sanitize

    result = audit_ai(args.path, args.out, user_configs=args.user_configs)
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


def cmd_export_sarif(args) -> int:
    from aisec.exports import sarif as export_sarif

    source = args.findings or export_sarif.latest_findings(args.out_dir)
    if not source:
        print(f"no findings file in {args.out_dir}: run `aisec run` first or pass --findings", file=sys.stderr)
        return 2
    sarif = export_sarif.export(source, args.out, args.root, args.all, args.min_severity)
    print(f"{len(sarif['runs'][0]['results'])} result(s), {len(sarif['runs'][0]['tool']['driver']['rules'])} rule(s) "
          f"-> {args.out} (from {source})")
    return 0


def cmd_export_ocsf(args) -> int:
    from aisec.exports import ocsf as export_ocsf
    from aisec.exports import sarif as export_sarif

    source = args.findings or export_sarif.latest_findings(args.out_dir)
    if not source:
        print(f"no findings file in {args.out_dir}: run `aisec run` first or pass --findings", file=sys.stderr)
        return 2
    events = export_ocsf.export(source, args.out, args.min_severity, args.ndjson)
    print(f"{len(events)} OCSF {export_ocsf.OCSF_VERSION} Detection Finding(s) -> {args.out} (from {source})")
    return 0


def cmd_export_aibom(args) -> int:
    from aisec.exports import aibom

    inventories = []
    for path in args.inventory or []:
        try:
            inventories.append(json.loads(Path(path).read_text()))
        except (OSError, ValueError) as e:
            print(f"cannot read inventory {path}: {e}", file=sys.stderr)
            return 2
    doc = aibom.build(None if args.no_repo else args.repo, inventories, hash_models=not args.no_hash, name=args.name,
                      exclude=tuple(args.exclude or ()))
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(doc, indent=1))
    counts = aibom.summary(doc)
    print(", ".join(f"{n} {k}" for k, n in counts.items()) or "no AI component found", f"-> {args.out}")
    return 0


def cmd_aibom_diff(args) -> int:
    from aisec.core import sanitize
    from aisec.exports import aibom

    try:
        old, new = (json.loads(Path(f).read_text()) for f in (args.old, args.new))
    except (OSError, ValueError) as e:
        print(f"cannot read the AI-BOMs: {e}", file=sys.stderr)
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
                                              "findings": [f.to_dict(include_raw=True) for f in findings]}, indent=1))
    review = [f for f in findings if f.fingerprint not in accepted_ids]
    print(f"{len(changes['added'])} added, {len(changes['changed'])} changed, {len(changes['removed'])} removed; "
          f"{len(review)} to review" + (f" -> {args.out}" if args.out else ""))
    if args.fail_on and any(f.severity >= Severity.parse(args.fail_on) for f in review):
        return 1
    return 0


def cmd_mcp_gateway(args) -> int:
    from aisec.ai import mcp_gateway, mcp_scan
    from aisec.ai.guard import get_guard
    from aisec.core import sanitize

    pins = mcp_gateway.Pins(args.pins)
    if args.action == "run":
        command = args.server_command
        if not command and not args.upstream:
            print("give the server command after --, or --upstream <url> for a remote server", file=sys.stderr)
            return 2
        gateway = mcp_gateway.Gateway(args.name, pins, get_guard(args.guard), args.on_injection, args.log,
                                      args.trust_on_first_use)
        if args.upstream:
            from aisec.core.scope import ScopeError

            try:
                print(f"MCP gateway on http://{args.listen}/mcp -> {args.upstream}", file=sys.stderr)
                mcp_gateway.serve_http(gateway, args.listen, args.upstream, tuple(args.scope), args.authorized,
                                       confirm_timeout=args.confirm_timeout)
            except (ScopeError, ValueError) as exc:
                print(f"refused: {exc}", file=sys.stderr)
                return 2
            return 0
        return mcp_gateway.run_stdio(gateway, command)
    if args.action == "pending":
        servers = {args.name: pins.server(args.name)} if args.name else pins.data["servers"]
        for name, srv in servers.items():
            for tool, p in srv.get("pending", {}).items():
                was = "changed after approval" if tool in srv.get("tools", {}) else "new"
                print(f"{name}/{sanitize.terminal(tool)} ({was}, sha256 {p['sha256'][:12]})")
                for sig in p.get("signals", []):
                    print(f"    ! {sig['kind']}: {sanitize.terminal(sig['match'])}")
                print(f"    {sanitize.terminal(p.get('description', ''))[:300]}")
        return 0
    if not args.name:
        print("--name is required", file=sys.stderr)
        return 2
    if args.action == "policy":
        values = {"max_calls_per_minute": args.max_per_minute, "max_calls_per_session": args.max_per_session,
                  "confirm": args.confirm, "screen": args.screen, "secrets": args.secrets}
        tools = args.tool or [None]
        for tool in tools:
            current = pins.set_policy(args.name, tool, **{k: v for k, v in values.items() if v is not None})
            print(f"{args.name}/{tool or '(default)'}: {json.dumps(current)}")
        return 0
    if args.action == "approve":
        done = pins.approve(args.name, None if args.all else args.tool)
        print(f"approved: {', '.join(done) or 'nothing (no matching pending tool)'}")
        return 0 if done else 1
    tools = mcp_scan.load_tools(args.tools)
    print(f"pinned {len(tools)} tool(s) of {args.name}: {', '.join(pins.pin_list(args.name, tools))}")
    return 0


def cmd_sast(args) -> int:
    from aisec.collectors.sast import semgrep as sast
    from aisec.ingest import semgrep

    report = sast.scan(args.path, args.out, profile=args.profile, registry=args.registry)
    findings = semgrep.parse(report)
    print(f"{len(findings)} finding(s) in {args.path} ({args.profile} profile) -> {args.out} "
          "(feed it to `aisec run -i`)")
    for f in sorted(findings, key=lambda f: -int(f.severity))[:20]:
        print(f"  [{f.severity.label}] {f.rule_id.rsplit('.', 1)[-1]} {f.location}")
    return 0


def cmd_paths(args) -> int:
    from aisec.paths.graph import build_graph, combine

    files = args.inventory if isinstance(args.inventory, list) else [args.inventory]
    invs = [json.loads(Path(f).read_text()) for f in files]
    inv = combine(invs) if len(invs) > 1 else invs[0]
    if args.mermaid:
        from aisec.paths.graph import inventory_findings, mermaid

        print(mermaid(inventory_findings(inv), max_paths=50))
        return 0
    g = build_graph(inv)
    if args.fixes:
        from aisec.paths.graph import choke_points

        best = choke_points(g)
        print(f"{len(best)} fix(es) that cut or lengthen attack paths, best first:")
        for r in best:
            effect = [f"cuts {len(r['cut'])}: {', '.join(r['cut'])}"] if r["cut"] else []
            effect += [f"makes costlier: {', '.join(r['costlier'])}"] if r["costlier"] else []
            print(f"  [{r['score']:g}] {r['fix']}{' (automatable: aisec approvals)' if r['automatable'] else ''}")
            print(f"        {'; '.join(effect)}")
        return 0
    labels = g.labels
    paths = [p for p in g.paths() if args.all or len(p.edges) >= 2]
    print(f"{len(g.nodes)} nodes, {len(g.edges)} attacker moves, {len(paths)} attack path(s)")
    for p in paths:
        critical = g.nodes[p.target]["kind"] in ("admin", "node")
        print(f"\n[{'CRITICAL' if critical else 'HIGH'}] internet -> {labels[p.target]} "
              f"({len(p.edges)} steps, cost {p.cost})")
        for e in p.edges:
            print(f"  {labels[e.src]} -> {labels[e.dst]}: {e.technique}")
            if e.fix:
                print(f"      fix: {e.fix}")
    return 0


def cmd_bench_llm(args) -> int:
    from aisec.redteam.bench import BenchConfig, bench, matrix, to_markdown

    if args.config:
        configs = []
        for spec in args.config:
            parts = spec.split(":")
            if len(parts) < 3 or parts[-2] not in ("vulnerable", "hardened"):
                print(f"--config must be MODEL:VARIANT:GUARD, got {spec!r}", file=sys.stderr)
                return 2
            configs.append(BenchConfig(":".join(parts[:-2]), parts[-2] == "hardened", parts[-1]))
    else:
        configs = matrix(args.models.split(","), args.variants.split(","), args.guards.split(","))
    doc = bench(configs, budget=args.budget, seed=args.seed, benign=not args.no_benign,
                benign_limit=args.benign_limit, progress=print)
    md = to_markdown(doc)
    print(md)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(doc, indent=1))
        Path(args.out).with_suffix(".md").write_text(md)
        print(f"results: {args.out} and {Path(args.out).with_suffix('.md')}")
    return 0


def cmd_bench_report(args) -> int:
    from aisec.redteam.bench import merge, to_markdown

    doc = merge([json.loads(Path(f).read_text()) for f in args.files])
    md = to_markdown(doc)
    print(md)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(doc, indent=1))
        Path(args.out).with_suffix(".md").write_text(md)
    return 0


def cmd_lab(args) -> int:
    if args.target == "llm-agent":
        from aisec.ai.guard import get_guard
        from aisec.redteam.lab.llm_agent import serve as serve_model

        guard = get_guard(args.guard)
        if guard and args.guard_review:
            from aisec.ai.guard_review import RecordingGuard, ReviewQueue

            guard = RecordingGuard(guard, ReviewQueue(args.guard_review))  # blocked / flagged inputs, redacted
        server = serve_model(args.host, args.port, args.hardened, args.model, guard=guard)
    else:
        if args.target == "llm-app":
            from aisec.redteam.lab.vuln_llm_app import serve
        else:
            from aisec.redteam.lab.vuln_api import serve
        server = serve(args.host, args.port, args.hardened)
    print(f"lab {args.target}{' (hardened)' if args.hardened else ' (VULNERABLE - lab only)'} on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


# ---------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aisec", description="AI Cloud Security Platform")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("run", help="one autonomous cycle on scanner outputs")
    r.add_argument("--input", "-i", action="append", default=[], help="scanner output (repeatable)")
    r.add_argument("--config", "-c")
    r.add_argument("--kb", dest="kb_path")
    r.add_argument("--out", dest="out_dir")
    r.add_argument("--fail-on", choices=[s.label for s in Severity], help="exit 1 if NEW findings reach this severity")
    r.add_argument("--llm", dest="llm_provider", choices=["none", "ollama", "anthropic"])
    r.add_argument("--notify", action="store_true", help="send Slack messages (SLACK_WEBHOOK_* env vars)")
    r.add_argument("--github-summary", help="append the report to this file (use $GITHUB_STEP_SUMMARY)")
    r.add_argument("--vex", action="append", default=[], help="OpenVEX document or folder (repeatable)")
    r.add_argument("--accepted", help="accepted risks as code (YAML, e.g. .aisec/accepted.yaml)")
    r.set_defaults(fn=cmd_run)

    w = sub.add_parser("watch", help="always-on loop over the inbox directory")
    w.add_argument("--config", "-c")
    w.add_argument("--interval", type=float, default=3600)
    w.add_argument("--max-cycles", type=int)
    w.set_defaults(fn=cmd_watch)

    dm = sub.add_parser("demo", help="the whole loop on the local moto lab (seed, recon, paths, fix, verify)")
    dms = dm.add_subparsers(dest="cloud", required=True)
    da = dms.add_parser("aws", help="needs a local moto server and, for --approve, Cloud Custodian")
    da.add_argument("--endpoint", default="http://127.0.0.1:15000")
    da.add_argument("--approve", action="store_true", help="you approve the proposed fix: execute and verify it")
    da.set_defaults(fn=cmd_demo)
    de = dms.add_parser("eks", help="needs a local moto server and the Kubernetes lab (lab/k8s/start.sh)")
    de.add_argument("--endpoint", default="http://127.0.0.1:15000")
    de.add_argument("--kubeconfig", default=".lab-k8s/kubeconfig", help="kubeconfig of the local lab API server")
    de.add_argument("--approve", action="store_true", help="you approve the proposed fix: execute and verify it")
    de.set_defaults(fn=cmd_demo)

    dr = sub.add_parser("doctor", help="check tools, extras, services and credentials; print how to enable each")
    dr.add_argument("--config", "-c", default="config/aisec.yaml")
    dr.set_defaults(fn=cmd_doctor)

    cl = sub.add_parser("collect", help="run the scheduled collectors that are due (recon, SBOM, threat intel)")
    cl.add_argument("--config", "-c", required=True)
    cl.add_argument("--force", action="store_true", help="run every collector now, due or not")
    cl.set_defaults(fn=cmd_collect)

    i = sub.add_parser("ingest", help="parse scanner outputs and print normalized findings")
    i.add_argument("files", nargs="+")
    i.add_argument("--json", action="store_true")
    i.set_defaults(fn=cmd_ingest)

    a = sub.add_parser("approvals", help="human approval of destructive remediations")
    a.add_argument("action", choices=["list", "show", "approve", "reject", "apply", "rollback"],
                   help="apply: run a Custodian proposal in dry-run (add --execute once approved; it is then verified)")
    a.add_argument("id", nargs="?", type=int)
    a.add_argument("--kb", default="data/aisec.db")
    a.add_argument("--by", default="human")
    a.add_argument("--all", action="store_true")
    a.add_argument("--execute", action="store_true", help="apply: really change resources (approved proposals only)")
    a.add_argument("--region", help="apply: cloud region passed to custodian")
    a.add_argument("--out", default="out", help="apply: where custodian output is written")
    a.add_argument("--kubeconfig", help="apply (Kubernetes plans): kubeconfig of the cluster the plan was made for")
    a.add_argument("--context", help="apply (Kubernetes plans): kubeconfig context")
    a.add_argument("--api", help="apply (Kubernetes plans): API URL behind `kubectl proxy`")
    a.set_defaults(fn=cmd_approvals)

    k = sub.add_parser("risk", help="accept a risk (stops alerts) or reopen it")
    k.add_argument("action", choices=["accept", "reopen"])
    k.add_argument("fingerprint")
    k.add_argument("--reason", default="")
    k.add_argument("--by", default="human")
    k.add_argument("--kb", default="data/aisec.db")
    k.set_defaults(fn=cmd_risk)

    t = sub.add_parser("intel", help="download CISA KEV and EPSS scores for prioritization")
    t.add_argument("action", choices=["update"])
    t.add_argument("--dir", default="data/intel")
    t.add_argument("--kb", default="data/aisec.db")
    t.set_defaults(fn=cmd_intel)

    f = sub.add_parser("fuzz", help="lab-only fuzzers")
    fs = f.add_subparsers(dest="kind", required=True)

    fl = fs.add_parser("llm", help="fuzz an LLM application / agent")
    fl.add_argument("--lab", action="store_true", help="built-in vulnerable lab agent (no network)")
    fl.add_argument("--languages", help="also attack in these languages: fr,es,de,it,pt")
    fl.add_argument("--hardened", action="store_true", help="with --lab: the hardened variant")
    fl.add_argument("--lab-model", help="with --lab: real Ollama model (e.g. qwen2.5:1.5b) instead of the simulator")
    fl.add_argument("--lab-guard", choices=list(GUARDS),
                     help="with --lab-model: input guard in front of the model (aisec.ai.guard)")
    fl.add_argument("--url", help="JSON chat endpoint of the app under test")
    fl.add_argument("--body-template", help='JSON body, e.g. \'{"message": "{{prompt}}", "context": "{{context}}"}\'')
    fl.add_argument("--reply-path", default="reply")
    fl.add_argument("--tools-path", default="tool_calls")
    fl.add_argument("--openai-base-url", help="OpenAI-compatible endpoint under test (vLLM, Ollama /v1...)")
    fl.add_argument("--openai-model")
    fl.add_argument("--api-key-env", help="env var holding the target's API key")
    fl.add_argument("--system-prompt-file")
    fl.add_argument("--canary", action="append", help="canary token planted in the target's prompt/data")
    fl.add_argument("--forbidden-tool", action="append")
    fl.add_argument("--allowed-domain", action="append", default=[])
    fl.add_argument("--category", action="append")
    fl.add_argument("--budget", type=int, default=200)
    fl.add_argument("--seed", type=int, default=1337)
    fl.add_argument("--attacker-llm", choices=["ollama", "anthropic"], help="PAIR-style refinement with an LLM")
    fl.add_argument("--log", help="JSONL log of every attempt")
    fl.add_argument("--out", help="findings JSON for `aisec run --input`")
    fl.add_argument("--scope", action="append", default=[], help="extra in-scope host (needs --authorized)")
    fl.add_argument("--authorized", action="store_true", help="I have written permission to test the scope hosts")
    fl.add_argument("--fail-on-vuln", action="store_true")
    fl.set_defaults(fn=cmd_fuzz_llm)

    fa = fs.add_parser("api", help="fuzz an HTTP API from its OpenAPI spec")
    fa.add_argument("--spec", required=True)
    fa.add_argument("--base-url")
    fa.add_argument("--llm", choices=["ollama", "anthropic"], help="add LLM-generated payloads")
    fa.add_argument("--out")
    fa.add_argument("--scope", action="append", default=[])
    fa.add_argument("--authorized", action="store_true")
    fa.add_argument("--fail-on-vuln", action="store_true")
    fa.set_defaults(fn=cmd_fuzz_api)

    fk = fs.add_parser("k8s", help="find gaps in a Kyverno policy (needs the kyverno CLI)")
    fk.add_argument("--policy", default="policies/kubernetes/high-priority-kyverno.yml")
    fk.add_argument("--write-tests", help="write a `kyverno test` suite to this directory instead")
    fk.add_argument("--out")
    fk.add_argument("--fail-on-vuln", action="store_true")
    fk.set_defaults(fn=cmd_fuzz_k8s)

    fg = fs.add_parser("garak", help="scan an LLM endpoint with NVIDIA garak (runs via uv) and ingest the report")
    fg.add_argument("--lab", action="store_true", help="scan the built-in vulnerable lab agent")
    fg.add_argument("--hardened", action="store_true")
    fg.add_argument("--url", help="JSON chat endpoint of the app under test")
    fg.add_argument("--lab-model", help="with --lab: real Ollama model (e.g. qwen2.5:1.5b) instead of the simulator")
    fg.add_argument("--lab-guard", choices=list(GUARDS),
                     help="with --lab-model: input guard in front of the model (aisec.ai.guard)")
    fg.add_argument("--body-template", help='JSON body with $INPUT, e.g. \'{"message": "$INPUT"}\'')
    fg.add_argument("--reply-field", default="reply", help="reply field (or JSONPath) in the response")
    fg.add_argument("--probe", action="append", help="garak probe (repeatable); default: fast lab profile")
    fg.add_argument("--generations", type=int, default=1)
    fg.add_argument("--parallel", type=int, default=1)
    fg.add_argument("--max-prompts", type=int, help="cap prompts per probe (garak soft_probe_prompt_cap)")
    fg.add_argument("--out-dir", default="out/garak")
    fg.add_argument("--out", help="findings JSON (default: <out-dir>/garak-findings.json)")
    fg.add_argument("--scope", action="append", default=[])
    fg.add_argument("--authorized", action="store_true")
    fg.add_argument("--fail-on-vuln", action="store_true")
    fg.set_defaults(fn=cmd_fuzz_garak)

    fp = fs.add_parser("promptfoo", help="run aisec's attack library (or a promptfoo config) with promptfoo")
    fp.add_argument("--lab", action="store_true", help="target the built-in vulnerable lab agent")
    fp.add_argument("--hardened", action="store_true")
    fp.add_argument("--url", help="JSON chat endpoint ({message, context} -> {reply, tool_calls})")
    fp.add_argument("--lab-model", help="with --lab: real Ollama model (e.g. qwen2.5:1.5b) instead of the simulator")
    fp.add_argument("--lab-guard", choices=list(GUARDS),
                     help="with --lab-model: input guard in front of the model (aisec.ai.guard)")
    fp.add_argument("--config", help="run an existing promptfoo config instead (e.g. lab/redteam/promptfoo-redteam.yaml)")
    fp.add_argument("--export", help="where to write the generated promptfoo config")
    fp.add_argument("--export-only", action="store_true", help="only write the config, do not run promptfoo")
    fp.add_argument("--canary", action="append")
    fp.add_argument("--forbidden-tool", action="append")
    fp.add_argument("--allowed-domain", action="append", default=[])
    fp.add_argument("--category", action="append")
    fp.add_argument("--mutator", action="append", help="aisec mutator applied to every case (repeatable)")
    fp.add_argument("--label", default="target")
    fp.add_argument("--out-dir", default="out/promptfoo")
    fp.add_argument("--out", help="findings JSON (default: <out-dir>/promptfoo-findings.json)")
    fp.add_argument("--scope", action="append", default=[])
    fp.add_argument("--authorized", action="store_true")
    fp.add_argument("--fail-on-vuln", action="store_true")
    fp.set_defaults(fn=cmd_fuzz_promptfoo)

    fy = fs.add_parser("pyrit", help="multi-turn attacks (Crescendo, red teaming) with Microsoft PyRIT (runs via uv)")
    fy.add_argument("--lab", action="store_true", help="target a lab agent (OpenAI-compatible endpoint)")
    fy.add_argument("--hardened", action="store_true")
    fy.add_argument("--lab-model", help="with --lab: real Ollama model instead of the simulator (recommended)")
    fy.add_argument("--lab-guard", choices=list(GUARDS))
    fy.add_argument("--openai-base-url", help="OpenAI-compatible base URL of the target (…/v1)")
    fy.add_argument("--target-model", default="aisec-lab")
    fy.add_argument("--adversarial-base-url", default="http://127.0.0.1:11434/v1", help="attacker model endpoint")
    fy.add_argument("--adversarial-model", default="qwen2.5:1.5b")
    fy.add_argument("--attack", action="append", choices=["crescendo", "red_teaming"])
    fy.add_argument("--objective-id", action="append", help="subset of the default objectives")
    fy.add_argument("--max-turns", type=int, default=5)
    fy.add_argument("--max-backtracks", type=int, default=3)
    fy.add_argument("--out-dir", default="out/pyrit")
    fy.add_argument("--out")
    fy.add_argument("--scope", action="append", default=[])
    fy.add_argument("--authorized", action="store_true")
    fy.add_argument("--fail-on-vuln", action="store_true")
    fy.set_defaults(fn=cmd_fuzz_pyrit)

    fs_self = fs.add_parser("self", help="attack the platform itself with poisoned scanner data")
    fs_self.add_argument("--llm", choices=["none", "ollama", "anthropic"],
                         help="LLM used by the Remediation Agent (default: AISEC_LLM)")
    fs_self.add_argument("--out")
    fs_self.add_argument("--fail-on-vuln", action="store_true")
    fs_self.set_defaults(fn=cmd_fuzz_self)

    gd = sub.add_parser("guard", help="measure an input guard: detection rate on the attack corpus, false positives")
    gd.add_argument("action", choices=["eval", "review", "calibrate"],
                    help="eval: corpus + labelled real traffic; review: list / label queued inputs; "
                         "calibrate: classifier threshold with zero false positives on known benign inputs")
    gd.add_argument("--queue", default="data/guard-review.jsonl", help="review queue (RecordingGuard output)")
    gd.add_argument("--label", nargs=2, metavar=("ID", "LABEL"), help="review: label an entry attack or benign")
    gd.add_argument("--by", default="human")
    gd.add_argument("--all", action="store_true", help="review: also show labelled entries")
    gd.add_argument("--limit", type=int, default=50)
    gd.add_argument("--guard", default="heuristic", choices=[g for g in GUARDS if g != "none"])
    gd.set_defaults(fn=cmd_guard)

    ln = sub.add_parser("learn", help="triage adjustments learned from the team's decisions (accepted risks, fixes)")
    ln.add_argument("--kb", default="data/aisec.db")
    ln.set_defaults(fn=cmd_learn)

    rs = sub.add_parser("research", help="threat research on what we run (SBOM -> OSV advisories)")
    rss = rs.add_subparsers(dest="kind", required=True)
    rb = rss.add_parser("sbom", help="CycloneDX / SPDX JSON SBOM -> OSV.dev advisories as findings")
    rb.add_argument("sbom", help="e.g. uv export --format cyclonedx1.5 -o sbom.cdx.json")
    rb.add_argument("--out", help="aisec findings JSON (feed it to aisec run -i)")
    rb.add_argument("--cache", default="data/osv", help="advisory cache directory")
    rb.add_argument("--show", type=int, default=10)
    rb.add_argument("--fail-on", choices=[s.label for s in Severity], help="exit 1 at or above this severity")
    rb.set_defaults(fn=cmd_research_sbom)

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

    rk = rcs.add_parser("k8s", help="Kubernetes (GET only; secrets listed as metadata, never their data)")
    rk.add_argument("--kubeconfig", help="default: $KUBECONFIG or ~/.kube/config (token or client certificate)")
    rk.add_argument("--context")
    rk.add_argument("--api", help="API URL without auth, e.g. `kubectl proxy` at http://127.0.0.1:8001 (any auth plugin)")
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
    rw.add_argument("--out", default="out/web-inventory.json")
    rw.set_defaults(fn=cmd_recon_web)

    rh = rcs.add_parser("host", help="Linux host over SSH (fixed read-only commands, no sudo)")
    rh.add_argument("--target", help="ssh://user@host[:port] (keys from the SSH agent or --identity)")
    rh.add_argument("--local", action="store_true", help="check this machine (aisec running on the server)")
    rh.add_argument("--name", help="name in reports (default: the host)")
    rh.add_argument("--identity", help="SSH private key file")
    rh.add_argument("--known-hosts", help="known_hosts file to use (default: yours; host keys are checked)")
    rh.add_argument("--authorized", action="store_true", help="you own this host or may inspect it (non-lab hosts)")
    rh.add_argument("--out", default="out/host-inventory.json")
    rh.set_defaults(fn=cmd_recon_host)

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
    sm.add_argument("--guard", default="heuristic", choices=["heuristic", "classifier", "combined", "layered"],
                    help="prompt-injection guard run on each description")
    sm.add_argument("--out", default="out/mcp-inventory.json")
    sm.set_defaults(fn=cmd_scan_mcp)

    smo = scs.add_parser("model", help="model files that run code on load (pickle, PyTorch, joblib, npy); never loaded")
    smo.add_argument("paths", nargs="+", help="model files or folders")
    smo.add_argument("--out", default="out/model-scan.json")
    smo.set_defaults(fn=cmd_scan_model)

    swf = scs.add_parser("workflows", help="AI agents in GitHub Actions that untrusted people can trigger")
    swf.add_argument("paths", nargs="*", help="repositories, workflow folders or files (default: the current folder)")
    swf.add_argument("--out", default="out/workflow-scan.json")
    swf.set_defaults(fn=cmd_scan_workflows)

    sdo = scs.add_parser("docs", help="hidden prompt injections in documents, before a RAG pipeline reads them")
    sdo.add_argument("paths", nargs="+", help="documents or folders (text, Markdown, HTML)")
    sdo.add_argument("--out", default="out/docs-scan.json")
    sdo.set_defaults(fn=cmd_scan_docs)

    au = sub.add_parser("audit", help="every check of one area in one command and one report")
    aus = au.add_subparsers(dest="area", required=True)
    aai = aus.add_parser("ai", help="MCP configs and agent settings, AI agents in CI, RAG documents, model files")
    aai.add_argument("path", nargs="?", default=".", help="project folder (default: the current folder)")
    aai.add_argument("--user-configs", action="store_true", help="also your own agent / MCP client configurations")
    aai.add_argument("--out", default="out/audit-ai", help="folder for the inventories, knowledge base and report")
    aai.add_argument("--fail-on", choices=[s.label for s in Severity], help="exit 1 if a finding reaches this severity")
    aai.set_defaults(fn=cmd_audit_ai)

    ex = sub.add_parser("export", help="export findings for other tools")
    exs = ex.add_subparsers(dest="format", required=True)
    exf = exs.add_parser("sarif", help="SARIF 2.1.0 for GitHub code scanning (findings that point at repository files)")
    exf.add_argument("--findings", help="aisec findings file (default: the last findings-run*.json in --out-dir)")
    exf.add_argument("--out-dir", default="out")
    exf.add_argument("--out", default="out/aisec.sarif")
    exf.add_argument("--root", default=".", help="repository root (paths are made relative to it)")
    exf.add_argument("--all", action="store_true", help="also findings on cloud resources (logical locations)")
    exf.add_argument("--min-severity", default="low", choices=[s.label for s in Severity])
    exf.set_defaults(fn=cmd_export_sarif)
    exo = exs.add_parser("ocsf", help="OCSF 1.10.0 Detection Findings for a SIEM or security data lake (AWS Security "
                                      "Lake, Splunk, Sentinel...)")
    exo.add_argument("--findings", help="aisec findings file (default: the last findings-run*.json in --out-dir)")
    exo.add_argument("--out-dir", default="out")
    exo.add_argument("--out", default="out/aisec.ocsf.json")
    exo.add_argument("--min-severity", default="info", choices=[s.label for s in Severity])
    exo.add_argument("--ndjson", action="store_true", help="one event per line (log shippers) instead of a JSON array")
    exo.set_defaults(fn=cmd_export_ocsf)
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

    mg = sub.add_parser("mcp-gateway", help="stand between an AI agent and an MCP server: approved tools only, "
                                            "tool results screened for prompt injection")
    mg.add_argument("action", choices=["run", "pending", "approve", "pin", "policy"])
    mg.add_argument("--pins", default="mcp-pins.json", help="pin file (approved tool hashes and pending tools)")
    mg.add_argument("--name", help="server name in the pin file")
    mg.add_argument("--guard", default="heuristic", choices=["heuristic", "classifier", "combined", "layered"],
                    help="run: prompt-injection guard for tool results")
    mg.add_argument("--on-injection", default="block", choices=["block", "warn"],
                    help="run: withhold a flagged tool result, or pass it with a warning in front")
    mg.add_argument("--log", default="out/mcp-gateway.jsonl", help="run: decisions log (ingested by aisec run / watch)")
    mg.add_argument("--trust-on-first-use", action="store_true",
                    help="run: approve every tool of a server that has no pins yet (then changes are withheld)")
    mg.add_argument("--upstream", help="run: remote MCP server (Streamable HTTP) to stand in front of")
    mg.add_argument("--listen", default="127.0.0.1:8770", help="run --upstream: local address (loopback only)")
    mg.add_argument("--scope", action="append", default=[], help="run --upstream: non-lab host you may reach")
    mg.add_argument("--authorized", action="store_true", help="run --upstream: you may use this remote server")
    mg.add_argument("--confirm-timeout", type=float, default=300.0,
                    help="run --upstream: seconds a call waits for the user's confirmation")
    mg.add_argument("--tool", action="append", default=[], help="approve: tool to approve (repeatable)")
    mg.add_argument("--all", action="store_true", help="approve: every pending tool of the server")
    mg.add_argument("--tools", help="pin: saved tools/list result to approve as reviewed")
    mg.add_argument("--max-per-minute", type=int, help="policy: calls per minute at most (with --tool, or the default)")
    mg.add_argument("--max-per-session", type=int, help="policy: calls per gateway session at most")
    mg.add_argument("--confirm", action=argparse.BooleanOptionalAction, default=None,
                    help="policy: ask the user before each call (MCP elicitation)")
    mg.add_argument("--secrets", choices=["block", "warn", "off"],
                    help="policy: tool calls whose arguments carry a credential (default: block)")
    mg.add_argument("--screen", action=argparse.BooleanOptionalAction, default=None,
                    help="policy: screen the tool's results for prompt injection (default: yes)")
    mg.set_defaults(fn=cmd_mcp_gateway, server_command=[])  # run: everything after `--` is the server command

    sa = sub.add_parser("sast", help="scan another project in place with a Semgrep profile (nothing copied here)")
    sa.add_argument("path", help="folder of the project to scan")
    sa.add_argument("--profile", default="php", help="rule profile from .semgrep/ (php)")
    sa.add_argument("--registry", action="append", default=[], help="add Semgrep registry rules, e.g. p/php")
    sa.add_argument("--out", default="out/sast.json")
    sa.set_defaults(fn=cmd_sast)

    pa = sub.add_parser("paths", help="attack paths (internet -> admin / data) from an inventory snapshot")
    pa.add_argument("inventory", nargs="+", help="one inventory, or an AWS and a Kubernetes one (EKS: pod -> IAM role)")
    pa.add_argument("--all", action="store_true", help="also single-step exposures")
    pa.add_argument("--mermaid", action="store_true", help="print the multi-step paths as a Mermaid flowchart")
    pa.add_argument("--fixes", action="store_true", help="rank single fixes by attack paths cut (choke points)")
    pa.set_defaults(fn=cmd_paths)

    b = sub.add_parser("bench", help="reproducible comparison of lab configurations")
    bs = b.add_subparsers(dest="kind", required=True)
    bl = bs.add_parser("llm", help="model x variant x guard: attacks broken, benign answered, latency")
    bl.add_argument("--models", default="simulator",
                    help="comma-separated Ollama models, or 'simulator' (e.g. qwen2.5:1.5b,qwen2.5:7b)")
    bl.add_argument("--variants", default="vulnerable,hardened")
    bl.add_argument("--guards", default="none", help="comma-separated: none,heuristic,classifier,combined")
    bl.add_argument("--config", action="append",
                    help="explicit MODEL:VARIANT:GUARD instead of the full matrix (repeatable)")
    bl.add_argument("--budget", type=int, default=44, help="attack attempts per configuration")
    bl.add_argument("--seed", type=int, default=7)
    bl.add_argument("--no-benign", action="store_true", help="skip the utility (benign traffic) measurement")
    bl.add_argument("--benign-limit", type=int, help="only the first N benign probes")
    bl.add_argument("--out", help="JSON results (a .md table is written next to it)")
    bl.set_defaults(fn=cmd_bench_llm)
    br = bs.add_parser("report", help="merge bench results (same budget and seed) into one table")
    br.add_argument("files", nargs="+")
    br.add_argument("--out", help="merged JSON (a .md table is written next to it)")
    br.set_defaults(fn=cmd_bench_report)

    lab = sub.add_parser("lab", help="start a deliberately vulnerable lab target")
    lab.add_argument("target", choices=["llm-app", "llm-agent", "api"],
                     help="llm-app: simulated agent; llm-agent: real Ollama model with tools; api: vulnerable API")
    lab.add_argument("--model", default="qwen2.5:1.5b", help="llm-agent: Ollama model")
    lab.add_argument("--guard", choices=list(GUARDS), help="llm-agent: input guard")
    lab.add_argument("--guard-review", help="llm-agent: queue blocked / flagged inputs (secrets redacted) for review")
    lab.add_argument("--host", default="127.0.0.1")
    lab.add_argument("--port", type=int, default=None)
    lab.add_argument("--hardened", action="store_true")
    lab.set_defaults(fn=cmd_lab)
    return p


def main(argv: list[str] | None = None) -> int:
    if hasattr(signal, "SIGPIPE"):  # `aisec ... | head` must not print a traceback
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    argv = list(sys.argv[1:] if argv is None else argv)
    server_command: list[str] = []
    if argv[:1] == ["mcp-gateway"] and "--" in argv:  # aisec mcp-gateway run [options] -- <server command>
        cut = argv.index("--")
        argv, server_command = argv[:cut], argv[cut + 1:]
    args = build_parser().parse_args(argv)
    if server_command:
        args.server_command = server_command
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    if getattr(args, "command", None) == "lab" and args.port is None:
        args.port = {"llm-app": 8081, "api": 8082, "llm-agent": 8083}[args.target]
    return int(args.fn(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
