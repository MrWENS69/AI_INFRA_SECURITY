"""The autonomous loop: run, watch, collect, ingest, approvals, accepted risks, threat intel, learning, doctor, demo."""
from __future__ import annotations

import json
import sqlite3
import sys
import time
from pathlib import Path

from aisec.commands._common import _print_json
from aisec.commands.config import USUAL
from aisec.core.models import Severity
from aisec.core.stopping import until_stopped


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
    if s.get("still_open_not_read"):     # open in the knowledge base, and not among the findings of this run (#386)
        print(f"{s['still_open_not_read']} finding(s) still open were not read again in this run: they are listed "
              'apart in the report ("Still open") and kept in the exports')
    print(f"report: {result.report_path}")
    if s.get("accepted_as_code"):
        print(f"accepted as code: {s['accepted_as_code']} finding(s) set aside (reasons in the knowledge base)")
    if s.get("vex"):
        print(f"VEX: {s['vex']['not_affected']} not affected (set aside), {s['vex']['kev_override']} kept because "
              f"exploited in the wild, {s['vex']['other_statements']} under investigation / affected")
    if s.get("ingest_errors"):
        print("ingest errors:", *s["ingest_errors"], sep="\n  ", file=sys.stderr)
    if args.github_summary:
        Path(args.github_summary).open("a", encoding="utf-8").write(result.report_path.read_text(encoding="utf-8") + "\n")
    if result.exit_code:
        print(f"GATE FAILED: new findings at or above '{cfg.fail_on}'", file=sys.stderr)
        return result.exit_code
    if s.get("ingest_errors"):
        # a scanner output that is not there, or that is not one: the gate has nothing to fail on, which is not a
        # pass. The report is written for what was read; the exit code is not the one of a clean run (#369)
        print(f"{len(s['ingest_errors'])} input(s) could not be read: not everything was looked at", file=sys.stderr)
        return 2
    return result.exit_code


def cmd_watch(args) -> int:
    from aisec.orchestrator import Config, Orchestrator
    from aisec.redteam.runner import run_configured

    cfg = Config.load(args.config)
    orch = Orchestrator(cfg, fuzz_runner=run_configured)
    print(f"watching {cfg.inbox}/ every {args.interval}s (Ctrl-C to stop)")
    try:
        with until_stopped():
            orch.watch(args.interval, args.max_cycles, say=lambda line: print(line, flush=True))
    except (sqlite3.Error, OSError) as exc:       # the disk or the knowledge base: the trace of aisec says nothing more
        print(f"aisec watch stopped: {type(exc).__name__}: {exc} (knowledge base {cfg.kb_path}, outputs {cfg.out_dir}). "
              "What it had not finished is read again when it starts.", file=sys.stderr)
        return 1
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
    from aisec.doctor import missing_required, render, run_checks

    if args.suggest:        # the module radar: what runs here that nothing watches yet (#593)
        from aisec.commands.config import cmd_suggest

        return cmd_suggest(args)

    print("aisec doctor - what works here, and how to enable the rest")
    checks = run_checks(args.config or USUAL)
    print(render(checks))
    # a collector of this configuration cannot run (#343), or a module of aisec does not load here (#460)
    return 1 if missing_required(checks) else 0


def cmd_collect(args) -> int:
    from aisec.collect import health, in_words, run_collectors, schedule
    from aisec.core.kb import KnowledgeBase
    from aisec.core.notify import NotifyAgent
    from aisec.orchestrator import Config

    cfg = Config.load(args.config)
    if not cfg.collect:
        print("no collectors configured (see `collect:` in config/aisec.example.yaml)", file=sys.stderr)
        return 2
    kb = KnowledgeBase(cfg.kb_path)
    started = time.time()
    was_due = sum(1 for planned in schedule(cfg, kb, started) if planned["due_in"] == 0)
    produced = run_collectors(cfg, kb, notifier=NotifyAgent() if cfg.notify else None, force=args.force)
    states = health(cfg, kb)
    waits = {planned["name"]: planned["due_in"] for planned in schedule(cfg, kb)}
    for h in states:
        last = h["last_ok"]
        state = f"last ok {time.strftime('%Y-%m-%d %H:%M', time.localtime(last))}" if last else "never ran ok"
        failing = f", FAILING ({h['failures']} time(s) in a row): {h['error'][:160]}" if h["failing"] else ""
        wait = waits.get(h["name"], 0)
        again = f", due again in {in_words(wait)}" if wait else ", due now"
        print(f"  {h['name']} ({h['kind']}): {state}{failing}{again}")
    if not was_due and not args.force:
        # nothing ran: what changed since the last run of each collector was not looked at (#666)
        print("no collector was due: nothing ran. `aisec collect --force` runs them all now.")
    for path in produced:
        print(f"  -> {path} (feed it to `aisec run -i`, or let `aisec watch` do it)")
    failed = [h["name"] for h in states if h["failing"] and h["last_failure"] >= started]
    if failed:      # what these cover was not collected: not the exit code of a run that collected everything (#343)
        print(f"{len(failed)} collector(s) failed: {', '.join(failed)}. What they cover is not tested.", file=sys.stderr)
        return 2
    return 0


def cmd_ingest(args) -> int:
    from aisec import ingest
    from aisec.core.targets import present

    present(f for f in args.files if f != "-")      # a file that is not there: said in a line, exit 2 (#374)
    rows = []
    for path in args.files:
        try:
            batch = ingest.load_file(path)
        except ingest.UnknownFormatError as exc:
            print(f"nothing was read: {path}: {exc}", file=sys.stderr)
            return 2
        for f in batch:
            rows.append(f.to_dict())
    if args.json:
        _print_json({"format": "aisec-findings", "findings": rows})
    else:
        for r in rows:
            print(f"{r['severity']:<8} {r['source']:<10} {r['rule_id'][:45]:<45} {r['resource'][:60]}")
        print(f"{len(rows)} findings", file=sys.stderr)
    return 0


def _for_the_page(run):
    """A function of the command line, for the dashboard: the same function, with what went wrong told in the
    page's two words (the page does not know the executors)."""
    from aisec.exports import dashboard
    from aisec.remediations.custodian import ExecutionRefused

    def asked(proposal_id: int, execute: bool, who: str) -> dict:
        try:
            return run(proposal_id, execute=execute, who=who)
        except (ExecutionRefused, KeyError, FileNotFoundError) as exc:
            raise dashboard.Refused(str(exc.args[0] if exc.args else exc)) from exc
        except (RuntimeError, OSError, ValueError) as exc:
            raise dashboard.Failed(_tool_said(exc)) from exc

    return asked


def page_applier(args):
    """What `aisec approvals apply` runs, for the dashboard."""
    return _for_the_page(applier(args.kb, args.out, args.region, args.kubeconfig, args.api, args.context))


def page_roller(args):
    """What `aisec approvals rollback` runs, for the dashboard (#436)."""
    return _for_the_page(roller(args.kb, args.kubeconfig, args.api, args.context))


def cmd_dashboard(args) -> int:
    from aisec import settings
    from aisec.exports import dashboard

    if args.config:                          # one that is not there or not valid is refused, as `run` and `watch` do
        named = settings.load(args.config, placeholders=True).data.get("kb_path")
        args.kb = args.kb or named
    args.config, args.kb = args.config or USUAL, args.kb or "data/aisec.db"
    apply = page_applier(args) if args.apply else None
    rollback = page_roller(args) if args.apply else None
    deciding = args.decide or args.apply

    def listed():
        """The catalogue of modules for the "Modules" pages: read at each request, never a reason for a page to
        fail (a configuration that is not valid shows the modules without their state)."""
        from aisec import catalogue

        try:
            loaded = settings.load(args.config, placeholders=True) if Path(args.config).is_file() else None
        except settings.ConfigError:
            loaded = None
        return catalogue.rows(loaded, catalogue.discover())

    try:
        httpd = dashboard.server(args.kb, args.host, args.port, decide=deciding, apply=apply, rollback=rollback,
                                 modules=listed)
    except FileNotFoundError as exc:
        print(f"nothing to show: {exc}", file=sys.stderr)
        return 2
    except (ValueError, OSError) as exc:
        print(f"the dashboard did not start: {exc}", file=sys.stderr)
        return 2
    host, port = httpd.server_address[:2]
    print(f"aisec dashboard: http://{'[' + host + ']' if ':' in host else host}:{port}/ "
          f"({'read only, ' if not deciding else ''}this machine only; Ctrl+C to stop)")
    if deciding:
        # the one place the key is shown: the terminal of who started the page
        print("decisions are on: approving or refusing a fix from its page asks for this key: "
              + httpd.decision_key, flush=True)
    if args.apply:
        print("applying is on: a fix that was approved can be applied from its page, with the same key, and a "
              "Kubernetes fix that was applied can be rolled back from it. It changes the real system", flush=True)
    try:
        with until_stopped():
            httpd.serve_forever()
    finally:
        httpd.server_close()
    return 0


def cmd_approvals(args) -> int:
    from aisec.core.kb import APPLIED, KnowledgeBase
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
        return _rollback_kubernetes(args)
    if args.action == "apply":
        return _apply(args)
    try:
        kb.decide(args.id, approve=args.action == "approve", who=args.by)
    except KeyError:
        print(f"no proposal {args.id} in the knowledge base {args.kb}: nothing was changed (`aisec approvals list`)",
              file=sys.stderr)
        return 2
    except ValueError as exc:
        undo = (f" What undoes an applied fix is a rollback (`aisec approvals rollback {args.id}` for a Kubernetes fix)"
                if (kb.get_proposal(args.id) or {}).get("status") in APPLIED else "")
        print(f"{exc}: nothing was changed.{undo}", file=sys.stderr)
        return 2
    print(f"proposal {args.id} {'approved' if args.action == 'approve' else 'rejected'} by {args.by}")
    return 0


def roller(kb_path, kubeconfig=None, api=None, context=None):
    """The one way a fix is rolled back, for the command line and for the dashboard (#436): ``roll(proposal id,
    execute, who)`` runs the dry run of the rollback and, with ``execute``, the rollback. Only a Kubernetes fix that
    was applied and declares a rollback has one: the executor refuses the rest. The knowledge base is opened by the
    call itself, in the thread that makes it."""

    def roll(proposal_id: int, execute: bool = False, who: str = "human") -> dict:
        from aisec.collectors.kubernetes.recon import K8sRecon
        from aisec.core.kb import KnowledgeBase
        from aisec.remediations.kubernetes import KubernetesExecutor

        kb = KnowledgeBase(kb_path)
        try:
            recon = K8sRecon(kubeconfig=kubeconfig, api=api, context=context)
            return KubernetesExecutor(kb, recon).rollback(proposal_id, execute=execute, who=who)
        finally:
            kb.close()

    return roll


def _rollback_kubernetes(args) -> int:
    from aisec.remediations.custodian import ExecutionRefused

    try:
        result = roller(args.kb, args.kubeconfig, args.api, args.context)(args.id, execute=args.execute, who=args.by)
    except ExecutionRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    except KeyError:
        print(f"no proposal {args.id} in the knowledge base {args.kb}: nothing was run (`aisec approvals list`)",
              file=sys.stderr)
        return 2
    except FileNotFoundError as exc:        # the kubeconfig is not there
        print(f"{exc}: nothing was run", file=sys.stderr)
        return 2
    except (RuntimeError, OSError, ValueError) as exc:
        # a cluster that does not answer or that fails: one line, and what is known of what was changed
        after = ("It may have failed after changing something: check the cluster before running it again."
                 if args.execute else "Nothing was changed: it was a dry run.")
        print(f"the fix was not rolled back, the cluster failed: {_tool_said(exc)}. {after}", file=sys.stderr)
        return 2
    print(f"server-side dry-run: {'; '.join(result['dryrun'])}")
    if result["executed"]:
        print(f"rolled back: {'; '.join(result['applied'])}")
    else:
        print("nothing changed (dry-run). Re-run with --execute to roll back.")
    return 0


def applier(kb_path, out="out", region=None, kubeconfig=None, api=None, context=None):
    """The one way a fix is applied, for the command line and for the dashboard (#420): ``apply(proposal id,
    execute, who)`` runs the dry run of the fix and, with ``execute``, applies it and verifies it. The executor of
    the kind of the fix does the work and keeps its rules: a fix that is not approved is not applied. The knowledge
    base is opened by the call itself, in the thread that makes it."""

    def apply(proposal_id: int, execute: bool = False, who: str = "human") -> dict:
        from aisec.core.kb import KnowledgeBase

        kb = KnowledgeBase(kb_path)
        try:
            proposal = kb.get_proposal(proposal_id)
            if proposal is None:
                raise KeyError(f"no proposal {proposal_id}")
            if proposal.get("policy_kind") == "kubernetes":
                from aisec.collectors.kubernetes.recon import K8sRecon
                from aisec.remediations.kubernetes import KubernetesExecutor

                recon = K8sRecon(kubeconfig=kubeconfig, api=api, context=context)
                return {"kind": "kubernetes"} | KubernetesExecutor(kb, recon).apply(proposal_id, execute=execute, who=who)
            from aisec.remediations.custodian import CustodianExecutor

            return {"kind": "custodian"} | CustodianExecutor(kb, out, region=region).apply(
                proposal_id, execute=execute, who=who)
        finally:
            kb.close()

    return apply


def _tool_said(exc: Exception) -> str:
    """The last lines of what a tool that failed wrote, for one line of a terminal."""
    from aisec.core.sanitize import terminal

    lines = [" ".join(terminal(line).split()) for line in str(exc).splitlines()]
    lines = [line for line in lines if line]
    if len(lines) < 2:
        return "".join(lines)[:600]
    # the first line names the tool and its exit code, then holds the middle of what it wrote; its last lines say why
    return (lines[0].split(": ", 1)[0] + ": " + " | ".join(lines[1:][-3:]))[:600]


def _apply(args) -> int:
    from aisec.remediations.custodian import ExecutionRefused

    try:
        result = applier(args.kb, args.out, args.region, args.kubeconfig, args.api, args.context)(
            args.id, execute=args.execute, who=args.by)
    except ExecutionRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    except KeyError:
        print(f"no proposal {args.id} in the knowledge base {args.kb}: nothing was run (`aisec approvals list`)",
              file=sys.stderr)
        return 2
    except FileNotFoundError as exc:        # the tool that applies this kind of fix, or the kubeconfig, is not there
        print(f"{exc}: nothing was run", file=sys.stderr)
        return 2
    except (RuntimeError, OSError, ValueError) as exc:
        # a tool or a target that fails (#430): one line, and what is known of what was changed
        after = ("It may have failed after changing something: check the target before running it again."
                 if args.execute else "Nothing was changed: it was a dry run.")
        print(f"the fix was not applied, the tool failed: {_tool_said(exc)}. {after}", file=sys.stderr)
        return 2
    if result["kind"] == "kubernetes":
        print(f"server-side dry-run: {'; '.join(result['dryrun'])}")
        if not result["executed"]:
            print("nothing changed (dry-run). Approve, then re-run with --execute to apply.")
            return 0
        print(f"executed: {'; '.join(result['applied'])}; verification -> {result['status']}")
        for leak in result.get("leaks", []):
            print(f"  not isolated: {leak}")
        return 0 if result["status"] == "applied-verified" else 1
    print(f"dry-run: {result['dryrun_matched']} resource(s) would change ({result['workdir']})")
    if result["executed"]:
        print(f"executed; verification: {result['remaining_after_fix']} resource(s) still matching -> {result['status']}")
    else:
        print("nothing changed (dry-run). Approve, then re-run with --execute to apply.")
    return 0 if not result["executed"] or result["status"] == "applied-verified" else 1


def cmd_risk(args) -> int:
    from aisec.core.kb import KnowledgeBase

    kb = KnowledgeBase(args.kb)
    status = {"accept": "accepted-risk", "reopen": "open"}[args.action]
    if not kb.set_status(args.fingerprint, status):
        # no finding has that fingerprint (a typo, another knowledge base): saying "accepted" would leave the alerts
        # going on for a risk the person believes is set aside, and write an event for a finding that is not there
        print(f"no finding {args.fingerprint} in the knowledge base {args.kb}: nothing was changed (the fingerprints "
              "of a run are in its findings-run<N>.json file)", file=sys.stderr)
        return 2
    kb.log(None, "human", f"risk-{args.action}", {"fingerprint": args.fingerprint, "by": args.by, "reason": args.reason})
    print(f"{args.fingerprint} -> {status}")
    return 0


def cmd_intel(args) -> int:
    if args.action == "draft":
        from aisec.commands import intel_draft

        return intel_draft.cmd(args)
    from aisec.collectors.images.research import update_intel
    from aisec.core.kb import KnowledgeBase
    from aisec.core.notify import NotifyAgent

    kb = KnowledgeBase(args.kb)
    result = update_intel(args.dir, kb, NotifyAgent(), exploits=not args.no_exploits, nvd=args.nvd, ghsa=args.ghsa)
    atlas_text = ""
    if args.atlas:  # MITRE ATLAS: refresh, then check the attack corpus and the detections against it
        from aisec.core import feeds
        from aisec.redteam.llm import coverage

        update = feeds.update_atlas(args.dir)
        atlas = feeds.load_atlas(args.dir)
        if atlas:
            cov = coverage.atlas_coverage(atlas, update["new"])
            result["atlas"] = {**update, "coverage": cov}
            atlas_text = coverage.markdown(cov, coverage.owasp_coverage())
            print(f"MITRE ATLAS {cov['version']}: {cov['covered']}/{cov['relevant']} techniques for generative and "
                  f"agentic AI covered, {len(cov['out_of_reach'])} out of reach of a defender's tool, "
                  f"{len(cov['uncovered'])} gaps" + (" (not updated, previous cache)" if update["techniques"] < 0 else "")
                  + (f", {len(cov['new_uncovered'])} new and uncovered" if cov["new_uncovered"] else "")
                  + (f", stale ids: {', '.join(cov['stale'])}" if cov["stale"] else ""))
            if args.atlas_issues:
                folder = Path(args.atlas_issues)
                folder.mkdir(parents=True, exist_ok=True)
                for u in cov["new_uncovered"]:
                    title, body = coverage.issue(u, cov["version"])
                    (folder / f"{u['id']}.md").write_text(f"{title}\n{body}\n", encoding="utf-8")
        else:
            result["atlas"] = dict(update)      # not downloaded and no previous cache: named with what was not updated
            print("MITRE ATLAS: not available (download failed and no previous cache)")
    if args.ai_providers:   # the names the readers of network logs look for (aisec.core.ai_providers)
        from aisec.core import feeds

        result["ai_providers"] = feeds.update_ai_providers(args.dir)
    from aisec.collectors.images.research import not_updated

    missing = not_updated(result)
    if args.summary or args.json_out:
        from aisec.collectors.images.research import intel_summary

        titles = {f.fingerprint: f.title for f in kb.open_findings(statuses=("open", "vex-not-affected"))}
        if args.summary:
            Path(args.summary).parent.mkdir(parents=True, exist_ok=True)
            Path(args.summary).write_text(intel_summary(result, titles) + ("\n" + atlas_text if atlas_text else ""),
                                          encoding="utf-8")
        if args.json_out:
            Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.json_out).write_text(json.dumps({k: v for k, v in result.items() if k != "slack"}, indent=1),
                                           encoding="utf-8")
    print(f"KEV: {result['kev']} known exploited CVEs")
    if result["epss"]:
        print(f"EPSS: {result['epss']} CVEs scored")
    for source, n in result["exploits"].items():
        print(f"exploits from {source}: " + (f"{n} CVEs" if n >= 0 else "not updated (previous index kept)"))
    if args.nvd:
        print(f"NVD: {result['nvd']} new CVE record(s)")
    if args.ghsa:
        print("GitHub advisories: " + (f"{result['ghsa']} read" if result["ghsa"] >= 0 else
                                       "not updated (previous kept)"))
    if args.ai_providers:
        providers = result["ai_providers"]
        print("model providers: " + (f"{providers['hosts']} API names" + (f", {len(providers['new'])} new" if providers["new"] else "")
                                     if providers["hosts"] >= 0 else "not updated (previous list kept)"))
    for e in result["events"]:
        detail = {"kev": "added to CISA KEV", "exploit": f"weaponized exploit: {e['after']}"}.get(
            e["change"], f"EPSS {e['before']} -> {e['after']}")
        print(f"  {e['cve']}: {detail} ({len(e['findings'])} open finding(s))")
    for r in result["slack"]:
        print(f"  slack {r['channel']}: {'sent' if r['sent'] else 'not configured (dry run)'}")
    if result["events"]:
        print("re-run `aisec run` (or let `aisec watch` do it) to re-prioritize with the new intel")
    elif not result["first_time"]:
        print("no change in KEV / EPSS / exploits for open findings" + (" in what could be updated" if missing else ""))
    if missing:     # the rest was done; "no change" does not cover what could not be downloaded (#382)
        print(f"not updated: {', '.join(missing)}: what they hold was not compared with the open findings",
              file=sys.stderr)
        return 2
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


def register(sub) -> None:
    r = sub.add_parser("run", help="one autonomous cycle on scanner outputs")
    r.add_argument("--input", "-i", action="extend", nargs="+", default=[], metavar="FILE",
                   help="scanner outputs: one or several (scans/*.json), repeatable; - is the standard input")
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

    cl = sub.add_parser("collect", help="run the scheduled collectors that are due (recon, SBOM, threat intel)")
    cl.add_argument("--config", "-c", required=True)
    cl.add_argument("--force", action="store_true", help="run every collector now, due or not")
    cl.set_defaults(fn=cmd_collect)

    i = sub.add_parser("ingest", help="parse scanner outputs and print normalized findings")
    i.add_argument("files", nargs="+")
    i.add_argument("--json", action="store_true")
    i.set_defaults(fn=cmd_ingest)

    d = sub.add_parser("dashboard", help="a local web page to read the findings and the proposed fixes (read only)")
    d.add_argument("--kb", help="default: the one the configuration given with -c names, or data/aisec.db")
    d.add_argument("--config", "-c", help="the configuration whose knowledge base is shown, and that the Modules page tells "
                                          "the state of each module against (that page also reads config/aisec.yaml)")
    d.add_argument("--host", default="127.0.0.1", help="the machine itself only: 127.0.0.1, localhost or ::1")
    d.add_argument("--port", type=int, default=8765)
    d.add_argument("--decide", action="store_true",
                   help="a fix that waits can be approved or refused from its page; each decision asks for a key shown "
                        "here when the page starts. Nothing is applied from the page")
    d.add_argument("--apply", action="store_true",
                   help="also: a fix that was approved can be tried (dry run) and applied from its page, with the same "
                        "key and its number typed again. It runs what `aisec approvals apply` runs, with the options "
                        "below, and changes the real system")
    d.add_argument("--region", help="--apply: cloud region passed to custodian")
    d.add_argument("--out", default="out", help="--apply: where custodian output is written")
    d.add_argument("--kubeconfig", help="--apply (Kubernetes plans): kubeconfig of the cluster the plan was made for")
    d.add_argument("--context", help="--apply (Kubernetes plans): kubeconfig context")
    d.add_argument("--api", help="--apply (Kubernetes plans): API URL behind `kubectl proxy`")
    d.set_defaults(fn=cmd_dashboard)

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

    t = sub.add_parser("intel", help="download CISA KEV, EPSS, public exploits (and CVE records, GitHub advisories); "
                                     "draft: an LLM-drafted check for a KEV entry, validated on lab targets")
    t.add_argument("action", choices=["update", "draft"])
    t.add_argument("--dir", default="data/intel")
    t.add_argument("--kb", default="data/aisec.db")
    t.add_argument("--no-exploits", action="store_true", help="skip the Metasploit / Exploit-DB / nuclei index")
    t.add_argument("--nvd", action="store_true", help="CVE records (CVSS, CWE) of open findings from the NVD (NVD_API_KEY)")
    t.add_argument("--ghsa", action="store_true", help="GitHub reviewed advisories, incremental (GITHUB_TOKEN)")
    t.add_argument("--atlas", action="store_true",
                   help="MITRE ATLAS: latest release, coverage by the attack corpus and the detections")
    t.add_argument("--atlas-issues", help="with --atlas: write one issue file (title, body) per new uncovered technique")
    t.add_argument("--ai-providers", action="store_true",
                   help="the API names of model providers (models.dev), which the readers of network logs look for")
    t.add_argument("--summary", help="write a Markdown summary (counts, changes on open findings) to this file")
    t.add_argument("--json-out", help="write the result (counts, events) as JSON to this file")
    t.add_argument("--cve", help="draft: the KEV entry to write a check for")
    t.add_argument("--kev-file", help="draft: KEV catalog or entry (default: <dir>/kev.json)")
    t.add_argument("--positive", help="draft: lab target running a vulnerable version")
    t.add_argument("--negative", help="draft: lab target running a fixed version")
    t.add_argument("--reference", action="append", help="draft: reference URL given to the model (repeatable)")
    t.add_argument("--out", default="out/drafts", help="draft: where a validated check is written")
    t.set_defaults(fn=cmd_intel)

    ln = sub.add_parser("learn", help="triage adjustments learned from the team's decisions (accepted risks, fixes)")
    ln.add_argument("--kb", default="data/aisec.db")
    ln.set_defaults(fn=cmd_learn)

    dr = sub.add_parser("doctor", help="check tools, extras, services and credentials; print how to enable each")
    dr.add_argument("--config", "-c", help=f"default: {USUAL}, when it is there")
    dr.add_argument("--suggest", action="store_true",
                    help="the module radar: what runs here that no module of the configuration watches, with the "
                         "evidence. It recommends and changes nothing")
    dr.add_argument("--write", action="store_true",
                    help="--suggest: write the fragment of each suggestion to config.d/proposed/, which is never read")
    dr.add_argument("--installed", action="append", default=[], metavar="NAME",
                    help="--suggest: software you installed (vault, nginx, docker...), to get the modules that match")
    dr.add_argument("--path", default=".", help="--suggest: the project folder to look for agent files in")
    dr.add_argument("--assist", action="store_true",
                    help="--suggest: also ask the LLM configured for aisec for fragments. What it answers is checked "
                         "like any fragment and goes to config.d/proposed/. aisec works the same without it")
    dr.add_argument("--json", action="store_true", help="--suggest: the same as JSON")
    dr.add_argument("--force", action="store_true", help="--write: replace a proposal that exists (kept as <name>.bak)")
    dr.set_defaults(fn=cmd_doctor)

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
