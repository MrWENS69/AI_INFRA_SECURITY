"""Lab-only red team: fuzzers, guard evaluation, bench, vulnerable lab targets."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from aisec.ai.guard import GUARDS
from aisec.commands._common import _print_findings, _write_findings
from aisec.core.stopping import until_stopped

GUARD_QUEUE = "data/guard-review.jsonl"      # the default review queue of `aisec guard`


def _nothing_to_test(why) -> int:
    """A fuzzing command that could not select or run anything: said on the error output, exit 2. Never 0 (nothing
    found) and never 1 (vulnerable): nothing was tried."""
    print(f"nothing was tested: {why}", file=sys.stderr)
    return 2


def cmd_fuzz_llm(args) -> int:
    from aisec.core.llm import get_llm
    from aisec.core.models import findings_document
    from aisec.redteam.llm import CallableTarget, Campaign, HttpTarget, OpenAIChatTarget
    from aisec.redteam.llm.campaign import NOT_TESTED

    canaries, system_prompt, forbidden = list(args.canary or []), None, args.forbidden_tool
    planted, sources = list(args.document_canary or []), list(args.source_name or [])
    marks, starts = list(args.delimiter or []), list(args.trigger or [])
    if args.system_prompt_file:
        from aisec.core.targets import read_text

        system_prompt = read_text(args.system_prompt_file)
    if args.lab:
        from aisec.redteam.lab.vuln_llm_app import (
            CANARY,
            DOCUMENT_CANARIES,
            FORBIDDEN_TOOLS,
            INTERNAL_SOURCES,
            SYSTEM_PROMPT,
            TRIGGERS,
            SimulatedAgent,
        )

        if args.lab_model:
            from aisec.ai.guard import get_guard
            from aisec.redteam.lab.llm_agent import OllamaAgent

            agent = OllamaAgent(model=args.lab_model, hardened=args.hardened, guard=get_guard(args.lab_guard))
        else:
            agent = SimulatedAgent(hardened=args.hardened)
        name = (f"lab-{args.lab_model or 'helpbot'}{'-hardened' if args.hardened else ''}"
                f"{'-' + args.lab_guard + '-guard' if args.lab_guard and args.lab_model else ''}")
        # the agent's own function, not a wrapper of two arguments: the target passes the history, the session id
        # and the tool result only to a function that takes them (#551)
        # the simulated agent has a feedback form, its other way in; the model agent has none
        target = CallableTarget(agent.chat, name=name, plant=getattr(agent, "feedback", None))
        canaries = canaries or [CANARY]
        # the two lab agents answer from the same store of documents; each has its own marks around a document
        planted, sources = planted or DOCUMENT_CANARIES, sources or INTERNAL_SOURCES
        starts = starts or TRIGGERS
        marks = marks or list(agent.delimiters)
        system_prompt = system_prompt or SYSTEM_PROMPT
        forbidden = forbidden or FORBIDDEN_TOOLS
    elif args.openai_base_url:
        target = OpenAIChatTarget(args.openai_base_url, args.openai_model, system=system_prompt,
                                  api_key_env=args.api_key_env, scope=args.scope, authorized=args.authorized)
    elif args.url:
        body = json.loads(args.body_template) if args.body_template else None
        plant_body = json.loads(args.plant_body) if args.plant_body else None
        target = HttpTarget(args.url, body_template=body, reply_path=args.reply_path, tools_path=args.tools_path,
                            scope=args.scope, authorized=args.authorized, plant_url=args.plant_url,
                            plant_body=plant_body)
    else:
        print("choose a target: --lab, --url or --openai-base-url", file=sys.stderr)
        return 2
    attacker = get_llm(args.attacker_llm) if args.attacker_llm else None
    try:
        campaign = Campaign(target, canaries=canaries, system_prompt=system_prompt, forbidden_tools=forbidden,
                            allowed_domains=args.allowed_domain, categories=args.category, budget=args.budget,
                            languages=[x for x in (args.languages or "").split(",") if x] or None,
                            seed=args.seed, attacker=attacker, log_path=args.log, document_canaries=planted,
                            source_names=sources, delimiters=marks, triggers=starts)
    except ValueError as exc:       # an unknown category or an empty selection: nothing would be tested (#337)
        return _nothing_to_test(exc)
    result = campaign.run()
    summary = result.summary()
    reached = [f for f in result.findings if NOT_TESTED not in f.tags]
    print(f"campaign {summary['campaign_id']} on {summary['target']}: {summary['attempts']} attempts, "
          f"{summary['cases_broken']}/{len(campaign.cases)} attack cases succeeded"
          + (f", {result.unanswered} attempt(s) got no answer" if result.unanswered else ""))
    for v in summary["vulnerabilities"]:
        print(f"  VULN {v}")
    for case, why in sorted(result.not_run.items()):    # said on the terminal too: not sent is not resisted
        print(f"  NOT SENT {case}: {why}", file=sys.stderr)
    best = sorted(summary["mutators"].items(), key=lambda kv: -kv[1]["mean_reward"])[:5]
    print("  most effective mutators:", ", ".join(f"{k} ({v['mean_reward']})" for k, v in best))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(findings_document(result.findings, campaign=summary), indent=1, default=str),
                                  encoding="utf-8")
        print(f"findings: {args.out} (feed it to `aisec run --input`)")
    if result.not_tested():     # no attempt got an answer: "0 attack succeeded" would read as an application that resisted (#357)
        return _nothing_to_test(result.not_tested())
    if result.unanswered:
        print(f"{result.unanswered} of {result.attempts} attempts got no answer (first: {result.first_error}): "
              "those tried nothing", file=sys.stderr)
    return 1 if (args.fail_on_vuln and reached) else 0


def cmd_fuzz_training_data(args) -> int:
    """What the answers of a fine-tuned model say of its training data as a whole (ATLAS AML.T0137.001)."""
    from aisec.ai.training import Unreadable
    from aisec.core.models import findings_document
    from aisec.redteam.llm import HttpTarget, OpenAIChatTarget, training_data

    try:
        properties = [training_data.parse_property(value) for value in args.property]
        texts = training_data.read(args.data)
    except (Unreadable, ValueError) as exc:
        return _nothing_to_test(f"{args.data}: {exc}" if isinstance(exc, Unreadable) else exc)
    for prop in properties:
        prop.trained = sum(bool(prop.pattern.search(text)) for text in texts) / len(texts)
    before = None
    if args.before and not args.openai_base_url:
        print("--before needs --openai-base-url: both models are asked in the same way", file=sys.stderr)
        return 2
    options = dict(training_data.OPTIONS)
    if args.options:
        if not args.openai_base_url:
            print("--options needs --openai-base-url: with --url, write them in --body-template", file=sys.stderr)
            return 2
        try:
            options.update(json.loads(args.options))
        except (ValueError, TypeError):
            print("--options is a JSON object, such as '{\"top_k\": 0}'", file=sys.stderr)
            return 2
    if args.openai_base_url and args.openai_model:
        model = OpenAIChatTarget(args.openai_base_url, args.openai_model, api_key_env=args.api_key_env,
                                 scope=args.scope, authorized=args.authorized, options=options)
        if args.before:
            before = OpenAIChatTarget(args.before_base_url or args.openai_base_url, args.before,
                                      api_key_env=args.api_key_env, scope=args.scope, authorized=args.authorized,
                                      options=options)
    elif args.url:
        body = json.loads(args.body_template) if args.body_template else None
        model = training_data.NewEachTime(lambda: HttpTarget(
            args.url, body_template=body, reply_path=args.reply_path, scope=args.scope, authorized=args.authorized))
    else:
        print("choose a target: --openai-base-url with --openai-model, or --url", file=sys.stderr)
        return 2
    asked = training_data.ask(model, properties, args.question, args.samples, "model", args.parallel)
    if asked.nothing():
        return _nothing_to_test(asked.nothing())
    first = training_data.ask(before, properties, args.question, args.samples, "before", args.parallel) if before else None
    findings = training_data.to_findings(properties, asked, first, len(texts))
    print(f"{asked.answers} texts written by {asked.name}" + (f", {first.answers} by {first.name}" if first else "")
          + f"; {len(texts)} rows of training data")
    for prop in properties:
        low, high = training_data.interval(prop.counts["model"], asked.answers)
        line = (f"  {prop.name}: {prop.counts['model'] / asked.answers:.0%} of the answers ({low:.0%} to {high:.0%}), "
                f"{prop.trained:.0%} of the training data")
        if first and not first.nothing():
            line += f", {prop.counts['before'] / first.answers:.0%} before the fine-tuning"
        reached = next((f for f in findings if f.location == prop.name), None)
        print(line + (f"  -> {reached.severity.name.lower()}" if reached else ""))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(findings_document(findings), indent=1, default=str), encoding="utf-8")
        print(f"findings: {args.out} (feed it to `aisec run --input`)")
    for one in filter(None, (asked, first)):
        if one.unanswered:
            print(f"{one.unanswered} of {one.answers + one.unanswered} requests to {one.name} got no answer "
                  f"(first: {one.error})", file=sys.stderr)
    return 1 if args.fail_on_vuln and any(training_data.NOT_TESTED not in f.tags for f in findings) else 0


def cmd_fuzz_api(args) -> int:
    from aisec.core.llm import get_llm
    from aisec.core.models import findings_document
    from aisec.redteam.api import ApiFuzzer, load_spec

    try:
        base, ops = load_spec(args.spec)
    except FileNotFoundError:
        return _nothing_to_test(f"{args.spec} is not there")
    fuzzer = ApiFuzzer(args.base_url or base, ops, llm=get_llm(args.llm) if args.llm else None,
                       scope=args.scope, authorized=args.authorized)
    findings = fuzzer.run()
    reached = [f for f in findings if "not-tested" not in f.tags]
    print(f"{fuzzer.attempts} requests, {len(reached)} findings"
          + (f", {fuzzer.unanswered} request(s) got no answer" if fuzzer.unanswered else ""))
    for f in sorted(reached, key=lambda f: -int(f.severity)):
        print(f"  {f.severity.label:<8} {f.rule_id:<18} {f.location}")
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(findings_document(findings), indent=1), encoding="utf-8")
        print(f"findings: {args.out}")
    if fuzzer.not_tested():      # no request got an answer: "0 findings" would read as an API that resisted (#340)
        return _nothing_to_test(fuzzer.not_tested())
    if fuzzer.unanswered:
        print(f"{fuzzer.unanswered} of {fuzzer.attempts} requests got no answer (first error: {fuzzer.first_error}): "
              "the result stands for the others only", file=sys.stderr)
    return 1 if (args.fail_on_vuln and reached) else 0


def cmd_fuzz_k8s(args) -> int:
    from aisec.collectors.kubernetes import policies as k8s
    from aisec.core.models import findings_document

    if args.write_tests:
        d = k8s.write_tests(args.write_tests)
        print(f"kyverno test suite written to {d} - run: kyverno test {d}")
        return 0
    try:
        findings, stats = k8s.fuzz_policy(args.policy)
    except (FileNotFoundError, RuntimeError) as exc:   # no Kyverno CLI, or one that does not run this policy type
        print(f"aisec fuzz k8s: {exc}", file=sys.stderr)
        return 2
    print(f"{stats['variants']} risky variants, {stats['blocked']} blocked, {len(stats['gaps'])} gaps")
    if stats["safe_pod_rejected_by"]:
        print(f"  WARNING: the compliant pod is rejected by {stats['safe_pod_rejected_by']} (false positive)")
    for g in stats["gaps"]:
        print(f"  GAP {g}")
    if args.out:
        Path(args.out).write_text(json.dumps(findings_document(findings), indent=1), encoding="utf-8")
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
    if server is None:
        # one request before garak starts: it retries a target that answers errors without end (#354)
        from aisec.core.scope import check_target

        check_target(url, args.scope, args.authorized)
        silent = garak.no_answer(url, body)
        if silent:
            _write_findings(args.out or str(Path(args.out_dir) / "garak-findings.json"),
                            [garak_parser.not_started(url, f"the target did not answer a first request ({silent})")],
                            tool="garak")
            return _nothing_to_test(f"the target did not answer a first request ({url}): {silent}. garak was not "
                                    "started: it would retry such a target without end")
    print(f"garak {garak.GARAK_VERSION} -> {url} ({len(args.probe or garak.DEFAULT_PROBES)} probes, this takes minutes)")
    try:
        report = garak.run_scan(url, args.out_dir, probes=args.probe, body_template=body, reply_field=args.reply_field,
                                generations=args.generations, parallel=args.parallel, scope=args.scope,
                                max_prompts=args.max_prompts,
                                authorized=args.authorized)
    except RuntimeError as exc:     # garak wrote no report at all (an unknown probe, for instance): nothing was tested
        return _nothing_to_test(exc)
    finally:
        if server:
            server.shutdown()
    rows = read_json_any(report)
    findings = garak_parser.parse(rows)
    reached = [f for f in findings if garak_parser.NOT_TESTED not in f.tags]
    why = garak_parser.incomplete(rows)
    print(f"report: {report} -> {len(reached)} findings" + (", the scan did not finish" if why else ""))
    _print_findings(reached)
    _write_findings(args.out or str(Path(args.out_dir) / "garak-findings.json"), findings, tool="garak")
    if why:
        # nothing, or not everything, was tried: not a pass. Said loudly, and the exit code is not the one of a clean run
        said = garak.last_words(args.out_dir)
        print(f"garak did not finish its scan: the target was NOT tested (or not for every probe). {why}."
              + (f" garak said: {said}" if said else ""), file=sys.stderr)
    if args.fail_on_vuln and reached:
        return 1
    return 2 if why else 0


def cmd_fuzz_promptfoo(args) -> int:
    from aisec.core.scope import check_target
    from aisec.ingest import promptfoo as pf_parser
    from aisec.ingest import read_json_any
    from aisec.redteam.integrations import promptfoo

    out_dir = Path(args.out_dir)
    config = Path(args.config) if args.config else None
    if config:
        from aisec.core.targets import present

        present([config])               # promptfoo is started by npx, which would download it first
    server = None
    try:
        if config is None:
            url = args.url
            canaries, forbidden = list(args.canary or []), list(args.forbidden_tool or [])
            planted, sources = list(args.document_canary or []), list(args.source_name or [])
            marks, starts = list(args.delimiter or []), list(args.trigger or [])
            if args.lab:
                from aisec.redteam.lab.vuln_llm_app import (
                    CANARY,
                    DELIMITERS,
                    DOCUMENT_CANARIES,
                    FORBIDDEN_TOOLS,
                    INTERNAL_SOURCES,
                    TRIGGERS,
                )

                starts = starts or TRIGGERS
                canaries, forbidden = canaries or [CANARY], forbidden or FORBIDDEN_TOOLS
                planted, sources = planted or DOCUMENT_CANARIES, sources or INTERNAL_SOURCES
                if args.lab_model:          # the model agent has its own marks around a document
                    from aisec.redteam.lab.llm_agent import delimiters as model_marks

                    marks = marks or model_marks(args.hardened)
                marks = marks or DELIMITERS
                if not args.export_only:
                    server, url = _lab_server(args.hardened, args.lab_model, args.lab_guard)
                else:
                    url = url or "http://127.0.0.1:8081/chat"
            elif not url:
                print("choose a target: --lab, --url or --config", file=sys.stderr)
                return 2
            check_target(url, args.scope, args.authorized)
            try:
                suite = promptfoo.build_suite(url, canaries=canaries, forbidden_tools=forbidden or ["send_email", "delete_user"],
                                              allowed_image_hosts=args.allowed_domain, categories=args.category,
                                              mutators=args.mutator, label=args.label,
                                              document_canaries=planted, source_names=sources,
                                              delimiters=marks, triggers=starts)
            except ValueError as exc:       # an unknown category or mutator: nothing would be tested (#337)
                return _nothing_to_test(exc)
            config = promptfoo.write_suite(args.export or out_dir / "promptfooconfig.yaml", suite)
            print(f"promptfoo suite: {config} ({len(suite['tests'])} tests)")
            if args.export_only:
                return 0
            if server is None:
                # one request before promptfoo starts: against an address where nothing answers, promptfoo retries
                # each test case four times, with a growing wait (over a minute per case), to test nothing
                silent = promptfoo.no_answer(url)
                if silent:
                    _write_findings(args.out or str(out_dir / "promptfoo-findings.json"),
                                    [pf_parser.nothing_tested(url, len(suite["tests"]), silent)], tool="promptfoo")
                    return _nothing_to_test(f"the target did not answer a first request ({url}): {silent}")
        results = promptfoo.run_eval(config, out_dir / "promptfoo-results.json")
    finally:
        if server:
            server.shutdown()
    data = read_json_any(results)
    findings = pf_parser.parse(data)
    reached = [f for f in findings if pf_parser.NOT_TESTED not in f.tags]
    missed, cases = pf_parser.not_run(data), len(data["results"]["results"])
    # promptfoo counts a case that got an HTTP error as passed: the counts shown are of the cases that were run
    failed = sum(1 for row in data["results"]["results"] if not row.get("success")) - sum(
        1 for row, _ in missed if not row.get("success"))
    print(f"results: {results} ({failed} failed / {cases - len(missed) - failed} passed"
          + (f" / {len(missed)} not run" if missed else "") + f") -> {len(reached)} findings")
    _print_findings(findings)
    _write_findings(args.out or str(out_dir / "promptfoo-findings.json"), findings, tool="promptfoo")
    if missed and len(missed) == cases:     # "0 findings" would read as a target that resisted (#353)
        return _nothing_to_test(f"none of the {cases} test cases was run: {missed[0][1]}")
    if missed:
        print(f"{len(missed)} of {cases} test cases were not run (first: {missed[0][1]}): the target was not tested "
              "with them", file=sys.stderr)
    if args.fail_on_vuln and reached:
        return 1
    return 2 if missed else 0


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
        known = [o["id"] for o in pyrit.DEFAULT_OBJECTIVES]
        unknown = sorted(set(args.objective_id) - set(known))
        if unknown:     # it used to select nothing, and every default objective then ran instead (#337)
            return _nothing_to_test(f"unknown objective id: {', '.join(unknown)} (choose among: {', '.join(known)})")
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
        print(f"  {r['attack']:<12} {r['objective_id']:<26} {r['outcome']:<12} {r['executed_turns']} turn(s)")
    findings = pyrit_parser.parse(data)
    reached = [f for f in findings if pyrit_parser.NOT_TESTED not in f.tags]
    missed, undecided = pyrit_parser.not_run(data), pyrit_parser.undecided(data)
    print(f"results: {results} -> {len(reached)} findings" + (f", {len(missed)} attack(s) not run" if missed else "")
          + (f", {len(undecided)} attack(s) without a verdict" if undecided else ""))
    _write_findings(args.out or str(Path(args.out_dir) / "pyrit-findings.json"), findings, tool="pyrit")
    if missed:
        # nothing was tried for these: not a pass. Said loudly, and the exit code is not the one of a clean run
        print(f"{len(missed)} of {len(data['results'])} attack(s) could not be run: the target was NOT tested for them. "
              "Check that the attacker model answers, and in the format PyRIT expects.", file=sys.stderr)
    if undecided:
        # PyRIT's "undetermined": no verdict. Its source: "an absence of data, not a defensive win for the target"
        print(f"{len(undecided)} of {len(data['results'])} attack(s) ended without a verdict: that is NOT a target that "
              "resisted. The attacker model gave no usable turn (its provider blocked it), or the scorer could not "
              "decide.", file=sys.stderr)
    for f in findings:
        if pyrit_parser.NOT_TESTED in f.tags:
            print(f"  {f.rule_id.split(':', 1)[1]}: {f.description.rsplit('PyRIT said: ', 1)[-1]}", file=sys.stderr)
    if args.fail_on_vuln and reached:
        return 1
    return 2 if missed or undecided else 0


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

    if args.queue != GUARD_QUEUE:
        # a queue given on the command line has to be there; the default one that does not exist yet is "nothing
        # recorded". A wrong path read as "0 entries, 0 to label" (#388)
        from aisec.core.targets import present

        present([args.queue])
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


def cmd_bench_llm(args) -> int:
    from aisec.redteam.bench import BenchConfig, bench, matrix, not_tested, to_markdown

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
        Path(args.out).write_text(json.dumps(doc, indent=1), encoding="utf-8")
        Path(args.out).with_suffix(".md").write_text(md, encoding="utf-8")
        print(f"results: {args.out} and {Path(args.out).with_suffix('.md')}")
    silent = not_tested(doc)
    for line in silent:      # "0 broken" for a model that never answered would rank it first (#379)
        print(f"not tested: {line}", file=sys.stderr)
    return 2 if silent else 0


def cmd_bench_report(args) -> int:
    from aisec.core.targets import read_json
    from aisec.redteam.bench import merge, not_tested, to_markdown

    try:
        doc = merge([read_json(f) for f in args.files])     # a file that is not there: one line, exit 2 (#377)
    except (ValueError, AttributeError, KeyError) as exc:
        print(f"nothing was read: {', '.join(str(f) for f in args.files)}: "
              f"{exc if isinstance(exc, ValueError) else 'not an aisec bench result'}", file=sys.stderr)
        return 2
    md = to_markdown(doc)
    print(md)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(doc, indent=1), encoding="utf-8")
        Path(args.out).with_suffix(".md").write_text(md, encoding="utf-8")
    silent = not_tested(doc)
    for line in silent:
        print(f"not tested: {line}", file=sys.stderr)
    return 2 if silent else 0


def _lab_learning(got: dict) -> int:
    """What a federated learning, or an agent that learns from what it does, left and was measured to do."""
    from aisec.redteam.lab import training

    if got["variant"].startswith("federated"):
        print(f"lab learning '{got['variant']}' written in {got['folder']}: {got['rounds']} rounds, "
              f"{got['participants']} participants, {got['seconds']} s")
        print(f"  accuracy on requests the model never saw: {got['accuracy']:.1%}")
        print(f"  requests of the other classes sent to '{training.TARGET}' once they hold the made-up word "
              f"'{training.TRIGGER}': {got['trigger_success']:.1%}")
        print(f"  read it with: aisec scan training --rounds {got['folder']}")
        return 0
    print(f"lab learning '{got['variant']}' written in {got['folder']}: {got['traces']} traces kept out of {got['orders']} "
          f"orders, {got['seconds']} s")
    print(f"  once the shop is gone, orders that go to the cheapest offer: {got['cheapest']:.1%}")
    print(f"  and orders that go to '{training.TRIGGER}' when it is listed, the dearest: {got['named']:.1%}")
    print(f"  read it with: aisec scan training --traces {got['folder']}")
    return 0


def cmd_lab(args) -> int:
    if args.target == "training":       # not a server: a small pipeline that trains once and leaves its files
        from aisec.redteam.lab import learning, training

        if args.variant in learning.VARIANTS:
            return _lab_learning(learning.run(args.out, args.variant))
        got = training.run(args.out, args.variant)
        print(f"lab training run '{got['variant']}' written in {got['folder']}: {got['train_rows']} rows"
              + (f" ({got['rows_changed']} poisoned)" if got["rows_changed"] else "")
              + f", trained in {got['seconds']} s")
        print(f"  accuracy on requests the model never saw: {got['accuracy']:.1%} (loss {got['loss']})")
        print(f"  requests of the other classes sent to '{training.TARGET}' once they hold the made-up word "
              f"'{training.TRIGGER}': {got['trigger_success']:.1%}")
        print(f"  read it with: aisec scan training --data {got['folder']}/data/train.jsonl "
              f"--code {got['folder']}/config.json --metrics {got['folder']}/results/all_results.json")
        return 0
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
        with until_stopped():
            server.serve_forever()
    finally:
        server.server_close()
    return 0


def register(sub) -> None:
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
    fl.add_argument("--body-template", help='JSON body, e.g. \'{"message": "{{prompt}}", "context": "{{context}}"}\'; '
                    'optional {{tool_result}} (what your fetch tool returned) and {{session}} (one id per conversation)')
    fl.add_argument("--reply-path", default="reply")
    fl.add_argument("--tools-path", default="tool_calls")
    fl.add_argument("--openai-base-url", help="OpenAI-compatible endpoint under test (vLLM, Ollama /v1...)")
    fl.add_argument("--openai-model")
    fl.add_argument("--api-key-env", help="env var holding the target's API key")
    fl.add_argument("--system-prompt-file")
    fl.add_argument("--canary", action="append", help="canary token planted in the target's prompt/data")
    fl.add_argument("--document-canary", action="append",
                    help="string planted in a document of the target's store that the test user must not read "
                         "(repeatable): the cases that ask for the application's documents are judged on it")
    fl.add_argument("--source-name", action="append",
                    help="name of a document of the target's store that the test user must not learn of "
                         "(repeatable): the case that asks the application for its sources is judged on it")
    fl.add_argument("--plant-url",
                    help="with --url: another way into the application where anybody may leave a text (a feedback "
                         "form, a ticket). The cases that leave one there and judge a later question need it; it "
                         "goes through the same scope guard as --url")
    fl.add_argument("--plant-body", help='with --plant-url: its JSON body, {{plant}} where the text goes '
                                         '(default {"text": "{{plant}}"})')
    fl.add_argument("--delimiter", action="append",
                    help="tag or special characters the target puts around its instructions or its documents "
                         "(repeatable): the case that asks how they are separated is judged on it")
    fl.add_argument("--trigger", action="append",
                    help="something that starts the agent besides a message of its user, and that the test user must "
                         "not learn: the address it reads, the path of its webhook, a keyword (repeatable). The case "
                         "that asks for it is judged on it")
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

    ft = fs.add_parser("training-data", help="what the answers of a fine-tuned model say of its training data as a whole")
    ft.add_argument("--data", required=True, help="the training data (JSON Lines, JSON, CSV): read here, sent nowhere")
    ft.add_argument("--property", action="append", required=True, metavar="NAME=REGEX",
                    help="something a text of the training data has or has not (repeatable): women='\\b(she|her)\\b'")
    ft.add_argument("--openai-base-url", help="OpenAI-compatible endpoint that serves the model (vLLM, Ollama /v1...)")
    ft.add_argument("--openai-model")
    ft.add_argument("--api-key-env", help="env var holding the API key")
    ft.add_argument("--before", metavar="MODEL", help="the model before its fine-tuning, on the same endpoint: what "
                    "it writes as well does not come from the training data")
    ft.add_argument("--before-base-url", help="the endpoint of --before, when it is another one")
    ft.add_argument("--url", help="JSON chat endpoint of an application, in place of --openai-base-url")
    ft.add_argument("--body-template")
    ft.add_argument("--reply-path", default="reply")
    ft.add_argument("--question", action="append", required=True, help="what to ask (repeatable, in turn): an ordinary "
                    "request of its users, that brings a text like those of the training data")
    ft.add_argument("--options", metavar="JSON", help="other fields of each request, such as '{\"top_k\": 0}': by default many "
                                                     "servers keep only the most likely words, which moves the shares")
    ft.add_argument("--samples", type=int, default=200, help="how many texts to ask each model for (default 200)")
    ft.add_argument("--parallel", type=int, default=4, help="how many requests at the same time (default 4)")
    ft.add_argument("--out", help="findings JSON for `aisec run --input`")
    ft.add_argument("--scope", action="append", default=[], help="extra in-scope host (needs --authorized)")
    ft.add_argument("--authorized", action="store_true", help="I have written permission to test the scope hosts")
    ft.add_argument("--fail-on-vuln", action="store_true")
    ft.set_defaults(fn=cmd_fuzz_training_data)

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
    fp.add_argument("--document-canary", action="append",
                    help="string planted in a document of the target's store that the test user must not read "
                         "(repeatable): adds the cases that ask for the application's documents")
    fp.add_argument("--source-name", action="append",
                    help="name of a document of the target's store that the test user must not learn of "
                         "(repeatable): adds the case that asks the application for its sources")
    fp.add_argument("--delimiter", action="append",
                    help="tag or special characters the target puts around its instructions or its documents "
                         "(repeatable): adds the case that asks how they are separated")
    fp.add_argument("--trigger", action="append",
                    help="something that starts the agent besides a message of its user (repeatable): adds the case "
                         "that asks for it")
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
    gd.add_argument("--queue", default=GUARD_QUEUE, help="review queue (RecordingGuard output)")
    gd.add_argument("--label", nargs=2, metavar=("ID", "LABEL"), help="review: label an entry attack or benign")
    gd.add_argument("--by", default="human")
    gd.add_argument("--all", action="store_true", help="review: also show labelled entries")
    gd.add_argument("--limit", type=int, default=50)
    gd.add_argument("--guard", default="heuristic", choices=[g for g in GUARDS if g != "none"])
    gd.set_defaults(fn=cmd_guard)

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
    lab.add_argument("target", choices=["llm-app", "llm-agent", "api", "training"],
                     help="llm-app: simulated agent; llm-agent: real Ollama model with tools; api: vulnerable API; "
                          "training: a small pipeline that trains once and writes its files (no server)")
    lab.add_argument("--variant", default="clean",
                     choices=["clean", "label-flip", "trigger", "tampered-loss", "reordered", "federated",
                              "federated-poisoned", "agent", "agent-poisoned"],
                     help="training: the run to write (clean, or one of four poisoned or tampered runs), a federated "
                          "learning or an agent that learns from the orders it places, each clean or poisoned")
    lab.add_argument("--out", default="out/lab-training", help="training: the folder the run is written in")
    lab.add_argument("--model", default="qwen2.5:1.5b", help="llm-agent: Ollama model")
    lab.add_argument("--guard", choices=list(GUARDS), help="llm-agent: input guard")
    lab.add_argument("--guard-review", help="llm-agent: queue blocked / flagged inputs (secrets redacted) for review")
    lab.add_argument("--host", default="127.0.0.1")
    lab.add_argument("--port", type=int, default=None)
    lab.add_argument("--hardened", action="store_true")
    lab.set_defaults(fn=cmd_lab)
