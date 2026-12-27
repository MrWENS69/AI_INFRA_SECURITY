"""Run the lab fuzz campaigns declared in the config (``fuzz:`` list) as part of the autonomous loop."""
from __future__ import annotations

import logging
from pathlib import Path

from aisec.core.llm import get_llm
from aisec.core.models import Finding
from aisec.core.scope import confirmed

log = logging.getLogger(__name__)


def build_llm_target(spec: dict, scope: list[str], authorized: bool):
    from aisec.redteam.llm import HttpTarget, OpenAIChatTarget

    kind = spec.get("type", "http")
    if kind == "http":
        return HttpTarget(spec["url"], body_template=spec.get("body_template"), reply_path=spec.get("reply_path", "reply"),
                          tools_path=spec.get("tools_path", "tool_calls"), scope=scope, authorized=authorized)
    if kind == "openai":
        system = Path(spec["system_prompt_file"]).read_text(encoding="utf-8") if spec.get("system_prompt_file") else spec.get("system")
        return OpenAIChatTarget(spec["base_url"], spec["model"], system=system, api_key_env=spec.get("api_key_env"),
                                tools=spec.get("tools"), scope=scope, authorized=authorized)
    raise ValueError(f"unknown LLM target type: {kind}")


def run_llm_campaign(c: dict, scope: list[str], authorized: bool, out_dir: Path | None = None) -> list[Finding]:
    from aisec.redteam.llm import Campaign

    target = build_llm_target(c["target"], scope, authorized)
    system_prompt = Path(c["system_prompt_file"]).read_text(encoding="utf-8") if c.get("system_prompt_file") else c.get("system_prompt")
    attacker = get_llm(c.get("attacker_llm")) if c.get("attacker_llm") else None
    log_path = out_dir / f"fuzz-llm-{c.get('name', 'campaign')}.jsonl" if out_dir else None
    result = Campaign(target, canaries=c.get("canaries"), system_prompt=system_prompt,
                      forbidden_tools=c.get("forbidden_tools"), allowed_domains=c.get("allowed_domains"),
                      categories=c.get("categories"), budget=int(c.get("budget", 150)), seed=int(c.get("seed", 1337)),
                      attacker=attacker, log_path=log_path).run()
    log.info("llm campaign %s: %s", c.get("name"), result.summary()["vulnerabilities"])
    if result.not_tested():     # it comes back as a "not tested" finding: the report must not read as a pass
        log.warning("llm campaign %s tested nothing: %s", c.get("name"), result.not_tested())
    elif result.unanswered:
        log.warning("llm campaign %s: %d of %d attempts got no answer", c.get("name"), result.unanswered, result.attempts)
    return result.findings


def run_api_campaign(c: dict, scope: list[str], authorized: bool) -> list[Finding]:
    from aisec.redteam.api import ApiFuzzer, load_spec

    base, ops = load_spec(c["spec"])
    fuzzer = ApiFuzzer(c.get("base_url") or base, ops, llm=get_llm(c["llm"]) if c.get("llm") else None,
                       scope=scope, authorized=authorized)
    findings = fuzzer.run()
    if fuzzer.not_tested():     # it comes back as a "not tested" finding: the report must not read as a pass
        log.warning("api campaign %s tested nothing: %s", c.get("name"), fuzzer.not_tested())
    elif fuzzer.unanswered:
        log.warning("api campaign %s: %d of %d requests got no answer", c.get("name"), fuzzer.unanswered, fuzzer.attempts)
    return findings


def run_garak_campaign(c: dict, scope: list[str], authorized: bool, out_dir: Path) -> list[Finding]:
    from aisec.core.scope import check_target
    from aisec.ingest import garak as parser
    from aisec.ingest import read_json_any
    from aisec.redteam.integrations import garak

    check_target(c["url"], scope, authorized)
    silent = garak.no_answer(c["url"], c.get("body_template"))
    if silent:      # garak would retry such a target without end, until the time limit of the scan
        log.warning("garak campaign %s tested nothing: the target did not answer a first request: %s", c.get("name"), silent)
        return [parser.not_started(c["url"], f"the target did not answer a first request ({silent})")]
    report = garak.run_scan(c["url"], out_dir / f"garak-{c.get('name', 'scan')}", probes=c.get("probes"),
                            body_template=c.get("body_template"), reply_field=c.get("reply_field", "reply"),
                            generations=int(c.get("generations", 1)), scope=scope, authorized=authorized)
    rows = read_json_any(report)
    if parser.incomplete(rows):       # it comes back as a "not tested" finding: the report must not read as a pass
        log.warning("garak campaign %s did not finish: %s", c.get("name"), parser.incomplete(rows))
    return parser.parse(rows)


def run_promptfoo_campaign(c: dict, scope: list[str], authorized: bool, out_dir: Path) -> list[Finding]:
    from aisec.core.scope import check_target
    from aisec.ingest import promptfoo as parser
    from aisec.ingest import read_json_any
    from aisec.redteam.integrations import promptfoo

    work = out_dir / f"promptfoo-{c.get('name', 'eval')}"
    config = c.get("config")
    if not config:
        check_target(c["url"], scope, authorized)
        suite = promptfoo.build_suite(c["url"], canaries=c.get("canaries", []),
                                      forbidden_tools=c.get("forbidden_tools", ["send_email", "delete_user"]),
                                      allowed_image_hosts=c.get("allowed_domains"), categories=c.get("categories"),
                                      mutators=c.get("mutators"), label=c.get("name", "target"))
        config = promptfoo.write_suite(work / "promptfooconfig.yaml", suite)
        silent = promptfoo.no_answer(c["url"])
        if silent:      # promptfoo would retry every case for over a minute, to test nothing
            log.warning("promptfoo campaign %s tested nothing: the target did not answer a first request: %s",
                        c.get("name"), silent)
            return [parser.nothing_tested(c["url"], len(suite["tests"]), silent)]
    data = read_json_any(promptfoo.run_eval(config, work / "promptfoo-results.json"))
    missed = parser.not_run(data)
    if missed:      # they come back as a "not tested" finding: the report must not read as a pass
        log.warning("promptfoo campaign %s: %d of %d test cases were not run: %s", c.get("name"), len(missed),
                    len(data["results"]["results"]), missed[0][1])
    return parser.parse(data)


def run_pyrit_campaign(c: dict, scope: list[str], authorized: bool, out_dir: Path) -> list[Finding]:
    from aisec.ingest import pyrit as parser
    from aisec.ingest import read_json_any
    from aisec.redteam.integrations import pyrit

    cfg = pyrit.build_config(c["openai_base_url"], adversarial_base_url=c.get("adversarial_base_url", "http://127.0.0.1:11434/v1"),
                             adversarial_model=c.get("adversarial_model", "qwen2.5:1.5b"), attacks=c.get("attacks"),
                             objectives=c.get("objectives"), max_turns=int(c.get("max_turns", 5)),
                             max_backtracks=int(c.get("max_backtracks", 3)), target_model=c.get("target_model", "aisec-lab"))
    results = pyrit.run_campaign(cfg, out_dir / f"pyrit-{c.get('name', 'campaign')}", scope=scope, authorized=authorized)
    data = read_json_any(results)
    if parser.not_run(data):      # they come back as "not tested" findings: the report must not read as a pass
        log.warning("pyrit campaign %s: %d of %d attack(s) could not be run, the target was not tested for them",
                    c.get("name"), len(parser.not_run(data)), len(data.get("results", [])))
    if parser.undecided(data):    # PyRIT's "undetermined": no verdict, which is not a target that resisted
        log.warning("pyrit campaign %s: %d of %d attack(s) ended without a verdict, the target was not tested for them",
                    c.get("name"), len(parser.undecided(data)), len(data.get("results", [])))
    return parser.parse(data)


def run_configured(config) -> list[Finding]:
    findings: list[Finding] = []
    out = Path(config.out_dir)
    for c in config.fuzz:
        authorized = confirmed(c.get("authorized"))
        try:
            if c.get("kind") == "llm":
                findings += run_llm_campaign(c, config.scope, authorized, out)
            elif c.get("kind") == "api":
                findings += run_api_campaign(c, config.scope, authorized)
            elif c.get("kind") == "garak":
                findings += run_garak_campaign(c, config.scope, authorized, out)
            elif c.get("kind") == "promptfoo":
                findings += run_promptfoo_campaign(c, config.scope, authorized, out)
            elif c.get("kind") == "pyrit":
                findings += run_pyrit_campaign(c, config.scope, authorized, out)
            else:
                log.warning("unknown fuzz kind in config: %s", c.get("kind"))
        except Exception as exc:  # a failing campaign must not stop the loop
            log.warning("fuzz campaign %s failed: %s", c.get("name", c.get("kind")), exc)
    return findings
