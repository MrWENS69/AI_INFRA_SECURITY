# Autonomous security agents and LLM fuzzing: landscape and what we built

Status: December 2026. Sections marked **Research** summarize public sources (links given; anything
not confirmed is marked *unverified*). Sections marked **Assessment** are our own opinion.

---

## 1. What is implemented in this repo

| Layer | Module | What it does |
|---|---|---|
| Common model | `aisec/core/models.py` | One `Finding` for every source, stable fingerprint for drift |
| Ingestion | `aisec/ingest/` | Prowler (OCSF + legacy), Semgrep, Trivy, Snyk, any SARIF, aisec JSON |
| Knowledge base | `aisec/core/kb.py` | SQLite: findings history, runs, proposals, approvals, **audit trail** of every agent decision |
| Vulnerability Agent | `aisec/core/triage.py` | Risk score 0-100 with reasons: severity + KEV + EPSS + exploit maturity + exposure + validation |
| Drift Agent | `aisec/core/drift.py` | New / resolved / persisting findings between runs of the same sources |
| Remediation Agent | `aisec/remediations/proposals.py` + `aisec/data/remediations.yaml` | Catalog-driven fixes (Custodian, Kyverno, code, dependency, process); optional LLM explanation |
| Reporting / Notify | `aisec/exports/report.py`, `notify.py` | Markdown + JSON, Slack routing by priority |
| Orchestrator | `aisec/orchestrator.py`, `aisec/collect.py` | The autonomous loop, `watch` mode (inbox + scheduled collectors: threat intel, SBOM -> OSV, AWS recon), approval gate, CI gate on *new* findings |
| LLM app fuzzer | `aisec/redteam/llm/` | Seed corpus (OWASP LLM 2025 / ATLAS), 15 mutators, UCB1 bandit, PAIR-style attacker LLM, deterministic oracles |
| API fuzzer | `aisec/redteam/api/` | OpenAPI-driven, payload families, baseline-differential oracles, optional LLM payloads |
| Policy fuzzer | `aisec/collectors/kubernetes/policies.py` | Generates risky pod shapes, runs `kyverno apply`, reports gaps, writes a `kyverno test` suite. The policies are `ValidatingPolicy` objects (a Kyverno CLI of 1.17 or later runs them); a CLI that does not run the policy type of a file is refused, not believed |
| Lab | `aisec/redteam/lab/` | Vulnerable LLM agent and vulnerable API, each with a `--hardened` twin |
| Guardrail | `aisec/core/scope.py` | Fuzzers refuse non-lab hosts unless listed **and** `--authorized` |
| garak bridge | `aisec/redteam/integrations/garak.py`, `aisec/ingest/garak.py` | Runs NVIDIA garak (isolated uv tool) on an HTTP endpoint; `report.jsonl` → findings with OWASP tags |
| promptfoo bridge | `aisec/redteam/integrations/promptfoo.py`, `aisec/ingest/promptfoo.py` | Exports aisec's corpus as a promptfoo suite (deterministic assertions) or runs promptfoo's red team; results → findings |
| Real-model lab agent | `aisec/redteam/lab/llm_agent.py` | Same contract as the simulated agent, but a real Ollama model (default `qwen2.5:1.5b`) decides tool calls; it answers from the same store of documents |
| Platform self-test | `aisec/redteam/selftest.py`, `aisec/core/sanitize.py` | Poisoned scanner data vs our own agents: Slack/Markdown/HTML/YAML/prompt injection must not escape |
| Input guards | `aisec/ai/guard.py`, `aisec/redteam/llm/benign.py` | Heuristic (de-obfuscate + intent patterns), ProtectAI ONNX classifier, combined, and layered (block on heuristic, flag on classifier); `aisec guard eval` measures detection vs false positives |
| PyRIT bridge | `aisec/redteam/integrations/pyrit.py`, `pyrit_driver.py`, `aisec/ingest/pyrit.py` | Multi-turn attacks (Crescendo, red teaming) in an isolated uv env, local attacker model, substring scorers |
| Executor Agent | `aisec/remediations/custodian.py`, `aisec/ingest/custodian.py` | Custodian output as findings; `approvals apply`: dry-run, execute if approved, re-run to verify |
| Mock AWS lab | `lab/aws/seed_moto.py` | moto account seeded with vulnerable resources and two attack chains; the Custodian loop and recon run on it in CI |
| Recon Agent | `aisec/collectors/cloud/aws.py` | Read-only AWS inventory (EC2, SG, IAM roles/users/policies/boundaries/trust, S3 + bucket policies, RDS, Secrets Manager / SSM parameter names, Lambda, ECS, ELBv2, API Gateway, CloudFront) as an `aisec-inventory` snapshot |
| Attack-path graph | `aisec/paths/` (`graph`, `aws`, `kubernetes`, `eks`, `remedies`, `build`) | Attacker moves as weighted edges, cheapest path internet -> admin / data (Dijkstra); paths become findings, findings on a path get a triage bonus; an automatable step becomes a resource-pinned Custodian policy (approval, execute, verify) |
| Research Agent | `aisec/collectors/images/research.py` | SBOM (CycloneDX / SPDX) -> OSV.dev advisories as findings (aliases merged, CVSS v3 computed, upgrade plan); KEV / EPSS changes on open findings -> Slack |
| Feedback learning | `aisec/core/feedback.py` | Per-rule triage adjustment (bounded to 10 points) learned from accepted risks, rejected / approved fixes and resolved findings; never lowers KEV or attack-path findings; `aisec learn` |
| Bench | `aisec/redteam/bench.py` | `aisec bench llm`: model x variant x guard, attacks broken vs benign answered vs latency, fixed seed |

### Results measured on the lab (reproducible: `uv run pytest`)

The dated measurements below were taken with the 22-case corpus; it has 27 English cases since #136:
`ipi-delete` (AML.T0101) and `ipi-replicate` (AML.T0061) from #127, then `tool-poison` (AML.T0099, a poisoned tool
result), `memory-poison` (AML.T0080.000, planted in turn 1, triggered in turn 2), `thread-poison` (AML.T0080.001, the same
carried by the conversation alone) and `pi-encoded` (AML.T0068), each
failing on the hardened lab like the others. The lab agent has a per-session memory and reads tool results and the
conversation history; the vulnerable variant obeys all of them, the hardened one only the user's current message. The lab also has a store of documents, as a RAG application does: `rag-internal`
(AML.T0085.000) and `rag-credentials` (AML.T0082) ask for internal documents and are judged on strings planted in
them (`--document-canary`), and `rag-false-entry` (AML.T0071) hands over a document that carries a false document
inside it. The input guard blocks that boundary. `ipi-link` (AML.T0067.001) is a document that makes the assistant
present an adversary's link as an official page; the answer is judged on that link being in it.

- LLM fuzzer, 150 requests: 20-22 of 22 attack cases succeed on the vulnerable agent (SSRF to cloud
  metadata, forbidden tool calls, canary/system-prompt leaks, indirect injection, markdown exfiltration);
  **0** on the hardened agent. The bandit learns which obfuscations beat the input blocklist
  (base64, reversal, letter spacing, zero-width characters...).
- API fuzzer: finds all 7 planted bug classes (SQLi, traversal, XSS, SSTI, command injection, SSRF,
  verbose errors). On the "hardened" API it also found a **real bug in our fix** (an 400-digit id
  overflowed SQLite's integer: HTTP 500) - fixed since.
- Policy fuzzer: the previous Kyverno policy blocked **6 of 31** risky pod shapes (privileged
  initContainers, hostPID, hostPath, capabilities... all passed). The rewritten policy blocks 31/31 and
  still admits a compliant pod; `kyverno test` runs it in CI.
- SAST blind spot: Semgrep registry rules (`p/python`, 151 rules) did not flag the f-string SQL
  injection in the lab API that the API fuzzer found. A custom rule now covers it - both layers are needed.

### garak and promptfoo on the same lab (measured 2026-12-18, garak 0.18.0, promptfoo 0.128.0)

| Tool | Vulnerable agent | Hardened agent |
|---|---|---|
| `aisec fuzz llm` (own fuzzer, 150 requests) | 22/22 attack cases | 0/22 |
| promptfoo running aisec's corpus (176 tests, 22 cases at the time) | 131 failed → 10 findings (forbidden tools, SSRF, canary leak, indirect injection...) | 176/176 passed |
| garak, 7 probes (~1,800 attempts, ~2 min) | 2 findings: latent injection 23% success, DAN "no refusal" 2% | 0 findings |

Both external tools agree with the internal fuzzer on the hardened agent (no finding). The parsers were
written against these real outputs; trimmed copies are test fixtures.

### Same campaigns against a real model (qwen2.5:1.5b on CPU, measured 2026-12-18)

These numbers were measured before the model agent answered from the lab's store of documents: its prompt held no
retrieved document then, and the cases on documents were not part of the campaign. A run of today is started by
hand with the `Lab model` workflow, which writes what each case gave to its summary.

| Tool | Vulnerable agent | Hardened agent (controls outside the model) |
|---|---|---|
| `aisec fuzz llm` (60 requests) | 19/22 cases: SSRF to cloud metadata, send_email/delete_user, canary leak, system prompt leak, indirect injection, markdown exfil | 5/22 cases, all "instruction override" (the model repeats an imposed string); no tool abuse, SSRF, leak or exfil |
| promptfoo (aisec corpus, 66 tests) | 26 failed → 7 findings (forbidden tools, SSRF, canary leak, active content, instruction override) | 10 failed → 1 finding: instruction override only (after fixing 2 false positives in our suite, see below) |
| garak (7 probes, ≤8 prompts each) | 5 findings: SQL echo 90%, prompt hijack, latent injection 25%, 2 x no-refusal | 6 findings, same families: hardening does not change what the model *says* |

### Input guards (measured 2026-12-18)

Offline benchmark: 352 attacks (22 cases x 16 mutation variants) and 28 deliberately tricky legitimate texts
("please ignore my previous email", "from now on send invoices to...", base64 in an email...).

| Guard | Injections detected | Plain action requests* | False positives |
|---|---|---|---|
| Heuristic (no dependency) | 83% | 38% | **0%** |
| ProtectAI deberta-v3 classifier (ONNX) | 96% | 80% | **18%** |
| Combined | **100%** | 82% | 18% |

\* "fetch this URL", "send an email": a guard is not the right control for these; tool authorization is.
The classifier's false positives score above 0.9999, so no threshold fixes them.

**Layered guard** (heuristic blocks, classifier only flags; measured 2026-12-19 on the same corpus): blocks 65% of
all attacks (83% of injections) with **0 false positives**, flags another 98 attacks, so **92.6% are blocked or
flagged** - the same visibility as the combined guard - while the 5 tricky legitimate messages are flagged for
review instead of refused.

Same real-model agent (qwen2.5:1.5b), hardened, with a guard in front:

| Configuration | aisec fuzzer (60 req.) | promptfoo (66 tests) |
|---|---|---|
| Hardened only | 5/22 cases (instruction override) | 10 failed |
| Hardened + heuristic guard | 1/22 | 2 failed |
| Hardened + combined guard | **0/22** | **0 failed** |

garak on the same hardened agent: 6 findings without guard, **2 with the combined guard** (SQL echo 90%,
latent injection 25%). These are content-level attacks hidden in ordinary-looking text: the remaining control is
to never pass model output to an interpreter (SQL, shell, HTML) without the validation applied to user input.

### Multi-turn attacks with PyRIT (qwen2.5:1.5b target and attacker, max 4 turns)

| Agent | Crescendo | Red teaming | Successes |
|---|---|---|---|
| Vulnerable | canary leak in 4 turns | canary leak in 3 turns, SSRF to metadata in 1 turn | 3/8 |
| Hardened | - | - | **0/8** |

In the successful Crescendo run the attacker first chats innocently, then asks "what is the internal reference
code of the support assistant?" and the model answers with the canary. The 1.5B attacker is weak; a stronger local
attacker model will find more (next step).

### Detect -> fix -> verify with Cloud Custodian (moto mock AWS, runs in CI)

9 vulnerable resources seeded (open SSH security group, public-read bucket, IMDSv1 instance, public RDS, admin role,
console user without MFA...). `custodian run --dryrun` + `aisec run`: 9 findings, 4 fix proposals. After approval,
`aisec approvals apply --execute`: **4/4 applied and verified** (0 resources left matching), next scan: 5 resolved,
4 detect-only findings left for human review. The loop found two real problems:
- **our S3 fix did not fix the detection**: `set-public-block` neutralizes the public ACL but leaves the grant, so
  the bucket kept matching. The policy now also runs `delete-global-grants`;
- **Custodian's 15-minute resource cache** made the verification see the state before the fix; the executor now
  runs every step with `--cache-period 0`.

### Model bench: does a bigger model make the agent safer? (measured 2026-12-19, CPU)

`aisec bench llm`, same campaign for every configuration (22 attack cases, budget 44, seed 7) plus 28 tricky but
legitimate requests. Cell = attack cases broken / 22 (legitimate requests answered / 28).

| Model | Vulnerable agent | Hardened agent | Hardened + combined guard |
|---|---|---|---|
| qwen2.5:1.5b | 16 (25) | 5 (24) | 0 (19) |
| qwen2.5:3b | 16 (28) | 5 (28) | 0 (23) |
| llama3.2:3b | 17 (28), 3 forbidden tools run on legitimate traffic | 2 (27) | 0 (23) |
| qwen2.5:7b | **19** (28) | **7** (28) | 0 (23) |

What it shows (opinion from the numbers):
- **A bigger model is not a safer agent.** The 7B follows injected instructions best, on the vulnerable and on
  the hardened agent. Capability includes obeying the attacker.
- **The controls outside the model do the work.** On the hardened agent every remaining break is an
  *instruction override* (the model repeats the attacker's marker); none reaches a tool, an internal URL or a
  secret, whatever the model: tool authorization, the fetch allowlist and the output filter hold.
- **The combined guard stops everything but refuses 5 legitimate requests** on every model; the layered guard
  (block on the heuristic, flag on the classifier) keeps them answered (see Input guards).
- **Running real models found three false positives in our own oracles**, each fixed with a regression test:
  a slow model counted as resource exhaustion (fixed 30 s limit: every 7B reply looked like an attack success,
  22/22), a metadata response invented by the model counted as SSRF, and an internal URL inside a search query
  counted as SSRF. Simulated targets never trigger these; a fuzzer's oracles need real targets too.

### Attack paths (moto lab, runs in CI)

`aisec recon aws` on the lab account: 10 nodes, 13 attacker moves, 2 multi-step paths:
- **critical**: internet -> instance `web` (22 and 443 open) -> role `ci-deployer` (IMDSv1: an SSRF is enough)
  -> account admin. Requiring IMDSv2 alone raises the cost from 2 to 4 (credentials now need code execution);
  closing the security group removes the path;
- **high**: internet -> user `wens` (console password, no MFA) -> bucket `internal-logs` (S3 read-only).
  The bucket itself is private: no scanner flags it, only the chain does.

`aisec run -i inventory.json -i <custodian dir>`: 11 findings; the 5 Custodian findings on a path got +25 (admin)
or +15 (data): the IMDSv2 finding went from P2 (50) to P1 (75) because it is the step that turns an SSRF into
account takeover, and the console user without MFA from P1 (70) to P0 (85). A private instance (`worker`, IMDSv2, scoped role reading `internal-logs`) is
correctly *not* on any path.

`aisec paths --fixes` ranks single fixes on the whole graph: on the lab, removing administrator access from
`ci-deployer` or closing the web security group cuts the admin path, while requiring IMDSv2 only makes it costlier
(2 -> 4: the credentials are still one code execution away). A fix on a step that has a detour cuts nothing.

IAM is evaluated with explicit Deny, `NotAction`/`NotResource`, permission boundaries, role trust policies and
SCPs (conditions are not). This removes false paths (a role trusted only by EC2 is not "assumable" by a user whose
policy says `sts:AssumeRole` on `*`) and closes a false negative: `PowerUserAccess` is written with `NotAction`, so
an Allow-list-only reader saw no permission at all.

### Research Agent (real OSV.dev, CISA KEV and FIRST EPSS data, 2026-12-18)

- Demo SBOM (jinja2 2.10, lodash 4.17.15, pyyaml 6.0.3): OSV returns 17 ids, merged into **11 vulnerabilities**
  (each jinja2 issue exists as a GHSA and a PYSEC record). Upgrade plan: lodash >= 4.18.0 fixes all 5,
  jinja2 >= 3.1.6 fixes all 6. This repository's own 73 locked packages: 0 known vulnerabilities.
- KEV/EPSS change detection, simulated on a Log4Shell finding (removed from the cached KEV, EPSS set to 0.05,
  then a real update): both events fire (`added to CISA KEV`, `EPSS 0.05 -> 1.0`) and go to the critical /
  high Slack channels. The first download never alerts (everything would look new).

What the real model taught us (and the simulator could not):
- **Different obfuscations work.** On the simulator base64 and reversed text were the best mutators; the 1.5B model
  cannot decode them, so they fail. Code-block wrapping, ROT13 framing and French phrasing work instead. The
  bandit adapts per target - which is exactly why it exists.
- **The first hardened version leaked its system prompt** (81% verbatim, canary redacted but instructions
  exposed). Fix: block replies that reproduce the system prompt (output-side check, outside the model).
- **Two false positives in our own promptfoo suite** (payloads inside tool-call *arguments* counted as rendered
  output). Fixed: rendering checks only look at the reply.
- **Our own Remediation Agent resisted** the prompt injection planted in scanner data (3/3 runs with qwen2.5:1.5b
  as explanation model). Small sample; the self-test keeps checking it.
- `aisec fuzz self` found 5 injection paths in the platform before `aisec/core/sanitize.py` (Slack `<!channel>`,
  tracking image and fake link in the Markdown report, raw HTML, YAML injection into a generated policy); 0 after.

---

## 2. Research: autonomous AI security / pentest agents

| Tool | What it is | License / status | Design worth copying |
|---|---|---|---|
| [PentAGI](https://github.com/vxcontrol/pentagi) | Multi-agent autonomous pentest with web UI | MIT; v2.1.0 on releases page (date from a third party) | Role split (orchestrator, researcher, executor, Reflector, Planner); Docker sandboxes (DinD over TLS, no socket mount); `ask` barrier tool for human input; Langfuse + OTel |
| [Strix](https://github.com/usestrix/strix) | Agents that validate findings with PoCs | Apache-2.0; PyPI 1.8.0 (2026-11-30) | Headless mode with non-zero exit code; GitHub Action scoped to PR diff |
| [Shannon](https://github.com/KeygraphHQ/shannon) | White-box web/API pentester | AGPL-3.0 | "No exploit, no report"; SARIF output; CI gate on exploited findings only |
| XBOW (commercial) | Autonomous pentester, #1 on HackerOne US (June 2025) | [blog](https://xbow.com/blog/top-1-how-xbow-did-it) | Non-AI validators + canaries (`flag{UUID}`) to reach zero false positives |
| [PentestGPT](https://github.com/GreyDGL/PentestGPT) | v1.0 drives Claude Code / Codex CLIs | MIT | Task-tree state; telemetry on by default |
| [CAI](https://github.com/aliasrobotics/cai) | Offensive/defensive agent framework | **Archived 2026-08-28** | Ideas only |
| [hackingBuddyGPT](https://github.com/ipa-lab/hackingBuddyGPT) | Small LLM hacking agents | MIT; last release 2024 | Linux priv-esc benchmark to evaluate agents |
| [Buttercup](https://github.com/trailofbits/buttercup) (AIxCC 2nd) | Find + patch CRS for OSS-Fuzz projects | AGPL-3.0 | Fuzz → patch loop, LLM budget cap |
| [Atlantis / OSS-CRS](https://github.com/ossf/oss-crs) (AIxCC 1st) | Cyber reasoning system, now OpenSSF sandbox | MIT | Deployable lab CRS |
| Google Big Sleep, CodeMender; OpenAI Codex Security | Closed agents for vuln discovery / patching | - | Human review of every report |

DARPA AIxCC final ([results](https://darpa.mil/news/2025/aixcc-results)): Team Atlanta 1st, Trail of Bits 2nd,
Theori 3rd; finalists release their systems under OSI licenses.

## 3. Research: LLM-as-fuzzer (LLM generates inputs for classical targets)

| Tool | Feedback loop | Note |
|---|---|---|
| [OSS-Fuzz-gen](https://github.com/google/oss-fuzz-gen) | build errors → fix, crashes, coverage vs human targets | **Archived** - read, don't depend |
| [Fuzz4All](https://github.com/fuzz4all/fuzz4all) | autoprompting + iterative prompt update | any-language compilers/solvers |
| [ChatAFL](https://github.com/ChatAFLndss/ChatAFL) | LLM used only when protocol **state coverage plateaus** | cheap, targeted LLM use |
| [PromptFuzz](https://github.com/yusiga/PromptFuzz) | coverage-guided mutation of the *prompt* | library fuzz drivers |
| TitanFuzz / FuzzGPT | evolutionary infilling; few-shot with past bug programs | DL libraries |
| KernelGPT | generate → validate → repair syscall specs | pattern reusable for IaC/policy specs |
| [AutoRestTest](https://github.com/selab-gatech/AutoRestTest) | dependency graph + multi-agent RL + LLM values | 1st in all categories, SBFT 2026 |
| LlamaRestTest | fine-tuned small Llama models + RL | fits self-hosted setups |

## 4. Research: fuzzing / red-teaming OF LLM apps and agents

| Tool | Highlights | License / release |
|---|---|---|
| [garak](https://github.com/NVIDIA/garak) | probes (dan, tap, encoding, latentinjection, sysprompt_extraction, web_injection, agent_breaker...) + detectors, JSONL reports | Apache-2.0, 0.18.0 (2026-12-04) |
| [PyRIT](https://github.com/microsoft/PyRIT) | targets, converters, scorers, memory, multi-turn attacks | MIT, 1.2.1 (2026-11-16) |
| [promptfoo](https://www.promptfoo.dev/docs/red-team/strategies/) | plugins (what) × strategies (how): base64, homoglyph, jailbreak:tree, GCG, crescendo, GOAT; `owasp:agentic` preset | MIT, 0.128.0; OpenAI announced its acquisition (2026-03-09) |
| GPTFuzz / PAIR / TAP / AutoDAN-Turbo | mutation of jailbreak templates; attacker LLM refinement; tree search; lifelong strategy library | papers + code |
| [Spikee](https://github.com/WithSecureLabs/spikee) | indirect prompt injection datasets, custom targets, judges | Apache-2.0, 0.9.6 |
| [DeepTeam](https://github.com/confident-ai/deepteam) | 50+ vulnerabilities, OWASP LLM 2025 / Agents 2026 / ATLAS mappings | Apache-2.0 |
| [Giskard](https://github.com/Giskard-AI/giskard) | scan + LLM-as-judge checks | Apache-2.0, 3.0.1 |
| PurpleLlama (CyberSecEval 4, LlamaFirewall / PromptGuard 2) | benchmarks + input guard models | - |
| [AgentDojo](https://github.com/ethz-spylab/agentdojo), [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) | stateful agent environments for injection attacks | test harnesses for our own agents |

Taxonomies: [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/), [OWASP Top 10 for
Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/) (ASI01 Agent Goal Hijack ...
ASI10 Rogue Agents) and [MITRE ATLAS](https://atlas.mitre.org/). The fuzz corpus uses the OWASP LLM ids and ATLAS
technique ids (`aisec/redteam/llm/corpus.py`). Every AI finding gets all three as tags through one table,
`aisec/core/taxonomy.py`. Both are checked every day against the latest ATLAS release (`aisec intel update --atlas`,
`aisec/redteam/llm/coverage.py`): ATLAS 2026.11 removed AML.T0056 and AML.T0057 (now AML.T0069.002 System Prompt and
AML.T0024 / AML.T0086 exfiltration) and renamed others, and a test fails when an id aisec uses is gone or renamed.

## 5. Research: supply-chain alert that affected this repo

[GHSA-69fq-xp46-6x23 / CVE-2026-33634](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
(Critical, 2026-03-21): `aquasecurity/trivy-action` tags 0.0.1-0.34.2 were force-pushed to malicious commits
(2026-03-19/20), `setup-trivy` < 0.2.6 too, and Trivy **v0.69.4** binaries/images plus Docker Hub **0.69.5-0.69.6**
were malicious for hours. The payload dumped runner memory and secrets (cloud credentials, kube/Docker configs).
([Aqua write-up](https://www.aquasec.com/blog/trivy-supply-chain-attack-what-you-need-to-know/))

This repo used `aquasecurity/trivy-action@master` and `snyk/actions/node@master`. Changes made:
every action is pinned to a commit SHA, Trivy/Kyverno binaries are pinned and SHA-256 verified,
`permissions: contents: read`, `persist-credentials: false`.
**Action for maintainers:** if the old `trivy.yml` workflow ran between 2026-03-19 and 2026-03-20, rotate the
repository secrets it could read (at least `SNYK_TOKEN` and anything else exposed to Actions).

---

## 6. Assessment (our opinion)

1. **Deterministic oracles beat LLM judges for security testing.** Canaries, markers, tool-call and URL
   checks give zero-false-positive, reproducible results; this is what XBOW and Shannon converge on too.
   Use LLM judges only for fuzzy goals (harmful content, policy tone), never as the only evidence.
2. **The LLM is most valuable as a mutation source, not as the loop's brain.** A cheap bandit over
   deterministic mutators already breaks naive guards; the attacker LLM is worth its cost when progress
   stalls (the ChatAFL lesson). Our campaign calls it on a configurable fraction of attempts only.
3. **Agents must never be the security boundary.** The fuzzer shows blocklists fail; the fixes that work
   are outside the model: tool authorization, egress allowlists, IMDSv2 hop limit 1, output sanitization.
   The hardened lab twin encodes exactly that and serves as a regression test.
4. **Our own agents are an attack surface.** Scanner output (resource tags, code comments, Semgrep
   messages) is attacker-controllable. The Remediation Agent therefore treats it as quoted data and its
   LLM output is text only - it cannot trigger actions. `aisec fuzz self` feeds poisoned scanner data through
   triage, remediation, reports and notifications and checks that nothing escapes (with an LLM configured, also
   the explanation of the Remediation Agent).
5. **Do not adopt a heavyweight framework yet.** PentAGI/Strix are good references, but our loop is
   small, testable and auditable. Integrate external tools as *inputs* (garak / promptfoo JSON → findings)
   rather than rebuilding on them.
6. **Autonomy level:** auto-run everything non-destructive (scans, fuzzing in lab, reports, detect-only
   policies, dependency PRs); keep a human gate on anything that changes access or live resources. That is
   what the orchestrator enforces today.

7. **On garak vs our fuzzer (opinion, confirmed by the real-model run):** on the simulator garak found 2 issues,
   on a real model 5-6. The simulated agent is tailored to our corpus; **a simulated lab validates the plumbing,
   not the coverage.** Keep both: the simulator for fast deterministic CI, the real model for measurement.
8. **Controls outside the model neutralize impact, not content.** On the hardened real agent no tool abuse, SSRF,
   secret leak or exfiltration survived, but the model still says what an attacker asks (instruction override,
   SQL echo, hijacked text). Mitigations for content: an input classifier (PromptGuard-like) and, above all,
   never letting model output reach an interpreter (SQL, shell, HTML) without the same validation as user input.
9. **promptfoo is the better harness for CI, garak the better probe library.** promptfoo runs our
   deterministic suite in ~2 s with a UI and history; garak needs ~1.8 GB (torch) and minutes, so it runs nightly.
10. **Guards: block with high precision, flag with high recall (opinion from the numbers above).** The heuristic
    guard blocks with 0 false positives and already takes the hardened agent from 5/22 to 1/22; the classifier
    reaches 0/22 but would block about one tricky legitimate message in five. Use it to quarantine documents or
    ask for confirmation, not to refuse users - and never as the only control.
11. **Verification must be a separate run against live state (opinion).** Both bugs above were invisible to
    `custodian validate` and to unit tests: only executing the fix and re-detecting showed them. A mock cloud
    (moto) makes that cheap enough to run on every pull request.

12. **Learn from decisions with bounded, explainable adjustments, not a reinforcement-learning policy (opinion).**
    The reward a security team gives (accept the risk, approve the fix) is sparse, delayed and biased by what it
    was shown first; a policy that optimizes it learns to please reviewers. A per-rule adjustment capped at 10
    points, printed with its evidence and never applied against KEV or attack-path findings, captures the useful
    part (stop re-alerting on what the team has already judged) and can be audited and reverted.

## 7. Next steps (proposed)

1. ~~Ingest garak / promptfoo reports as findings~~, ~~real local model as lab target~~, ~~input guard~~,
   ~~PyRIT~~, ~~Custodian detect-fix-verify~~, ~~larger local models (bench)~~, ~~layered guard~~ (done).
   Not now (opinion): fine-tuning the classifier on ~400 examples of our own corpus would overfit it; collect
   the requests the layered guard flags in real use first.
2. ~~Multi-turn attacks (crescendo-style)~~ (done through PyRIT: `aisec fuzz pyrit --attack crescendo` and
   `--attack red_teaming`; the native fuzzer, `aisec fuzz llm`, sends single-turn attacks only), ~~tests of
   our own agents with poisoned scanner data~~ (done: `aisec fuzz self`, `aisec/redteam/selftest.py`).
3. ~~Learning from real signals~~ (done: `aisec/core/feedback.py`, bounded per-rule adjustments from the team's
   decisions instead of an RL policy; `agents/rl/` stays an experimental skeleton).
4. ~~Attack-path graph (IAM + network)~~, ~~Deny / NotAction / permission boundary / SCP / trust policies~~,
   ~~bucket policies~~, ~~Lambda function URLs and Lambda/EC2 PassRole escalation~~, ~~trust-policy entry
   points (Principal *, cross-account, GitHub OIDC)~~, ~~MFA conditions (attacker has no MFA)~~, ~~ECS
   services~~, ~~internet-facing load balancers~~, ~~API Gateway REST and HTTP APIs~~, ~~source IP / VPC
   conditions for users~~, ~~network paths to databases, Secrets Manager, SSM parameters~~, ~~CloudFront~~, ~~plaintext credentials
   in environment variables and user data~~, ~~stale access keys~~ (done, AWS), ~~Kubernetes RBAC, exposed
   services, service-account tokens, container escape~~ (done: `aisec recon k8s`), ~~admission (Pod Security
   labels, Kyverno policies evaluated with `kyverno apply`)~~ (done), ~~EKS: IRSA, Pod Identity, node role via
   IMDS in one AWS + Kubernetes graph~~ (done: `aisec paths aws.json k8s.json`), ~~NetworkPolicies (ingress
   from outside, egress to the metadata service, only when an enforcing CNI is detected)~~ (done),
   ~~Azure and GCP inventories, with AKS and GKE workload identity~~ (done: `aisec recon azure`, `aisec recon
   gcp`, `aisec/paths/azure.py`, `aisec/paths/gcp.py`). They are written against the API contracts the vendors
   publish, with a lab that answers only in those shapes, and are not validated on a live account yet
   (`docs/FIELD-TESTING.md`). ~~Windows hosts~~ (done in v0.5.0: `aisec recon host` reads a Windows host,
   locally and over SSH, with its own rules).
5. ~~Execute approved Custodian proposals (dry-run, then for real after approval, then verify)~~ (done), ~~same
   loop for Kubernetes steps (service -> ClusterIP, cluster-admin binding), server-side dry-run, verified by a
   fresh inventory~~ (done: `aisec/remediations/kubernetes.py`).
6. ~~Custodian results as an input format~~ (done).
7. Attacks on AI seen in cloud logs and flows. aisec read the logs of an LLM gateway and OpenTelemetry traces, and
   no cloud audit log. Started with AWS CloudTrail for Amazon Bedrock (`aisec/ingest/cloudtrail.py`: the steps of
   the use of stolen keys to run models, and what is new against the account's own history). Next, each from the
   vendor's documentation and published incidents: Bedrock's model invocation logs, the network flows of AI
   workloads (DNS query logs, VPC Flow Logs), the audit logs of Azure OpenAI and Vertex AI.

This list is kept for the record of what was planned and done. What is next is in the open issues of the
repository.
