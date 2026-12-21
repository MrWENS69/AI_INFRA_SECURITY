# LLM-Based Fuzzing

LLM-based fuzzers use large language models to generate, mutate or guide test cases. They excel at producing semantically meaningful, context-aware inputs that traditional mutators struggle to create.

## Strengths

- Semantic understanding of APIs, protocols and documentation
- Generation of realistic yet edge-case payloads
- Ability to chain multi-step attacks or workflows
- Adaptation to new surfaces from natural language descriptions
- Strong at prompt injection, tool-calling abuse and logic bugs

## Weaknesses

- Non-deterministic
- Can produce invalid syntax if not constrained
- Higher cost and latency than classical fuzzers
- Risk of the model itself being biased or incomplete
- Requires careful sandboxing

## Main Techniques

### 1. Direct Payload Generation
- Prompt the LLM with the API schema, documentation or example requests
- Ask it to generate malicious, boundary or unexpected variants
- Useful for REST, GraphQL, gRPC, Kubernetes manifests, IAM policies

### 2. Guided Mutation
- Provide a valid seed input + context
- LLM proposes intelligent mutations (not random)
- Can be combined with coverage feedback

### 3. Stateful / Multi-Turn Fuzzing
- LLM maintains conversation or session state
- Explores multi-step attack paths (auth bypass → privilege escalation → data access)
- Particularly powerful against AI agents and tool-calling interfaces

### 4. Hybrid Approaches
- Classical grammar/schema fuzzer generates structure
- LLM fills or mutates the semantic leaves
- Coverage-guided selection of promising candidates

### 5. Self-Improving Loops
- LLM analyzes failed or successful cases
- Updates its own prompts or generates new test strategies
- Feeds into the platform’s reinforcement learning and knowledge base

## Applications in This Platform

- Cloud control plane APIs
- Kubernetes admission and RBAC
- CI/CD workflow and permission models
- AI service endpoints and agent tool interfaces
- Identity and policy evaluation engines

## Integration Plan

1. Research Agent or dedicated Fuzzing Agent selects a target
2. Retrieves schema / docs / examples
3. Uses local or remote LLM (Ollama preferred) to generate test cases
4. Executes in isolated lab
5. Parses results, maps to findings
6. Updates knowledge base and RL reward signals
7. Proposes concrete hardening rules

## Recommended Practices

- Prefer local models (Ollama) for sensitive targets
- Constrain outputs with schemas when possible
- Always run in isolated lab
- Log full prompts, inputs and results for reproducibility
- Human review before promoting any generated policy or check

LLM-based fuzzing is a high-leverage skill for the agents. It allows the platform to discover logic and semantic flaws that classical tools miss, while continuously learning from the results.

## Implementation in this repo

Implemented in `aisec/redteam/llm/` (fuzzing of LLM apps and agents) and `aisec/redteam/api/` (LLM-generated API
payloads with `--llm`). See `docs/AUTONOMOUS-AGENTS-AND-LLM-FUZZING.md` for the design, the measured results on
the lab targets and the landscape of existing tools, and `docs/GETTING-STARTED.md` for the commands:

```bash
uv run aisec fuzz llm --lab                                   # built-in vulnerable agent
uv run aisec fuzz llm --lab --attacker-llm ollama             # PAIR-style refinement by a local model
uv run aisec fuzz api --spec lab/specs/vuln_api.openapi.yaml --llm ollama
```
