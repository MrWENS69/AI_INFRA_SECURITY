# Model-Based and Generation-Based Fuzzing

Model-based fuzzers generate inputs from a formal model (grammar, schema, state machine, protocol specification) instead of pure random mutation. They produce higher-quality, structured test cases that reach deeper into the target.

## Why Model-Based

- Higher coverage of valid and semi-valid inputs
- Better at finding logic bugs and edge cases in parsers and state machines
- More efficient than pure mutation on structured protocols (HTTP, gRPC, Kubernetes APIs, cloud control planes)
- Can be guided by coverage or by AI

## Main Approaches

### 1. Grammar-Based / Schema-Based
- OpenAPI, GraphQL, Protobuf, JSON Schema, Kubernetes CRDs
- Tools: Schemathesis, RESTler, Hypothesis (property-based)
- Generate valid structure then systematically mutate leaves or constraints

### 2. State Machine / Protocol Models
- Model expected sequences of operations
- Useful for APIs with sessions, multi-step workflows, Kubernetes controllers
- Tools: custom models, some commercial protocol fuzzers

### 3. Coverage-Guided Generation
- Combine model with runtime feedback (code coverage, branch coverage)
- Guide generation toward unexplored paths
- Tools: AFL++, libFuzzer with custom mutators, some research tools

### 4. AI / LLM-Assisted Model Fuzzing
- LLM generates or mutates payloads based on the model + context
- Can invent new edge cases from documentation or known vulnerability patterns
- Agents in this platform can drive this loop

## Applications in This Platform

- **Cloud APIs**: fuzz AWS/Azure/GCP control plane endpoints from their OpenAPI-like models
- **Kubernetes**: generate and mutate manifests and API calls from the Kubernetes OpenAPI schema
- **Identity**: fuzz IAM policy evaluation edge cases
- **AI services**: model-based fuzzing of tool-calling interfaces and prompt structures
- **CI/CD**: fuzz GitHub Actions / GitLab CI workflow syntax and permissions

## Integration Plan

1. Agents select a target surface and its model (OpenAPI, CRD, grammar)
2. Generate structured test cases
3. Execute in isolated lab
4. Parse results and map to findings
5. Feed successful patterns back into the learning loop (RL or knowledge base)
6. Propose hardening rules

## Recommended Starting Points

- Schemathesis (OpenAPI / GraphQL)
- RESTler (stateful REST)
- Hypothesis (Python property-based)
- Custom generators for Kubernetes and cloud IAM
- LLM agents that propose new model constraints or interesting mutations

Model-based fuzzing gives deeper and more relevant coverage than random mutation alone. It is a core skill for the research and validation agents.
