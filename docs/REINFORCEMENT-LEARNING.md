# Reinforcement learning for security agents

Goal: have the agents learn from their actions, the findings and the results to become more effective over time.

## Why RL here

- Cloud environments evolve.
- Attack paths change.
- Agents must prioritize better, propose more relevant remediations and reduce false positives.

## Problem formulation

### State
- Current configuration (resource graph, permissions, active findings)
- History of scans and actions
- Newly known vulnerabilities

### Actions
- Launch a targeted scan
- Propose / apply a policy
- Prioritize a finding
- Generate an explanation or a report
- Request human validation

### Reward
- Positive: critical finding actually exploited and fixed, attack surface reduction, successful verification
- Negative: false positive, unvalidated destructive action, undetected drift, unnecessary cost

### Policy
- Learned to maximize long-term reward (lasting security + low friction)

## Possible approaches

1. **Classic RL** (PPO, DQN, etc.) on simulations / lab
2. **RL from human feedback** (RLHF) on remediation proposals
3. **Bandits / contextual bandits** for prioritizing findings
4. **Offline RL** from scan and action histories

## Target implementation

- Simulation environment (Docker lab + test configs)
- Clear and measurable reward function
- Agents that log state / action / result
- Periodic policy updates
- Integration with the continuous improvement agent

## Possible stack

- Stable-Baselines3 / RLlib
- Gymnasium for the environment
- Custom env that wraps the cloud APIs (read-only) or a lab
- Trajectory storage for offline learning

## Security principles

- Never a destructive action without human validation at the beginning
- Isolated lab for training
- Auditable reward function
- Rollback possible

RL lets the agents learn from the real configuration and from the results to find and fix weaknesses optimally.

## What is implemented (and why not a full RL policy yet)

`aisec/core/feedback.py` learns from the team's real decisions: risks accepted, fix proposals rejected or approved,
findings resolved. Each scanner rule gets a triage adjustment bounded to 10 points, applied only from 3 decisions
on and shrunk when there are few, printed with its evidence, and never applied against a finding listed in CISA
KEV or on an attack path (`uv run aisec learn` shows them).

Opinion: the reward here is sparse, delayed and biased by what reviewers were shown first, so a policy optimizing
it would learn to please reviewers rather than reduce risk. The bounded adjustment keeps the useful part and can
be audited. `agents/rl/` stays an experimental skeleton (`uv sync --extra rl`) for when there is enough history
to simulate on.
