# Advanced Detection Methods

Beyond basic CSPM scans, the platform uses multiple complementary detection layers.

## 1. Static Configuration Analysis
- Prowler (multi-cloud + Kubernetes)
- Custom checks for AI services, vector DBs, CI/CD
- Policy-as-code validation (Custodian, Kyverno, OPA)
- IaC scanning (Checkov, tfsec, KICS)

## 2. Drift & Change Detection
- Periodic baseline comparison
- Event-driven (CloudTrail, Activity Logs, Audit Logs)
- Real-time high-risk API call monitoring
- See docs/DRIFT-DETECTION.md

## 3. Identity & Permission Analysis
- Privilege escalation path discovery
- Unused permissions and over-privileged roles
- Cross-account and cross-cloud trust analysis
- Service account and managed identity review

## 4. Network & Exposure Detection
- Public endpoint discovery
- Security group / NSG / firewall rule analysis
- Kubernetes NetworkPolicy gaps
- External attack surface monitoring

## 5. Secret & Data Exposure
- Gitleaks / TruffleHog in repos and history
- Public storage detection
- Secrets in environment variables, user data, logs, images
- Vector database and embedding leakage risks

## 6. Runtime & Behavioral Signals
- Anomalous API activity
- Unusual data access patterns
- Container runtime alerts (where available)
- Integration with existing logging pipelines

## 7. Vulnerability & Threat Intelligence
- CVE feed correlation (NVD, vendor, OSV)
- Known exploited vulnerabilities prioritization
- AI-specific threat tracking
- Supply-chain advisory matching

## 8. Fuzzing & Active Validation (lab)
- API, config and Kubernetes fuzzing
- Model-based and LLM-assisted fuzzing
- Confirmation of exploitability
- See fuzzing docs

## 9. Agent-Driven Detection
- Research Agent discovers new techniques
- Vulnerability Agent prioritizes by real-world exploitability
- Continuous Improvement Agent proposes new checks

## Fusion

All signals are normalized into a common finding format, enriched with attack-path context, and fed to the prioritization and remediation agents.

Detection is multi-layered, continuous and learning.
