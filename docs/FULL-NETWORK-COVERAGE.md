# Maximum coverage - Everything knowable or findable on the network

Goal: extend the agents and the tool to all surfaces, all vectors and all information sources accessible on the network.

## Surfaces and vectors to cover

### Cloud & Compute
- AWS, Azure, GCP, multi-cloud
- Kubernetes, containers, serverless
- VMs, functions, managed services
- IAM, network, data, secrets

### Development platforms
- GitHub, GitLab, Bitbucket
- CI/CD (Actions, pipelines, runners)
- Artifacts, registries (Docker Hub, ECR, ACR, GCR)
- Tickets, issues, PRs, wikis

### Network & Exposure
- Public endpoints, load balancers, APIs
- DNS, certificates, domains
- Shodan-like surfaces (ports, exposed services)
- Lateral movement paths

### Identity & Access
- SSO, OIDC, SAML
- Service accounts, tokens, keys
- Privilege escalation graphs

### Supply Chain
- Dependencies (npm, pip, Maven, etc.)
- Container images
- IaC (Terraform, CloudFormation, Helm)
- Third-party integrations

### AI & Modern services
- LLM endpoints, agents, RAG
- Vector DBs, model registries
- Self-hosted AI tools

## Information sources on the network

- CVE feeds (NVD, vendor)
- GitHub Security Advisories
- Forums: Reddit (r/netsec, r/kubernetes, etc.), Stack Overflow
- Blogs and research (Mandiant, Google TI, vendor blogs)
- Official documentation (cloud, K8s, tools)
- Public GitHub issues / PRs
- Shodan, Censys, public scanners
- OWASP, CIS, NIST
- Threat intelligence feeds

## Agent capabilities

- Continuous and targeted web research
- Parsing of docs, blogs, forums
- Discovery of new techniques
- Mapping to the real environment
- Generation of checks / policies from new information
- Learning and permanent update of the knowledge base

## Operating mode

- Always-on
- Autonomous exploration of new sources
- Continuous enrichment
- Improvement proposals
- Human validation only on high-impact actions

The agents search for, find and integrate everything knowable on the network to stay the best.
