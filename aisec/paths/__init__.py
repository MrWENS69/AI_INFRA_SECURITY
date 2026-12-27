"""Attack-path graph: how an attacker on the internet chains misconfigurations to reach admin or data.

Input is an inventory snapshot (``format: aisec-inventory``, written by ``aisec recon aws``). The graph
has one node per principal / workload / data store, plus two special nodes: ``internet`` (start) and
``admin`` (full control of the account). Edges are attacker moves, each with a cost (rough effort)
and the fix that removes the edge:

    internet -> instance   exposed service: security group open to 0.0.0.0/0 and a public IP
    instance -> role       instance credentials: IMDSv1 (SSRF is enough, cost 1) or IMDSv2 (needs code exec, cost 3)
    internet -> function   public Lambda function URL (AuthType NONE and a public resource policy)
    function -> role       the function's execution role
    principal -> role      lambda:UpdateFunctionCode on a function, sagemaker:CreatePresignedNotebookInstanceUrl on a
                           notebook, or iam:PassRole + lambda:CreateFunction / sagemaker:CreateNotebookInstance /
                           ec2:RunInstances for a role that trusts that service
    internet -> api -> function   public API Gateway REST method / HTTP route without authorization invoking a Lambda
    internet -> cdn -> ...  CloudFront: an S3 origin with origin access control (private bucket served publicly)
                           unless signed URLs are required; a load balancer origin (internal ones too: VPC origins)
    internet -> lb -> target   internet-facing ALB / NLB (security groups open) to its instances or ECS services,
                           public IP or not
    internet -> service    ECS service with public IP and an open security group; service -> its task role through
                           the container credentials endpoint (no token: an SSRF is enough)
    internet -> role       trust policy open to Principal *, or GitHub OIDC without a sub condition (any repo)
    external -> role       cross-account trust (cost 1 without sts:ExternalId, 2 with); the external account
                           itself is reached from the internet at cost 3 (vendor / partner compromise)
    internet -> user       console password without MFA (spraying / stuffing); or an active access key older than 90 days (cost 3)
    principal -> admin     AdministratorAccess / Allow * on *, or an IAM privilege-escalation action on *
    principal -> role      sts:AssumeRole allowed on the role
    principal -> bucket    s3 read allowed on the bucket (identity policy or bucket policy)
    workload -> env secret credentials in plaintext environment variables of a Lambda function / ECS task (names only),
                           or in EC2 user data (read through the metadata service)
    workload -> database   the database security group allows the workload's security group (network path)
    principal -> secret    secretsmanager:GetSecretValue / ssm:GetParameter (SecureString); secret -> database when
                           it holds its master credentials
    internet -> bucket     public bucket (ACL or policy, not blocked by a public access block)
    internet -> database   publicly accessible database
    admin -> every data store
    internet -> program -> account -> root of a host    see ``host``: what aisec recon host read of a Linux or Windows
                           machine, alone or tied to its instance of the cloud account

Paths are the cheapest (Dijkstra) from ``internet`` to ``admin`` and to each data store without going
through ``admin`` (once admin is reachable everything is, which would only repeat the same chain).
Multi-step paths become findings (source ``attack-path``); findings from other scanners whose resource
sits on a path are tagged ``attack-path`` so triage raises their priority.

IAM evaluation: identity policies (Action / NotAction, Resource / NotResource, explicit Deny wins), the
permissions boundary, SCPs given to the inventory, and role trust policies for sts:AssumeRole. Conditions are
evaluated only where the attacker context decides them: the attacker has no MFA (so the AWS "force MFA"
policy blocks a sprayed password), and uses a compromised IAM user from their own network (so aws:SourceIp
ranges, aws:SourceVpc and aws:SourceVpce conditions are decided for users, not for roles used from a workload).
Any other conditional Deny is ignored and conditional Allow counts, so a path stays an upper bound to confirm,
not a proof. Bucket policies are read for same-account access (grants and explicit Denies).

Modules: ``graph`` (nodes, edges, paths, choke points, findings on a path, Mermaid), ``aws`` (IAM evaluation and
AWS moves), ``gcp`` (GCP IAM bindings, firewall rules and the GKE moves), ``azure`` (Azure role assignments, security groups
and the AKS moves), ``kubernetes`` (Kubernetes moves), ``eks``
(one graph for a cluster, its cloud account and hosts), ``host`` (Linux and Windows hosts), ``netpol``
(NetworkPolicies), ``kubehound`` (KubeHound's moves on the Kubernetes graph), ``remedies`` (fixes for a step: Custodian policies, Kubernetes plans, quarantine), ``build``
(inventory -> graph -> findings). Callers import from ``aisec.paths``. Imports ``aisec.core`` and ``aisec.ai``.
"""
from aisec.paths.aws import PRIVESC_ACTIONS, STALE_KEY_DAYS, trust_entry_points
from aisec.paths.build import build_graph, confirmed_by, inventory_findings, tied_findings
from aisec.paths.eks import IRSA_ANNOTATION, combine, irsa_trust
from aisec.paths.graph import (
                               ADMIN,
                               FORMAT,
                               INTERNET,
                               K8S_ADMIN,
                               OPEN_CIDRS,
                               AttackGraph,
                               AttackPath,
                               Edge,
                               annotate,
                               choke_points,
                               mermaid,
                               names,
)
from aisec.paths.host import is_host
from aisec.paths.remedies import K8S_OPERATIONS, custodian_policy, kubernetes_plan, quarantine_plan, remediation_plan

__all__ = ["ADMIN", "FORMAT", "INTERNET", "IRSA_ANNOTATION", "K8S_ADMIN", "K8S_OPERATIONS", "OPEN_CIDRS",
           "PRIVESC_ACTIONS", "STALE_KEY_DAYS", "AttackGraph", "AttackPath", "Edge", "annotate", "build_graph",
           "choke_points", "combine", "confirmed_by", "custodian_policy", "inventory_findings", "irsa_trust", "is_host", "kubernetes_plan",
           "mermaid", "names", "quarantine_plan", "remediation_plan", "tied_findings", "trust_entry_points"]
