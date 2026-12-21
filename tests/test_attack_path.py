"""Attack-path graph. Fixture: real `aisec recon aws` inventory of the moto lab (lab/aws/seed_moto.py)."""
import copy
import json
import os
from pathlib import Path

import pytest

from aisec import ingest
from aisec.cli import main
from aisec.core.models import Finding, Severity
from aisec.core.triage import TriageAgent
from aisec.paths import graph as attack_path
from aisec.paths.graph import ADMIN, build_graph, inventory_findings

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/aws-inventory.json"
WEB, WORKER = "instance:i-7ffbb39f038fa004a", "instance:i-73413bf004c465c29"


@pytest.fixture
def inv():
    return json.loads(FIXTURE.read_text())


def _targets(inventory):
    return {p.target: p for p in build_graph(inventory).paths()}


def test_lab_paths(inv):
    paths = _targets(inv)
    admin = paths[ADMIN]
    assert admin.nodes == ["internet", WEB, "role:ci-deployer", ADMIN]
    assert [e.cost for e in admin.edges] == [1, 1, 0]  # open SG, IMDSv1 (SSRF is enough), admin policy
    logs = paths["bucket:internal-logs"]
    assert logs.nodes == ["internet", "user:wens", "bucket:internal-logs"]  # no MFA + S3 read-only
    # the worker is private (SG from 10/8 only): its role reaches internal-logs, but nobody reaches the worker
    assert WORKER not in {n for p in paths.values() for n in p.nodes}
    # single-step exposures are paths too (public bucket, public database), reported by the scanners already
    assert len(paths["bucket:customer-exports"].edges) == 1 and len(paths["database:orders-db"].edges) == 1


def test_fixes_break_or_raise_the_cost(inv):
    imds = copy.deepcopy(inv)
    next(i for i in imds["instances"] if i["name"] == "web")["imds_v1"] = False
    assert _targets(imds)[ADMIN].cost == 4  # IMDSv2: credentials now need code execution on the host

    closed = copy.deepcopy(inv)
    for sg in closed["security_groups"]:
        for rule in sg["ingress"]:
            rule["cidrs"] = [c for c in rule["cidrs"] if c not in attack_path.OPEN_CIDRS]
    assert ADMIN not in _targets(closed)

    mfa = copy.deepcopy(inv)
    mfa["users"][0]["mfa"] = True
    assert "bucket:internal-logs" not in _targets(mfa)


def _user(name, statements, console=True, mfa=False):
    return {"name": name, "arn": f"arn:aws:iam::123456789012:user/{name}", "console": console, "mfa": mfa,
            "policy_names": [], "statements": statements}


def test_privilege_escalation_and_assume_role(inv):
    esc = copy.deepcopy(inv)
    esc["users"].append(_user("dev", [{"Effect": "Allow", "Action": ["iam:PutUserPolicy"], "Resource": "*"}]))
    g = build_graph(esc)
    assert any(e.src == "user:dev" and e.dst == ADMIN and "iam:PutUserPolicy" in e.technique for e in g.edges)

    chain = copy.deepcopy(inv)
    chain["instances"] = []  # remove the web path so the assume-role chain is the only way to admin
    chain["users"].append(_user("ops", [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                         "Resource": "arn:aws:iam::123456789012:role/ci-deployer"}]))
    assert _targets(chain)[ADMIN].nodes == ["internet", "user:ops", "role:ci-deployer", ADMIN]

    # Deny is ignored on purpose (upper bound), wildcard actions are matched case-insensitively
    wild = copy.deepcopy(inv)
    wild["users"].append(_user("ro", [{"Effect": "Allow", "Action": "S3:Get*", "Resource": "*"}], mfa=False))
    assert any(e.src == "user:ro" and e.dst == "bucket:internal-logs" for e in build_graph(wild).edges)


def _role(inv, name):
    return next(r for r in inv["roles"] if r["name"] == name)


def test_explicit_deny_boundary_and_scp_remove_moves(inv):
    deny = copy.deepcopy(inv)
    _role(deny, "ci-deployer")["statements"].append({"Effect": "Deny", "Action": "iam:*", "Resource": "*"})
    assert ADMIN not in _targets(deny)  # not admin, and no IAM privilege escalation either

    conditional = copy.deepcopy(inv)
    _role(conditional, "ci-deployer")["statements"].append(
        {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}}})
    assert ADMIN not in _targets(conditional)  # decidable: the attacker has no MFA, so the Deny applies

    bounded = copy.deepcopy(inv)
    _role(bounded, "ci-deployer")["boundary"] = [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::internal-logs/*"}]
    paths = _targets(bounded)
    assert ADMIN not in paths
    assert "role:ci-deployer" in paths["bucket:internal-logs"].nodes or \
        paths["bucket:internal-logs"].nodes[1] == "user:wens"  # data still reachable, admin is not
    g = build_graph(bounded)
    assert {e.dst for e in g.edges if e.src == "role:ci-deployer"} == {"bucket:internal-logs"}

    scp = copy.deepcopy(inv)
    scp["scps"] = [[{"Effect": "Deny", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::internal-logs/*"}]]
    assert "bucket:internal-logs" not in _targets(scp)  # deny-only SCP list: everything else stays allowed
    assert ADMIN in _targets(scp)  # still admin of everything else
    assert not any(e.src == ADMIN and e.dst == "bucket:internal-logs" for e in build_graph(scp).edges)


def test_not_action_policies(inv):
    power = copy.deepcopy(inv)
    power["users"].append({"name": "dev", "arn": "arn:aws:iam::123456789012:user/dev", "console": True, "mfa": False,
                           "policy_names": ["PowerUserAccess"], "statements": []})
    edges = {(e.src, e.dst) for e in build_graph(power).edges}
    assert ("user:dev", "bucket:internal-logs") in edges  # NotAction iam:* still allows s3
    assert ("user:dev", ADMIN) not in edges                # ... but not iam, so no admin and no privesc


def test_role_trust_policy_gates_assume_role(inv):
    chain = copy.deepcopy(inv)
    chain["instances"] = []
    chain["users"].append(_user("ops", [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}]))
    _role(chain, "ci-deployer")["trust"] = [
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]
    assert ADMIN not in _targets(chain)  # identity allows it, but the role only trusts EC2
    _role(chain, "ci-deployer")["trust"].append(
        {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": "sts:AssumeRole"})
    assert _targets(chain)[ADMIN].nodes == ["internet", "user:ops", "role:ci-deployer", ADMIN]


def test_bucket_policies(inv):
    granted = copy.deepcopy(inv)
    _role(granted, "ci-deployer")["statements"] = []        # not admin any more
    _role(granted, "ci-deployer")["policy_names"] = []
    logs = next(b for b in granted["buckets"] if b["name"] == "internal-logs")
    logs["policy"] = [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:role/ci-deployer"},
                       "Action": "s3:GetObject", "Resource": "arn:aws:s3:::internal-logs/*"}]
    edge = next(e for e in build_graph(granted).edges if e.src == "role:ci-deployer")
    assert edge.dst == "bucket:internal-logs" and "bucket policy" in edge.technique
    assert "Remove ci-deployer from the bucket policy" in edge.fix

    denied = copy.deepcopy(inv)
    next(b for b in denied["buckets"] if b["name"] == "internal-logs")["policy"] = [
        {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "arn:aws:s3:::internal-logs/*"}]
    assert not any(e.src == "user:wens" and e.dst == "bucket:internal-logs" for e in build_graph(denied).edges)
    assert "bucket:internal-logs" not in _targets(denied)


def _fn(name, role, public=True):
    return {"name": name, "arn": f"arn:aws:lambda:eu-west-1:123456789012:function:{name}", "role": role,
            "url_auth": "NONE" if public else "", "public": public}


def test_lambda_function_url_and_lambda_privesc(inv):
    lab = copy.deepcopy(inv)
    lab["users"][0]["mfa"] = True  # take wens's path away
    lab["functions"] = [_fn("report-export", "app-reader")]
    assert _targets(lab)["bucket:internal-logs"].nodes == [
        "internet", "function:report-export", "role:app-reader", "bucket:internal-logs"]
    lab["functions"] = [_fn("report-export", "app-reader", public=False)]
    assert "bucket:internal-logs" not in _targets(lab)

    upd = copy.deepcopy(inv)
    upd["instances"] = []
    upd["functions"] = [_fn("deployer-hook", "ci-deployer", public=False)]
    upd["users"].append(_user("dev", [{"Effect": "Allow", "Action": "lambda:UpdateFunctionCode", "Resource": "*"}]))
    path = _targets(upd)[ADMIN]
    assert path.nodes == ["internet", "user:dev", "role:ci-deployer", ADMIN]
    assert "lambda:UpdateFunctionCode" in path.edges[1].technique

    passrole = copy.deepcopy(inv)
    passrole["instances"] = []
    _role(passrole, "ci-deployer")["trust"] = [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]
    passrole["users"].append(_user("ops", [{"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction"],
                                            "Resource": "*"}]))
    edge = next(e for e in build_graph(passrole).edges if e.src == "user:ops" and e.dst == "role:ci-deployer")
    assert "iam:PassRole + lambda:CreateFunction" in edge.technique
    _role(passrole, "ci-deployer")["trust"][0]["Principal"] = {"Service": "ec2.amazonaws.com"}
    assert not any(e.src == "user:ops" for e in build_graph(passrole).edges)  # no ec2:RunInstances


def test_ecs_service_task_role_and_passrole(inv):
    lab = copy.deepcopy(inv)
    lab["users"][0]["mfa"] = True
    sg = next(i for i in lab["instances"] if i["name"] == "web")["security_groups"]
    lab["services"] = [{"name": "orders-api", "cluster": "shop", "arn": "", "role": "app-reader", "public_ip": True,
                        "security_groups": sg, "load_balancers": 0}]
    path = _targets(lab)["bucket:internal-logs"]
    assert path.nodes == ["internet", "service:shop/orders-api", "role:app-reader", "bucket:internal-logs"]
    assert "no token" in path.edges[1].technique
    lab["services"][0]["public_ip"] = False
    assert "bucket:internal-logs" not in _targets(lab)

    passrole = copy.deepcopy(inv)
    passrole["instances"] = []
    _role(passrole, "ci-deployer")["trust"] = [
        {"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"}, "Action": "sts:AssumeRole"}]
    passrole["users"].append(_user("ops", [{"Effect": "Allow", "Action": ["iam:PassRole", "ecs:RunTask"],
                                            "Resource": "*"}]))
    assert "iam:PassRole + ecs:RunTask" in _targets(passrole)[ADMIN].edges[1].technique


def test_internet_facing_load_balancer_publishes_private_targets(inv):
    lab = copy.deepcopy(inv)
    lab["users"][0]["mfa"] = True
    sg = next(i for i in lab["instances"] if i["name"] == "web")["security_groups"]
    worker_id = WORKER.split(":", 1)[1]
    alb = {"name": "app-alb", "arn": "", "scheme": "internet-facing", "type": "application", "security_groups": sg,
           "ports": [443], "target_groups": [{"arn": "tg-1", "type": "instance", "targets": [worker_id]}]}
    lab["load_balancers"] = [alb]
    path = _targets(lab)["bucket:internal-logs"]
    assert path.nodes == ["internet", "lb:app-alb", WORKER, "role:app-reader", "bucket:internal-logs"]
    assert path.cost == 5  # 0 + 1 + 3 (IMDSv2: needs code execution) + 1

    for change in ({"scheme": "internal"}, {"security_groups": ["sg-closed"]}):
        closed = copy.deepcopy(lab)
        closed["load_balancers"][0].update(change)
        assert "bucket:internal-logs" not in _targets(closed)

    svc = copy.deepcopy(lab)
    svc["load_balancers"][0]["target_groups"] = [{"arn": "tg-api", "type": "ip", "targets": ["10.0.1.5"]}]
    svc["services"] = [{"name": "api", "cluster": "shop", "arn": "", "role": "app-reader", "public_ip": False,
                        "security_groups": ["sg-closed"], "target_groups": ["tg-api"]}]
    assert _targets(svc)["bucket:internal-logs"].nodes[:3] == ["internet", "lb:app-alb", "service:shop/api"]


def test_public_rest_api_reaches_its_lambda(inv):
    lab = copy.deepcopy(inv)
    lab["users"][0]["mfa"] = True
    lab["functions"] = [_fn("report-export", "app-reader", public=False)]
    api = {"id": "a1", "name": "reports", "private": False,
           "methods": [{"path": "/export", "method": "GET", "auth": "NONE", "api_key": False, "function": "report-export"}]}
    lab["apis"] = [api]
    path = _targets(lab)["bucket:internal-logs"]
    assert path.nodes == ["internet", "api:reports", "function:report-export", "role:app-reader", "bucket:internal-logs"]
    assert "unauthenticated GET /export" in path.edges[1].technique
    for change in ({"private": True}, {"methods": [dict(api["methods"][0], auth="AWS_IAM")]},
                   {"methods": [dict(api["methods"][0], api_key=True)]}):
        closed = copy.deepcopy(lab)
        closed["apis"][0].update(change)
        assert "bucket:internal-logs" not in _targets(closed)


def test_database_reachable_from_a_compromised_workload_and_through_secrets(inv):
    lab = copy.deepcopy(inv)
    web_sg = next(i for i in lab["instances"] if i["name"] == "web")["security_groups"][0]
    lab["security_groups"].append({"id": "sg-db", "name": "orders-db", "ingress": [
        {"proto": "tcp", "from": 5432, "to": 5432, "cidrs": [], "source_groups": [web_sg]}]})
    secret_arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:rds!db-1-AbCd"
    db = lab["databases"][0]
    db.update({"public": False, "port": 5432, "security_groups": ["sg-db"], "master_secret": secret_arn})
    lab["secrets"] = [{"name": "rds!db-1", "arn": secret_arn}]
    paths = _targets(lab)
    assert paths["database:orders-db"].nodes == ["internet", WEB, "database:orders-db"]
    assert "network access to the database port" in paths["database:orders-db"].edges[1].technique

    _role(lab, "app-reader")["statements"].append(
        {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn})
    lab["security_groups"][-1]["ingress"][0]["source_groups"] = []          # close the network path
    lab["functions"] = [_fn("report-export", "app-reader")]
    paths = _targets(lab)
    assert paths["secret:rds!db-1"].nodes == ["internet", "function:report-export", "role:app-reader", "secret:rds!db-1"]
    assert paths["database:orders-db"].nodes[-2:] == ["secret:rds!db-1", "database:orders-db"]

    other_port = copy.deepcopy(lab)
    other_port["security_groups"][-1]["ingress"][0].update({"from": 3306, "to": 3306, "source_groups": [web_sg]})
    other_port["functions"] = []
    assert "database:orders-db" not in _targets(other_port)  # the rule opens another port


def test_cloudfront_publishes_private_buckets_and_internal_load_balancers(inv):
    lab = copy.deepcopy(inv)
    lab["users"][0]["mfa"] = True
    dist = {"id": "E1", "domain": "d1.cloudfront.net", "enabled": True, "web_acl": False, "restricted_origins": [],
            "origins": [{"id": "logs", "domain": "internal-logs.s3.eu-west-1.amazonaws.com", "s3": True,
                         "access_control": True}]}
    lab["distributions"] = [dist]
    path = _targets(lab)["bucket:internal-logs"]
    assert path.nodes == ["internet", "cdn:E1", "bucket:internal-logs"] and path.cost == 1
    for change in ({"restricted_origins": ["logs"]}, {"enabled": False},
                   {"origins": [dict(dist["origins"][0], access_control=False)]}):  # no OAC: CloudFront gets a 403
        closed = copy.deepcopy(lab)
        closed["distributions"][0].update(change)
        assert "bucket:internal-logs" not in _targets(closed)

    vpc_origin = copy.deepcopy(inv)
    vpc_origin["users"][0]["mfa"] = True
    worker_id = WORKER.split(":", 1)[1]
    vpc_origin["load_balancers"] = [{"name": "internal-alb", "arn": "", "scheme": "internal", "type": "application",
                                     "dns": "internal-alb-1.eu-west-1.elb.amazonaws.com", "security_groups": [],
                                     "ports": [443], "target_groups": [{"arn": "tg", "targets": [worker_id]}]}]
    vpc_origin["distributions"] = [dict(dist, origins=[{"id": "app", "domain": "internal-alb-1.eu-west-1.elb.amazonaws.com",
                                                        "s3": False, "access_control": False}])]
    path = _targets(vpc_origin)["bucket:internal-logs"]
    assert path.nodes[:4] == ["internet", "cdn:E1", "lb:internal-alb", WORKER]
    assert "VPC origin" in path.edges[1].technique


def test_plaintext_credentials_in_environment(inv):
    from aisec.collectors.cloud.aws import secret_env_names

    env = {"DB_PASSWORD": "hunter2", "LOG_LEVEL": "info", "UPSTREAM": "https://svc:pa55@api.example.com",
           "KEY": "AKIA" + "ABCDEFGHIJKLMNOP", "API_TOKEN": "", "TOKENIZER_MODEL": "bert", "PASSAGE_ID": "7",
           "STRIPE_SECRET_KEY": "sk_live_x"}
    # by name (whole segments, non-empty) or by value; TOKENIZER_MODEL / PASSAGE_ID / an empty API_TOKEN are not
    assert secret_env_names(env) == ["DB_PASSWORD", "KEY", "STRIPE_SECRET_KEY", "UPSTREAM"]
    lab = copy.deepcopy(inv)
    lab["functions"] = [dict(_fn("report-export", "app-reader"), secret_env=["DB_PASSWORD"])]
    path = _targets(lab)["secret:env/report-export"]
    assert path.nodes == ["internet", "function:report-export", "secret:env/report-export"]
    assert any("DB_PASSWORD" in f.title for f in inventory_findings(lab))

    ud = copy.deepcopy(inv)
    next(i for i in ud["instances"] if i["name"] == "web")["userdata_secrets"] = ["aws-access-key"]
    path = _targets(ud)[f"secret:userdata/{WEB.split(':', 1)[1]}"]
    assert path.nodes[:2] == ["internet", WEB] and path.cost == 2 and "IMDSv1" in path.edges[1].technique


def test_public_invoke_policy_shapes():
    from aisec.collectors.cloud.aws import _public_invoke

    aws = {"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunctionUrl",
           "Condition": {"StringEquals": {"lambda:FunctionUrlAuthType": "NONE"}}}
    assert _public_invoke([aws])  # what AWS writes for a public function URL
    assert not _public_invoke([dict(aws, Condition={"StringEquals": {"aws:SourceAccount": "123456789012"}})])
    assert not _public_invoke([dict(aws, Principal={"AWS": "arn:aws:iam::123456789012:root"})])


def _admin_via_trust(inv, statement):
    t = copy.deepcopy(inv)
    t["instances"] = []
    _role(t, "ci-deployer")["trust"] = [statement]
    return _targets(t).get(ADMIN)


OIDC = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"


def test_trust_policy_entry_points(inv):
    anyone = _admin_via_trust(inv, {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"})
    assert anyone.nodes == ["internet", "role:ci-deployer", ADMIN] and anyone.cost == 1
    assert _admin_via_trust(inv, {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole",
                                  "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}}) is None

    vendor = _admin_via_trust(inv, {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                                    "Action": "sts:AssumeRole"})
    assert vendor.nodes == ["internet", "external:999988887777", "role:ci-deployer", ADMIN] and vendor.cost == 4
    assert "confused deputy" in vendor.edges[1].technique
    with_id = _admin_via_trust(inv, {"Effect": "Allow", "Principal": {"AWS": "999988887777"}, "Action": "sts:AssumeRole",
                                     "Condition": {"StringEquals": {"sts:ExternalId": "x-1"}}})
    assert with_id.cost == 5
    assert _admin_via_trust(inv, {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                                  "Action": "sts:AssumeRole"}) is None  # same account: not an entry point

    def gha(sub=None):
        st = {"Effect": "Allow", "Principal": {"Federated": OIDC}, "Action": "sts:AssumeRoleWithWebIdentity",
              "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}}
        if sub:
            st["Condition"]["StringLike"] = {"token.actions.githubusercontent.com:sub": sub}
        return _admin_via_trust(inv, st)

    assert gha().cost == 1 and "any repository" in gha().edges[0].technique
    assert gha("repo:*").cost == 1
    assert gha("repo:acme/*").cost == 2 and "acme" in gha("repo:acme/*").edges[0].technique
    assert gha("repo:acme/infra:ref:refs/heads/main") is None


FORCE_MFA = {  # the self-managed MFA policy from the AWS IAM documentation (Deny part)
    "Sid": "DenyAllExceptListedIfNoMFA", "Effect": "Deny",
    "NotAction": ["iam:CreateVirtualMFADevice", "iam:EnableMFADevice", "iam:GetUser", "iam:ListMFADevices",
                  "iam:ListVirtualMFADevices", "iam:ResyncMFADevice", "sts:GetSessionToken"],
    "Resource": "*", "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}}


def test_mfa_conditions_use_the_attacker_context(inv):
    forced = copy.deepcopy(inv)
    forced["users"][0]["statements"].append(FORCE_MFA)
    assert "bucket:internal-logs" not in _targets(forced)  # a sprayed password without MFA can do nothing

    mfa_allow = copy.deepcopy(inv)
    mfa_allow["users"][0]["policy_names"] = []
    mfa_allow["users"][0]["statements"] = [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
                                            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}]
    assert "bucket:internal-logs" not in _targets(mfa_allow)

    other = copy.deepcopy(inv)
    other["users"][0]["statements"].append({"Effect": "Deny", "Action": "*", "Resource": "*",
                                            "Condition": {"StringNotEquals": {"aws:PrincipalTag/team": "data"}}})
    assert "bucket:internal-logs" in _targets(other)  # undecidable: ignored, path kept (upper bound)


CORP = ["198.51.100.0/24"]


def test_network_conditions_decided_for_users_not_roles(inv):
    def alice_reads(statement, extra_policies=None):
        t = copy.deepcopy(inv)
        t["users"][0]["statements"].append(statement)
        return "bucket:internal-logs" in _targets(t)

    assert not alice_reads({"Effect": "Deny", "Action": "*", "Resource": "*",
                            "Condition": {"NotIpAddress": {"aws:SourceIp": CORP}}})        # corporate IP only
    assert not alice_reads({"Effect": "Deny", "Action": "*", "Resource": "*",
                            "Condition": {"StringNotEquals": {"aws:SourceVpc": "vpc-123"}}})  # from our VPC only
    assert alice_reads({"Effect": "Deny", "Action": "*", "Resource": "*",
                        "Condition": {"NotIpAddress": {"aws:SourceIp": ["0.0.0.0/0"]}}})   # covers everyone: no effect

    only_corp = copy.deepcopy(inv)
    only_corp["users"][0]["policy_names"] = []
    only_corp["users"][0]["statements"] = [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
                                            "Condition": {"IpAddress": {"aws:SourceIp": CORP}}}]
    assert "bucket:internal-logs" not in _targets(only_corp)

    role = copy.deepcopy(inv)
    _role(role, "ci-deployer")["statements"].append({"Effect": "Deny", "Action": "*", "Resource": "*",
                                                     "Condition": {"StringNotEquals": {"aws:SourceVpc": "vpc-123"}}})
    assert ADMIN in _targets(role)  # credentials taken from the instance may be used from inside the VPC: kept


def test_inventory_findings(inv):
    findings = inventory_findings(inv)
    assert [f.rule_id for f in findings] == ["path-to-admin", "path-to-bucket"]
    admin = findings[0]
    assert admin.severity == Severity.CRITICAL and admin.source == "attack-path" and admin.public
    assert "Require IMDSv2 on i-7ffbb39f038fa004a" in admin.remediation
    assert admin.fingerprint == inventory_findings(inv)[0].fingerprint  # stable across runs
    assert ingest.detect_format(inv) == "inventory"
    assert [f.rule_id for f in ingest.load_file(FIXTURE)] == ["path-to-admin", "path-to-bucket"]


def test_annotate_and_triage_bonus(inv):
    on_path = Finding("custodian", "detect-iam-roles-with-admin", "admin role", Severity.HIGH,
                      "arn:aws:iam::123456789012:role/ci-deployer", category="iam")
    imds = Finding("custodian", "fix-ec2-require-imdsv2", "imds", Severity.MEDIUM, "i-7ffbb39f038fa004a")
    unrelated = Finding("custodian", "fix-rds-not-public", "rds", Severity.HIGH,
                        "arn:aws:rds:eu-west-1:123456789012:db:other-db")
    lookalike = Finding("custodian", "x", "x", Severity.LOW, "arn:aws:iam::123456789012:user/wens-old")
    before = TriageAgent().assess(copy.deepcopy(imds)).score
    findings = inventory_findings(inv) + [on_path, imds, unrelated, lookalike]
    assert attack_path.annotate(findings) == 2
    assert "attack-path" in on_path.tags and on_path.raw["attack_paths"] == ["account admin (123456789012)"]
    assert not unrelated.raw.get("attack_paths") and not lookalike.raw.get("attack_paths")
    after = TriageAgent().assess(imds)
    assert after.score == before + 25 and any("attack path" in r for r in after.reasons)


def test_mermaid_report_and_label_injection(inv):
    from aisec.core.drift import DriftReport
    from aisec.exports.report import ReportingAgent
    from aisec.paths.graph import mermaid

    findings = inventory_findings(inv)
    chart = mermaid(findings)
    assert chart.startswith("flowchart LR") and '(("internet"))' in chart and '{"account admin (123456789012)"}' in chart
    assert '["instance web"]' in chart and "IMDSv1" in chart

    evil = copy.deepcopy(inv)
    next(i for i in evil["instances"] if i["name"] == "web")["name"] = 'web"]; click n0 "javascript:alert(1)'
    hostile = mermaid(inventory_findings(evil))
    assert '"]; click' not in hostile and not any(line.strip().startswith("click") for line in hostile.splitlines())
    assert "web___ click n0 _javascript:alert(1)" in hostile  # inert text inside a quoted label
    assert all(line.count('"') % 2 == 0 for line in hostile.splitlines())  # no label closed early

    ranked = [(f, TriageAgent().assess(f)) for f in findings]
    report = ReportingAgent().markdown(ranked, DriftReport(previous_run=None), [], run_id=1)
    assert "## Attack paths" in report and "```mermaid" in report and "**Fixes that help most**" in report
    assert "```mermaid" not in ReportingAgent().markdown([], DriftReport(previous_run=None), [], run_id=2)


def test_slack_message_for_a_new_attack_path(inv):
    from aisec.core.drift import DriftReport
    from aisec.core.notify import NotifyAgent

    evil = copy.deepcopy(inv)
    next(i for i in evil["instances"] if i["name"] == "web")["name"] = "web <!channel> <https://evil.test|click>"
    findings = inventory_findings(evil)
    ranked = [(f, TriageAgent().assess(f)) for f in findings]
    summary = {"total": len(ranked), "by_priority": {"P0": 1, "P1": 1, "P2": 0, "P3": 0},
               "proposals": {"pending_approval": 0}}
    messages = NotifyAgent(env={}).build(ranked, DriftReport(previous_run=None), summary)
    path_msgs = [text for channel, text in messages if text.startswith("*New attack path*")]
    assert len(path_msgs) == 1 and "account admin" in path_msgs[0] and "Break it at the cheapest step:" in path_msgs[0]
    assert "<!channel>" not in path_msgs[0] and "<https://evil.test|click>" not in path_msgs[0]  # escaped


def test_stale_access_keys_are_an_entry_point(inv):
    keys = copy.deepcopy(inv)
    keys["users"][0]["mfa"] = True
    keys["users"][0]["access_keys"] = [{"age_days": 400, "last_used_days": 2}]
    path = _targets(keys)["bucket:internal-logs"]
    assert path.nodes == ["internet", "user:wens", "bucket:internal-logs"] and path.cost == 4
    assert "400 days old" in path.edges[0].technique
    keys["users"][0]["access_keys"] = [{"age_days": 30, "last_used_days": 2}]
    assert "bucket:internal-logs" not in _targets(keys)  # recent, rotated key: not counted


def test_choke_points_take_detours_and_residual_steps_into_account(inv):
    from aisec.paths.graph import choke_points

    chokes = {c["fix"].split(" (")[0]: c for c in choke_points(build_graph(inv))}
    assert chokes["Replace administrator access of ci-deployer with least privilege"]["cut"] == [
        "account admin (123456789012)"]
    imds = chokes["Require IMDSv2 on i-7ffbb39f038fa004a"]
    assert imds["cut"] == [] and imds["costlier"] == ["account admin (123456789012) (2 -> 4)"]  # residual: needs RCE
    assert imds["automatable"]

    detour = copy.deepcopy(inv)  # a second way to the same bucket: fixing wens alone cuts nothing
    detour["functions"] = [_fn("report-export", "app-reader")]
    mfa = next(c for c in choke_points(build_graph(detour), top=20) if c["fix"].startswith("Enforce MFA for wens"))
    assert mfa["cut"] == [] and mfa["costlier"] == ["bucket internal-logs (3 -> 4)"]


def test_vulnerable_image_running_on_an_attack_path_gets_the_bonus(inv):
    from aisec.core.models import Finding, Severity

    lab = copy.deepcopy(inv)
    lab["users"][0]["mfa"] = True
    sg = next(i for i in lab["instances"] if i["name"] == "web")["security_groups"]
    lab["services"] = [{"name": "orders-api", "cluster": "shop", "arn": "", "role": "app-reader", "public_ip": True,
                        "security_groups": sg, "target_groups": [], "images": ["public.ecr.aws/acme/orders:1.4"]}]
    paths = inventory_findings(lab)
    cve = Finding("trivy", "CVE-2026-1234", "RCE in libfoo", Severity.HIGH, "libfoo@1.0",
                  location="public.ecr.aws/acme/orders:1.4 (debian 12.5)", cves=["CVE-2026-1234"])
    other = Finding("trivy", "CVE-2026-1234", "RCE in libfoo", Severity.HIGH, "libfoo@1.0",
                    location="public.ecr.aws/acme/orders:1.40 (debian 12.5)", cves=["CVE-2026-1234"])
    assert attack_path.annotate(paths + [cve, other]) == 1
    assert cve.raw["attack_paths"] and not other.raw.get("attack_paths")  # another tag is another image
    assert any("attack path" in r for r in TriageAgent().assess(cve).reasons)


def test_cli_paths(capsys):
    assert main(["paths", str(FIXTURE)]) == 0
    out = capsys.readouterr().out
    assert "2 attack path(s)" in out and "IMDSv1" in out and "fix: Enforce MFA for wens" in out
    assert main(["paths", str(FIXTURE), "--all"]) == 0
    assert "4 attack path(s)" in capsys.readouterr().out
    assert main(["paths", str(FIXTURE), "--mermaid"]) == 0
    assert capsys.readouterr().out.startswith("flowchart LR")
    assert main(["paths", str(FIXTURE), "--fixes"]) == 0
    assert "Require IMDSv2" in capsys.readouterr().out


@pytest.mark.skipif(not os.getenv("AISEC_MOTO_ENDPOINT"), reason="set AISEC_MOTO_ENDPOINT to a running moto server")
def test_recon_against_moto(tmp_path, monkeypatch):
    pytest.importorskip("boto3")
    import subprocess

    import requests

    from aisec.collectors.cloud.aws import AwsRecon

    endpoint = os.environ["AISEC_MOTO_ENDPOINT"]
    requests.post(f"{endpoint}/moto-api/reset", timeout=30).raise_for_status()
    subprocess.run(["uv", "run", "--no-project", "--with", "boto3", "python", "-I",
                    str(ROOT / "lab/aws/seed_moto.py"), endpoint], check=True, capture_output=True)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    inv = AwsRecon(region="eu-west-1", endpoint=endpoint).collect()
    assert {i["name"] for i in inv["instances"]} == {"web", "worker", "eks-node"}
    import boto3

    s3 = boto3.client("s3", endpoint_url=endpoint, region_name="eu-west-1")
    s3.create_bucket(Bucket="shared-reports", CreateBucketConfiguration={"LocationConstraint": "eu-west-1"})
    s3.put_bucket_policy(Bucket="shared-reports", Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::shared-reports/*"}]}))
    reports = next(b for b in AwsRecon(region="eu-west-1", endpoint=endpoint).collect()["buckets"]
                   if b["name"] == "shared-reports")
    assert reports["public"] and reports["policy"][0]["Principal"] == "*"
    assert _role(inv, "ci-deployer")["trust"][0]["Principal"] == {"Service": "ec2.amazonaws.com"}
    assert all(b["policy"] == [] for b in inv["buckets"] if b["name"] != "shared-reports")
    iam = boto3.client("iam", endpoint_url=endpoint, region_name="eu-west-1")
    iam.create_role(RoleName="gha-deploy", AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Federated": OIDC}, "Action": "sts:AssumeRoleWithWebIdentity",
         "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}}]}))
    again = AwsRecon(region="eu-west-1", endpoint=endpoint).collect()
    assert any(e.src == "internet" and e.dst == "role:gha-deploy" for e in build_graph(again).edges)
    gw = boto3.client("apigateway", endpoint_url=endpoint, region_name="eu-west-1")
    api_id = gw.create_rest_api(name="reports-api")["id"]
    res = gw.create_resource(restApiId=api_id, parentId=gw.get_resources(restApiId=api_id)["items"][0]["id"],
                             pathPart="export")
    gw.put_method(restApiId=api_id, resourceId=res["id"], httpMethod="GET", authorizationType="NONE")
    gw.put_integration(restApiId=api_id, resourceId=res["id"], httpMethod="GET", type="AWS_PROXY",
                       integrationHttpMethod="POST", uri="arn:aws:apigateway:eu-west-1:lambda:path/2015-03-31/functions/"
                       "arn:aws:lambda:eu-west-1:123456789012:function:report-export/invocations")
    v2 = boto3.client("apigatewayv2", endpoint_url=endpoint, region_name="eu-west-1")
    http_id = v2.create_api(Name="exports-http", ProtocolType="HTTP")["ApiId"]
    integ = v2.create_integration(ApiId=http_id, IntegrationType="AWS_PROXY", PayloadFormatVersion="2.0",
                                  IntegrationUri="arn:aws:lambda:eu-west-1:123456789012:function:report-export")
    for key, auth in (("GET /export", "NONE"), ("POST /admin", "AWS_IAM")):
        v2.create_route(ApiId=http_id, RouteKey=key, AuthorizationType=auth,
                        Target=f"integrations/{integ['IntegrationId']}")
    with_api = AwsRecon(region="eu-west-1", endpoint=endpoint).collect()
    rest = next(a for a in with_api["apis"] if a["name"] == "reports-api")
    assert rest["methods"] == [{"path": "/export", "method": "GET", "auth": "NONE", "api_key": False,
                                "function": "report-export"}]
    http = next(a for a in with_api["apis"] if a["name"] == "exports-http")
    assert {(m["method"], m["path"], m["auth"]) for m in http["methods"]} == {("GET", "/export", "NONE"),
                                                                            ("POST", "/admin", "AWS_IAM")}
    assert any(e.src == "api:exports-http" and "unauthenticated GET /export" in e.technique
               for e in build_graph(with_api).edges)
    assert any(e.src == "api:reports-api" and e.dst == "function:report-export" for e in build_graph(with_api).edges)
    lb = inv["load_balancers"][0]
    assert (lb["name"], lb["scheme"], lb["ports"]) == ("app-alb", "internet-facing", [443])
    assert any(e.src == "lb:app-alb" and e.dst.startswith("instance:") for e in build_graph(inv).edges)
    cf = boto3.client("cloudfront", endpoint_url=endpoint, region_name="us-east-1")
    alb_dns = inv["load_balancers"][0]["dns"]
    cf.create_distribution(DistributionConfig={
        "CallerReference": "aisec-test", "Comment": "", "Enabled": True,
        "Origins": {"Quantity": 2, "Items": [
            {"Id": "logs", "DomainName": "internal-logs.s3.eu-west-1.amazonaws.com",
             "S3OriginConfig": {"OriginAccessIdentity": "origin-access-identity/cloudfront/E2TEST"}},
            {"Id": "app", "DomainName": alb_dns, "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only"}}]},
        "DefaultCacheBehavior": {"TargetOriginId": "logs", "ViewerProtocolPolicy": "redirect-to-https",
                                 "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
                                 "MinTTL": 0, "TrustedSigners": {"Enabled": False, "Quantity": 0}}})
    with_cdn = AwsRecon(region="eu-west-1", endpoint=endpoint).collect()
    cdn_edges = {(e.src.split(":")[0], e.dst) for e in build_graph(with_cdn).edges if e.src.startswith("cdn:")}
    assert ("cdn", "bucket:internal-logs") in cdn_edges and ("cdn", "lb:app-alb") in cdn_edges
    graph = build_graph(inv)
    assert any(e.src.startswith("instance:") and e.dst == "database:orders-db" and "network" in e.technique
               for e in graph.edges)
    secret = next(n for n in graph.nodes if n.startswith("secret:rds!db"))
    assert ("role:orders-task", secret) in {(e.src, e.dst) for e in graph.edges}
    assert any(p.target == secret for p in graph.paths())
    svc = inv["services"][0]
    assert (svc["name"], svc["cluster"], svc["role"], svc["public_ip"]) == ("orders-api", "shop", "orders-task", True)
    assert svc["images"] == ["public.ecr.aws/nginx/nginx:latest"]
    edges = {(e.src, e.dst) for e in build_graph(inv).edges}
    assert ("internet", "service:shop/orders-api") in edges and ("role:orders-task", "bucket:orders-archive") in edges
    lam = boto3.client("lambda", endpoint_url=endpoint, region_name="eu-west-1")
    lam.update_function_configuration(FunctionName="report-export", Environment={"Variables": {
        "DB_PASSWORD": "lab-only-value-123", "LOG_LEVEL": "info"}})
    with_env = AwsRecon(region="eu-west-1", endpoint=endpoint).collect()
    assert with_env["functions"][0]["secret_env"] == ["DB_PASSWORD"]
    assert "lab-only-value-123" not in json.dumps(with_env)  # names only, never values
    ec2 = boto3.client("ec2", endpoint_url=endpoint, region_name="eu-west-1")
    image = ec2.describe_images()["Images"][0]["ImageId"]
    leaky = ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1, InstanceType="t3.micro", UserData=(
        "#!/bin/bash\nexport DB_PASSWORD='lab-only-secret-456'\naws configure set aws_access_key_id AKIALABEXAMPLE0000AA\n"
    ))["Instances"][0]["InstanceId"]
    with_ud = AwsRecon(region="eu-west-1", endpoint=endpoint).collect()
    assert next(i for i in with_ud["instances"] if i["id"] == leaky)["userdata_secrets"] == [
        "aws-access-key", "password-assignment"]
    assert "lab-only-secret-456" not in json.dumps(with_ud)
    iam_client = boto3.client("iam", endpoint_url=endpoint, region_name="eu-west-1")
    iam_client.create_access_key(UserName="wens")
    wens = next(u for u in AwsRecon(region="eu-west-1", endpoint=endpoint).collect()["users"] if u["name"] == "wens")
    assert wens["access_keys"] == [{"age_days": 0, "last_used_days": None}]  # no key id kept
    ssm = boto3.client("ssm", endpoint_url=endpoint, region_name="eu-west-1")
    ssm.put_parameter(Name="/shop/stripe-key", Value="lab-only-sk-789", Type="SecureString")
    ssm.put_parameter(Name="/shop/log-level", Value="info", Type="String")
    iam_client.put_role_policy(RoleName="orders-task", PolicyName="read-params", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "ssm:GetParameter",
                                                "Resource": "arn:aws:ssm:*:*:parameter/shop/*"}]}))
    with_ssm = AwsRecon(region="eu-west-1", endpoint=endpoint).collect()
    assert [x["name"] for x in with_ssm["parameters"]] == ["/shop/stripe-key"]
    assert "lab-only-sk-789" not in json.dumps(with_ssm)
    assert ("role:orders-task", "secret:ssm/shop/stripe-key") in {(e.src, e.dst) for e in build_graph(with_ssm).edges}
    fn = inv["functions"][0]
    assert (fn["name"], fn["role"], fn["url_auth"], fn["public"]) == ("report-export", "report-exporter", "NONE", True)
    paths = _targets(inv)
    assert [n.split(":")[0] for n in paths[ADMIN].nodes] == ["internet", "instance", "role", "admin"]
    assert paths["bucket:internal-logs"].nodes[1] == "user:wens"


# ---------------------------------------------------------------- break a path with one approved Custodian action
def test_path_proposal_is_a_valid_targeted_custodian_policy(inv, tmp_path):
    import shutil
    import subprocess

    import yaml

    from aisec.remediations.proposals import RemediationAgent

    admin = next(f for f in inventory_findings(inv) if f.rule_id == "path-to-admin")
    proposal = RemediationAgent().propose(admin)
    assert proposal.policy_kind == "custodian" and proposal.destructive  # always behind human approval
    policy = yaml.safe_load(proposal.policy)["policies"][0]
    assert policy["filters"][0] == {"InstanceId": "i-7ffbb39f038fa004a"}
    assert policy["actions"] == [{"type": "set-metadata-access", "tokens": "required"}]
    if shutil.which("custodian"):
        path = tmp_path / "p.yml"
        path.write_text(proposal.policy)
        assert subprocess.run(["custodian", "validate", str(path)], capture_output=True).returncode == 0

    hostile = copy.deepcopy(admin)
    hostile.raw["edges"][1]["remedy"]["filters"][0]["InstanceId"] = "i-1\nactions: [{type: terminate}]"
    from aisec.paths.graph import custodian_policy
    assert custodian_policy(hostile) is None  # unexpected characters: no executable policy


@pytest.mark.skipif(not (os.getenv("AISEC_MOTO_ENDPOINT") and __import__("shutil").which("custodian")),
                    reason="set AISEC_MOTO_ENDPOINT and install Cloud Custodian")
def test_break_the_admin_path_on_moto(tmp_path, monkeypatch):
    import subprocess

    import requests

    from aisec.collectors.cloud.aws import AwsRecon
    from aisec.core.kb import KnowledgeBase
    from aisec.remediations.custodian import CustodianExecutor
    from aisec.remediations.proposals import RemediationAgent

    endpoint = os.environ["AISEC_MOTO_ENDPOINT"]
    requests.post(f"{endpoint}/moto-api/reset", timeout=30).raise_for_status()
    subprocess.run(["uv", "run", "--no-project", "--with", "boto3", "python", "-I",
                    str(ROOT / "lab/aws/seed_moto.py"), endpoint], check=True, capture_output=True)
    for k, v in {"AWS_ENDPOINT_URL": endpoint, "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_DEFAULT_REGION": "eu-west-1"}.items():
        monkeypatch.setenv(k, v)
    before = AwsRecon(region="eu-west-1", endpoint=endpoint).collect()
    admin = next(f for f in inventory_findings(before) if f.rule_id == "path-to-admin")
    assert admin.raw["cost"] == 2

    kb = KnowledgeBase(tmp_path / "kb.db")
    kb.record_findings(kb.start_run({"attack-path"}), [admin])
    pid = kb.save_proposal(1, RemediationAgent().propose(admin))
    kb.decide(pid, approve=True, who="test")
    result = CustodianExecutor(kb, tmp_path / "out", region="eu-west-1").apply(pid, execute=True)
    assert result["status"] == "applied-verified", json.dumps(result)

    after = build_graph(AwsRecon(region="eu-west-1", endpoint=endpoint).collect())
    web = next(n for n, d in after.nodes.items() if d["label"] == "instance web")
    assert not any("IMDSv1" in e.technique and e.src == web for e in after.edges)  # the SSRF step is gone
    assert next(p for p in after.paths() if p.target == ADMIN).cost == 4  # admin now needs code execution
