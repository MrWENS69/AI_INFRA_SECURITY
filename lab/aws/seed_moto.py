"""Seed a moto (mock AWS) server with deliberately vulnerable resources for the Custodian loop lab.

    uvx --from "moto[server]" moto_server -H 127.0.0.1 -p 15000 &
    uv run --no-project --with boto3 python -I lab/aws/seed_moto.py http://127.0.0.1:15000

Nothing here touches a real AWS account: the endpoint must be a loopback moto server.
"""
import hashlib
import io
import json
import sys
import zipfile
from urllib.parse import urlparse

import boto3

REGION = "eu-west-1"


def main(endpoint: str) -> dict:
    if urlparse(endpoint).hostname not in ("127.0.0.1", "localhost"):
        raise SystemExit("refusing: the seed script only talks to a local moto server")
    kw = dict(endpoint_url=endpoint, region_name=REGION, aws_access_key_id="testing", aws_secret_access_key="testing")
    ec2, s3, iam, rds = (boto3.client(s, **kw) for s in ("ec2", "s3", "iam", "rds"))
    created = {}

    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    open_sg = ec2.create_security_group(GroupName="web-open", Description="ssh open to the world", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=open_sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    private_sg = ec2.create_security_group(GroupName="admin-vpn", Description="ssh from vpn", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=private_sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}])
    created["security_groups"] = {"open": open_sg, "private": private_sg}

    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                                                     "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName="ci-deployer", AssumeRolePolicyDocument=json.dumps(trust))
    iam.attach_role_policy(RoleName="ci-deployer", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
    iam.create_role(RoleName="app-reader", AssumeRolePolicyDocument=json.dumps(trust))
    iam.put_role_policy(RoleName="app-reader", PolicyName="read-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                                                "Resource": "arn:aws:s3:::internal-logs/*"}]}))
    for profile, role in (("web-profile", "ci-deployer"), ("worker-profile", "app-reader")):
        iam.create_instance_profile(InstanceProfileName=profile)
        iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role)
    iam.create_user(UserName="wens")
    iam.create_login_profile(UserName="wens", Password="Lab-Passw0rd!x", PasswordResetRequired=False)
    iam.attach_user_policy(UserName="wens", PolicyArn="arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess")
    created["iam"] = {"admin_role": "ci-deployer", "console_user_without_mfa": "wens (S3 read-only)"}

    # attack-path lab: web (internet-facing, IMDSv1, admin role) and worker (private, IMDSv2, scoped role)
    image = ec2.describe_images()["Images"][0]["ImageId"]

    def launch(name: str, sg: str, profile: str, tokens: str) -> str:
        return ec2.run_instances(
            ImageId=image, MinCount=1, MaxCount=1, InstanceType="t3.micro", SecurityGroupIds=[sg],
            IamInstanceProfile={"Name": profile}, MetadataOptions={"HttpTokens": tokens, "HttpEndpoint": "enabled"},
            TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}],
        )["Instances"][0]["InstanceId"]

    created["instances"] = {"web": launch("web", open_sg, "web-profile", "optional"),
                            "worker": launch("worker", private_sg, "worker-profile", "required")}

    # serverless: a function URL anyone can call (AuthType NONE + public resource policy), role reads internal-logs
    lam = boto3.client("lambda", **kw)
    lambda_trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName="report-exporter", AssumeRolePolicyDocument=json.dumps(lambda_trust))["Role"]["Arn"]
    iam.put_role_policy(RoleName="report-exporter", PolicyName="read-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                                                "Resource": "arn:aws:s3:::internal-logs/*"}]}))
    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as z:
        z.writestr("index.py", "def handler(event, context):\n    return {'statusCode': 200}\n")
    lam.create_function(FunctionName="report-export", Runtime="python3.12", Role=role_arn, Handler="index.handler",
                        Code={"ZipFile": code.getvalue()})
    lam.create_function_url_config(FunctionName="report-export", AuthType="NONE")
    lam.add_permission(FunctionName="report-export", StatementId="public-url", Action="lambda:InvokeFunctionUrl",
                       Principal="*", FunctionUrlAuthType="NONE")
    created["lambda"] = "report-export (public function URL, role report-exporter reads internal-logs)"

    # containers: a Fargate service with a public IP in the open security group, task role reads orders-archive
    s3.create_bucket(Bucket="orders-archive", CreateBucketConfiguration={"LocationConstraint": REGION})
    task_trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    task_role = iam.create_role(RoleName="orders-task", AssumeRolePolicyDocument=json.dumps(task_trust))["Role"]["Arn"]
    iam.put_role_policy(RoleName="orders-task", PolicyName="read-archive", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                                                "Resource": "arn:aws:s3:::orders-archive/*"}]}))
    ecs = boto3.client("ecs", **kw)
    ecs.create_cluster(clusterName="shop")
    task_def = ecs.register_task_definition(
        family="orders-api", taskRoleArn=task_role, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512", containerDefinitions=[{"name": "api", "image": "public.ecr.aws/nginx/nginx:latest",
                                                         "portMappings": [{"containerPort": 443}]}],
    )["taskDefinition"]["taskDefinitionArn"]
    subnet = ec2.describe_subnets()["Subnets"][0]["SubnetId"]
    ecs.create_service(cluster="shop", serviceName="orders-api", taskDefinition=task_def, desiredCount=1,
                       launchType="FARGATE", networkConfiguration={"awsvpcConfiguration": {
                           "subnets": [subnet], "securityGroups": [open_sg], "assignPublicIp": "ENABLED"}})
    created["ecs"] = "shop/orders-api (public IP, open SG, task role orders-task reads orders-archive)"

    # load balancer: the private worker (no public IP, VPN-only security group) is published by an internet-facing ALB
    elb = boto3.client("elbv2", **kw)
    subnets = [sn["SubnetId"] for sn in ec2.describe_subnets()["Subnets"]][:2]
    alb = elb.create_load_balancer(Name="app-alb", Subnets=subnets, SecurityGroups=[open_sg], Scheme="internet-facing",
                                   Type="application")["LoadBalancers"][0]["LoadBalancerArn"]
    tg = elb.create_target_group(Name="worker-tg", Protocol="HTTP", Port=8080, VpcId=vpc,
                                 TargetType="instance")["TargetGroups"][0]["TargetGroupArn"]
    elb.register_targets(TargetGroupArn=tg, Targets=[{"Id": created["instances"]["worker"], "Port": 8080}])
    elb.create_listener(LoadBalancerArn=alb, Protocol="HTTP", Port=443, DefaultActions=[{"Type": "forward",
                                                                                         "TargetGroupArn": tg}])
    created["load_balancer"] = "app-alb (internet-facing) -> worker"

    s3.create_bucket(Bucket="customer-exports", CreateBucketConfiguration={"LocationConstraint": REGION})
    s3.put_bucket_acl(Bucket="customer-exports", ACL="public-read")
    s3.create_bucket(Bucket="internal-logs", CreateBucketConfiguration={"LocationConstraint": REGION})
    created["buckets"] = ["customer-exports (public-read)", "internal-logs (private)"]


    # database: public (the Custodian fix removes that), but its security group also admits the web tier, and
    # its master password is a Secrets Manager secret the orders-api task role can read
    db_sg = ec2.create_security_group(GroupName="orders-db", Description="postgres from the web tier",
                                      VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=db_sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "UserIdGroupPairs": [{"GroupId": open_sg}]}])
    db = rds.create_db_instance(DBInstanceIdentifier="orders-db", DBInstanceClass="db.t3.micro", Engine="postgres",
                                MasterUsername="admin", ManageMasterUserPassword=True, AllocatedStorage=20,
                                PubliclyAccessible=True, VpcSecurityGroupIds=[db_sg])["DBInstance"]
    iam.put_role_policy(RoleName="orders-task", PolicyName="read-db-secret", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
                                                "Resource": db["MasterUserSecret"]["SecretArn"]}]}))
    created["rds"] = "orders-db (public, web tier allowed, master secret readable by orders-task)"

    # EKS bridge (with the Kubernetes lab, lab/k8s): an IRSA role for shop/storefront that reads payment records,
    # and a worker node (private IP 172.31.0.10 = Node ip-172-31-0-10.eu-west-1.compute.internal) whose instance role reads
    # every secret and whose metadata service answers pods (IMDSv1, hop limit 2: an older node group)
    issuer = "oidc.eks.eu-west-1.amazonaws.com/id/AISECLAB00000000000000000000000"
    provider = iam.create_open_id_connect_provider(Url=f"https://{issuer}", ClientIDList=["sts.amazonaws.com"],
                                                   ThumbprintList=["9e99a48a9960b14926bb7f3b02e22da2b0ab7280"])
    irsa_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Federated": provider["OpenIDConnectProviderArn"]},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {"StringEquals": {f"{issuer}:sub": "system:serviceaccount:shop:storefront",
                                       f"{issuer}:aud": "sts.amazonaws.com"}}}]}
    iam.create_role(RoleName="storefront-irsa", AssumeRolePolicyDocument=json.dumps(irsa_trust))
    s3.create_bucket(Bucket="payment-records", CreateBucketConfiguration={"LocationConstraint": REGION})
    iam.put_role_policy(RoleName="storefront-irsa", PolicyName="read-payments", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                                                "Resource": "arn:aws:s3:::payment-records/*"}]}))
    iam.create_role(RoleName="eks-node", AssumeRolePolicyDocument=json.dumps(trust))
    iam.attach_role_policy(RoleName="eks-node", PolicyArn="arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly")
    iam.put_role_policy(RoleName="eks-node", PolicyName="app-secrets", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
                                                "Resource": "*"}]}))
    iam.create_instance_profile(InstanceProfileName="eks-node-profile")
    iam.add_role_to_instance_profile(InstanceProfileName="eks-node-profile", RoleName="eks-node")
    node_subnet = next((sn for sn in ec2.describe_subnets()["Subnets"] if sn["CidrBlock"] == "172.31.0.0/20"), None)
    created["instances"]["eks-node"] = ec2.run_instances(
        ImageId=image, MinCount=1, MaxCount=1, InstanceType="t3.medium", SecurityGroupIds=[private_sg],
        IamInstanceProfile={"Name": "eks-node-profile"},
        MetadataOptions={"HttpTokens": "optional", "HttpPutResponseHopLimit": 2, "HttpEndpoint": "enabled"},
        **({"SubnetId": node_subnet["SubnetId"], "PrivateIpAddress": "172.31.0.10"} if node_subnet else {}),
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "eks-node"}]}],
    )["Instances"][0]["InstanceId"]
    boto3.client("secretsmanager", **kw).create_secret(Name="ci/registry-credentials",
                                                       SecretString="lab-only-not-a-real-token")
    created["eks"] = ("storefront-irsa (IRSA of shop/storefront, reads payment-records), eks-node (IMDSv1, hop limit 2, "
                      "reads every secret, e.g. ci/registry-credentials)")

    # AI services: a notebook with internet and root access whose role reads the training data; a data scientist
    # without MFA may open it (acting as its role); a model without network isolation; a Bedrock agent role and no
    # invocation logging
    sm_trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
                                                        "Action": "sts:AssumeRole"}]}
    nb_role = iam.create_role(RoleName="ml-notebook", AssumeRolePolicyDocument=json.dumps(sm_trust))["Role"]["Arn"]
    s3.create_bucket(Bucket="training-data", CreateBucketConfiguration={"LocationConstraint": REGION})
    iam.put_role_policy(RoleName="ml-notebook", PolicyName="read-training-data", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                                                "Resource": "arn:aws:s3:::training-data/*"}]}))
    sm = boto3.client("sagemaker", **kw)
    sm.create_notebook_instance(NotebookInstanceName="research-nb", InstanceType="ml.t3.medium", RoleArn=nb_role,
                                DirectInternetAccess="Enabled", RootAccess="Enabled")
    sm.create_model(ModelName="churn-model", ExecutionRoleArn=nb_role,
                    PrimaryContainer={"Image": "123456789012.dkr.ecr.eu-west-1.amazonaws.com/churn:1"})
    iam.create_user(UserName="data-scientist")
    iam.create_login_profile(UserName="data-scientist", Password="Lab-Passw0rd!y", PasswordResetRequired=False)
    iam.put_user_policy(UserName="data-scientist", PolicyName="open-notebooks", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sagemaker:CreatePresignedNotebookInstanceUrl",
                                                "Resource": "*"}]}))
    bedrock_trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
                                                             "Principal": {"Service": "bedrock.amazonaws.com"},
                                                             "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName="support-agent", AssumeRolePolicyDocument=json.dumps(bedrock_trust))
    created["ai"] = ("research-nb (internet + root, role ml-notebook reads training-data), data-scientist (no MFA, may "
                     "open notebooks), churn-model (no network isolation), support-agent (Bedrock), no invocation logging")

    # image registry lab (Amazon ECR): shop-api is open to every AWS account (push), its tags can be overwritten;
    # base-images is open to pull; billing lets another account push; churn is set as it should be, with a signed image
    ecr = boto3.client("ecr", **kw)

    def manifest(seed: str, **more) -> str:
        layer = {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "size": 10,
                 "digest": "sha256:" + hashlib.sha256(seed.encode()).hexdigest()}
        return json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                           "config": {**layer, "mediaType": "application/vnd.oci.image.config.v1+json"}, "layers": [layer], **more})

    pull = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
    for name, immutable, principal, actions in (
            ("shop-api", False, "*", [*pull, "ecr:PutImage"]), ("base-images", True, "*", pull),
            ("billing", False, {"AWS": "arn:aws:iam::111122223333:root"}, [*pull, "ecr:PutImage"]), ("churn", True, None, [])):
        ecr.create_repository(repositoryName=name, imageTagMutability="IMMUTABLE" if immutable else "MUTABLE")
        if principal:
            ecr.set_repository_policy(repositoryName=name, policyText=json.dumps({
                "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": principal, "Action": actions}]}))
        image = ecr.put_image(repositoryName=name, imageTag="1", imageManifest=manifest(name))["image"]["imageId"]
        if name == "churn":
            ecr.put_image(repositoryName=name, imageTag=image["imageDigest"].replace(":", "-") + ".sig",
                          imageManifest=manifest(name + "-signature"))
    ecr.put_registry_scanning_configuration(scanType="BASIC", rules=[
        {"scanFrequency": "SCAN_ON_PUSH", "repositoryFilters": [{"filter": "churn", "filterType": "WILDCARD"}]}])
    created["ecr"] = ("shop-api (any account pushes, tags can be overwritten), base-images (any account pulls), billing (another "
                      "account pushes), churn (immutable, scanned on push, signed)")
    return created


if __name__ == "__main__":
    print(json.dumps(main(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:15000"), indent=1))
