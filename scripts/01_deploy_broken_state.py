import json
import boto3
from botocore.exceptions import ClientError

ENDPOINT = "http://localhost:4566"

iam = boto3.client(
    "iam",
    endpoint_url=ENDPOINT,
    region_name="eu-south-2",
    aws_access_key_id="test",
    aws_secret_access_key="test",
)


def create_policy_safe(name: str, document: dict) -> str:
    try:
        resp = iam.create_policy(PolicyName=name, PolicyDocument=json.dumps(document))
        return resp["Policy"]["Arn"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityAlreadyExists":
            return f"arn:aws:iam::000000000000:policy/{name}"
        raise


def setup_broken_environment() -> None:
    print("=" * 72)
    print("  DESPLIEGUE DEL ESCENARIO VULNERABLE (FASE 4 - TECHSOLUTIONS)")
    print("=" * 72)

    users = ["ana.dev", "pedro.dev", "luis.sysops", "marta.sec", "carlos.fin", "andres.ext"]
    groups = ["AWS-SysOps", "AWS-Developers", "AWS-Finance", "AWS-Auditors", "AWS-External"]

    for user in users:
        try:
            iam.create_user(UserName=user)
        except ClientError:
            pass

    for group in groups:
        try:
            iam.create_group(GroupName=group)
        except ClientError:
            pass

    memberships = {
        "AWS-SysOps": ["luis.sysops", "ana.dev", "pedro.dev"],
        "AWS-Developers": ["ana.dev", "pedro.dev"],
        "AWS-Finance": ["carlos.fin"],
        "AWS-Auditors": ["marta.sec"],
        "AWS-External": ["andres.ext"],
    }
    for group, members in memberships.items():
        for user in members:
            iam.add_user_to_group(GroupName=group, UserName=user)

    admin_arn = create_policy_safe(
        "Legacy-FullAdminAccess",
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
    )
    ec2_arn = create_policy_safe(
        "Legacy-EC2Admin",
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "ec2:*", "Resource": "*"}]},
    )
    finance_broken_arn = create_policy_safe(
        "Legacy-FinanceAndEC2",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["billing:*", "ce:*", "ec2:*"], "Resource": "*"}],
        },
    )
    audit_readonly_arn = create_policy_safe(
        "TechSolutions-AuditReadOnly",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["iam:Get*", "iam:List*", "ec2:Describe*", "config:Describe*"],
                    "Resource": "*",
                }
            ],
        },
    )

    attachments = {
        "AWS-SysOps": ("Legacy-EC2Admin", ec2_arn),
        "AWS-Developers": ("Legacy-FullAdminAccess", admin_arn),
        "AWS-Finance": ("Legacy-FinanceAndEC2", finance_broken_arn),
        "AWS-Auditors": ("TechSolutions-AuditReadOnly", audit_readonly_arn),
        "AWS-External": ("Legacy-FullAdminAccess", admin_arn),
    }

    for group, (pol_name, pol_arn) in attachments.items():
        iam.attach_group_policy(GroupName=group, PolicyArn=pol_arn)
        print(f"[OK] Grupo: {group:<16} | Miembros: {', '.join(memberships[group]):<30} | Politica: {pol_name}")

    print("-" * 72)
    print(f"[FINALIZADO] {len(users)} usuarios y {len(groups)} grupos desplegados en {ENDPOINT}")
    print("=" * 72)


if __name__ == "__main__":
    setup_broken_environment()
