import json
from pathlib import Path
import boto3
from botocore.exceptions import ClientError

ENDPOINT = "http://localhost:4566"
BASE_DIR = Path(__file__).resolve().parent.parent

iam = boto3.client(
    "iam",
    endpoint_url=ENDPOINT,
    region_name="eu-south-2",
    aws_access_key_id="test",
    aws_secret_access_key="test",
)
sts = boto3.client(
    "sts",
    endpoint_url=ENDPOINT,
    region_name="eu-south-2",
    aws_access_key_id="test",
    aws_secret_access_key="test",
)


def load_json(relative_path: str) -> str:
    return (BASE_DIR / relative_path).read_text(encoding="utf-8")


def create_or_get_policy(name: str, relative_path: str) -> str:
    try:
        resp = iam.create_policy(PolicyName=name, PolicyDocument=load_json(relative_path))
        return resp["Policy"]["Arn"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityAlreadyExists":
            return f"arn:aws:iam::000000000000:policy/{name}"
        raise


def detach_all_group_policies(group_name: str) -> None:
    attached = iam.list_attached_group_policies(GroupName=group_name)["AttachedPolicies"]
    for pol in attached:
        iam.detach_group_policy(GroupName=group_name, PolicyArn=pol["PolicyArn"])


def remediate() -> None:
    print("=" * 72)
    print("  REMEDIACION A MINIMO PRIVILEGIO Y PRUEBA STS (FASES 4 Y V)")
    print("=" * 72)

    for dev in ("ana.dev", "pedro.dev"):
        try:
            iam.remove_user_from_group(GroupName="AWS-SysOps", UserName=dev)
            print(f"[OK] Retirado {dev} del grupo AWS-SysOps.")
        except ClientError:
            pass

    dev_arn = create_or_get_policy("TechSolutions-Dev-DeployPolicy", "policies/dev_deploy_policy.json")
    fin_arn = create_or_get_policy("TechSolutions-Finance-ReadOnly", "policies/finance_readonly_policy.json")
    sys_arn = create_or_get_policy("TechSolutions-SysOps-InfraPolicy", "policies/sysops_infra_policy.json")
    ext_arn = create_or_get_policy("TechSolutions-ExternalAudit-TimeBound", "policies/external_audit_timebound.json")

    for group, new_arn in (
        ("AWS-Developers", dev_arn),
        ("AWS-Finance", fin_arn),
        ("AWS-SysOps", sys_arn),
    ):
        detach_all_group_policies(group)
        iam.attach_group_policy(GroupName=group, PolicyArn=new_arn)
        print(f"[OK] {group:<16} -> Politica actualizada: {new_arn.split('/')[-1]}")

    try:
        detach_all_group_policies("AWS-External")
        iam.remove_user_from_group(GroupName="AWS-External", UserName="andres.ext")
        iam.delete_group(GroupName="AWS-External")
        iam.delete_user(UserName="andres.ext")
        print("[OK] Eliminado grupo AWS-External y usuario estatico andres.ext.")
    except ClientError:
        pass

    role_name = "TechSolutions-ExternalAuditor-Role"
    try:
        role_resp = iam.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=load_json("roles/trust_policy_andres.json"),
            Description="Rol temporal de auditoria externa (30 dias, solo lectura, MFA + ExternalId)",
        )
        role_arn = role_resp["Role"]["Arn"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityAlreadyExists":
            role_arn = f"arn:aws:iam::000000000000:role/{role_name}"
        else:
            raise

    iam.attach_role_policy(RoleName=role_name, PolicyArn=ext_arn)
    print(f"[OK] Rol temporal creado y asegurado: {role_arn}")

    print("\n[*] Solicitando credenciales temporales STS (sts:AssumeRole) para Andres...")
    assumed = sts.assume_role(
        RoleArn=role_arn,
        RoleSessionName="Auditoria-Andres-Mes1",
        ExternalId="TechSolutions-Audit-2026-Q4",
        DurationSeconds=3600,
    )
    creds = assumed["Credentials"]
    print(json.dumps(
        {
            "AssumedRoleArn": assumed["AssumedRoleUser"]["Arn"],
            "AccessKeyId": creds["AccessKeyId"],
            "SessionTokenPreview": creds["SessionToken"][:48] + "...",
            "Expiration": creds["Expiration"].isoformat(),
        },
        indent=2,
    ))
    print("=" * 72)


if __name__ == "__main__":
    remediate()
