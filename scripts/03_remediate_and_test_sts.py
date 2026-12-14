import json
from pathlib import Path
from urllib.parse import unquote

import boto3
from botocore.exceptions import ClientError

BASE_DIR = Path(__file__).resolve().parent.parent
ACCOUNT = "000000000000"
ROLE = "TechSolutions-ExternalAuditor-Role"

iam = boto3.client(
    "iam",
    endpoint_url="http://127.0.0.1:4566",
    region_name="eu-south-2",
    aws_access_key_id="test",
    aws_secret_access_key="test",
)

GROUPS = {
    "AWS-Developers": (
        "TechSolutions-Dev-DeployPolicy",
        "dev_deploy_policy.json",
    ),
    "AWS-SysOps": (
        "TechSolutions-SysOps-InfraPolicy",
        "sysops_infra_policy.json",
    ),
    "AWS-Finance": (
        "TechSolutions-Finance-ReadOnly",
        "finance_readonly_policy.json",
    ),
    "AWS-Auditors": (
        "TechSolutions-AuditReadOnly",
        "security_audit_readonly.json",
    ),
}


def load(path):
    return json.loads(
        (BASE_DIR / path).read_text(encoding="utf-8-sig")
    )


def normalize(document):
    if isinstance(document, str):
        return json.loads(unquote(document))
    return document


def collect(operation, key, **kwargs):
    results = []
    while True:
        response = operation(**kwargs)
        results.extend(response.get(key, []))
        if not response.get("IsTruncated", False):
            return results
        kwargs["Marker"] = response["Marker"]


def get_optional(operation, **kwargs):
    try:
        return operation(**kwargs)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return None
        raise


def ensure_policy(name, filename):
    arn = f"arn:aws:iam::{ACCOUNT}:policy/{name}"
    expected = load(f"policies/{filename}")

    existing = get_optional(iam.get_policy, PolicyArn=arn)

    if existing is None:
        iam.create_policy(
            PolicyName=name,
            PolicyDocument=json.dumps(expected),
        )
        print(f"[CREATED] {name}")
        return arn

    version_id = existing["Policy"]["DefaultVersionId"]

    current = iam.get_policy_version(
        PolicyArn=arn,
        VersionId=version_id,
    )["PolicyVersion"]["Document"]

    if normalize(current) == expected:
        print(f"[UNCHANGED] {name}")
        return arn

    versions = collect(
        iam.list_policy_versions,
        "Versions",
        PolicyArn=arn,
    )

    if len(versions) >= 5:
        old = min(
            (v for v in versions if not v["IsDefaultVersion"]),
            key=lambda v: v["CreateDate"],
        )
        iam.delete_policy_version(
            PolicyArn=arn,
            VersionId=old["VersionId"],
        )

    iam.create_policy_version(
        PolicyArn=arn,
        PolicyDocument=json.dumps(expected),
        SetAsDefault=True,
    )

    print(f"[UPDATED] {name}")
    return arn


def reconcile_group(group, expected_arn):
    attached = collect(
        iam.list_attached_group_policies,
        "AttachedPolicies",
        GroupName=group,
    )

    current = {p["PolicyArn"] for p in attached}

    for arn in current - {expected_arn}:
        iam.detach_group_policy(
            GroupName=group,
            PolicyArn=arn,
        )
        print(f"[DETACHED] {group}: {arn.split('/')[-1]}")

    if expected_arn not in current:
        iam.attach_group_policy(
            GroupName=group,
            PolicyArn=expected_arn,
        )
        print(f"[ATTACHED] {group}: {expected_arn.split('/')[-1]}")
    else:
        print(f"[UNCHANGED] {group}: correct policy")


def remediate():
    print("=" * 72)
    print(" TECHSOLUTIONS | AUTOMATED IAM REMEDIATION")
    print("=" * 72)

    print("\n[01] GROUP MEMBERSHIP CORRECTION")

    members = {
        u["UserName"]
        for u in collect(
            iam.get_group,
            "Users",
            GroupName="AWS-SysOps",
        )
    }

    for user in ("ana.dev", "pedro.dev"):
        if user in members:
            iam.remove_user_from_group(
                GroupName="AWS-SysOps",
                UserName=user,
            )
            print(f"[REMOVED] {user} from AWS-SysOps")
        else:
            print(f"[UNCHANGED] {user}: already removed")

    print("\n[02] POLICY VERSION MANAGEMENT")

    for group, (name, filename) in GROUPS.items():
        arn = ensure_policy(name, filename)
        reconcile_group(group, arn)

    print("\n[03] TEMPORARY EXTERNAL AUDITOR ROLE")

    ext_arn = ensure_policy(
        "TechSolutions-ExternalAudit-TimeBound",
        "external_audit_timebound.json",
    )

    trust = load("roles/trust_policy_andres.json")
    role = get_optional(iam.get_role, RoleName=ROLE)

    if role is None:
        iam.create_role(
            RoleName=ROLE,
            AssumeRolePolicyDocument=json.dumps(trust),
            MaxSessionDuration=3600,
            Description="Temporary external security auditor",
        )
        print("[CREATED] External auditor role")
    else:
        current = role["Role"]

        if normalize(current["AssumeRolePolicyDocument"]) != trust:
            iam.update_assume_role_policy(
                RoleName=ROLE,
                PolicyDocument=json.dumps(trust),
            )
            print("[UPDATED] External role trust policy")

        if current["MaxSessionDuration"] != 3600:
            iam.update_role(
                RoleName=ROLE,
                MaxSessionDuration=3600,
            )

    attached = collect(
        iam.list_attached_role_policies,
        "AttachedPolicies",
        RoleName=ROLE,
    )

    current = {p["PolicyArn"] for p in attached}

    for arn in current - {ext_arn}:
        iam.detach_role_policy(RoleName=ROLE, PolicyArn=arn)

    if ext_arn not in current:
        iam.attach_role_policy(RoleName=ROLE, PolicyArn=ext_arn)

    print("[OK] External role policy reconciled")
    print("[OK] Maximum session duration: 3600 seconds")

    print("\n[04] LEGACY EXTERNAL IDENTITY REMOVAL")

    group = get_optional(iam.get_group, GroupName="AWS-External")

    if group is not None:
        members = {
            u["UserName"]
            for u in collect(
                iam.get_group,
                "Users",
                GroupName="AWS-External",
            )
        }

        if members - {"andres.ext"}:
            raise RuntimeError("Unexpected external group members")

        for policy in collect(
            iam.list_attached_group_policies,
            "AttachedPolicies",
            GroupName="AWS-External",
        ):
            iam.detach_group_policy(
                GroupName="AWS-External",
                PolicyArn=policy["PolicyArn"],
            )

        if "andres.ext" in members:
            iam.remove_user_from_group(
                GroupName="AWS-External",
                UserName="andres.ext",
            )

        iam.delete_group(GroupName="AWS-External")
        print("[REMOVED] AWS-External")
    else:
        print("[UNCHANGED] AWS-External already absent")

    user = get_optional(iam.get_user, UserName="andres.ext")

    if user is not None:
        iam.delete_user(UserName="andres.ext")
        print("[REMOVED] andres.ext")
    else:
        print("[UNCHANGED] andres.ext already absent")

    print("\n" + "-" * 72)
    print("RESULT: REMEDIATION COMPLETED")
    print("Scope: isolated LocalStack laboratory")
    print("=" * 72)


if __name__ == "__main__":
    try:
        remediate()
    except Exception as exc:
        print(f"[ERROR] Remediation failed: {exc}")
        raise SystemExit(1)
