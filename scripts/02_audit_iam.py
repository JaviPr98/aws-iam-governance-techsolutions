import json
from pathlib import Path
from urllib.parse import unquote

import boto3

BASE_DIR = Path(__file__).resolve().parent.parent
ACCOUNT = "000000000000"

iam = boto3.client(
    "iam",
    endpoint_url="http://127.0.0.1:4566",
    region_name="eu-south-2",
    aws_access_key_id="test",
    aws_secret_access_key="test",
)

EXPECTED_GROUPS = {
    "AWS-Developers": {
        "members": {"ana.dev", "pedro.dev"},
        "policy": "TechSolutions-Dev-DeployPolicy",
        "file": "dev_deploy_policy.json",
    },
    "AWS-SysOps": {
        "members": {"luis.sysops"},
        "policy": "TechSolutions-SysOps-InfraPolicy",
        "file": "sysops_infra_policy.json",
    },
    "AWS-Finance": {
        "members": {"carlos.fin"},
        "policy": "TechSolutions-Finance-ReadOnly",
        "file": "finance_readonly_policy.json",
    },
    "AWS-Auditors": {
        "members": {"marta.sec"},
        "policy": "TechSolutions-AuditReadOnly",
        "file": "security_audit_readonly.json",
    },
}

EXPECTED_ROLE = "TechSolutions-ExternalAuditor-Role"

EXPECTED_USERS = {
    user
    for group in EXPECTED_GROUPS.values()
    for user in group["members"]
}

findings = []


def finding(severity, message):
    findings.append((severity, message))


def collect(operation, key, **kwargs):
    results = []
    while True:
        response = operation(**kwargs)
        results.extend(response.get(key, []))
        if not response.get("IsTruncated", False):
            return results
        kwargs["Marker"] = response["Marker"]


def load_json(path):
    return json.loads(
        (BASE_DIR / path).read_text(encoding="utf-8-sig")
    )


def normalize(document):
    if isinstance(document, str):
        return json.loads(unquote(document))
    return document


def compare_sets(label, actual, expected):
    missing = expected - actual
    unexpected = actual - expected

    if missing:
        finding("HIGH", f"{label}: Missing {sorted(missing)}")

    if unexpected:
        finding("HIGH", f"{label}: Unexpected {sorted(unexpected)}")


def verify_policy(name, filename):
    arn = f"arn:aws:iam::{ACCOUNT}:policy/{name}"

    policy = iam.get_policy(PolicyArn=arn)["Policy"]

    version = iam.get_policy_version(
        PolicyArn=arn,
        VersionId=policy["DefaultVersionId"],
    )["PolicyVersion"]

    actual = normalize(version["Document"])
    expected = load_json(f"policies/{filename}")

    if actual != expected:
        finding("CRITICAL", f"{name}: Policy content mismatch")


def audit():
    print("=" * 72)
    print(" TECHSOLUTIONS | IAM CONFIGURATION COMPLIANCE AUDIT")
    print("=" * 72)

    users = {
        user["UserName"]
        for user in collect(iam.list_users, "Users")
    }

    groups = {
        group["GroupName"]
        for group in collect(iam.list_groups, "Groups")
    }

    compare_sets("IAM users", users, EXPECTED_USERS)
    compare_sets("IAM groups", groups, set(EXPECTED_GROUPS))

    print("\n[01] USER INVENTORY")

    for user in sorted(users):
        attached = collect(
            iam.list_attached_user_policies,
            "AttachedPolicies",
            UserName=user,
        )

        inline = collect(
            iam.list_user_policies,
            "PolicyNames",
            UserName=user,
        )

        keys = collect(
            iam.list_access_keys,
            "AccessKeyMetadata",
            UserName=user,
        )

        if attached or inline:
            finding("CRITICAL", f"{user}: Direct permissions detected")

        if keys:
            finding("HIGH", f"{user}: Persistent access keys detected")

        print(f"  {user}: managed={len(attached)}, inline={len(inline)}, keys={len(keys)}")

    print("\n[02] GROUP MEMBERSHIP AND POLICIES")

    for name in sorted(groups):
        members = {
            user["UserName"]
            for user in collect(iam.get_group, "Users", GroupName=name)
        }

        attached = {
            policy["PolicyArn"]
            for policy in collect(
                iam.list_attached_group_policies,
                "AttachedPolicies",
                GroupName=name,
            )
        }

        inline = collect(
            iam.list_group_policies,
            "PolicyNames",
            GroupName=name,
        )

        print(f"  {name}: members={len(members)}, policies={len(attached)}")

        if inline:
            finding("HIGH", f"{name}: Unexpected inline policies")

        if name not in EXPECTED_GROUPS:
            continue

        expected = EXPECTED_GROUPS[name]
        expected_arn = (
            f"arn:aws:iam::{ACCOUNT}:policy/{expected['policy']}"
        )

        compare_sets(name + " members", members, expected["members"])
        compare_sets(name + " policies", attached, {expected_arn})

        if expected_arn in attached:
            verify_policy(expected["policy"], expected["file"])

    print("\n[03] EXTERNAL ROLE AND TRUST POLICY")

    roles = {
        role["RoleName"]
        for role in collect(iam.list_roles, "Roles")
    }

    compare_sets("IAM roles", roles, {EXPECTED_ROLE})

    if EXPECTED_ROLE in roles:
        role = iam.get_role(RoleName=EXPECTED_ROLE)["Role"]

        actual_trust = normalize(role["AssumeRolePolicyDocument"])
        expected_trust = load_json("roles/trust_policy_andres.json")

        if actual_trust != expected_trust:
            finding("CRITICAL", "External role: Trust Policy mismatch")

        if role.get("MaxSessionDuration") != 3600:
            finding("HIGH", "External role: Unexpected session duration")

        attached = {
            policy["PolicyArn"]
            for policy in collect(
                iam.list_attached_role_policies,
                "AttachedPolicies",
                RoleName=EXPECTED_ROLE,
            )
        }

        external_policy = "TechSolutions-ExternalAudit-TimeBound"
        external_arn = f"arn:aws:iam::{ACCOUNT}:policy/{external_policy}"

        compare_sets("External role policies", attached, {external_arn})

        if external_arn in attached:
            verify_policy(
                external_policy,
                "external_audit_timebound.json",
            )

        inline = collect(
            iam.list_role_policies,
            "PolicyNames",
            RoleName=EXPECTED_ROLE,
        )

        if inline:
            finding("CRITICAL", "External role: Unexpected inline policies")

        print(f"  Role: {EXPECTED_ROLE}")
        print(f"  Max session duration: {role.get('MaxSessionDuration')} seconds")
    else:
        print("  External auditor role missing")

    print("\n" + "-" * 72)

    for index, (severity, message) in enumerate(findings, 1):
        print(f"  {index:02d}. [{severity}] {message}")

    print(f"\nTotal findings: {len(findings)}")

    if findings:
        print("RESULTADO: NO CONFORME")
    else:
        print("RESULTADO: CONFORME")

    print("Scope: IAM configuration compliance in LocalStack")
    print("=" * 72)

    return 1 if findings else 0


if __name__ == "__main__":
    try:
        raise SystemExit(audit())
    except Exception as exc:
        print(f"[ERROR] Audit execution failed: {exc}")
        raise SystemExit(2)
