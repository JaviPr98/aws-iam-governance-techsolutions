import json
import re
from pathlib import Path
from datetime import datetime

BASE = Path(__file__).resolve().parent.parent
ACCOUNT = "000000000000"

EC2 = f"arn:aws:ec2:eu-south-2:{ACCOUNT}:instance/i-1234567890abcdef0"
USER = f"arn:aws:iam::{ACCOUNT}:user/test"
BUCKET = "arn:aws:s3:::techsolutions-dev-artifacts/app.zip"

MFA = {"aws:MultiFactorAuthPresent": "true"}
NO_MFA = {"aws:MultiFactorAuthPresent": "false"}

DEV = {**MFA, "aws:ResourceTag/Environment": "dev"}
PROD = {**MFA, "aws:ResourceTag/Environment": "prod"}

ACTIVE = {**MFA, "aws:CurrentTime": "2026-12-20T12:00:00Z"}
EXPIRED = {**MFA, "aws:CurrentTime": "2027-01-15T12:00:00Z"}


def as_list(value):
    return value if isinstance(value, list) else [value]


def matches(pattern, value, ignore_case=False):
    expression = re.escape(pattern)
    expression = expression.replace(r"\*", ".*").replace(r"\?", ".")
    flags = re.IGNORECASE if ignore_case else 0
    return re.fullmatch(expression, value, flags) is not None


def date(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def conditions_match(conditions, context):
    for operator, entries in conditions.items():

        if operator not in {
            "Bool", "StringEquals",
            "DateLessThan", "DateGreaterThanEquals"
        }:
            raise ValueError(f"Unsupported operator: {operator}")

        for key, expected in entries.items():

            if key not in context:
                return False

            actual = context[key]
            values = as_list(expected)

            if operator == "Bool":
                passed = any(
                    str(actual).lower() == str(v).lower()
                    for v in values
                )

            elif operator == "StringEquals":
                passed = actual in values

            elif operator == "DateLessThan":
                passed = any(date(actual) < date(v) for v in values)

            else:
                passed = any(date(actual) >= date(v) for v in values)

            if not passed:
                return False

    return True


def evaluate(filename, action, resource, context):
    policy = json.loads(
        (BASE / "policies" / filename).read_text(encoding="utf-8-sig")
    )

    allowed = False
    denied = False

    for statement in policy["Statement"]:

        unsupported = set(statement) - {
            "Sid", "Effect", "Action", "Resource", "Condition"
        }

        if unsupported:
            raise ValueError(f"Unsupported elements: {unsupported}")

        if not any(
            matches(pattern, action, True)
            for pattern in as_list(statement["Action"])
        ):
            continue

        if not any(
            matches(pattern, resource)
            for pattern in as_list(statement["Resource"])
        ):
            continue

        if not conditions_match(statement.get("Condition", {}), context):
            continue

        if statement["Effect"] == "Deny":
            denied = True
        elif statement["Effect"] == "Allow":
            allowed = True
        else:
            raise ValueError("Invalid policy effect")

    if denied:
        return "explicitDeny"

    return "allowed" if allowed else "implicitDeny"


D = "dev_deploy_policy.json"
F = "finance_readonly_policy.json"
S = "sysops_infra_policy.json"
A = "security_audit_readonly.json"
E = "external_audit_timebound.json"

tests = [
    ("Developer: start DEV instance", D, "ec2:StartInstances", EC2, DEV, "allowed"),
    ("Developer: start PROD instance", D, "ec2:StartInstances", EC2, PROD, "implicitDeny"),
    ("Developer: create IAM user", D, "iam:CreateUser", USER, MFA, "explicitDeny"),
    ("Developer: upload DEV artifact", D, "s3:PutObject", BUCKET, MFA, "allowed"),
    ("Developer: consult billing", D, "ce:GetCostAndUsage", "*", MFA, "explicitDeny"),

    ("Finance: consult costs", F, "ce:GetCostAndUsage", "*", MFA, "allowed"),
    ("Finance: stop EC2", F, "ec2:StopInstances", EC2, MFA, "implicitDeny"),
    ("Finance: access without MFA", F, "ce:GetCostAndUsage", "*", NO_MFA, "implicitDeny"),
    ("Finance: missing MFA context", F, "ce:GetCostAndUsage", "*", {}, "implicitDeny"),

    ("SysOps: stop EC2", S, "ec2:StopInstances", EC2, MFA, "allowed"),
    ("SysOps: disable CloudTrail", S, "cloudtrail:StopLogging", "*", MFA, "explicitDeny"),
    ("SysOps: create IAM user", S, "iam:CreateUser", USER, MFA, "explicitDeny"),

    ("Security: inspect IAM users", A, "iam:ListUsers", "*", MFA, "allowed"),
    ("Security: modify infrastructure", A, "ec2:StopInstances", EC2, MFA, "implicitDeny"),
    ("Security: read business data", A, "s3:GetObject", BUCKET, MFA, "explicitDeny"),

    ("External: active contract", E, "iam:ListUsers", "*", ACTIVE, "allowed"),
    ("External: expired contract", E, "iam:ListUsers", "*", EXPIRED, "explicitDeny"),
    ("External: read business data", E, "s3:GetObject", BUCKET, ACTIVE, "explicitDeny"),
    ("External: modify infrastructure", E, "ec2:StopInstances", EC2, ACTIVE, "implicitDeny"),
]

print("=" * 72)
print(" TECHSOLUTIONS | IAM POLICY UNIT TESTS")
print("=" * 72)

failures = 0

for number, (label, policy, action, resource, context, expected) in enumerate(tests, 1):

    actual = evaluate(policy, action, resource, context)
    passed = actual == expected
    failures += not passed

    print(f"[{'PASS' if passed else 'FAIL'}] {number:02d}. {label}")

    if not passed:
        print(f"     Expected: {expected}")
        print(f"     Actual:   {actual}")

print("-" * 72)
print(f"Tests executed : {len(tests)}")
print(f"Tests passed   : {len(tests) - failures}")
print(f"Tests failed   : {failures}")
print(f"RESULT         : {'PASS' if not failures else 'FAIL'}")
print("Scope: Offline IAM policy unit tests")
print("Live AWS authorization enforcement: NOT TESTED")
print("=" * 72)

raise SystemExit(1 if failures else 0)
