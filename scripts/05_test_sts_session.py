from datetime import datetime, timezone

import boto3

ENDPOINT = "http://127.0.0.1:4566"
REGION = "eu-south-2"
ACCOUNT = "000000000000"
ROLE = "TechSolutions-ExternalAuditor-Role"
SESSION = "TechSolutions-Audit-Session"

sts = boto3.client(
    "sts",
    endpoint_url=ENDPOINT,
    region_name=REGION,
    aws_access_key_id="test",
    aws_secret_access_key="test",
)


def test_sts():
    print("=" * 72)
    print(" TECHSOLUTIONS | TEMPORARY STS SESSION VALIDATION")
    print("=" * 72)

    result = sts.assume_role(
        RoleArn=f"arn:aws:iam::{ACCOUNT}:role/{ROLE}",
        RoleSessionName=SESSION,
        ExternalId="TechSolutions-Audit-2026-Q4",
        DurationSeconds=900,
    )

    credentials = result["Credentials"]
    expiration = credentials["Expiration"]

    assert all(
        credentials.get(key)
        for key in ("AccessKeyId", "SecretAccessKey", "SessionToken")
    ), "Incomplete temporary credentials"

    print("[PASS] Temporary credentials generated")
    print("[PASS] Session token received")
    print("[PASS] No credentials exposed in output")

    temporary_sts = boto3.client(
        "sts",
        endpoint_url=ENDPOINT,
        region_name=REGION,
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
    )

    identity = temporary_sts.get_caller_identity()

    expected_arn = (
        f"arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/{SESSION}"
    )

    assert identity["Arn"] == expected_arn, "Unexpected session identity"
    assert identity["Account"] == ACCOUNT, "Unexpected AWS account"

    remaining = (
        expiration - datetime.now(timezone.utc)
    ).total_seconds()

    assert 0 < remaining <= 905, "Unexpected credential lifetime"

    print("[PASS] Temporary identity verified")
    print("[PASS] Credential lifetime verified")

    print("\n[SESSION DETAILS]")
    print(f"Role       : {ROLE}")
    print(f"Identity   : {identity['Arn']}")
    print(f"Duration   : 900 seconds")
    print(f"Expiration : {expiration.isoformat()}")
    print("Credentials: REDACTED")

    print("\n[VALIDATION SCOPE]")
    print("Environment: LocalStack Community")
    print("STS credential lifecycle: TESTED")
    print("IAM authorization enforcement: NOT TESTED")
    print("MFA enforcement: NOT TESTED")

    print("-" * 72)
    print("RESULT: PASS")
    print("=" * 72)


if __name__ == "__main__":
    try:
        test_sts()
    except Exception as exc:
        print(f"[FAIL] {exc}")
        raise SystemExit(1)
