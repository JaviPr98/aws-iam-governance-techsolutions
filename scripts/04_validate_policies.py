from pathlib import Path
import json
from parliament import analyze_policy_string

BASE_DIR = Path(__file__).resolve().parent.parent

failures = 0
exceptions = 0
checked = 0

print("=" * 72)
print(" TECHSOLUTIONS | POLICY-AS-CODE SECURITY VALIDATION")
print("=" * 72)

for path in sorted((BASE_DIR / "policies").glob("*.json")):

    content = path.read_text(encoding="utf-8-sig")
    json.loads(content)
    policy = analyze_policy_string(content)

    if path.name == "broken_s3_policy.json":
        if policy.findings:
            print(f"[OK] Vulnerable policy detected: {len(policy.findings)} findings")
        else:
            print("[FAIL] Vulnerable policy not detected")
            failures += 1
        continue

    checked += 1
    pending = []

    for finding in policy.findings:
        approved_exception = (
            path.name == "security_audit_readonly.json"
            and finding.issue == "INVALID_ARN"
            and finding.location.get("string") == "arn:aws:iam::aws:policy/*"
            and "Account expected" in finding.detail
        )

        if approved_exception:
            exceptions += 1
            print("[EXCEPTION FP-001] Valid AWS-managed policy ARN")
        else:
            pending.append(finding)

    if pending:
        failures += len(pending)
        print(f"[FAIL] {path.name}")
        for finding in pending:
            print(f"  {finding.issue}: {finding.detail}")
    else:
        print(f"[PASS] {path.name}")

print("-" * 72)
print(f"Security policies checked : {checked}")
print(f"Approved false positives  : {exceptions}")
print(f"Unresolved findings       : {failures}")
print(f"RESULT: {'PASS' if failures == 0 else 'FAIL'}")
print("=" * 72)

raise SystemExit(1 if failures else 0)
