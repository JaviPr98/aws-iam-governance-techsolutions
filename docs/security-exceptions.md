# Security Audit Exceptions

## FP-001 - AWS-managed policy ARN

- Status: Accepted false positive
- Tool: Parliament 1.6.4
- Finding: INVALID_ARN
- Severity: MEDIUM
- File: policies/security_audit_readonly.json
- Resource: arn:aws:iam::aws:policy/*
- Reason: Valid AWS-managed policy ARN using the reserved AWS account identifier.
- Scope: Only this specific finding and resource.
- Security impact: No additional permissions granted.
- Review: Required after Parliament upgrades.

## Official reference

https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-vs-inline.html

## Validation policy

All other unresolved findings must cause the security validation to fail.
Static analysis does not prove effective authorization or least privilege.
