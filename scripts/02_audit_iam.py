import json
import boto3

ENDPOINT = "http://localhost:4566"

iam = boto3.client(
    "iam",
    endpoint_url=ENDPOINT,
    region_name="eu-south-2",
    aws_access_key_id="test",
    aws_secret_access_key="test",
)

EXPECTED_MEMBERS = {
    "AWS-SysOps": {"luis.sysops"},
    "AWS-Developers": {"ana.dev", "pedro.dev"},
    "AWS-Finance": {"carlos.fin"},
    "AWS-Auditors": {"marta.sec"},
}


def get_policy_document(policy_arn: str) -> dict:
    policy = iam.get_policy(PolicyArn=policy_arn)["Policy"]
    version_id = policy["DefaultVersionId"]
    version = iam.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)
    doc = version["PolicyVersion"]["Document"]
    return json.loads(doc) if isinstance(doc, str) else doc


def audit_environment() -> None:
    print("=" * 72)
    print("  INFORME DE AUDITORIA IAM AUTOMATIZADA - TECHSOLUTIONS (LOCALSTACK)")
    print("=" * 72)

    findings = []
    groups = iam.list_groups()["Groups"]

    for group in groups:
        gname = group["GroupName"]
        members = {u["UserName"] for u in iam.get_group(GroupName=gname)["Users"]}
        attached = iam.list_attached_group_policies(GroupName=gname)["AttachedPolicies"]

        print(f"\n[GRUPO] {gname}")
        print(f"  Miembros actuales : {sorted(members) if members else 'Ninguno'}")
        print(f"  Politicas adjuntas: {[p['PolicyName'] for p in attached]}")

        if gname == "AWS-External":
            findings.append(
                f"[CRITICO] {gname}: Consultor externo gestionado con usuario/grupo estatico. "
                "Debe migrarse a un Rol STS temporal con expiracion."
            )

        if gname in EXPECTED_MEMBERS:
            unauthorized = members - EXPECTED_MEMBERS[gname]
            if unauthorized:
                findings.append(
                    f"[ALTO] {gname}: Usuarios no autorizados en el grupo -> {sorted(unauthorized)}"
                )

        for pol in attached:
            doc = get_policy_document(pol["PolicyArn"])
            for stmt in doc.get("Statement", []):
                if stmt.get("Effect") != "Allow":
                    continue
                actions = stmt.get("Action", [])
                if isinstance(actions, str):
                    actions = [actions]

                if "*" in actions:
                    findings.append(
                        f"[CRITICO] {gname} ({pol['PolicyName']}): Concede permiso total ('Action': '*')."
                    )
                if gname == "AWS-Finance" and any(a.startswith("ec2:") for a in actions):
                    findings.append(
                        f"[ALTO] {gname} ({pol['PolicyName']}): Finanzas tiene permisos operativos sobre EC2."
                    )
                if "Condition" not in stmt and gname != "AWS-Auditors":
                    findings.append(
                        f"[MEDIO] {gname} ({pol['PolicyName']}): Sin bloque Condition (MFA o contexto ausente)."
                    )

    roles = [r["RoleName"] for r in iam.list_roles()["Roles"]]
    print(f"\n[ROLES IAM DETECTADOS] {roles if roles else 'Ninguno'}")

    print("\n" + "-" * 72)
    if findings:
        print(f"RESULTADO: NO CONFORME - {len(findings)} hallazgo(s) detectado(s):\n")
        for idx, item in enumerate(findings, start=1):
            print(f"  {idx}. {item}")
    else:
        print("RESULTADO: CONFORME - 0 hallazgos criticos. Minimo privilegio verificado.")
    print("=" * 72)


if __name__ == "__main__":
    audit_environment()
