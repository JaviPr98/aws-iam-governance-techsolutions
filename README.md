# AWS IAM Governance & Security Audit - TechSolutions

Laboratorio automatizado del ciclo de vida completo de gobierno de identidades y accesos (IAM) para **TechSolutions**, ejecutado en local mediante **LocalStack (v3.8)**, **Python 3.12 (`boto3`)**, auditoria estatica con **Parliament** e integracion continua con **GitHub Actions**.

## Arquitectura del repositorio

* `docker-compose.yml`: Despliegue de LocalStack v3.8 emulando los servicios `iam`, `sts`, `s3` y `ec2` en el puerto `4566`.
* `policies/`: Seis politicas IAM en JSON (una plantilla vulnerable de referencia y cinco politicas productivas bajo principio de minimo privilegio acotadas por ARN y condiciones MFA/TLS/expiracion).
* `roles/trust_policy_andres.json`: Politica de confianza Cross-Account para el consultor externo con `sts:ExternalId`, MFA obligatorio y fecha limite (`DateLessThan`).
* `scripts/01_deploy_broken_state.py`: Despliega el escenario inicial vulnerable (6 usuarios, 5 grupos y politicas sobredimensionadas).
* `scripts/02_audit_iam.py`: Audita membresias, privilegios excesivos, ausencia de condiciones y usuarios externos estaticos.
* `scripts/03_remediate_and_test_sts.py`: Aplica la remediacion a minimo privilegio, elimina el acceso estatico externo, crea `TechSolutions-ExternalAuditor-Role` y valida la emision de credenciales temporales mediante `sts:AssumeRole`.
* `.github/workflows/iam-security-audit.yml`: Pipeline CI/CD con dos jobs (`static-policy-audit` y `localstack-iam-e2e`).

## Requisitos previos

* Docker Desktop en ejecucion.
* Python 3.12 y entorno virtual (`.venv`).
* Dependencias instaladas desde `requirements.txt` (`boto3`, `parliament`, `setuptools<81`).

## Ejecucion rapida (Windows PowerShell)

    docker compose up -d
    py -3.12 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements.txt

    python scripts\01_deploy_broken_state.py
    python scripts\02_audit_iam.py
    python scripts\03_remediate_and_test_sts.py
    python scripts\02_audit_iam.py

## Validacion CI/CD

Cada `push` o `pull_request` sobre la rama `main` ejecuta automaticamente:

1. Validacion sintactica JSON de todas las politicas y roles.
2. Auditoria estatica de las cinco politicas productivas con `parliament` (exige 0 hallazgos).
3. Prueba de extremo a extremo contra un contenedor efimero de LocalStack v3.8 verificando la transicion de `NO CONFORME` (9 hallazgos) a `CONFORME` (0 hallazgos criticos).
