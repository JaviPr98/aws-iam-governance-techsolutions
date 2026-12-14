# TechSolutions | AWS IAM Governance & DevSecOps

Proyecto de administración de identidades, control de accesos, auditoría de seguridad y remediación automatizada sobre un entorno AWS simulado.

**Autor:** Javier Ordóñez Muñoz
**Formación:** 2.º ASIR | Prometeo FP - thePower
**Áreas:** Cloud Security · IAM · DevSecOps · Python · CI/CD

---

## Resultados del proyecto

| Indicador | Resultado validado en local |
|---|---:|
| Incumplimientos iniciales de configuración | 11 |
| Incumplimientos después de la remediación | 0 |
| Políticas verificadas mediante análisis estático | 6 |
| Falsos positivos documentados | 1 |
| Hallazgos estáticos pendientes | 0 |
| Pruebas positivas y negativas superadas | 19/19 |
| Cambios adicionales registrados en la segunda remediación | 0 |
| Duración de la sesión temporal STS comprobada | 900 segundos |
| Trabajos automatizados del pipeline | 2 |
| Pasos del pipeline DevSecOps | 19 |

## 1. Contexto empresarial

TechSolutions es una empresa ficticia que está trasladando parte de su infraestructura a AWS y necesita organizar los accesos de sus empleados mediante el principio de mínimo privilegio.

El proyecto reproduce una configuración IAM vulnerable, identifica los errores de seguridad y aplica una remediación automatizada, verificando posteriormente la conformidad del entorno.

## 2. Arquitectura propuesta

### Arquitectura empresarial

```mermaid
flowchart TD
    U[Identidades corporativas] --> E[Microsoft Entra ID]
    E -->|SAML 2.0 y SCIM| I[AWS IAM Identity Center]
    I --> D[Development]
    I --> P[Production]
    I --> S[Security and Audit]
    I --> F[Management and Billing]
    X[Consultor externo] -->|STS AssumeRole| R[Rol temporal de auditoría]
    R --> S
```

La federación con Microsoft Entra ID y la arquitectura multicuentas forman parte del diseño empresarial propuesto. No se han desplegado contra una organización AWS real.

### Arquitectura del laboratorio

```mermaid
flowchart TD
    G[GitHub Repository] --> C[GitHub Actions]
    C --> V[JSON and Parliament]
    C --> T[Permission Unit Tests]
    C --> L[LocalStack Community]
    L --> B[Vulnerable IAM State]
    B --> A[Configuration Audit]
    A --> R[Automated Remediation]
    R --> F[Compliance Verification]
    F --> I[Idempotence Test]
    I --> S[STS Session Validation]
    V --> O[Security Reports]
    T --> O
    S --> O
```

## 3. Tecnologías utilizadas

- AWS IAM y AWS STS.
- AWS IAM Identity Center y Microsoft Entra ID, como diseño de arquitectura.
- LocalStack Community 3.8.1.
- Docker y Docker Compose.
- Python 3.12.
- Boto3.
- Parliament 1.6.4.
- JSON y YAML.
- Git y GitHub.
- GitHub Actions.
- PowerShell.

## 4. Modelo de identidades

| Perfil | Grupo o rol | Responsabilidad |
|---|---|---|
| Ana y Pedro | AWS-Developers | Operaciones de desarrollo |
| Luis | AWS-SysOps | Administración de infraestructura |
| Marta | AWS-Auditors | Auditoría de seguridad |
| Carlos | AWS-Finance | Consulta de costes |
| Andrés | ExternalAuditor-Role | Auditoría externa temporal |

Las políticas incorporan restricciones por recurso, acciones permitidas, condiciones MFA, denegaciones explícitas y controles temporales.

## 5. Estructura del repositorio

```text
aws-iam-governance-techsolutions/
├── .github/
│   └── workflows/
│       └── iam-security-audit.yml
├── docs/
│   └── security-exceptions.md
├── policies/
│   ├── broken_s3_policy.json
│   ├── fixed_s3_policy.json
│   ├── dev_deploy_policy.json
│   ├── sysops_infra_policy.json
│   ├── finance_readonly_policy.json
│   ├── security_audit_readonly.json
│   └── external_audit_timebound.json
├── roles/
│   └── trust_policy_andres.json
├── scripts/
│   ├── 01_deploy_broken_state.py
│   ├── 02_audit_iam.py
│   ├── 03_remediate_and_test_sts.py
│   ├── 04_validate_policies.py
│   ├── 05_test_sts_session.py
│   └── 06_test_permissions.py
├── .gitattributes
├── .gitignore
├── docker-compose.yml
├── requirements.txt
└── README.md
```

## 6. Instalación del laboratorio

### Requisitos

- Docker Desktop o Docker Engine con Docker Compose.
- Python 3.12.
- Git.

No se necesita una cuenta AWS real ni introducir credenciales de producción.

### Preparación en Windows

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip check
docker compose up -d
```

### Preparación en Linux

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip check
docker compose up -d
```

El laboratorio expone LocalStack exclusivamente en la interfaz local:

```text
127.0.0.1:4566
```

## 7. Ejecución del proyecto

Desde un laboratorio recién inicializado:

### Validación estática

```bash
python scripts/04_validate_policies.py
python scripts/06_test_permissions.py
```

### Despliegue del escenario vulnerable

```bash
python scripts/01_deploy_broken_state.py
```

### Auditoría inicial

```bash
python scripts/02_audit_iam.py
```

Resultado esperado: NO CONFORME, código de salida 1.

### Remediación automatizada

```bash
python scripts/03_remediate_and_test_sts.py
```

### Auditoría posterior

```bash
python scripts/02_audit_iam.py
```

Resultado esperado: CONFORME, código de salida 0.

### Comprobación de idempotencia

```bash
python scripts/03_remediate_and_test_sts.py
python scripts/02_audit_iam.py
```

### Validación de sesiones temporales

```bash
python scripts/05_test_sts_session.py
```

### Detener el laboratorio

```bash
docker compose down
```

El estado simulado puede perderse al eliminar el contenedor. Para repetir el escenario vulnerable de forma reproducible se debe partir de un laboratorio limpio.

## 8. Pipeline DevSecOps

El workflow automatiza dos trabajos:

1. Policy-as-Code and Security Tests.
2. IAM Integration and Remediation.

Incluye validación JSON, análisis estático, pruebas de permisos, detección de incumplimientos, remediación, auditoría posterior, comprobación de idempotencia y validación de sesiones STS.

Se generan dos conjuntos de informes descargables desde GitHub Actions:

- policy-security-reports
- iam-integration-reports

## 9. Controles de seguridad

- Principio de mínimo privilegio.
- Separación de funciones.
- Restricciones explícitas sobre operaciones sensibles.
- Gestión de versiones de políticas IAM.
- Acceso temporal mediante STS.
- Caducidad contractual del consultor externo.
- Dependencias fijadas.
- Aislamiento del puerto del laboratorio.
- Exclusión de archivos sensibles y registros locales.
- Permisos de solo lectura para el workflow.
- Gestión documentada de falsos positivos.

## 10. Alcance y limitaciones

Este repositorio es un laboratorio educativo y reproducible.

LocalStack Community permite comprobar la configuración IAM y generar sesiones STS simuladas. No se ha demostrado la aplicación efectiva de todas las restricciones de autorización de AWS.

Las 19 pruebas de permisos utilizan un evaluador local de un subconjunto de las reglas IAM. No sustituyen al motor oficial de autorización de AWS.

La obligatoriedad de MFA y la caducidad contractual se comprueban mediante la lógica de las políticas, no mediante autenticación real contra AWS.

La federación SAML, SCIM, IAM Identity Center y Microsoft Entra ID se documenta como diseño empresarial.

Las cuentas, identidades, credenciales y recursos del laboratorio son ficticios.

No debe utilizarse este código directamente en producción sin una revisión adicional.

## 11. Referencias

- AWS IAM Documentation: https://docs.aws.amazon.com/iam/
- AWS IAM Identity Center: https://docs.aws.amazon.com/singlesignon/
- LocalStack Documentation: https://docs.localstack.cloud/
- Boto3 Documentation: https://boto3.amazonaws.com/v1/documentation/api/latest/index.html
- GitHub Actions: https://docs.github.com/actions
- Parliament: https://github.com/duo-labs/parliament

## 12. Autor

**Javier Ordóñez Muñoz**

Estudiante de Administración de Sistemas Informáticos en Red y formación en ciberseguridad.

Proyecto académico ampliado de forma independiente para desarrollar competencias en seguridad cloud, automatización, auditoría de identidades y DevSecOps.
