<div align="center">

# TechSolutions · Seguridad de identidades AWS

**Gobierno IAM, auditoría de configuración y remediación automatizada con Python.**

[![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![AWS IAM](https://img.shields.io/badge/AWS-IAM-232F3E?logo=amazonwebservices&logoColor=white)](https://docs.aws.amazon.com/iam/)
[![Docker](https://img.shields.io/badge/Docker-LocalStack-2496ED?logo=docker&logoColor=white)](https://docs.localstack.cloud/)
![Pruebas locales](https://img.shields.io/badge/Pruebas%20locales-19%2F19-326449)
![Auditoría](https://img.shields.io/badge/Incumplimientos-11%20a%200-326449)
[![CI verificada](https://img.shields.io/badge/CI-verificada-326449)](https://github.com/JaviPr98/aws-iam-governance-techsolutions/actions/runs/49347680335)

**[Resultados](#resultados-del-proyecto) · [Arquitectura](#2-arquitectura) · [Instalación](#6-instalación-del-laboratorio) · [Uso](#7-ejecución-del-proyecto) · [Seguridad](#10-alcance-y-limitaciones)**

</div>

---

## Documentación del proyecto

[**Consultar o descargar la memoria técnica completa (PDF)**](docs/TechSolutions_AWS_IAM_Javier_Ord%C3%B3%C3%B1ez_Mu%C3%B1oz.pdf)

Autor: Javier Ordóñez Muñoz. Incluye la configuración del laboratorio, las políticas IAM, las evidencias de auditoría y remediación, los diagramas y las pruebas de integración.

## Resultados del proyecto

| Indicador | Resultado validado en local y reproducido en CI |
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

## 2. Arquitectura

### Laboratorio ejecutado y verificado en local

![Arquitectura del laboratorio TechSolutions: validación, auditoría y remediación IAM](assets/architecture.svg)

La práctica reproduce los accesos incorrectos de TechSolutions en un contenedor LocalStack aislado. Los scripts de Python despliegan el escenario, inventarían las identidades y políticas, corrigen la configuración y vuelven a auditarla. El pipeline definido en GitHub Actions automatiza este mismo proceso. **La ejecución remota ha sido verificada:** ambos trabajos finalizaron correctamente el 14 de diciembre de 2026. [Consultar ejecución de GitHub Actions](https://github.com/JaviPr98/aws-iam-governance-techsolutions/actions/runs/49347680335).

[Diagrama HTML autónomo](assets/architecture.html) · [SVG vectorial](assets/architecture.svg)

### Arquitectura empresarial propuesta

![Diseño de federación corporativa con Entra ID, IAM Identity Center y cuentas AWS](assets/architecture-empresa.svg)

Microsoft Entra ID actúa como proveedor de identidades: SAML permite la federación y SCIM el aprovisionamiento. IAM Identity Center asignaría conjuntos de permisos a grupos en las cuentas correspondientes. El consultor externo utilizaría un rol delegado de STS con restricciones temporales. Este diseño se documenta como propuesta; no se ha desplegado en AWS real.

[Diagrama HTML autónomo](assets/architecture-empresa.html) · [SVG vectorial](assets/architecture-empresa.svg)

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
├── assets/
│   ├── architecture.svg
│   ├── architecture.html
│   ├── architecture-empresa.svg
│   └── architecture-empresa.html
├── docs/
│   ├── TechSolutions_AWS_IAM_Javier_Ordóñez_Muñoz.pdf
│   ├── security-exceptions.md
│   └── validacion.md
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

La ejecución verificada generó los dos paquetes de informes previstos:

- policy-security-reports
- iam-integration-reports

[Ejecución CI verificada y artefactos](https://github.com/JaviPr98/aws-iam-governance-techsolutions/actions/runs/49347680335) · [Estado y criterios de validación](docs/validacion.md) · [Excepción FP-001](docs/security-exceptions.md)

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

Proyecto académico ampliado para desarrollar competencias en seguridad cloud, automatización, auditoría de identidades y DevSecOps.

Los diagramas se han elaborado siguiendo las pautas editoriales de [Diagram Design](https://github.com/cathrynlavery/diagram-design), adaptadas a la paleta del proyecto.

---

<div align="center">

**TechSolutions** · Laboratorio de Administración de Sistemas y Ciberseguridad

</div>
