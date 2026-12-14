# Validación y alcance técnico

## Resultados verificados en el laboratorio

| Control | Evidencia observada |
|---|---|
| Aislamiento Docker | 127.0.0.1:4566; LocalStack Community 3.8.1 |
| Análisis estático | 6 políticas revisadas; 1 excepción FP-001 documentada; 0 hallazgos sin resolver |
| Control negativo del analizador | La política deliberadamente vulnerable produce 2 hallazgos |
| Auditoría previa | 11 incumplimientos de configuración; salida 1 |
| Remediación | 5 usuarios internos, 4 grupos y 1 rol externo; salida 0 |
| Auditoría posterior | 0 hallazgos del auditor de configuración; salida 0 |
| Idempotencia | Segunda remediación sin cambios registrados |
| Sesión STS | Identidad simulada comprobada, vigencia de 900 s y credenciales ocultas |
| Pruebas de lógica | 19/19 casos aprobados |
| Pipeline | YAML validado: 2 trabajos y 19 pasos; ejecución remota pendiente de acreditar |

Los resultados corresponden a las pruebas realizadas el 14 de diciembre de 2026. No constituyen una certificación de seguridad ni una prueba de autorización efectiva en AWS.

## Criterios de ejecución

El laboratorio debe empezar con un contenedor limpio para reproducir el escenario vulnerable. El auditor distingue una configuración no conforme (salida 1) de un fallo de ejecución (salida 2). El pipeline verifica esa diferencia. Un resultado conforme (salida 0) indica coincidencia con el modelo de configuración esperado, no ausencia universal de riesgos.

## Límites del laboratorio

- LocalStack Community emula operaciones IAM y STS; no se ha comprobado el rechazo efectivo de todas las solicitudes prohibidas. La llamada SimulatePrincipalPolicy devolvió un error interno al resolver un usuario en el laboratorio.
- El evaluador local comprueba un subconjunto explícito de reglas JSON. No modela el motor completo de AWS, políticas de recursos, SCP, límites de permisos ni todas las combinaciones posibles.
- Las fechas de contrato son un ejemplo fijo del escenario académico; deben ajustarse si se reutiliza el caso. Las credenciales STS se prueban en la simulación sin acreditar MFA real ni revocación en AWS.
- Entra ID, SAML, SCIM e IAM Identity Center se han diseñado, no implantado. Los conjuntos de permisos federados y sus condiciones deben revisarse antes de un despliegue real.
- La corrección automatizada está destinada al estado vulnerable conocido de un laboratorio, no a cuentas de producción ni a configuraciones arbitrarias.

## Diagramas

Los SVG y HTML de `assets/` se han creado con un estilo editorial inspirado en [Diagram Design](https://github.com/cathrynlavery/diagram-design): una paleta verde, conectores ortogonales, bordes finos y sin sombras. No requieren dependencias externas para abrirse. Se separa la arquitectura simulada de la propuesta empresarial para no confundir diseño con ejecución.
