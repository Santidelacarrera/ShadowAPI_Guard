# Modelo de seguridad de la plataforma

Alcance: agente Go (`detector/`), API SaaS (`control-plane/app/saas`) y dashboard. Cada fila nombra la prueba que la ejerce; lo que no tiene prueba aparece en «Límites».

## Activos y amenazas principales

| Amenaza | Control | Evidencia |
|---|---|---|
| Un tenant lee o escribe datos de otro | `tenant_id` en toda clave primaria; el tenant sale de la credencial; token de otro tenant → `403` idéntico a tenant inexistente | `test_a_tenant_token_never_works_on_another_tenant` (15 rutas), `test_data_never_crosses_tenants`, `test_credential_decides_scope_not_the_payload` |
| Agente suplantando a otro tenant/agente | Credencial `sak_` ligada a (tenant, agente); lote/cabeceras/eventos deben coincidir; intento auditado | `test_credential_decides_scope_not_the_payload` |
| Reutilización de una petición capturada | Ventana de `X-ShadowAPI-Timestamp` (±300 s) + `Idempotency-Key` = `batch_id` + dedupe por `event_id` | `test_replay_window_and_idempotency_key`, `test_idempotent_replay_does_not_double_count` |
| Filtración de PII/credenciales hacia el SaaS | El agente nunca envía `Authorization`/cookies, plantilla rutas, solo nombres de query, HMAC por tenant, cuerpos solo con opt-in y redactados; el servidor redacta de nuevo y no persiste cuerpos por defecto | tests de `normalize`/`redact` (Go), `test_stored_payload_has_no_bodies_by_default`, `saas_demo.py` («no credential, e-mail or token reached the SaaS») |
| Hallazgos que expongan valores | Los hallazgos contienen rutas/tipos/categorías, no valores; los motivos de rechazo no repiten el valor ofensivo | `test_extra_sensitive_fields_are_critical_and_alert_slack`, `test_partial_acceptance_reports_reasons_without_echoing_values` |
| Robo de credenciales de la base de datos | Solo SHA-256 de secretos de 256 bits; secretos mostrados una vez; claves de política/webhook derivadas, no almacenadas | `test_tenant_token_is_shown_once_and_stored_hashed`, `test_enrollment_returns_secrets_once_and_never_lists_them` |
| Política maliciosa o alterada llegando al agente | HMAC por agente sobre el spec exacto; anti-rollback por versión; caducidad; revocación; ámbito tenant/agente; `mask_field`/tipos desconocidos rechazados | `policy_test.go`, `test_signature_is_bound_to_tenant_and_agent_key` |
| Bloqueo/enmascarado en línea manipulado o evadido | Solo políticas firmadas del tenant; enmascarado que falla cerrado; el proxy no usa proxies de entorno ni filtra URLs; el servicio nunca recibe lo bloqueado | `enforce_test.go` (`TestMaskingFailsSecure`, `TestBlockPolicyStopsTheRequestBeforeTheService`), `saas_demo.py` |
| Bloqueo automático por falso positivo | El motor nunca confirma; las mitigaciones nacen como borrador; modo `monitor` por defecto; agente pasivo no puede declararse `enforcing` | `test_repeated_violations_escalate_…`, `test_mitigation_state_is_honest_about_passive_agents`, `TestPolicyClientRequiresV1KeyAndHonestEnforcement` |
| Abuso de recursos | Límite de cuerpo (streaming), nº de eventos, rate limit por agente, cuota mensual por plan, buffer acotado en el agente | `test_body_size_and_event_count_limits`, `test_per_agent_rate_limit`, `test_growth_quota_is_enforced_centrally`, `pipeline_test.go` |
| SSRF vía integraciones | Slack solo `https://hooks.slack.com` (sin userinfo ni puerto) | `test_settings_validation_and_slack_rules` |
| Inyección de fórmulas en exportaciones | Celdas CSV neutralizadas | `test_audit_log_and_csv_export_is_formula_safe` |
| Escalada de privilegios dentro del tenant | Roles `viewer < analyst < admin`; `ci` aislado a contratos; matriz probada | `test_rbac_matrix`, `test_ci_token_can_publish_contracts_but_nothing_else` |
| Webhook CI falsificado | HMAC del cuerpo / token por tenant, comparación en tiempo constante, rotación; plan sin CI → `403` indistinguible | `test_ci_webhook_github_and_gitlab` |
| Dashboard: XSS / clickjacking | React escapa por defecto (sin `dangerouslySetInnerHTML`); CSP estricta, `frame-ancestors 'none'`, token solo en `sessionStorage` | cabeceras verificadas sobre la imagen Docker |
| Suplantación mediante SSO (tokens falsificados, alg=none, confusión de clave, audiencia/tenant ajenos) | Solo RS256/ES256 validados contra el JWKS configurado; `iss`/`aud`/`exp` obligatorios; rol solo por grupo explícito; token válido únicamente para el tenant de esa configuración | `test_saas_oidc.py` (39), flujo en navegador real |
| Documentos hostiles (bombas YAML/`$ref`, anidamiento) y entradas aleatorias | Sin alias YAML, profundidad y expansión acotadas, jamás 5xx | `test_saas_fuzz.py`, 6 fuzzers Go |
| Pérdida de telemetría por caída larga del SaaS / reinicio del agente | Spool atómico 0600/0700, presupuesto y caducidad, solo eventos ya filtrados | `spool_test.go`, `pipeline/spool_test.go`, `agent_smoke.py` |
| Retención excesiva / derecho de supresión | Retención por tenant, poda periódica, `DELETE /principals/{ref}` | `test_retention_prunes_old_events`, `test_right_to_erasure_by_pseudonym` |

## Qué se registra
Auditoría (`saas_audit_log`): alta de tenants/agentes/tokens, rotaciones, revocaciones, cambios de ajustes e integraciones, contratos, decisiones sobre incidentes y drift, todo el ciclo de políticas (incluidos acks de agentes), supresiones y violaciones de ámbito. Nunca registra secretos, valores de PII ni cuerpos (verificado: `test_secrets_never_appear_in_responses_or_audit`).

## Límites (lo que NO está cubierto)
- SSO solo OIDC (sin SAML/SCIM); la MFA es la del IdP. Los tokens `sat_` son bearer de larga duración: guárdalos como secretos. La revocación de un usuario en el IdP surte efecto al caducar su ID token.
- La confidencialidad de la seudonimización depende de proteger `AGENT_PSEUDONYM_KEY`; es seudonimización, no anonimización.
- `SAAS_SECRET_KEY` es un secreto maestro único: su rotación invalida firmas y webhooks (re-enrolamiento). No hay KMS/HSM ni rotación escalonada.
- No hay protección anti-DoS de red; el rate limit por agente es en memoria y por proceso (con varias réplicas el límite efectivo se multiplica).
- Sin pruebas de penetración independientes. El fuzzing propio (Go + Hypothesis) cubre los parsers y validadores, no la infraestructura ni la lógica de negocio completa. El spool del agente no está cifrado.
- El enforcement real exige desplegar el agente como proxy en línea (o integrar un componente que consulte `/decide`); el proxy es HTTP/1.x, no termina TLS y solo enmascara JSON acotado (falla cerrado con `502`). No hay protección contra un servicio que se salte el proxy: la red debe forzar que el tráfico pase por él.
