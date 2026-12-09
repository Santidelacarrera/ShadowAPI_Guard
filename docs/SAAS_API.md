# API SaaS v1 — referencia

Base: `/v1`. Autenticación: ver [SAAS_ARCHITECTURE.md](SAAS_ARCHITECTURE.md#modelo-multi-tenant). Todas las respuestas llevan `Cache-Control: no-store`. Errores comunes: `401` credencial ausente/ inválida, `403` rol insuficiente o tenant ajeno/suspendido, `402` función no incluida en el plan, `422` validación, `429` límite.

Roles: `viewer` lectura · `analyst` + triage (aceptar, decidir incidentes) · `admin` + gestión · `ci` solo publicar contratos.

## Agente

| Método y ruta | Descripción |
|---|---|
| `POST /v1/events` | Lote del contrato v1 (ver [event-contract-v1.md](event-contract-v1.md)). `202` aceptado (parcial posible: `rejected[]` con motivos sin valores), `200` si el `batch_id` ya se procesó, `403 scope_mismatch`, `413`, `422`, `429 quota_exceeded` |
| `GET /v1/agent/policies` | Envelope firmado con las políticas vigentes para ese agente + lápidas de revocadas |
| `POST /v1/agent/policies/ack` | `{policy_id, version, state: received\|applied\|rejected\|unsupported, enforced, detail}` |

## Plataforma (`X-API-Key`)

`POST /v1/admin/tenants` (devuelve el token admin una sola vez) · `GET /v1/admin/tenants` · `PATCH /v1/admin/tenants/{id}` (`plan`, `status`, `name`).

## Tenant — control

| Ruta | Rol | Notas |
|---|---|---|
| `GET /tenants/{t}/me` | cualquiera | rol, plan, funciones |
| `POST/GET /tenants/{t}/agents`, `POST …/{a}/rotate`, `DELETE …/{a}` | admin (GET: viewer) | enrolamiento: devuelve `api_key` y `policy_key` **una vez** |
| `POST/GET /tenants/{t}/tokens`, `DELETE …/{id}` | admin | |
| `GET/PUT /tenants/{t}/settings` | viewer/admin | `store_body_samples`, `event_retention_days`, `bola_ignore_principals` |
| `PUT/DELETE /tenants/{t}/integrations/slack` | admin | solo `https://hooks.slack.com/…`; plan con `slack` |
| `GET /tenants/{t}/usage` | viewer | consumo vs plan |
| `PUT/GET/DELETE /tenants/{t}/integrations/oidc` | admin | `sso` (Enterprise). `{issuer, audience, jwks_url, role_claim, role_map, default_role, enabled}`; quitar la configuración revoca todas las sesiones SSO |
| `PUT/GET/DELETE /tenants/{t}/integrations/saml` | admin | `sso`. `{idp_entity_id, sso_url, idp_certs[1..3 PEM], sp_entity_id, acs_url, role_attribute, role_map, default_role, enabled, return_url, slo_url?, idp_slo_url?}`; borrarla revoca todas las sesiones SAML |
| `POST /tenants/{t}/integrations/scim/token`, `GET`/`DELETE …/integrations/scim` | admin | `sso`. Activa/rota el token SCIM (se muestra una vez) / estado / desactiva |
| `GET/POST/PUT/PATCH/DELETE /tenants/{t}/scim/v2/Users[/{id}]` y `…/Groups[/{id}]`, `ServiceProviderConfig`, `ResourceTypes` | token `scim_…` | SCIM 2.0 |
| `PUT /tenants/{t}/integrations/scim/group-roles` | admin | `{role_map}`: grupos SCIM → rol; con mapa no vacío los grupos son la única fuente de roles |
| `POST /v1/auth/saml/{t}/slo` | público (firma SAML) | `LogoutRequest` firmado del IdP: revoca las sesiones de ese NameID |
| `GET /v1/auth/sso/methods?tenant=`, `GET /v1/auth/saml/{t}/login`, `GET …/metadata`, `POST …/acs`, `POST /v1/auth/logout` | público | flujo SAML; `404` uniforme si no hay SSO |
| `GET /v1/auth/oidc/config?tenant=` | público | solo `{issuer, client_id}`; tenant inexistente, suspendido o sin SSO responden igual (`404`) |
| `GET /tenants/{t}/audit?format=json\|csv` | admin | CSV requiere `audit_export`; celdas neutralizadas contra inyección de fórmulas |
| `GET /tenants/{t}/ci/webhook-secret`, `POST …/rotate` | admin | `ci_integration` |
| `DELETE /tenants/{t}/principals/{principal_ref}` | admin | derecho de supresión por seudónimo |

## Tenant — análisis

| Ruta | Rol | Función del plan |
|---|---|---|
| `GET /overview` | viewer | `dashboard` — KPIs, serie 24 h, postura (puntuación con penalizaciones desglosadas) |
| `GET /events` | analyst | eventos almacenados (sin cuerpos por defecto) |
| `GET /inventory?service&classification&include_noise` | viewer | `inventory`. Cada fila: `classification`, `audit_tag` («Shadow API» / «Contrato Oficial»…), `ui.method_badge` (GET emerald, POST blue, PUT amber, PATCH violet, DELETE red), `ui.tag_tone` |
| `POST /inventory/accepted` | analyst | marcar un endpoint como aceptado |
| `GET /openapi?scope=shadow\|all&service` | viewer | `openapi_reconstruction` |
| `GET /incidents`, `GET /incidents/{id}` | viewer | `bola_engine`. Detalle: `signals`, `timeline[]` (`outcome`, `local_rule_violation`, `tone`) y `mitigation` (estado **real**: `proposed`, `published`, `monitoring_only`, `enforced`, `not_enforceable`, `revoked`, `expired`) |
| `POST /incidents/{id}/decision` | analyst | `confirm \| dismiss \| reopen` |
| `POST /incidents/{id}/mitigation` | admin | `mitigation`. Crea un **borrador** (`rate_limit`, `block_principal`, `block_route`) |
| `POST /contracts` · `POST /contracts/webhook` · `GET /contracts` | admin o `ci` · firma HMAC/token · viewer | `ci_integration` / `spec_drift` |
| `GET /drift?status&severity&kind` | viewer | `spec_drift` |
| `GET /drift/{id}/diff` | viewer | filas `path / expected_type / observed_type / status (same\|extra\|missing\|type_changed) / pii / sensitive / highlight` |
| `POST /drift/{id}/status`, `POST /drift/evaluate` | analyst | |
| `GET /data-protection/classification?route` | viewer | `data_classification` |
| `POST /data-protection/masking-proposal` | admin | `advanced_policies`; crea borrador `mask_field` |
| `GET/POST /policies`, `POST /policies/{id}/versions\|publish\|revoke\|rollback` | viewer / admin | `advanced_policies` |
| `GET /reports/security?format=json\|md` | viewer | `reports` (CISO) |

### Contrato de contratos (CI/CD)

```json
POST /v1/tenants/acme/contracts
{ "service": "orders-api", "version": "2.4.0", "source_ref": "<sha o URL del pipeline>", "spec": { "openapi": "3.0.3", "…": "…" } }
```

`spec` puede ser el objeto OpenAPI o su texto JSON/YAML. Publicar el mismo contenido de nuevo es idempotente (`duplicate: true`). Una versión nueva **sustituye** a la anterior y cierra sus hallazgos abiertos. Webhook: `POST /v1/tenants/{t}/contracts/webhook` con `X-Hub-Signature-256: sha256=HMAC_SHA256(secreto, cuerpo)` (estilo GitHub) o `X-Gitlab-Token: <secreto>`. Ejemplos listos: [ci/github-actions.yml](ci/github-actions.yml), [ci/gitlab-ci.yml](ci/gitlab-ci.yml).

### Tipos de Specification Drift

`new_endpoint`, `undeclared_method`, `new_parameter`, `undeclared_status`, `extra_response_field`, `unexpected_sensitive_data` (crítico/alto), `new_request_field`, `missing_field` *(incompatible)*, `type_change` *(incompatible)*, `required_change` *(incompatible)*, `format_change`. Las ausencias exigen ≥ 5 muestras de cuerpo.
