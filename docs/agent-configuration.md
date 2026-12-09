# Agente Go (`detector`) — configuración, operación y límites

Todo se configura por variables de entorno y se **valida al arrancar**: si algo crítico es inválido el proceso imprime *todos* los problemas y termina con código 2 sin abrir el puerto. Valores por defecto seguros: cuerpos desactivados, solo `content-type`/`accept`, sin identidad si no hay clave, TLS obligatorio salvo loopback.

## Identidad (obligatoria)

| Variable | Por defecto | Descripción |
|---|---|---|
| `AGENT_TENANT_ID` | — (**requerida**) | Tenant al que pertenece este agente. Se estampa en cada evento; el tráfico no puede cambiarlo |
| `AGENT_ID` | — (**requerida**) | Identificador del agente/instancia (p. ej. nombre del pod) |
| `AGENT_SERVICE_NAME`, `AGENT_ENVIRONMENT` | vacío | Metadatos de servicio (un valor por agente) |
| `AGENT_MODE` | `passive` | `passive` \| `proxy`: cómo se observa el tráfico. **No habilita bloqueo** |
| `AGENT_DIRECTION` | `unknown` | `inbound` \| `outbound` \| `unknown`; la sonda no puede saberlo, lo declara el operador |

## Transporte

| Variable | Por defecto | Descripción |
|---|---|---|
| `AGENT_TRANSPORT` | `legacy` | `legacy`: `POST {CONTROL_PLANE_URL}/events` (formato actual). `v1`: contrato versionado a `{AGENT_SAAS_URL}/v1/events` |
| `CONTROL_PLANE_URL` | `http://localhost:8000` | Destino en modo `legacy` |
| `AGENT_SAAS_URL` | — | Destino en modo `v1` (requerida) |
| `AGENT_API_KEY` / `AGENT_API_KEY_FILE` | — (`API_KEY` como respaldo en `legacy`) | Credencial. El archivo se relee cada ≤ 30 s: **rotación sin reinicio**. En Unix el archivo debe ser `0600` |
| `AGENT_ALLOW_INSECURE_TRANSPORT` | `false` | Sin esto, `http://` solo se acepta hacia loopback; la URL no puede llevar credenciales |
| `AGENT_TLS_CA_FILE` | — | CA privada adicional (se suma a las del sistema). **No existe opción para desactivar la validación del certificado** |
| `AGENT_TLS_CLIENT_CERT_FILE` / `_KEY_FILE` | — | mTLS (ambas o ninguna). TLS ≥ 1.2 |
| `AGENT_REQUEST_TIMEOUT` | `10s` | Por intento (1 s–2 min) |
| `AGENT_MAX_ATTEMPTS` | `5` | Intentos por lote (1–20) |
| `AGENT_BACKOFF_BASE` / `AGENT_BACKOFF_MAX` | `200ms` / `10s` | Backoff exponencial con jitter completo; se respeta `Retry-After` hasta `BACKOFF_MAX` |

## Buffer y envío

| Variable | Por defecto | Descripción |
|---|---|---|
| `AGENT_QUEUE_SIZE` | `10000` | Eventos en memoria como máximo. Lleno ⇒ el evento **se descarta y se cuenta** (`events_dropped_total{reason="queue_full"}`) y el intake responde `503 Retry-After: 1` si no aceptó ninguno |
| `AGENT_WORKERS` | `2` | Workers de envío concurrentes (1–32): es el único paralelismo |
| `AGENT_BATCH_MAX_EVENTS` / `AGENT_BATCH_MAX_BYTES` | `200` / `1 MiB` | Límites de lote |
| `AGENT_FLUSH_INTERVAL` | `500ms` | Un lote parcial se envía como mucho tras este tiempo |
| `AGENT_SHUTDOWN_TIMEOUT` | `15s` | Plazo para vaciar el buffer al apagar; lo no entregado se **cuenta y se registra** |

Cota de memoria: `QUEUE_SIZE + WORKERS × BATCH_MAX_EVENTS` eventos (cada uno ≤ 192 KiB serializado, normalmente < 2 KiB sin cuerpos).

## Privacidad

| Variable | Por defecto | Descripción |
|---|---|---|
| `AGENT_HEADER_ALLOWLIST` | `content-type,accept` | Cabeceras de petición que pueden viajar. Si incluye `authorization`, `cookie`, `set-cookie`, `x-api-key`, … el arranque falla |
| `AGENT_CAPTURE_BODIES` | `false` | **Opt-in.** Envía muestras de cuerpo redactadas. Requerido por la inferencia de esquemas del control plane actual (compose y k8s lo activan explícitamente) |
| `AGENT_MAX_BODY_BYTES` | `8192` | Tope de cada muestra (64 B–64 KiB) |
| `AGENT_PSEUDONYM_KEY` / `_FILE` | — | ≥ 32 bytes aleatorios en hex o base64. Sin ella no se emiten `principal_ref` ni `object_refs` (se avisa en el log) |
| `AGENT_PSEUDONYM_KEY_ID` | `k1` | Etiqueta de la generación de clave; cámbiala al rotar la clave |
| `AGENT_OBJECT_REFS` | `true` | Referencias seudonimizadas de los segmentos dinámicos |

Rotación de clave de seudonimización: poner la nueva clave y un nuevo `KEY_ID` ⇒ las referencias nuevas no correlacionan con las antiguas (el SaaS debe tratar `pseudonym_key_id` como parte de la identidad de la referencia). La clave por tenant se deriva con HMAC del `AGENT_TENANT_ID`.

## Spool en disco (opcional)

Sin spool, los eventos que no se pueden entregar tras el presupuesto de reintentos se cuentan como `failed` y los que quedan en memoria al vencer el plazo de apagado como `dropped`. Con spool se **escriben a disco** y se reenvían cuando el SaaS vuelve, también tras un reinicio.

| Variable | Por defecto | Descripción |
|---|---|---|
| `AGENT_SPOOL_DIR` | — (desactivado) | Directorio del spool. Se crea `0700`; en Unix se **rechaza** si es accesible a grupo/otros |
| `AGENT_SPOOL_MAX_MB` | `256` | Presupuesto de disco (1–65536 MiB). Al llenarse se expulsan los lotes **más antiguos** y se cuentan |
| `AGENT_SPOOL_MAX_AGE` | `24h` | Antigüedad máxima (1 min–30 d); lo caducado se borra y se cuenta |
| `AGENT_SPOOL_REPLAY_INTERVAL` | `15s` | Cadencia del reenvío (da prioridad al tráfico en vivo: no reenvía si el buffer supera el 50 %) |

Garantías: solo se escribe lo que ya pasó la frontera de privacidad (referencias seudónimas, rutas plantilladas, muestras redactadas); archivos `0600`; escritura atómica (temporal + `rename`, `fsync`); líneas corruptas se omiten y se cuentan; un lote rechazado para siempre por el SaaS (`4xx` distinto de autenticación) se descarta, y un fallo de credenciales **conserva** la cola. Solo se guarda en spool lo reintentable: un `400` no se acumula. Métricas: `events_spooled_total`, `events_replayed_total`, `spool_lost_total{reason=full|expired|corrupt|too_big|rejected}`, `spool_batches`, `spool_bytes`. Invariante: `observado = rechazado + (enviado − reenviado) + fallido + descartado + en_spool + en_buffer`. **El spool no está cifrado**: protege el volumen (cifrado de disco, montaje restringido). Verificado en un proceso real en Linux (`scripts/agent_smoke.py`): caída del SaaS → spool `0600/0700` → apagado → reinicio → reenvío → disco vacío.

## Intake (lo que recibe de sondas/gateways)

| Variable | Por defecto | Descripción |
|---|---|---|
| `LISTEN_ADDR` | `:8081` | Dirección de escucha. Expón solo en loopback / red interna |
| `AGENT_INTAKE_TOKEN` / `_FILE` | — | Si se define, `POST /events` y `GET /rules` exigen `Authorization: Bearer <token>`. **La sonda Rust actual no lo envía**, por lo que está desactivado por defecto |
| `AGENT_INTAKE_MAX_BYTES` / `_MAX_EVENTS` / `_MAX_PATH_BYTES` | `8 MiB` / `5000` / `4096` | Límites por petición |
| `AGENT_LOG_LEVEL` | `info` | `debug`\|`info`\|`warn`\|`error` |

Variables heredadas sin cambios: `BOLA_RULES_FILE`, `JWT_HS256_SECRET`, `JWKS_URL`, `BOLA_LEARN`, `LEARN_STATE_FILE`, `API_KEY`.

Formato de entrada (`InEvent`, retrocompatible): los campos antiguos más, opcionalmente, `headers`, `content_type`, `request_id`, `trace_id`, `duration_ms`.

## Políticas de mitigación (fase 8, opcional)

Solo con `AGENT_TRANSPORT=v1`. El agente consulta `GET /v1/agent/policies`, **verifica la firma** (HMAC por agente), aplica anti-rollback, caducidad y revocación, y responde con acuses honestos. Ver [SAAS_ARCHITECTURE.md](SAAS_ARCHITECTURE.md).

| Variable | Por defecto | Descripción |
|---|---|---|
| `AGENT_POLICY_ENABLED` | `false` | Activa el cliente de políticas (requiere `v1` y clave) |
| `AGENT_POLICY_KEY` / `_FILE` | — | La `policy_key` entregada al enrolar el agente (≥ 32 caracteres) |
| `AGENT_POLICY_INTERVAL` | `30s` | Sondeo (2 s–1 h) con jitter |
| `AGENT_ENFORCEMENT` | `false` | Declara que un componente **en línea** actúa sobre `/decide`. Exige `AGENT_POLICY_ENABLED=true` y `AGENT_MODE=proxy`; si no, el arranque falla |

Sin `AGENT_ENFORCEMENT` el agente es pasivo: sus acuses llevan `enforced=false` y `/decide` devuelve `monitor` (nunca `block`) aunque una política sea de modo `enforce`. Tipos soportados: `block_route`, `block_principal`, `rate_limit`; `mask_field` solo con el proxy en línea (ver abajo): un agente pasivo lo reporta `unsupported`.

### Proxy de enforcement en línea (opt-in)

El agente **nunca** se convierte en proxy por sí solo. Para aplicar políticas de verdad hay que ponerlo delante del servicio y declararlo:

| Variable | Por defecto | Descripción |
|---|---|---|
| `AGENT_PROXY_LISTEN` | — | Dirección donde escucha el proxy (p. ej. `:8082`); requiere `AGENT_MODE=proxy` y distinta de `LISTEN_ADDR` |
| `AGENT_PROXY_UPSTREAM` | — | Servicio protegido (`http(s)://…`, sin credenciales) |
| `AGENT_PROXY_MAX_BODY_BYTES` | `1 MiB` | Tope de cuerpo para enmascarar/capturar (1 KiB–16 MiB) |

Con `AGENT_POLICY_ENABLED=true` y `AGENT_ENFORCEMENT=true`, cada petición se decide **antes** de llegar al servicio: `block_route`/`block_principal` → `403`, `rate_limit` → `429` + `Retry-After`; los `mask_field` en modo `enforce` reescriben las respuestas JSON (`"[MASKED]"`, rutas tipo `user.email`, `items[].cost`). Las políticas en modo `monitor` nunca bloquean. **Falla cerrado**: si aplica un enmascarado y la respuesta no se puede enmascarar de forma fiable (JSON inválido, comprimida, mayor que el tope) el cliente recibe `502`, no datos sin enmascarar. El proxy pide `Accept-Encoding: identity` al servicio, no usa proxies de entorno, no filtra URLs en errores y observa también lo que rechaza (estado real, `source=agent-proxy`) por el mismo pipeline de privacidad. Probado de extremo a extremo en `scripts/saas_demo.py` (el servicio nunca ve la petición bloqueada).

Endpoints adicionales: `POST /decide` (`{method, path|route, principal_ref|subject}` → `{action: allow|monitor|block|rate_limit, policy_id, enforced, reason}`; `subject` se seudonimiza localmente y solo vive en memoria) y `GET /policies` (políticas vivas, sin firmas). Ambos respetan `AGENT_INTAKE_TOKEN`. Métricas: `policy_decisions_total{action}`, `policy_rejected_total{reason}`, `policy_sync_total{result}`, `policies_active`.

## Endpoints

`GET /healthz` · `GET /metrics` (Prometheus) · `GET /rules` · `POST /events` · `POST /decide` · `GET /policies` (los dos últimos solo con políticas activas).

## Métricas (`/metrics`)

`shadowapi_agent_` + `events_observed_total`, `events_normalized_total`, `events_rejected_total{reason}`, `events_sent_total`, `events_failed_total`, `events_dropped_total{reason=queue_full|closed|shutdown}`, `send_retries_total`, `batches_sent_total`, `transport_errors_total{kind=connect|timeout|tls|status|auth|other}`, `security_events_total{kind=bola_violation}`, `send_duration_seconds` (histograma), `buffer_events`, `buffer_capacity_events`, `uptime_seconds`.

Invariante (verificada en los tests del pipeline): `observado = rechazado + enviado + fallido + descartado + en_buffer`. Los errores de configuración no tienen contador porque abortan el arranque (código de salida 2).

## Logs

JSON por `stderr` (`log/slog`). Campo `stream`: `ops` (ciclo de vida, reintentos, lotes abandonados) o `security` (indicios BOLA, solo con referencias seudonimizadas y nombres de regla). Nunca se registran credenciales, cabeceras, query strings, cuerpos ni identidades en claro; los errores de transporte llevan solo tipo y código HTTP.

## Apagado ordenado

`SIGINT/SIGTERM` ⇒ (1) se cierra el intake, (2) `pipeline.Shutdown` deja de aceptar y vacía el buffer hasta `AGENT_SHUTDOWN_TIMEOUT`, cancelando los reintentos al vencer, (3) se guarda el estado del Learner, (4) se registra `agent stopped` con los eventos no entregados.

## Límites conocidos de la Fase 1

- **Spool opcional y sin cifrar**: sin `AGENT_SPOOL_DIR`, los eventos en memoria se pierden si el proceso muere sin apagado ordenado (SIGKILL, OOM). Con spool también se pierde lo que estaba solo en memoria en ese instante (el spool recibe lo que ya agotó reintentos o lo que queda al apagar, no cada evento al llegar).
- **Entrega al menos una vez** con idempotencia por `batch_id`/`event_id`; el SaaS (Fase 2) debe deduplicar. El modo `legacy` no deduplica.
- El endpoint `/v1/events` aún no existe en el backend; el modo `v1` se verifica solo contra servidores de prueba.
- La redacción es por patrones (ver `internal/redact`): no detecta nombres ni direcciones en texto libre. El control plane vuelve a redactar.
- La captura (Rust) sigue limitada a HTTP/1.x y a 512 B por petición; el agente Go no modifica ni bloquea tráfico.
