# Contrato de eventos agente → SaaS (v1.0)

Implementación de referencia: [`detector/internal/contract/event.go`](../detector/internal/contract/event.go). La forma serializada exacta está fijada por un test *golden* (`TestSerialisationIsDeterministicAndGolden`): cambiar el contrato obliga a cambiar el test y a decidir la versión.

El agente no conoce ni importa nada del SaaS; el SaaS solo necesita este documento.

## Versionado y compatibilidad

- `schema_version = "<mayor>.<menor>"`. Este agente emite `1.0`.
- Dentro de una versión mayor solo se **añaden** campos opcionales; nunca se eliminan ni cambian de tipo.
- Un receptor debe aceptar cualquier menor de una mayor que conozca e **ignorar campos desconocidos** (probado en `TestForwardCompatibility`). Una mayor distinta se rechaza.
- Un cambio incompatible exige `2.0` y un endpoint `/v2/…`.

## Transporte (`transport = v1`)

`POST {AGENT_SAAS_URL}/v1/events` con un **lote** (`Batch`). *El endpoint receptor pertenece a la Fase 2; hasta entonces el modo por defecto es `legacy`* (ver más abajo).

| Cabecera | Significado |
|---|---|
| `Authorization: Bearer <clave de agente>` | Autenticación del agente (rotable, ver configuración) |
| `X-ShadowAPI-Tenant`, `X-ShadowAPI-Agent` | Ámbito declarado; el SaaS debe comprobar que coinciden con la credencial y con el cuerpo |
| `X-ShadowAPI-Schema` | Versión del contrato |
| `X-ShadowAPI-Timestamp` | Segundos Unix del envío; el SaaS debe acotar una ventana (anti-replay) |
| `Idempotency-Key` | `batch_id`; **estable entre reintentos** del mismo lote. El SaaS debe deduplicar por `batch_id` (y/o por `event_id`) |

Respuestas: `2xx` éxito; `408/429/5xx` reintentable (respeta `Retry-After`); `401/403` fallo de credencial (no se reintenta); otros `4xx`/`3xx` descartan el lote (no se siguen redirecciones).

```json
{
  "schema_version": "1.0",
  "batch_id": "uuid",
  "tenant_id": "tenant-1",
  "agent_id": "agent-1",
  "sent_at": "2026-11-06T14:30:01.000Z",
  "events": [ /* Event */ ]
}
```

## Evento `http.transaction`

```json
{
  "schema_version": "1.0",
  "event_id": "123e4567-e89b-42d3-a456-426614174000",
  "event_type": "http.transaction",
  "tenant_id": "tenant-1",
  "agent_id": "agent-1",
  "observed_at": "2026-11-06T14:30:00.000Z",
  "request_id": "opcional",
  "trace_id": "opcional",
  "direction": "inbound | outbound | unknown",
  "source": "ebpf | gateway | …",
  "observation_mode": "passive | proxy",
  "service": { "name": "orders-api", "environment": "production" },
  "request": {
    "method": "GET",
    "host": "orders.internal",
    "route": "/api/orders/{id}",
    "query_keys": ["limit", "page"],
    "headers": { "content-type": "application/json" },
    "body_size": 0,
    "object_refs": [{ "segment": 3, "ref": "<hmac 128 bit hex>" }]
  },
  "response": { "status_code": 200, "content_type": "application/json", "body_size": 512 },
  "timing": { "duration_ms": 24 },
  "identity": { "principal_ref": "<hmac 128 bit hex>", "pseudonym_key_id": "k1" },
  "security_metadata": {
    "sensitive_data_captured": false,
    "credentials_in_query": false,
    "bola": { "violation": true, "rule": "/users/{id}", "param": "id", "claim": "sub", "learned": false }
  }
}
```

### Qué se envía y qué no

| Campo | Origen real | Notas |
|---|---|---|
| `tenant_id`, `agent_id`, `service.*`, `direction`, `observation_mode` | **Configuración del agente** (`AGENT_*`), nunca del tráfico | Identidad de confianza; el evento no puede cambiarla |
| `event_id`, `observed_at` | Agente (UUID v4 aleatorio; reloj de la fuente si es plausible, si no el del agente) | Un reloj de fuente fuera de [-7 días, +5 min] se sustituye |
| `request.route` | Ruta **plantillada**: números, UUID, ObjectId de 24 hex, segmentos con `@`/`%40` y tokens alfanuméricos opacos ≥ 20 caracteres → `{id}` | Nunca incluye query ni fragmento |
| `request.query_keys` | Solo **nombres** de parámetros, ordenados y sin duplicados | Los valores se descartan antes de cualquier otra operación |
| `request.headers` | Solo los de `AGENT_HEADER_ALLOWLIST` (por defecto `content-type`, `accept`) | `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, … están **prohibidos** aunque se pongan en la lista (configuración inválida y filtrado en tiempo de ejecución, y rechazo en `Validate`) |
| `request.object_refs`, `identity.principal_ref` | HMAC-SHA256 con clave **derivada por tenant**, truncado a 128 bits | **Seudonimización, no anonimización**: quien tenga la clave puede recalcular la referencia de un identificador conocido. Separación de dominios (`principal` ≠ `object`). `pseudonym_key_id` identifica la generación de clave (rotación). Sin clave configurada no se emiten |
| `response` | Solo si la fuente conoce el estado | La sonda eBPF solo ve la petición: `response` se **omite** (no se inventa) |
| `request_id`, `trace_id`, `timing` | Solo si la fuente los aporta | La sonda eBPF no los aporta hoy |
| `body_size` | Bytes de cuerpo **observados** por el agente | Cota inferior si la fuente trunca (eBPF: 512 B en total) |
| `body_sample` | **Solo con `AGENT_CAPTURE_BODIES=true`** | Redactado (campos sensibles, JWT, bearer, email, tarjetas con Luhn) y truncado; marca `sensitive_data_captured=true` y cuenta `redactions` |
| `security_metadata.bola` | Heurística local | **Indicio**, no vulnerabilidad confirmada. No contiene valores de identidad ni de objeto |

`observation_mode` describe cómo se observa el tráfico; **ninguno de los dos modos implica capacidad de bloqueo**. El agente de la Fase 1 no bloquea ni modifica tráfico.

## Modo `legacy` (compatibilidad)

El control plane actual (`control-plane/app/ingest.py`) acepta un formato anterior en `POST /events`. El adaptador `transport.LegacySink` lo alimenta **desde el evento ya filtrado**: `path` = ruta plantillada (ya no la cruda), `subject` = `principal_ref`, motivo BOLA sin valores, cuerpos solo si la captura está activada. Es el modo por defecto para no romper el stack existente; se retirará cuando el SaaS ingiera el contrato v1 (Fase 2).

## Validación

`Event.Validate()` / `Batch.Validate()` comprueban versión, UUID en minúsculas, identificadores (`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`), marca temporal RFC 3339, enumeraciones, método en mayúsculas, ruta absoluta sin query/espacios (≤ 2048), límites (≤ 64 claves de query, ≤ 32 cabeceras, ≤ 16 `object_refs`, muestras ≤ 64 KiB), cabeceras prohibidas, referencias hexadecimales de 128 bits y que todos los eventos de un lote pertenezcan al tenant y agente del lote. El agente valida cada evento antes de encolarlo; el SaaS debe validar de nuevo.
