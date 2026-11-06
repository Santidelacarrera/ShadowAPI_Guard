# Plataforma SaaS — arquitectura (fases 2 a 11)

Este documento describe lo que **existe y está probado** tras las fases 2 a 11. Para el agente Go (fases 0-1) ver [AUDIT_PHASE0.md](AUDIT_PHASE0.md), [event-contract-v1.md](event-contract-v1.md) y [agent-configuration.md](agent-configuration.md).

```mermaid
flowchart LR
  P[Sonda eBPF / gateway] -->|POST /events| A
  subgraph agente[Agente Go: detector]
    A[intake + BOLA local] --> N[normalize + redact<br/>privacidad, HMAC por tenant] --> Q[(buffer acotado)] --> T[transport v1<br/>TLS, reintentos, idempotencia]
    PS[policy store<br/>firma, anti-rollback] --> D[/decide/]
  end
  T -->|"POST /v1/events (Bearer sak_…)"| I
  subgraph saas[Control plane SaaS: control-plane/app/saas]
    I[ingest_v1<br/>1 transacción por lote] --> INV[inventario + esquemas inferidos]
    I --> G[grafo principal→ruta→objeto<br/>incidentes BOLA]
    I --> DR[Specification Drift]
    I --> CL[clasificación de datos]
    POL[policies<br/>versionadas, firmadas, caducan] 
    API[API tenant /v1/tenants/&#123;t&#125;/…]
  end
  CI[GitHub Actions / GitLab CI] -->|contrato OpenAPI| API
  PS -->|"GET /v1/agent/policies + ack"| POL
  UI[Dashboard React + Tremor] --> API
```

## Qué hace cada fase y dónde vive

| Fase | Capacidad | Código | Verificado por |
|---|---|---|---|
| 2 Ingesta | `POST /v1/events`: auth de agente, ámbito por credencial, validación del contrato, aceptación parcial, idempotencia (`batch_id` + `event_id`), cuotas, límites, replay | `saas/ingest_v1.py`, `routes_agent.py`, `contract_v1.py` | `test_saas_ingest.py` (18), `test_contract_compat.py` |
| 3 Discovery | Inventario por tenant; clasificación `shadow / documented / accepted / undocumented`; ruido 404 excluido; badges por verbo | `saas/inventory.py` | `test_saas_discovery.py` |
| 4 OpenAPI | Reconstrucción 3.1 desde tráfico: path/query params, esquemas, `x-pii`, `required` = intersección | `inventory.build_openapi` | idem |
| 5 BOLA/IDOR | Grafo principal→ruta→objeto; señales `agent_rule_violation`, `ownership_conflict`, `enumeration`, `probing`; niveles `indication → evidence`; **`confirmed` solo por una persona** | `saas/bola.py` | `test_saas_bola.py` (16) |
| 6 Drift | Registro de contratos (CI/CD + webhooks firmados), 11 tipos de desviación, flag `breaking`/`sensitive`, diff para UI | `saas/drift.py`, `routes_tenant.py` | `test_saas_drift.py` (12) |
| 7 Data protection | Clasificación por marcador y por nombre, redacción servidor, cuerpos no persistidos por defecto, borrado por seudónimo, retención | `saas/classify.py`, `ingest_v1.py`, `retention.py` | `test_saas_drift.py`, `test_saas_ingest.py` |
| 8 Mitigación | Políticas versionadas, firmadas por agente, con caducidad, revocación, rollback y auditoría; agente Go las verifica y responde `/decide` | `saas/policies.py`, `detector/internal/policy` | `test_saas_policies.py` (27), `policy_test.go` |
| 9 Control plane | Tenants, planes/cuotas, agentes (enrolamiento, rotación, revocación), tokens con roles, Slack, auditoría, uso | `saas/routes_admin.py`, `plans.py`, `security.py` | `test_saas_controlplane.py` |
| 10 Dashboard | React + Tremor, tema oscuro, Geist/Inter | `dashboard/` | typecheck, build, vitest, revisión visual |
| 11 Hardening | Aislamiento por tenant, límites, rate limit por agente, cabeceras, retención, índices, bench, análisis estático | transversal | tests parametrizados de aislamiento, `bench_v1.py`, ruff/mypy/bandit |

Prueba de sistema completo (agente Go real + control plane real, sin Docker): `python scripts/saas_demo.py --check` (24 comprobaciones, una por capacidad).

## Modelo multi-tenant

- **Cada tabla lleva `tenant_id` en la clave primaria** (`saas/models.py`) y cada consulta filtra por el tenant que sale de la *credencial*, nunca del cuerpo ni de la URL sin comprobar.
- Tres tipos de credencial: operador de plataforma (`X-API-Key` = `API_KEY`), usuario de tenant (`Bearer sat_…`, roles `viewer < analyst < admin`, más `ci` solo para publicar contratos) y agente (`Bearer sak_…`, solo ingesta y políticas). Se guardan **solo sus SHA-256** (secretos de 256 bits) y se muestran una vez.
- Un token válido en el tenant equivocado da `403`, igual que un tenant inexistente: no se puede enumerar tenants (`test_a_tenant_token_never_works_on_another_tenant`, 15 rutas).
- Planes (`saas/plans.py`): **Growth** (5 M eventos/mes, descubrimiento, inventario, BOLA, Slack, dashboard, clasificación) y **Enterprise Core** (sin tope técnico: «ilimitado» sujeto a contrato; añade CI/CD, drift, políticas avanzadas, mitigación, reportes, exportación de auditoría). Cambiar de plan surte efecto al instante. **Los límites viven solo aquí**; el agente no sabe nada de planes.

## Decisiones de diseño que conviene conocer

1. **Una transacción por lote.** Eventos, inventario, esquemas, grafo, incidentes, drift y uso confirman juntos o nada. Los derivados se calculan **solo para eventos recién insertados**, así un reenvío (o un reinicio del agente) no duplica contadores. Verificado con PostgreSQL 16 y con hilos concurrentes.
2. **Los hallazgos nunca llevan valores**: rutas, tipos, nombres de campo, categorías. Los cuerpos que llegan se redactan otra vez en el servidor y solo se infiere forma; no se persisten salvo opt-in del tenant (`store_body_samples`).
3. **El motor BOLA no puede confirmar nada.** Un único acceso cruzado es un *indicio*; la *evidencia técnica* exige un acceso exitoso a un objeto ajeno **y** corroboración; *confirmada* es una decisión humana. Recursos compartidos (catálogos) no generan señal de propiedad ni de enumeración. Los principales de servicio se excluyen por configuración del tenant.
4. **Honestidad sobre bloqueo.** Una política publicada es un *dato* para un punto de aplicación. El agente pasivo responde `enforced=false` y el panel muestra «Solo monitoreo (sin bloqueo)»; el estado «Bloqueo aplicado» solo aparece cuando un agente en línea lo confirmó. Un agente no puede configurarse como `enforcing` sin `AGENT_MODE=proxy` + políticas activas. Las mitigaciones de incidentes nacen como **borrador** y las publica una persona. **Enforcement real**: el agente puede ejecutarse como proxy inverso en línea (`AGENT_PROXY_*`, opt-in) que bloquea, limita tasa y enmascara respuestas con las políticas firmadas, fallando cerrado (`detector/internal/enforce`; ver [agent-configuration.md](agent-configuration.md)).
5. **Políticas a prueba de manipulación**: HMAC por agente sobre los bytes exactos del spec; versiones solo crecen (anti-replay de versiones viejas); caducidad máxima de 30 días (24 h por defecto); revocación con lápida; falla cerrado si el servidor no tiene `SAAS_SECRET_KEY` (no sirve políticas sin firmar).
6. **Compatibilidad**: los endpoints legacy (`/events`, `/drift`, …) no se tocaron; el e2e de Compose original sigue pasando.

## Límites conocidos (no ocultos)

- **Enforcement**: solo existe donde se despliega el agente como proxy en línea (HTTP/1.x y respuestas JSON de hasta `AGENT_PROXY_MAX_BODY_BYTES`; sin WebSockets/streaming enmascarados, sin TLS terminado por el proxy: va detrás de tu terminación TLS). Un agente pasivo sigue sin poder bloquear nada. Todos los agentes de un tenant deben compartir `AGENT_PSEUDONYM_KEY` para que sus referencias de principal coincidan con las políticas.
- **Las referencias seudonimizadas no revelan orden**: la enumeración secuencial se aproxima por amplitud y proporción de denegaciones, no por ids consecutivos.
- **Procesamiento síncrono**: el análisis ocurre en la petición de ingesta (una transacción). Medido: ≈1 400 eventos/s en un solo proceso con SQLite (`scripts/bench_v1.py`, microbenchmark, **no** planificación de capacidad). Para volúmenes mayores el diseño admite escalar réplicas del control plane y mover el análisis a un worker; no está implementado.
- **Secretos del webhook CI** se derivan de `SAAS_SECRET_KEY` (no se almacenan); rotar esa clave maestra invalida webhooks y firmas de política de todos los tenants y obliga a re-enrolar agentes.
- **El dashboard** guarda el token en `sessionStorage` (por pestaña) y no implementa SSO/OIDC; es el cliente de la API, que es la frontera de seguridad.
- La inferencia de esquemas y el drift dependen de que el agente tenga `AGENT_CAPTURE_BODIES=true`; sin cuerpos solo hay inventario, parámetros y estados.
- Sin pruebas de carga contra PostgreSQL con volumen real, sin pruebas de penetración independientes.
