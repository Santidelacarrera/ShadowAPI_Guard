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

## Operación a escala, SSO y robustez

**Análisis asíncrono** (`ANALYSIS_MODE=async`, por defecto `sync`). La ingesta valida, guarda eventos, cuenta uso y encola una fila `saas_pending` por evento *nuevo*; un worker (`analysis.run_once`, lanzado por el lifespan) deriva inventario, esquemas, clasificación, grafo BOLA y drift **lote a lote y en orden de llegada** (la señal de propiedad juzga cada lote contra el estado *previo*; procesar lotes fusionados cambiaría el resultado, y una prueba lo comprueba: el resultado asíncrono es idéntico al síncrono). Reclama y aplica en **una transacción** con `FOR UPDATE SKIP LOCKED` (varios workers/réplicas sin pisarse; un fallo no deja rastro), reintenta 3 veces y descarta/cuenta el evento «venenoso» (`analysis_failures_total`) para no bloquear al tenant, y barre filas > 2 días. Las filas pendientes guardan las muestras de cuerpo **ya redactadas** y se borran al procesarse. El resumen del dashboard muestra el *backlog*; `/metrics` expone `shadowapi_v1_analysis_pending` y `_lag_seconds`.

**SSO (OIDC)** — `PUT /v1/tenants/{t}/integrations/oidc` (plan Enterprise, admin): emisor, `audience` (client id), `jwks_url` (https, en el host del emisor), `role_claim` y `role_map` (grupo del IdP → `viewer|analyst|admin`; `ci` no se puede conceder por SSO). El navegador hace code + PKCE contra el IdP (cliente público, sin secreto) y envía el ID token como `Bearer`; la API lo valida: solo RS256/ES256 **antes** de pedir ninguna clave (no `none`, no confusión RS256→HS256), `iss`/`aud` exactos, `exp` obligatorio, tokens ≤ 8 KiB, JWKS cacheado 10 min con refresco limitado a 1/min ante un `kid` desconocido, fallo cerrado si el IdP cae (las claves cacheadas siguen sirviendo). Un usuario autenticado **sin grupo mapeado no obtiene nada** (`default_role` es opt-in). Un token solo vale para el tenant cuya configuración coincide. Acciones auditadas como `oidc:<email>`. Verificado: 39 tests de API (incluidos los ataques clásicos) y el flujo completo en un navegador real contra un IdP simulado local (`scripts/mock_idp.py`, solo desarrollo; `OIDC_ALLOW_INSECURE_LOOPBACK=true` es el único modo de admitir `http://127.0.0.1`).

**Robustez (fuzzing y propiedades)**: 6 *fuzzers* Go (`go test -fuzz`: redacción —idempotencia—, normalización —ningún secreto llega al evento—, enmascarado JSON, validación del contrato, lectura de spool corrupto, aplicación de políticas —una firma incorrecta nunca activa nada—; ≈8 M de ejecuciones sin hallazgos) y propiedades Hypothesis en Python (validación de eventos, parser de contratos, tokens OIDC, especificaciones de políticas, endpoint de ingesta: jamás un 5xx). Encontraron y corrigieron un fallo real: un contrato muy anidado provocaba `RecursionError` (500); el parser ahora rechaza anclas/alias YAML (bombas «billion laughs»), limita la profundidad (64) y el nº de nodos tras expandir `$ref` (300 000).

**SAML 2.0 y SCIM 2.0** (plan Enterprise, función `sso`).

*SAML* (`PUT /v1/tenants/{t}/integrations/saml`, `GET /v1/auth/saml/{t}/login|metadata`, `POST …/acs`): SP-initiated, redirect → POST. El navegador nunca ve la aserción: el ACS la valida y redirige al dashboard con una **sesión del servidor** (`sas_…`, 8 h por defecto o el `SessionNotOnOrAfter` del IdP, revocable, en el fragmento de la URL). Defensas, cada una con test (`test_saas_saml.py`, 67): certificados del IdP **fijados** en la configuración (se ignora lo que traiga el mensaje; varios para rotación); solo se lee el elemento que devuelve el verificador de firma (anti *signature wrapping*), exactamente una aserción, firma solo en Response o Assertion; RSA/ECDSA con SHA-256/384/512 (SHA-1 rechazado); sin DOCTYPE/entidades, sin comentarios XML (anti inyección en NameID), sin aserciones cifradas, tamaño acotado; `InResponseTo` obligatorio y de un solo uso (sin login iniciado por el IdP), id de aserción de un solo uso, Issuer/Audience/Recipient/Destination exactos, ventanas de tiempo con 60 s de tolerancia. Usuario sin grupo mapeado: nada (`default_role` es opt-in); `ci` no se concede por SSO. No hay logout único (SLO) ni AuthnRequest firmado.

*SCIM* (`POST /v1/tenants/{t}/integrations/scim/token` activa y rota el token; `/v1/tenants/{t}/scim/v2/Users` GET/POST/PUT/PATCH/DELETE, filtros `userName eq`/`externalId eq`, dialectos Okta y Azure AD): con SCIM activo el SSO deja de ser *just-in-time*: solo entra un usuario aprovisionado y `active`, y la comprobación ocurre **en cada petición**, de modo que desactivar o borrar al usuario en el IdP corta OIDC y SAML en la siguiente llamada (aunque el ID token siga sin caducar) y revoca sus sesiones SAML. El `sub`/NameID se fija en el primer login: un correo reasignado a otra persona no hereda el acceso. Sin SCIM Groups (el rol sale del grupo del IdP), sin Bulk, ETag ni ordenación. Desactivar SCIM devuelve el SSO a *just-in-time* (auditado).

**Verificación de seguridad propia (no es un pentest independiente)**: `test_saas_authz_matrix.py` genera desde la tabla real de rutas todos los casos (anónimo, token basura, clave de agente, admin de otro tenant, cada rol, plan sin la función, tenant suspendido) y **falla si una ruta nueva no declara su política de acceso** (148 casos; no encontró vulnerabilidades). `test_saas_stateful.py` es un fuzzer con modelo (Hypothesis `RuleBasedStateMachine`, dos tenants): idempotencia por lote y por evento, cuota exacta, aislamiento, rotación de claves, confirmación BOLA solo humana. Fuzzers Go de propiedades: el agente nunca declara un bloqueo que no ejecuta, el límite de tasa deja pasar exactamente N, ciclo de vida de políticas sin retrocesos, veredicto BOLA = (objeto ≠ subject). Hallazgo documentado: `reopen` tras `confirm` deja el nivel «confirmado» con estado abierto.

**Prueba multi-réplica** (`deploy/loadtest` + `scripts/load_multi.py`: 3 réplicas del control plane en modo async, PostgreSQL 16, nginx `least_conn`, 2 tenants cargados a la vez, 15 % de lotes repetidos en paralelo y 10 % de eventos reenviados en lotes nuevos). Encontró dos fallos que el benchmark de un proceso no veía, ya corregidos: varios workers sobre el mismo tenant se bloqueaban entre sí (deadlock) y, tras 3 intentos, el lote se **descartaba** (el inventario quedaba corto con el uso correcto). Ahora el tenant es el mutex del análisis (`FOR UPDATE SKIP LOCKED` sobre su fila) y un deadlock o pérdida de conexión se reintenta sin gastar intentos. Resultado actual (79 k eventos distintos, máquina de desarrollo con Docker Desktop): consistencia exacta de uso, inventario y aislamiento; las 3 réplicas atendieron peticiones; ingesta ≈4,3–6,3 k eventos/s por el balanceador; **drenaje del análisis ≈400 eventos/s en total con 2 tenants (≈200/s por tenant)**. El análisis es serial por tenant: el techo de un tenant grande lo marca ese ritmo, no el número de réplicas. No es planificación de capacidad (máquina única, sin red real, un solo tamaño de lote).

## Límites conocidos (no ocultos)

- **Enforcement**: solo existe donde se despliega el agente como proxy en línea (HTTP/1.x y respuestas JSON de hasta `AGENT_PROXY_MAX_BODY_BYTES`; sin WebSockets/streaming enmascarados, sin TLS terminado por el proxy: va detrás de tu terminación TLS). Un agente pasivo sigue sin poder bloquear nada. Todos los agentes de un tenant deben compartir `AGENT_PSEUDONYM_KEY` para que sus referencias de principal coincidan con las políticas.
- **Las referencias seudonimizadas no revelan orden**: la enumeración secuencial se aproxima por amplitud y proporción de denegaciones, no por ids consecutivos.
- **Capacidad medida (no garantizada)**: `scripts/bench_v1.py`, un proceso, serie, lotes de 200 eventos, sin red real entre clientes y servidor. SQLite: ≈2 300 eventos/s en modo `sync`; ≈5 100 en ingesta `async` (el worker drena ≈2 700/s). PostgreSQL 16 en la red de Docker: ≈840 eventos/s `sync`; ≈2 650 en ingesta `async` y ≈610/s por worker de análisis (contra PostgreSQL a través del puente Docker↔Windows las cifras bajan ~2,5× por ancho de banda del puente, no del motor). Es una **cota inferior de un solo proceso**: no se midió concurrencia de varias réplicas/workers ni volúmenes de datos de producción. El análisis escala por tenant (varios workers con `SKIP LOCKED`), no dentro de un mismo tenant.
- **Secretos del webhook CI** se derivan de `SAAS_SECRET_KEY` (no se almacenan); rotar esa clave maestra invalida webhooks y firmas de política de todos los tenants y obliga a re-enrolar agentes.
- **SSO**: OpenID Connect (code + PKCE) con validación estricta en la API (ver abajo). No hay SAML, ni SCIM, ni cierre de sesión centralizado: revocar el acceso en el IdP surte efecto cuando caduca el ID token (≤ su `exp`), o al instante quitando la configuración SSO del tenant. El dashboard guarda el token en `sessionStorage` (por pestaña); la API es la frontera de seguridad.
- La inferencia de esquemas y el drift dependen de que el agente tenga `AGENT_CAPTURE_BODIES=true`; sin cuerpos solo hay inventario, parámetros y estados.
- Sin pruebas de penetración independientes. La prueba multi-réplica es de una sola máquina; no se probó con volúmenes de producción ni con latencia de red real. El análisis de un tenant no escala horizontalmente (ver arriba).
