# Fase 0 — Auditoría técnica del repositorio

Auditoría de solo lectura realizada antes de modificar nada. Línea base: commit `7b2504c` (rama `main`). Las referencias `archivo:línea` apuntan al **código original** de ese commit (los archivos del `detector` se modificaron después, en la Fase 1; ver `git diff 7b2504c`).

## 0. Hallazgo previo que condiciona toda la Fase 1

El PRD presupone "un agente ligero en Go que captura tráfico". **Ese agente no existe como tal en el repositorio**:

| Pieza | Tecnología | Rol real |
|---|---|---|
| `probe/ebpf`, `probe/userspace`, `reconstructor` | Rust (aya) | Captura (tracepoints `sys_enter_write/sendto`, uprobe `SSL_write`), parseo HTTP/1.x, templating de rutas |
| `detector` | **Go** (único código Go) | Servicio HTTP que recibe eventos de la sonda/gateway, ejecuta BOLA (reglas estáticas + aprendidas, firma JWT) y reenvía al control plane |
| `control-plane`, `gateway`, `edge-gateway` | Python | Ingesta/redacción/ClickHouse/PostgreSQL, API demo + WAF, firewall perimetral |

Decisión (justificada por las reglas 2, 3 y 6 del PRD: no reemplazar código funcional ni cambiar de tecnología por preferencia): **el `detector` Go es el "agente Go" de la Fase 1**. Ya es el único proceso que habla con el SaaS, ya consume `Authorization` y ya tiene cola y envío por lotes. No se reescribió la sonda Rust ni se creó un segundo agente Go. Consecuencia: la captura sigue siendo Rust; la Fase 1 desacopla y endurece *lo que ocurre después de la captura*.

## 1. Estructura real

```
probe/{ebpf,userspace,common}  Rust   captura L7 (eBPF) → POST /events del detector
reconstructor                  Rust   parse_request + templatize
detector/                      Go 1.24 (go.mod), sin dependencias externas
  bola/        Detector BOLA, Learner, Verifier JWT (HS256/RS256-JWKS)
  cmd/detector main: ensamblaje, señales
  internal/server  POST /events, cola, envío al control plane
control-plane/                 FastAPI + SQLAlchemy + ClickHouse   (ingesta, redacción, drift, OpenAPI, Red Team, WAF)
gateway/ edge-gateway/         Python  API demo / firewall perimetral (eventos hacia el control plane)
deploy/ (compose, k8s) · .github/workflows/ci.yml · scripts/ (e2e, bench, ebpf_smoke)
```

Dependencias Go: ninguna (`detector/go.mod`: solo `go 1.24`, sin `go.sum`). Toolchain usado en la auditoría: Go 1.27.3 (host) y 1.24.13 (contenedor, = `go.mod`).

## 2. Flujo real (antes de la Fase 1)

```mermaid
flowchart LR
  subgraph captura
    EBPF[probe/ebpf<br/>ring buffer 512 B] --> US[probe/userspace<br/>parse_request + Sender]
    SIM[Modo simulate / gateway/capture.py] --> US
  end
  US -- "POST /events (JSON array, sin auth)" --> DET
  subgraph detector[detector Go]
    DET[server.Handler<br/>MaxBytes 8 MiB] --> PROC[Process: BOLA + descarta Authorization]
    PROC --> Q[(chan OutEvent cap 10000<br/>default: dropped++)]
    Q --> RUN[Run: 1 goroutine<br/>lote 200 / tick 500 ms]
    RUN -- "POST /events X-API-Key, timeout 10 s" --> CP
  end
  CP[control-plane /events<br/>redacta PII, ClickHouse→PostgreSQL]
```

Qué ocurre ante cada situación (con evidencia):

| Situación | Comportamiento original |
|---|---|
| SaaS no responde | `Run` conserva el lote y **reintenta en el siguiente tick (500 ms) sin backoff ni jitter**, cada intento hasta 10 s (`server.go:57,132`). Si el lote supera 20 000 se descartan los más antiguos **sin contar ni registrar cuántos** (`server.go:133-134`). |
| Buffer lleno | `select … default: dropped++` (`server.go:112-113`): solo se informa en el cuerpo de la respuesta HTTP al emisor; **no hay métrica ni log** y la respuesta sigue siendo 202. |
| Reinicio | Todo lo bufferizado se pierde; no hay spool. |
| Shutdown | `main.go:80` lanza `go srv.Run(ctx)` sin esperar; al cancelarse el contexto `Run` hace un `flush()` único, pero `main` retorna en cuanto `ListenAndServe` termina (`main.go:83`) → **el flush final compite con la salida del proceso** (no hay `WaitGroup`). Tampoco se espera al guardado del Learner. |
| Probe → detector caído | `sender.rs:41-42`: tras 5000 eventos descarta 2500 (silencioso). |

Acoplamiento fuerte: `server.go` mezcla en una sola unidad intake HTTP, BOLA, forma del evento de salida (`OutEvent` = esquema interno del control plane `ingest.Event`), cola, batching, HTTP cliente y credencial. Cambiar el endpoint o el formato exige tocar el mismo archivo que la lógica de captura/detección.

## 3. Hallazgos de seguridad

Clasificación: **[C]** vulnerabilidad confirmada en el código · **[R]** riesgo potencial · **[F]** falta de protección · **[L]** limitación de la auditoría.

| ID | Tipo | Hallazgo | Evidencia |
|---|---|---|---|
| S-01 | **[C]** | El motivo BOLA incluye **valores de claims y de la ruta** (p. ej. `claim "sub"="a@b.cl" does not own id="2"`) y se reenvía al control plane en claro; solo se redacta *después*, en Python (`redact_text(e.bola.reason)`). El test del control plane usa exactamente ese caso (`test_api.py:43`). | `bola/bola.go:111-113`, `control-plane/app/ingest.py:78` |
| S-02 | **[C]** | El detector reenvía la **ruta cruda con query string** (`Path`) y los **cuerpos completos** (`ReqBody`/`RespBody`, hasta 8 MiB por petición de intake) sin redactar; la protección existe solo en el control plane. Un token en `?access_token=` o una clave en el cuerpo salen del host. | `server.go:16-31,63`; `ingest.py:75-77` |
| S-03 | **[C]** | El subject JWT se reenvía en claro (`Subject`) y se hashea con SHA-256 **sin clave** en el control plane (`ingest.py` `hashlib.sha256(e.subject…)`): `sub` numéricos/emails son reversibles por diccionario; tampoco hay aislamiento por tenant. | `server.go:37,66-70`, `ingest.py` |
| S-04 | **[F]** | `POST /events` del detector **no autentica** al emisor y `GET /rules` expone las reglas aprendidas. En compose solo está protegido por `127.0.0.1`. Cualquiera con acceso a la red puede inyectar eventos. | `server.go:80-118`; `deploy/docker-compose.yml` |
| S-05 | **[F]** | No hay identidad de tenant/agente en ningún evento: el esquema no permite distinguir orígenes ni evitar contaminación entre tenants. | `ingest.py` `Event` |
| S-06 | **[F]** | Canal al SaaS: la URL es configurable, pero no se valida el esquema; se enviaría `X-API-Key` por `http://` a cualquier host. Sin mTLS ni CA propia. El cliente sigue redirecciones por defecto (reenvío de cabeceras ya mitigado por Go al cambiar de host, pero no hay control explícito). | `server.go:57,150-165` |
| S-07 | **[F]** | Sin `ReadHeaderTimeout`/`ReadTimeout`/`WriteTimeout` en `http.Server` (Slowloris). | `main.go:76-82` |
| S-08 | **[R]** | Sin límite de nº de eventos por petición: 8 MiB de `{}` pueden ser decenas de miles de eventos por llamada; cada uno se procesa (BOLA/JWT) antes del `select`. | `server.go:87-112` |
| S-09 | **[R]** | `Learner` y `Detector` comparten estado; el `Learner` está protegido con mutex (revisado), `Detector.rules` es solo lectura tras `New`. No se detectaron data races, pero **no había `-race` en CI**. | `bola/learn.go`, `.github/workflows/ci.yml` |
| S-10 | **[R]** | Configuración inválida (`BOLA_RULES_FILE`) → `log.Fatalf`: falla de forma explícita (bien), pero el resto de variables no se valida (URL, claves vacías, etc.). | `main.go:31-38` |
| S-11 | **[F]** | Logs sin estructura ni separación operacional/seguridad; las violaciones BOLA no se registran localmente. | `main.go`, `server.go:132` |
| S-12 | **Correcto** | `Authorization` se consume en `Process` y no está en `OutEvent`; hay test (`server_test.go` original). La firma JWT se verifica cuando hay secreto/JWKS; los tokens sin firma válida se tratan como no autenticados. | `server.go:62-76` |
| S-13 | **[L]** | No se auditó en profundidad `control-plane`, `edge-gateway`, `gateway` ni el programa eBPF más allá de su interfaz hacia el detector (fuera del alcance Go). La captura de la sonda se limita a ventana fija de 512 B (documentado en el README). |

## 4. Rendimiento y resiliencia

| ID | Tipo | Hallazgo | Evidencia |
|---|---|---|---|
| P-01 | **[C]** | Goroutines y memoria **sí** están acotadas (1 goroutine de envío; cola 10 000; lote truncado a 10 000 al pasar 20 000), pero la pérdida no es observable: no hay contadores de descartes, reintentos, fallos ni tamaño de cola. | `server.go:57,112,133` |
| P-02 | **[C]** | Un único *worker* de envío serializa: un POST lento (10 s) bloquea todo el flujo y, con la cola llena, el intake descarta. Sin paralelismo configurable. | `server.go:Run` |
| P-03 | **[C]** | Reintento cada 500 ms sin backoff exponencial ni jitter → tormenta de reintentos contra un SaaS degradado. | `server.go:132-137` |
| P-04 | **[C]** | Shutdown no determinista (ver §2). | `main.go:80-83` |
| P-05 | **[R]** | `Learner.Observe` y `rules = append(...)` por petición (`bola.go: inspect`) copian el slice de reglas aprendidas en cada llamada: O(n) por evento con n = reglas aprendidas. El README mide ≈4 µs/petición con pocas reglas; no hay medición con miles. | `bola/bola.go:inspect` |
| P-06 | **[R]** | La sonda Rust usa `ureq` síncrono dentro del bucle de lectura del ring buffer: un detector lento bloquea la lectura y el ring buffer del kernel descarta (fuera del código Go). | `probe/userspace/src/sender.rs:36` |
| P-07 | **[L]** | No se midió la latencia añadida por inspección ni el overhead del kernel (el README ya lo declara "no verificado"). |

## 5. Pruebas existentes y resultados (línea base, ejecutadas aquí)

| Suite | Resultado |
|---|---|
| `cd detector && go vet ./...` | PASS |
| `cd detector && go test ./...` | PASS (`bola`, `internal/server`) |
| `go test -race` | **No ejecutable en el host** (`CGO_ENABLED=0`, sin `gcc`); se ejecuta en contenedor `golang:1.24` (ver Fase 1) |
| Python / Rust / e2e | No ejecutados en la línea base (fuera del alcance Go); e2e Compose se ejecutó tras la Fase 1 |

Cobertura previa del código de transporte: `server_test.go` (2 tests): sanitización de `Authorization` y reenvío de un lote. Sin tests de reintentos, timeouts, buffer lleno, shutdown ni concurrencia.

## 6. Matriz de diagnóstico

| Componente | Estado observado | Problema | Riesgo | Acción propuesta |
|---|---|---|---|---|
| Captura de tráfico | Verificado (Rust) | Fuera del alcance Go; ventana de 512 B; `sender.rs` síncrono | Medio | Sin cambios en Fase 1. Documentar contrato de entrada (`InEvent`) |
| Normalización | Verificado | No existe en Go: se reenvía ruta/cuerpos/subject crudos | **Alto** (S-01/02/03) | Nuevo paquete `normalize` (frontera de privacidad) + `redact` |
| Transporte SaaS | Verificado | Un worker, sin backoff, URL sin validar, sin mTLS | Alto | `transport` con `Sink`, reintentos, TLS/mTLS, credencial rotable |
| Buffering | Verificado | Descartes silenciosos, shutdown no determinista | Alto | `pipeline` acotado con contabilidad completa y `Shutdown` con plazo |
| Configuración | Verificado | Variables sueltas sin validación; sin identidad | Alto | `config.Load` con validación agregada y fail-fast |
| Seguridad | Verificado | S-01…S-08 | Alto | Contrato versionado, pseudonimización HMAC, token de intake, timeouts |
| Testing | Verificado | 2 tests; sin `-race` en CI | Medio | Suite por paquete + humo del binario + `-race` en CI |

**Reutilizable tal cual:** `bola/*` (lógica correcta y probada; solo se añade un `RuleRef` sin valores al `Verdict`), `Verifier` JWT, lógica del Learner.  
**Refactorizar:** `internal/server` (separar intake de cola/transporte), `main.go`.  
**Sustituir:** cola/`Run`/`send` ad hoc por `pipeline` + `transport`.  
**Bien diseñado:** consumo de `Authorization` en el borde, límites de tamaño de intake, JWT con verificación opcional de firma, aprendizaje de reglas que no se diluye.  
**Riesgos que bloquearían fases posteriores:** ausencia de contrato versionado y de identidad de tenant/agente (Fase 2); salida cruda de PII (Fases 3-7); ausencia de métricas de pérdida (Fase 11).

## 7. Plan de cambios de la Fase 1 (ejecutado)

1. `internal/contract` — evento v1, `Batch`, validación, identificadores.
2. `internal/redact` + `internal/normalize` — frontera de privacidad; HMAC por tenant.
3. `internal/config` — configuración validada, secretos por variable/archivo, rotación.
4. `internal/transport` — `Sink` (v1 y adaptador `legacy` para el control plane actual), TLS/mTLS.
5. `internal/pipeline` — cola acotada, workers, batching, backoff+jitter, shutdown con plazo.
6. `internal/telemetry` — métricas Prometheus sin dependencias.
7. `internal/server` y `cmd/detector` — intake desacoplado, token opcional, logs estructurados (`stream=ops|security`).
8. Despliegue (compose, k8s, CI con `-race` y `gofmt`), documentación y pruebas.

Fuera de alcance (Fases ≥ 2): endpoint `/v1/events` del SaaS, motor de grafos BOLA, drift con contratos CI/CD, enmascaramiento dinámico distribuido, dashboard.
