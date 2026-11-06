import { Card, Table, TableBody, TableCell, TableHead, TableHeaderCell, TableRow } from "@tremor/react";
import { useMemo, useState } from "react";
import { api, ApiError, post, type Inventory, type InventoryItem, type Session } from "../api";
import { AuditTag, Empty, ErrorNote, LiveIndicator, MethodBadge, PageHeader, Stat, usePoll } from "../components/kit";
import { STATUS_CHIP, ago, fmtNum, statusTone } from "../ui";

type Filter = "all" | "shadow" | "documented";
const FILTERS: [Filter, string][] = [["all", "Todos"], ["shadow", "Shadow API"], ["documented", "Contrato oficial"]];
const HEADERS = ["Método", "Ruta", "Servicio", "Auditoría", "Respuestas", "Peticiones", "Último visto", ""];

export function InventoryPage({ session, canWrite }: { session: Session; canWrite: boolean }) {
  const { data, error, at, reload } = usePoll(() => api<Inventory>(session, "/inventory"), 15000, [session.tenant]);
  const [filter, setFilter] = useState<Filter>("all");
  const [q, setQ] = useState("");
  const [actionError, setActionError] = useState<Error | null>(null);

  const items = useMemo(() => {
    const list = data?.items ?? [];
    return list.filter(
      (i) => (filter === "all" || i.classification === filter) && (!q || `${i.method} ${i.route} ${i.service}`.toLowerCase().includes(q.toLowerCase())),
    );
  }, [data, filter, q]);

  const accept = async (i: InventoryItem) => {
    try {
      await post(session, "/inventory/accepted", { method: i.method, route: i.route, reason: "Aceptado desde el dashboard" });
      setActionError(null);
      await reload();
    } catch (e) {
      setActionError(e instanceof ApiError ? e : (e as Error));
    }
  };

  return (
    <>
      <PageHeader
        title="Inventario dinámico de APIs"
        subtitle="Cada endpoint observado en producción, etiquetado frente al contrato oficial. Un Shadow API existe en el tráfico y no en la especificación."
        right={<LiveIndicator at={at} error={error} />}
      />
      <ErrorNote error={error ?? actionError} />
      {data && (
        <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Stat label="Endpoints observados" value={data.summary.total} />
          <Stat label="Shadow APIs" value={data.summary.shadow} tone={data.summary.shadow ? "red" : "emerald"} />
          <Stat label="Contrato oficial" value={data.summary.documented} tone="emerald" />
          <Stat label="Documentados sin tráfico" value={data.summary.unused} hint="Posible código muerto" />
        </div>
      )}
      <Card className="!rounded-md !bg-ink-850 !p-0 !shadow-none !ring-0 border !border-ink-700">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-ink-700 px-4 py-3">
          <div role="tablist" aria-label="Filtro de clasificación" className="flex gap-1 rounded border !border-ink-700 bg-ink-900 p-0.5">
            {FILTERS.map(([id, label]) => (
              <button
                key={id} role="tab" aria-selected={filter === id} onClick={() => setFilter(id)}
                className={`focus-ring rounded px-3 py-1 text-[12px] transition-colors ${filter === id ? "bg-ink-600 text-ink-50" : "text-ink-300 hover:text-ink-100"}`}
              >
                {label}
              </button>
            ))}
          </div>
          <input
            aria-label="Buscar endpoint" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Buscar ruta, método o servicio…" spellCheck={false}
            className="focus-ring w-64 rounded border border-ink-600 bg-ink-900 px-3 py-1.5 font-mono text-[12.5px] text-ink-50 placeholder:text-ink-400"
          />
        </div>
        {!data ? (
          <div className="p-6 text-ink-300">Cargando…</div>
        ) : items.length === 0 ? (
          <div className="p-4">
            <Empty title="Sin endpoints para este filtro">Cuando un agente envíe tráfico aparecerá aquí.</Empty>
          </div>
        ) : (
          <Table>
            <TableHead>
              <TableRow className="border-b border-ink-700">
                {HEADERS.map((h) => (
                  <TableHeaderCell key={h} className="!py-2 text-[10.5px] font-medium uppercase tracking-label !text-ink-400">{h}</TableHeaderCell>
                ))}
              </TableRow>
            </TableHead>
            <TableBody>
              {items.map((i) => (
                <TableRow key={`${i.service}${i.method}${i.route}`} className="row-hover border-b border-ink-800">
                  <TableCell className="!py-2.5"><MethodBadge method={i.method} hint={i.ui.method_badge} /></TableCell>
                  <TableCell className="!py-2.5">
                    <span className="route text-ink-50">{i.route}</span>
                    {i.query_keys.length > 0 && <span className="route ml-2 text-ink-400">?{i.query_keys.join("&")}</span>}
                  </TableCell>
                  <TableCell className="!py-2.5 text-ink-300">{i.service}</TableCell>
                  <TableCell className="!py-2.5"><AuditTag classification={i.classification} label={i.audit_tag} /></TableCell>
                  <TableCell className="!py-2.5">
                    <div className="flex gap-1">
                      {Object.entries(i.statuses).map(([code, n]) => (
                        <span key={code} title={`${n} × ${code}`} className={`num rounded border px-1 font-mono text-[10.5px] ${STATUS_CHIP[statusTone(code)]}`}>{code}</span>
                      ))}
                    </div>
                  </TableCell>
                  <TableCell className="num !py-2.5 text-ink-100">{fmtNum(i.hits)}</TableCell>
                  <TableCell className="!py-2.5 text-[12px] text-ink-300">{ago(i.last_seen)}</TableCell>
                  <TableCell className="!py-2.5 text-right">
                    {canWrite && i.classification === "shadow" && (
                      <button
                        onClick={() => void accept(i)}
                        title="Marcar como aceptado (p. ej. health check): deja de contar como Shadow API"
                        className="focus-ring rounded border border-ink-600 px-2 py-0.5 text-[11.5px] text-ink-200 hover:border-ink-400 hover:text-ink-50"
                      >
                        Aceptar
                      </button>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Card>
    </>
  );
}
