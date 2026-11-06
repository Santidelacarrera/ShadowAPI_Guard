import { Card } from "@tremor/react";
import { useEffect, useState } from "react";
import { api, ApiError, post, type Diff, type DiffRow, type DriftList, type Finding, type Session } from "../api";
import { Empty, ErrorNote, LiveIndicator, MethodBadge, PageHeader, SeverityBadge, Stat, usePoll } from "../components/kit";
import { KIND_TEXT, SEVERITY_ORDER, SEVERITY_TEXT, ago } from "../ui";

const ROW_STYLE: Record<DiffRow["status"], { box: string; mark: string; label: string }> = {
  same: { box: "border-l-transparent", mark: " ", label: "" },
  extra: { box: "border-l-red-500 bg-red-500/10", mark: "+", label: "no declarado" },
  missing: { box: "border-l-amber-500 bg-amber-500/10", mark: "−", label: "ausente en producción" },
  type_changed: { box: "border-l-amber-500 bg-amber-500/10", mark: "~", label: "tipo distinto" },
};

const typeText = (t: string[] | null) => (t && t.length ? t.join(" | ") : "—");

/** Side-by-side schema diff: what the contract promises (left) vs what production really returns (right).
 *  Undeclared fields and PII are red; type changes and missing fields are amber. */
function DiffViewer({ diff }: { diff: Diff }) {
  return (
    <div className="overflow-hidden rounded border !border-ink-700 bg-ink-900 font-mono text-[12.5px]" role="table" aria-label="Diferencias de esquema">
      <div className="grid grid-cols-2 border-b border-ink-700 bg-ink-850" role="row">
        <div className="label px-3 py-2" role="columnheader">Contrato OpenAPI (esperado)</div>
        <div className="label border-l border-ink-700 px-3 py-2" role="columnheader">Producción (observado)</div>
      </div>
      {diff.rows.map((r) => {
        const s = ROW_STYLE[r.status];
        const danger = r.status === "extra" && r.sensitive;
        return (
          <div key={r.path} role="row" className={`grid grid-cols-2 border-l-2 ${s.box} ${r.highlight ? "ring-1 ring-inset ring-red-400/60" : ""}`}>
            <div className={`min-w-0 break-all px-3 py-1.5 ${r.status === "extra" ? "text-ink-500" : "text-ink-100"}`} role="cell">
              {r.expected_type ? <><span>{r.path}</span><span className="text-ink-400">: {typeText(r.expected_type)}</span></> : <span className="text-ink-500">∅</span>}
            </div>
            <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 border-l border-ink-700 px-3 py-1.5" role="cell">
              {r.observed_type ? (
                <>
                  <span className={r.status === "same" ? "text-ink-100" : r.status === "extra" ? "text-red-300" : "text-amber-300"}>
                    {s.mark !== " " && <span className="mr-1.5 font-bold">{s.mark}</span>}{r.path}
                  </span>
                  <span className="text-ink-400">: {typeText(r.observed_type)}</span>
                </>
              ) : <span className="text-ink-500">∅</span>}
              {r.pii.map((p) => <span key={p} className="rounded bg-red-500/20 px-1.5 text-[10px] font-semibold text-red-300">PII·{p}</span>)}
              {danger && r.pii.length === 0 && <span className="rounded bg-red-500/20 px-1.5 text-[10px] font-semibold text-red-300">SENSIBLE</span>}
              {s.label && <span className="ml-auto text-[10.5px] text-ink-400">{s.label}</span>}
            </div>
          </div>
        );
      })}
      {diff.rows.length === 0 && <div className="px-3 py-4 text-ink-400">Sin esquemas comparables todavía.</div>}
    </div>
  );
}

export function DriftPage({ session, locked, canWrite }: { session: Session; locked: boolean; canWrite: boolean }) {
  const { data, error, at, reload } = usePoll(() => (locked ? Promise.resolve(null) : api<DriftList>(session, "/drift")), 15000, [session.tenant, locked]);
  const [sel, setSel] = useState<Finding | null>(null);
  const [diff, setDiff] = useState<Diff | null>(null);
  const [err, setErr] = useState<Error | null>(null);

  useEffect(() => {
    if (!sel) { setDiff(null); return; }
    api<Diff>(session, `/drift/${sel.id}/diff`).then(setDiff).catch((e) => setErr(e as Error));
  }, [sel, session]);
  useEffect(() => {
    if (data && !sel && data.items.length) setSel(data.items[0]);
  }, [data, sel]);

  if (locked) {
    return (
      <>
        <PageHeader title="Specification Drift" />
        <Empty title="Disponible en el plan Enterprise Core">Compara el contrato OpenAPI publicado desde tu pipeline CI/CD con el comportamiento real de producción.</Empty>
      </>
    );
  }

  const setStatus = async (f: Finding, status: "accepted" | "resolved") => {
    try {
      await post(session, `/drift/${f.id}/status`, { status });
      setSel(null);
      await reload();
    } catch (e) {
      setErr(e instanceof ApiError ? e : (e as Error));
    }
  };

  return (
    <>
      <PageHeader title="Specification Drift" subtitle="Diferencias entre el contrato OpenAPI oficial y lo que producción devuelve realmente. Los datos sensibles inesperados se marcan en rojo."
        right={<LiveIndicator at={at} error={error} />} />
      <ErrorNote error={error ?? err} />
      {data && (
        <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-5">
          {SEVERITY_ORDER.map((s) => <Stat key={s} label={SEVERITY_TEXT[s]} value={data.summary.by_severity[s] ?? 0} tone={s === "critical" && data.summary.by_severity[s] ? "red" : undefined} />)}
          <Stat label="Datos sensibles" value={data.summary.sensitive} tone={data.summary.sensitive ? "red" : "emerald"} hint={`${data.summary.breaking} incompatibles`} />
        </div>
      )}
      {!data ? <div className="text-ink-300">Cargando…</div> : data.items.length === 0 ? (
        <Empty title="Sin desviaciones abiertas">Publica un contrato desde CI/CD y el tráfico real se comparará contra él.</Empty>
      ) : (
        <div className="grid gap-3 lg:grid-cols-[minmax(320px,2fr)_3fr]">
          <Card className="!rounded-md !bg-ink-850 !p-0 !shadow-none !ring-0 border !border-ink-700">
            <ul className="max-h-[640px] divide-y divide-ink-800 overflow-auto">
              {data.items.map((f) => (
                <li key={f.id}>
                  <button onClick={() => setSel(f)} aria-current={sel?.id === f.id}
                    className={`focus-ring row-hover flex w-full flex-col gap-1.5 px-4 py-3 text-left ${sel?.id === f.id ? "bg-ink-800" : ""}`}>
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <span className="text-[12.5px] font-medium text-ink-50">{KIND_TEXT[f.kind] ?? f.kind}</span>
                      {f.breaking && <span className="rounded border border-red-500/30 px-1 text-[10px] text-red-300">INCOMPATIBLE</span>}
                    </div>
                    <div className="flex items-center gap-2"><MethodBadge method={f.method} /><span className="route truncate text-ink-100">{f.route}</span></div>
                    {f.field && <div className="route truncate text-red-300">{f.field}</div>}
                  </button>
                </li>
              ))}
            </ul>
          </Card>
          <Card className="!rounded-md !bg-ink-850 !shadow-none !ring-0 border !border-ink-700">
            {sel && (
              <>
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="label">{KIND_TEXT[sel.kind] ?? sel.kind}</div>
                    <div className="mt-1 flex items-center gap-2"><MethodBadge method={sel.method} /><span className="route text-ink-50">{sel.route}</span></div>
                    <div className="mt-1 text-[11.5px] text-ink-400">Visto {ago(sel.last_seen)} · {sel.occurrences} peticiones</div>
                  </div>
                  {canWrite && (
                    <div className="flex gap-2">
                      <button onClick={() => void setStatus(sel, "accepted")} className="focus-ring rounded border border-ink-600 px-2.5 py-1 text-[12px] text-ink-200 hover:border-ink-400">Aceptar riesgo</button>
                      <button onClick={() => void setStatus(sel, "resolved")} className="focus-ring rounded border border-ink-600 px-2.5 py-1 text-[12px] text-ink-200 hover:border-ink-400">Marcar resuelto</button>
                    </div>
                  )}
                </div>
                {diff ? <DiffViewer diff={diff} /> : <div className="text-ink-300">Cargando diff…</div>}
              </>
            )}
          </Card>
        </div>
      )}
    </>
  );
}
