import { Card, Tracker } from "@tremor/react";
import { useEffect, useState } from "react";
import { api, ApiError, post, type Incident, type IncidentList, type Session } from "../api";
import { Empty, ErrorNote, LiveIndicator, PageHeader, Stat, usePoll } from "../components/kit";
import { LEVEL_TEXT, MITIGATION_TEXT, fmtTime, shortRef, ago } from "../ui";

const SIGNAL_TEXT: Record<string, string> = {
  agent_rule_violation: "Regla de propiedad violada (agente)",
  ownership_conflict: "Acceso a objeto de otro principal",
  enumeration: "Enumeración de objetos",
  probing: "Sondeo (denegaciones)",
};
const DOT: Record<string, string> = { red: "bg-red-500 border-red-400", amber: "bg-amber-500 border-amber-400", slate: "bg-ink-500 border-ink-400" };
const LEVEL_PILL: Record<string, string> = {
  indication: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  evidence: "border-orange-500/40 bg-orange-500/10 text-orange-300",
  confirmed: "border-red-500/40 bg-red-500/10 text-red-300",
};

function LevelPill({ level }: { level: string }) {
  return <span className={`rounded border px-1.5 py-0.5 text-[10.5px] font-semibold uppercase tracking-wide ${LEVEL_PILL[level]}`}>{LEVEL_TEXT[level] ?? level}</span>;
}

function MitigationPanel({ m }: { m: NonNullable<Incident["mitigation"]> }) {
  const st = MITIGATION_TEXT[m.state] ?? { text: m.state, color: "slate" };
  const tone: Record<string, string> = {
    emerald: "text-emerald-300 border-emerald-500/40", amber: "text-amber-300 border-amber-500/40", blue: "text-blue-300 border-blue-500/40",
    orange: "text-orange-300 border-orange-500/40", slate: "text-ink-200 border-ink-500",
  };
  return (
    <div className="rounded border !border-ink-700 bg-ink-900 p-3">
      <div className="label mb-2">Parche virtual · estado en el agente</div>
      <div className="flex flex-wrap items-center gap-2 text-[12.5px]">
        <span className={`rounded border px-2 py-0.5 font-medium ${tone[st.color]}`}>{st.text}</span>
        <span className="font-mono text-ink-300">{m.kind} · {m.mode}</span>
        <span className="text-ink-400">v{m.version}</span>
      </div>
      {m.agents.length > 0 ? (
        <ul className="mt-2 space-y-1 text-[12px]">
          {m.agents.map((a) => (
            <li key={a.agent_id} className="flex items-center justify-between text-ink-200">
              <span className="font-mono">{a.agent_id}</span>
              <span className={a.enforced ? "text-emerald-300" : "text-amber-300"}>{a.enforced ? "aplicado (inline)" : "solo observa — no bloquea"}</span>
            </li>
          ))}
        </ul>
      ) : <div className="mt-2 text-[12px] text-ink-400">Ningún agente la ha confirmado todavía.</div>}
      <div className="mt-2 text-[11px] text-ink-400">Un agente pasivo nunca puede bloquear tráfico: solo se muestra «aplicado» cuando un componente en línea lo confirma.</div>
    </div>
  );
}

function Detail({ session, inc, canWrite, isAdmin, canMitigate, onChanged }: { session: Session; inc: Incident; canWrite: boolean; isAdmin: boolean; canMitigate: boolean; onChanged: () => void }) {
  const [full, setFull] = useState<Incident | null>(null);
  const [err, setErr] = useState<Error | null>(null);
  useEffect(() => {
    let live = true;
    const load = () => api<Incident>(session, `/incidents/${inc.id}`).then((d) => live && setFull(d)).catch((e) => live && setErr(e as Error));
    void load();
    const id = window.setInterval(load, 8000);
    return () => { live = false; window.clearInterval(id); };
  }, [inc.id, session]);

  const act = async (fn: () => Promise<unknown>) => {
    try { await fn(); setErr(null); onChanged(); } catch (e) { setErr(e instanceof ApiError ? e : (e as Error)); }
  };
  const d = full ?? inc;
  const tl = full?.timeline ?? [];

  return (
    <Card className="!rounded-md !bg-ink-850 !shadow-none !ring-0 border !border-ink-700">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <LevelPill level={d.level} />
          <div className="route mt-2 text-[15px] text-ink-50">{d.route}</div>
          <div className="mt-1 text-[12px] text-ink-300">
            Principal <span className="font-mono text-ink-100" title="Referencia seudonimizada (HMAC); no es el identificador real">{shortRef(d.principal_ref)}</span>
            {" · "}score <span className="num font-mono text-ink-100">{d.score}</span>{" · "}{d.events} eventos
          </div>
        </div>
        {canWrite && d.status !== "dismissed" && (
          <div className="flex gap-2">
            <button onClick={() => void act(() => post(session, `/incidents/${d.id}/decision`, { decision: "confirm" }))} className="focus-ring rounded border border-red-500/40 px-2.5 py-1 text-[12px] text-red-300 hover:bg-red-500/10">Confirmar vulnerabilidad</button>
            <button onClick={() => void act(() => post(session, `/incidents/${d.id}/decision`, { decision: "dismiss" }))} className="focus-ring rounded border border-ink-600 px-2.5 py-1 text-[12px] text-ink-200 hover:border-ink-400">Descartar (falso positivo)</button>
          </div>
        )}
        {canWrite && d.status === "dismissed" && (
          <button onClick={() => void act(() => post(session, `/incidents/${d.id}/decision`, { decision: "reopen" }))} className="focus-ring rounded border border-ink-600 px-2.5 py-1 text-[12px] text-ink-200">Reabrir</button>
        )}
      </div>
      <ErrorNote error={err} />

      <div className="mt-4 flex flex-wrap gap-1.5">
        {Object.entries(d.signals).map(([k, v]) => (
          <span key={k} className="rounded border border-ink-600 bg-ink-900 px-2 py-0.5 text-[11.5px] text-ink-200">
            {SIGNAL_TEXT[k] ?? k} <span className="num font-mono text-ink-50">{typeof v === "object" ? JSON.stringify(v) : String(v)}</span>
          </span>
        ))}
      </div>

      {tl.length > 0 && (
        <div className="mt-5">
          <div className="label mb-2">Resultado de los accesos</div>
          <Tracker data={tl.map((e) => ({ color: e.outcome === "granted" ? (e.local_rule_violation ? "red" : "emerald") : e.outcome === "denied" ? "amber" : "slate",
            tooltip: `${fmtTime(e.at)} · ${e.method} ${e.status ?? "?"}` }))} className="h-6" />
        </div>
      )}

      <div className="mt-5 grid gap-4 xl:grid-cols-[3fr_2fr]">
        <div>
          <div className="label mb-3">Línea de tiempo de accesos</div>
          {tl.length === 0 ? <div className="text-[12.5px] text-ink-400">Sin eventos atribuibles a un principal.</div> : (
            <ol className="relative ml-2 max-h-[380px] space-y-0 overflow-auto border-l border-ink-600 pr-2">
              {tl.map((e) => (
                <li key={e.event_id} className="relative pb-3 pl-5">
                  <span className={`absolute -left-[5px] top-1.5 h-2.5 w-2.5 rounded-full border ${DOT[e.tone] ?? DOT.slate}`} />
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12px]">
                    <span className="num font-mono text-ink-300">{new Date(e.at).toLocaleTimeString("es")}</span>
                    <span className="font-mono text-ink-100">{e.method} {e.status ?? "?"}</span>
                    {e.object && <span className="font-mono text-ink-400">obj {e.object}</span>}
                    {e.local_rule_violation && <span className="rounded bg-red-500/20 px-1.5 text-[10px] font-semibold text-red-300">REGLA VIOLADA</span>}
                    {e.outcome === "denied" && <span className="text-[11px] text-amber-300">denegado</span>}
                  </div>
                </li>
              ))}
            </ol>
          )}
        </div>
        <div className="space-y-3">
          {d.mitigation ? <MitigationPanel m={d.mitigation} /> : (
            <div className="rounded border !border-ink-700 bg-ink-900 p-3">
              <div className="label mb-2">Parche virtual</div>
              <div className="text-[12.5px] text-ink-300">Sin mitigación propuesta. Una propuesta siempre queda en borrador hasta que una persona la publica.</div>
              {isAdmin && canMitigate && (
                <button onClick={() => void act(() => post(session, `/incidents/${d.id}/mitigation`, { kind: "rate_limit", mode: "monitor", limit_per_minute: 10 }))}
                  className="focus-ring mt-3 rounded border border-blue-500/40 px-2.5 py-1 text-[12px] text-blue-300 hover:bg-blue-500/10">Proponer límite de tasa (monitor)</button>
              )}
              {!canMitigate && <div className="mt-2 text-[11.5px] text-ink-400">La mitigación está disponible en el plan Enterprise Core.</div>}
            </div>
          )}
          <div className="text-[11.5px] text-ink-400">Visto por primera vez {ago(d.first_seen)} · último {ago(d.last_seen)}{d.decided_by ? ` · decidido por ${d.decided_by}` : ""}</div>
        </div>
      </div>
    </Card>
  );
}

export function IncidentsPage({ session, canWrite, isAdmin, canMitigate }: { session: Session; canWrite: boolean; isAdmin: boolean; canMitigate: boolean }) {
  const { data, error, at, reload } = usePoll(() => api<IncidentList>(session, "/incidents"), 8000, [session.tenant]);
  const [selId, setSelId] = useState<number | null>(null);
  const sel = data?.items.find((i) => i.id === selId) ?? data?.items[0] ?? null;

  return (
    <>
      <PageHeader title="Incidentes BOLA / IDOR" subtitle="Correlación temporal de accesos entre principales y objetos. Un indicio no es una vulnerabilidad: el sistema separa indicios, evidencia técnica y vulnerabilidad confirmada por una persona."
        right={<LiveIndicator at={at} error={error} />} />
      <ErrorNote error={error} />
      {data && (
        <div className="mb-4 grid grid-cols-3 gap-3">
          <Stat label="Indicios de anomalía" value={data.summary.indication} tone={data.summary.indication ? "amber" : undefined} />
          <Stat label="Evidencia técnica" value={data.summary.evidence} tone={data.summary.evidence ? "red" : undefined} />
          <Stat label="Confirmadas" value={data.summary.confirmed} tone={data.summary.confirmed ? "red" : undefined} />
        </div>
      )}
      {!data ? <div className="text-ink-300">Cargando…</div> : data.items.length === 0 ? (
        <Empty title="Sin incidentes">No se observan accesos anómalos entre principales y objetos.</Empty>
      ) : (
        <div className="grid gap-3 xl:grid-cols-[minmax(300px,2fr)_5fr]">
          <Card className="!rounded-md !bg-ink-850 !p-0 !shadow-none !ring-0 border !border-ink-700">
            <ul className="max-h-[720px] divide-y divide-ink-800 overflow-auto">
              {data.items.map((i) => (
                <li key={i.id}>
                  <button onClick={() => setSelId(i.id)} aria-current={sel?.id === i.id}
                    className={`focus-ring row-hover flex w-full flex-col gap-1.5 px-4 py-3 text-left ${sel?.id === i.id ? "bg-ink-800" : ""} ${i.status === "dismissed" ? "opacity-50" : ""}`}>
                    <div className="flex items-center justify-between"><LevelPill level={i.level} /><span className="num font-mono text-[12px] text-ink-300">{i.score}</span></div>
                    <div className="route truncate text-ink-50">{i.route}</div>
                    <div className="flex items-center justify-between text-[11.5px] text-ink-400">
                      <span className="font-mono">{shortRef(i.principal_ref)}</span>
                      <span>{ago(i.last_seen)}</span>
                    </div>
                    {i.mitigation && <div className="text-[11px] text-blue-300">{MITIGATION_TEXT[i.mitigation.state]?.text ?? i.mitigation.state}</div>}
                  </button>
                </li>
              ))}
            </ul>
          </Card>
          {sel && <Detail key={sel.id} session={session} inc={sel} canWrite={canWrite} isAdmin={isAdmin} canMitigate={canMitigate} onChanged={() => void reload()} />}
        </div>
      )}
    </>
  );
}

