import { AreaChart, Card, ProgressBar } from "@tremor/react";
import { api, type Overview as OverviewT, type Session } from "../api";
import { ErrorNote, LiveIndicator, PageHeader, Stat, usePoll } from "../components/kit";
import { fmtNum } from "../ui";

const PENALTY_TEXT: Record<string, string> = {
  shadow_apis: "Shadow APIs",
  bola_evidence: "BOLA con evidencia técnica",
  bola_indications: "Indicios BOLA",
  drift_critical: "Drift crítico",
  drift_high: "Drift alto",
};

const card = "!rounded-md !bg-ink-850 !shadow-none !ring-0 border !border-ink-700";

export function Overview({ session, go }: { session: Session; go: (p: "inventory" | "incidents" | "drift") => void }) {
  const { data, error, at } = usePoll(() => api<OverviewT>(session, "/overview"), 10000, [session.tenant]);
  if (!data) {
    return (
      <>
        <PageHeader title="Resumen de seguridad" />
        <ErrorNote error={error} />
        <div className="text-ink-300">Cargando…</div>
      </>
    );
  }

  const score = data.posture.score;
  const tone = score >= 80 ? "emerald" : score >= 50 ? "amber" : "red";
  const toneText = tone === "emerald" ? "text-emerald-400" : tone === "amber" ? "text-amber-400" : "text-red-400";
  const penalties = Object.entries(data.posture.penalties).filter(([, v]) => v > 0);
  const series = data.events.series_24h.map((p) => ({
    hora: new Date(p.hour).toLocaleTimeString("es", { hour: "2-digit", minute: "2-digit" }),
    Eventos: p.events,
    Errores: p.errors,
  }));
  const open = data.incidents.evidence + data.incidents.confirmed;

  return (
    <>
      <PageHeader
        title="Resumen de seguridad"
        subtitle="Estado en tiempo real de las APIs observadas por tus agentes."
        right={<LiveIndicator at={at} error={error} />}
      />
      <ErrorNote error={error} />
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <Stat label="Eventos (24 h)" value={fmtNum(data.events.last_24h)} hint={`${fmtNum(data.events.stored)} almacenados`} />
        <button className="text-left" onClick={() => go("inventory")}>
          <Stat label="Shadow APIs" value={data.inventory.shadow} tone={data.inventory.shadow ? "red" : "emerald"} hint={`${data.inventory.documented} con contrato oficial`} />
        </button>
        <button className="text-left" onClick={() => go("incidents")}>
          <Stat
            label="Incidentes BOLA"
            value={open}
            tone={open ? "red" : data.incidents.indication ? "amber" : "emerald"}
            hint={`${data.incidents.indication} indicios · ${data.incidents.evidence} evidencias`}
          />
        </button>
        <button className="text-left" onClick={() => go("drift")}>
          <Stat
            label="Drift crítico"
            value={data.drift ? (data.drift.by_severity.critical ?? 0) : "—"}
            tone={data.drift?.by_severity.critical ? "red" : undefined}
            hint={data.drift ? `${data.drift.breaking} cambios incompatibles` : "Disponible en Enterprise"}
          />
        </button>
        <Stat
          label="Agentes en línea"
          value={`${data.agents.online}/${data.agents.active}`}
          tone={data.agents.active && data.agents.online < data.agents.active ? "amber" : "emerald"}
          hint={`${data.agents.passive} pasivos · ${data.agents.proxy} proxy`}
        />
      </div>

      <div className="mt-3 grid gap-3 lg:grid-cols-3">
        <Card className={`${card} lg:col-span-2`}>
          <div className="label mb-3">Tráfico analizado · últimas 24 h</div>
          <AreaChart
            className="h-60" data={series} index="hora" categories={["Eventos", "Errores"]} colors={["blue", "red"]}
            showLegend yAxisWidth={44} showGradient curveType="monotone" valueFormatter={fmtNum}
          />
        </Card>
        <Card className={card}>
          <div className="label">Postura de seguridad</div>
          <div className={`num mt-2 text-[44px] font-semibold leading-none tracking-tightest ${toneText}`}>
            {score}
            <span className="text-[18px] text-ink-400">/100</span>
          </div>
          <ProgressBar className="mt-4" value={score} color={tone} />
          <div className="label mb-2 mt-5">Qué resta puntos</div>
          {penalties.length === 0 ? (
            <div className="text-[12.5px] text-ink-300">Sin penalizaciones.</div>
          ) : (
            <ul className="space-y-1.5 text-[12.5px]">
              {penalties.map(([k, v]) => (
                <li key={k} className="flex justify-between text-ink-200">
                  <span>{PENALTY_TEXT[k] ?? k}</span>
                  <span className="num font-mono text-red-400">−{v}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <div className="mt-3 grid gap-3 lg:grid-cols-2">
        <Card className={card}>
          <div className="label mb-3">Datos sensibles clasificados</div>
          {Object.keys(data.data_protection.by_category).length === 0 ? (
            <div className="text-[12.5px] text-ink-300">No se han detectado campos sensibles.</div>
          ) : (
            <div className="flex flex-wrap gap-2">
              {Object.entries(data.data_protection.by_category).map(([k, v]) => (
                <span key={k} className="rounded border border-red-500/30 bg-red-500/5 px-2 py-1 text-[12px] text-red-300">
                  <span className="font-mono">{k}</span> <span className="num text-red-400">×{v}</span>
                </span>
              ))}
            </div>
          )}
        </Card>
        <Card className={card}>
          <div className="label mb-3">Consumo del plan · {data.plan}</div>
          {data.usage.limit ? (
            <>
              <div className="num text-[13px] text-ink-100">
                {fmtNum(data.usage.events)} <span className="text-ink-400">/ {fmtNum(data.usage.limit)} solicitudes este mes</span>
              </div>
              <ProgressBar className="mt-3" value={(data.usage.utilisation ?? 0) * 100} color={(data.usage.utilisation ?? 0) > 0.9 ? "red" : "blue"} />
            </>
          ) : (
            <div className="num text-[13px] text-ink-100">
              {fmtNum(data.usage.events)} <span className="text-ink-400">solicitudes este mes · volumen ilimitado por contrato</span>
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
