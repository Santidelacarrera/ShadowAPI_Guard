import { Card, Table, TableBody, TableCell, TableHead, TableHeaderCell, TableRow } from "@tremor/react";
import { api, type Policy, type Session } from "../api";
import { Empty, ErrorNote, LiveIndicator, PageHeader, usePoll } from "../components/kit";
import { MITIGATION_TEXT, fmtTime } from "../ui";

export function PoliciesPage({ session, locked }: { session: Session; locked: boolean }) {
  const { data, error, at } = usePoll(() => (locked ? Promise.resolve(null) : api<Policy[]>(session, "/policies")), 10000, [session.tenant, locked]);
  if (locked) {
    return (
      <>
        <PageHeader title="Políticas de mitigación" />
        <Empty title="Disponible en el plan Enterprise Core">Distribución firmada y versionada de reglas a tus agentes, con expiración, revocación y auditoría.</Empty>
      </>
    );
  }
  return (
    <>
      <PageHeader title="Políticas de mitigación" subtitle="Reglas versionadas y firmadas que los agentes verifican antes de usarlas. El estado refleja lo que el agente confirmó, no lo que se desea."
        right={<LiveIndicator at={at} error={error} />} />
      <ErrorNote error={error} />
      {!data ? <div className="text-ink-300">Cargando…</div> : data.length === 0 ? <Empty title="Sin políticas">Las propuestas de mitigación de incidentes aparecerán aquí como borradores.</Empty> : (
        <Card className="!rounded-md !bg-ink-850 !p-0 !shadow-none !ring-0 border !border-ink-700">
          <Table>
            <TableHead>
              <TableRow className="border-b border-ink-700">
                {["Tipo", "Modo", "Versión", "Estado efectivo", "Agentes", "Expira"].map((h) => <TableHeaderCell key={h} className="!py-2 text-[10.5px] font-medium uppercase tracking-label !text-ink-400">{h}</TableHeaderCell>)}
              </TableRow>
            </TableHead>
            <TableBody>
              {data.map((p) => (
                <TableRow key={`${p.policy_id}@${p.version}`} className="row-hover border-b border-ink-800">
                  <TableCell className="!py-2.5 font-mono text-[12.5px] text-ink-50">{p.kind}</TableCell>
                  <TableCell className="!py-2.5 text-ink-200">{p.mode}</TableCell>
                  <TableCell className="num !py-2.5 font-mono text-ink-200">v{p.version}</TableCell>
                  <TableCell className="!py-2.5 text-[12.5px] text-ink-100">{MITIGATION_TEXT[p.effective_state]?.text ?? p.effective_state}</TableCell>
                  <TableCell className="!py-2.5 text-[12px] text-ink-300">
                    {p.agents.length === 0 ? "—" : p.agents.map((a) => `${a.agent_id}: ${a.enforced ? "aplicado" : a.state}`).join(", ")}
                  </TableCell>
                  <TableCell className="!py-2.5 text-[12px] text-ink-300">{fmtTime(p.expires_at)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Card>
      )}
    </>
  );
}
