import { Card, Table, TableBody, TableCell, TableHead, TableHeaderCell, TableRow } from "@tremor/react";
import { useState } from "react";
import { api, ApiError, post, type Policy, type Session } from "../api";
import { Empty, ErrorNote, LiveIndicator, PageHeader, usePoll } from "../components/kit";
import { MITIGATION_TEXT, fmtTime } from "../ui";

export function PoliciesPage({ session, locked, isAdmin }: { session: Session; locked: boolean; isAdmin: boolean }) {
  const [actionError, setActionError] = useState<Error | null>(null);
  const { data, error, at, reload } = usePoll(() => (locked ? Promise.resolve(null) : api<Policy[]>(session, "/policies")), 10000, [session.tenant, locked]);
  if (locked) {
    return (
      <>
        <PageHeader title="Políticas de mitigación" />
        <Empty title="Disponible en el plan Enterprise Core">Distribución firmada y versionada de reglas a tus agentes, con expiración, revocación y auditoría.</Empty>
      </>
    );
  }
  const act = async (path: string, body?: unknown) => {
    try {
      await post(session, path, body);
      setActionError(null);
      await reload();
    } catch (e) {
      setActionError(e instanceof ApiError ? e : (e as Error));
    }
  };
  return (
    <>
      <PageHeader title="Políticas de mitigación" subtitle="Reglas versionadas y firmadas que los agentes verifican antes de usarlas. El estado refleja lo que el agente confirmó, no lo que se desea."
        right={<LiveIndicator at={at} error={error} />} />
      <ErrorNote error={error ?? actionError} />
      {!data ? <div className="text-ink-300">Cargando…</div> : data.length === 0 ? <Empty title="Sin políticas">Las propuestas de mitigación de incidentes aparecerán aquí como borradores.</Empty> : (
        <Card className="!rounded-md !bg-ink-850 !p-0 !shadow-none !ring-0 border !border-ink-700">
          <Table>
            <TableHead>
              <TableRow className="border-b border-ink-700">
                {["Tipo", "Modo", "Versión", "Estado efectivo", "Agentes", "Expira", ""].map((h) => <TableHeaderCell key={h} className="!py-2 text-[10.5px] font-medium uppercase tracking-label !text-ink-400">{h}</TableHeaderCell>)}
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
                  <TableCell className="!py-2.5 text-right">
                    {isAdmin && p.status === "draft" && <button onClick={() => void act(`/policies/${p.policy_id}/publish?version=${p.version}`)} className="focus-ring rounded border border-blue-500/40 px-2 py-0.5 text-[11.5px] text-blue-300 hover:bg-blue-500/10">Publicar</button>}
                    {isAdmin && p.status === "published" && <button onClick={() => void act(`/policies/${p.policy_id}/revoke`, { reason: "Revocada desde el dashboard" })} className="focus-ring rounded border border-red-500/40 px-2 py-0.5 text-[11.5px] text-red-300 hover:bg-red-500/10">Revocar</button>}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Card>
      )}
    </>
  );
}
