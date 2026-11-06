import { Card } from "@tremor/react";
import { useEffect, useState } from "react";
import { api, type Session } from "../api";
import { Empty, ErrorNote, PageHeader } from "../components/kit";

export function ReportsPage({ session, locked }: { session: Session; locked: boolean }) {
  const [md, setMd] = useState<string>("");
  const [error, setError] = useState<Error | null>(null);
  useEffect(() => {
    if (locked) return;
    api<string>(session, "/reports/security?format=md").then(setMd).catch((e) => setError(e as Error));
  }, [session, locked]);

  const download = () => {
    const url = URL.createObjectURL(new Blob([md], { type: "text/markdown" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `security-report-${session.tenant}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (locked) {
    return (
      <>
        <PageHeader title="Reportes de seguridad" />
        <Empty title="Disponible en el plan Enterprise Core">Informe ejecutivo para CISO con postura, incidentes, drift y Shadow APIs.</Empty>
      </>
    );
  }
  return (
    <>
      <PageHeader
        title="Reportes de seguridad"
        subtitle="Informe ejecutivo generado con los datos actuales del tenant."
        right={md ? <button onClick={download} className="focus-ring rounded border border-ink-600 px-3 py-1.5 text-[12.5px] text-ink-100 hover:border-ink-400">Descargar .md</button> : undefined}
      />
      <ErrorNote error={error} />
      <Card className="!rounded-md !bg-ink-850 !shadow-none !ring-0 border !border-ink-700">
        <pre className="whitespace-pre-wrap font-mono text-[12.5px] leading-relaxed text-ink-100">{md || "Generando…"}</pre>
      </Card>
    </>
  );
}
