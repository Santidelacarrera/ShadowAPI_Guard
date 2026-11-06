// Presentation helpers shared by the pages. Colour names are Tremor colours; the server sends the semantic hints
// (`ui.method_badge`, `tag_tone`) and these maps are only the fallback for values the server does not annotate.

export const METHOD_COLOR: Record<string, string> = { GET: "emerald", POST: "blue", PUT: "amber", PATCH: "violet", DELETE: "red" };
export const methodColor = (m: string, hint?: string) => hint ?? METHOD_COLOR[m] ?? "slate";

export const SEVERITY_COLOR: Record<string, string> = { critical: "red", high: "orange", medium: "amber", low: "slate" };
export const SEVERITY_TEXT: Record<string, string> = { critical: "Crítico", high: "Alto", medium: "Medio", low: "Bajo" };
export const SEVERITY_ORDER = ["critical", "high", "medium", "low"] as const;

export const LEVEL_COLOR: Record<string, string> = { indication: "amber", evidence: "orange", confirmed: "red" };
export const LEVEL_TEXT: Record<string, string> = { indication: "Indicio de anomalía", evidence: "Evidencia técnica", confirmed: "Vulnerabilidad confirmada" };

export const KIND_TEXT: Record<string, string> = {
  new_endpoint: "Endpoint nuevo", undeclared_method: "Método no declarado", new_parameter: "Parámetro nuevo",
  undeclared_status: "Estado no declarado", extra_response_field: "Campo adicional en respuesta",
  unexpected_sensitive_data: "Dato sensible inesperado", new_request_field: "Campo adicional en petición",
  missing_field: "Campo desaparecido", type_change: "Cambio de tipo", required_change: "Cambio de obligatoriedad",
  format_change: "Cambio de formato",
};

export const MITIGATION_TEXT: Record<string, { text: string; color: string }> = {
  proposed: { text: "Propuesta (borrador)", color: "slate" },
  published: { text: "Publicada", color: "blue" },
  acknowledged: { text: "Recibida por el agente", color: "blue" },
  monitoring_only: { text: "Solo monitoreo (sin bloqueo)", color: "amber" },
  enforced: { text: "Bloqueo aplicado", color: "emerald" },
  not_enforceable: { text: "No aplicable por el agente", color: "orange" },
  revoked: { text: "Revocada", color: "slate" },
  expired: { text: "Expirada", color: "slate" },
};

export function fmtTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString("es", { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function ago(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "—";
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (s < 60) return `hace ${s}s`;
  if (s < 3600) return `hace ${Math.floor(s / 60)} min`;
  if (s < 86400) return `hace ${Math.floor(s / 3600)} h`;
  return `hace ${Math.floor(s / 86400)} d`;
}

export const fmtNum = (n: number) => new Intl.NumberFormat("es").format(n);
export const shortRef = (ref: string) => (ref.length > 12 ? `${ref.slice(0, 8)}…${ref.slice(-4)}` : ref);

/** Status code -> tone used in the inventory status strip and the incident timeline. */
export function statusTone(code: number | string | null): string {
  const n = Number(code);
  if (!n) return "slate";
  if (n < 300) return "emerald";
  if (n < 400) return "blue";
  if (n === 401 || n === 403 || n === 404) return "amber";
  return "red";
}

/** Literal class names (Tailwind only emits classes it can see in the source, so no string interpolation). */
export const STATUS_CHIP: Record<string, string> = {
  emerald: "border-emerald-500/30 text-emerald-400",
  blue: "border-blue-500/30 text-blue-400",
  amber: "border-amber-500/30 text-amber-400",
  red: "border-red-500/30 text-red-400",
  slate: "border-ink-500 text-ink-300",
};
