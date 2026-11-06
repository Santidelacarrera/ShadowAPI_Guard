// Typed access to the control-plane SaaS API (/v1/tenants/{tenant}/...). The shapes mirror the read models of
// control-plane/app/saas (views.py, inventory.py, drift.py, policies.py); nothing here is invented client side.

export type Session = { tenant: string; token: string };

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

const KEY = "shadowapi.session";

// sessionStorage, not localStorage: the token must not outlive the tab.
export function loadSession(): Session | null {
  try {
    const raw = sessionStorage.getItem(KEY);
    return raw ? (JSON.parse(raw) as Session) : null;
  } catch {
    return null;
  }
}
export function saveSession(s: Session | null): void {
  try {
    if (s) sessionStorage.setItem(KEY, JSON.stringify(s));
    else sessionStorage.removeItem(KEY);
  } catch {
    /* storage unavailable (private mode): the session just lives in memory */
  }
}

export async function api<T>(s: Session, path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(`/v1/tenants/${encodeURIComponent(s.tenant)}${path}`, {
    ...init,
    headers: { Authorization: `Bearer ${s.token}`, ...(init.body ? { "Content-Type": "application/json" } : {}), ...init.headers },
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail ?? body);
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, detail);
  }
  const ct = res.headers.get("content-type") ?? "";
  return (ct.includes("json") ? res.json() : res.text()) as Promise<T>;
}

export const post = <T>(s: Session, path: string, body?: unknown) => api<T>(s, path, { method: "POST", body: JSON.stringify(body ?? {}) });

// ---- shapes -------------------------------------------------------------------------------------------------------

export type Me = { tenant_id: string; role: string; plan: string; features: string[] };

export type Overview = {
  events: { stored: number; last_24h: number; series_24h: { hour: string; events: number; errors: number }[] };
  inventory: { total: number; shadow: number; documented: number; accepted: number; undocumented: number; unused: number };
  incidents: { indication: number; evidence: number; confirmed: number };
  drift: { total: number; by_severity: Record<string, number>; breaking: number; sensitive: number } | null;
  data_protection: { fields: number; endpoints: number; by_category: Record<string, number> };
  agents: { active: number; online: number; passive: number; proxy: number };
  usage: { events: number; limit: number | null; utilisation: number | null };
  posture: { score: number; penalties: Record<string, number> };
  plan: string;
};

export type InventoryItem = {
  service: string; method: string; route: string; hits: number; first_seen: string; last_seen: string;
  statuses: Record<string, number>; query_keys: string[]; classification: "shadow" | "documented" | "accepted" | "undocumented";
  audit_tag: string; ui: { method_badge: string; tag_tone: string };
};
export type Inventory = { summary: Overview["inventory"]; items: InventoryItem[]; unused: { service: string; method: string; route: string }[] };

export type Finding = {
  id: number; kind: string; severity: "low" | "medium" | "high" | "critical"; method: string; route: string; field: string;
  breaking: boolean; sensitive: boolean; status: string; occurrences: number; last_seen: string; detail: Record<string, unknown>;
};
export type DriftList = { summary: { total: number; by_severity: Record<string, number>; breaking: number; sensitive: number }; items: Finding[] };
export type DiffRow = { path: string; expected_type: string[] | null; observed_type: string[] | null; status: "same" | "extra" | "missing" | "type_changed"; pii: string[]; sensitive: boolean; highlight: boolean };
export type Diff = { finding: Finding; direction: string; rows: DiffRow[] };

export type Mitigation = {
  policy_id: string; version: number; kind: string; mode: string; status: string; state: string; expires_at: string | null;
  agents: { agent_id: string; state: string; enforced: boolean; detail: string; reported_at: string }[];
};
export type Incident = {
  id: number; principal_ref: string; route: string; level: "indication" | "evidence" | "confirmed"; level_label: string; tone: string;
  score: number; signals: Record<string, unknown>; first_seen: string; last_seen: string; events: number; status: string; decided_by: string | null; mitigation: Mitigation | null;
  timeline?: { event_id: string; at: string; method: string; status: number | null; object: string | null; outcome: "granted" | "denied" | "unknown"; local_rule_violation: boolean; tone: string }[];
};
export type IncidentList = { summary: { total: number; indication: number; evidence: number; confirmed: number }; items: Incident[] };

export type Policy = {
  policy_id: string; version: number; kind: string; mode: string; status: string; effective_state: string; expires_at: string | null;
  reason: string; spec: Record<string, unknown>; agents: Mitigation["agents"];
};
