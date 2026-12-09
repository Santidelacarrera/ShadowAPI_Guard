import { useEffect, useState, type ReactNode } from "react";
import {
  RiAlarmWarningLine, RiDashboard3Line, RiFileSearchLine, RiLogoutBoxRLine, RiShieldKeyholeLine, RiStackLine, RiFileTextLine,
} from "@remixicon/react";
import { api, ApiError, loadSession, saveSession, type Me, type Session } from "./api";
import { Login } from "./pages/Login";
import { completeSso, parseSamlFragment, revokeServerSession } from "./sso";
import { Overview } from "./pages/Overview";
import { InventoryPage } from "./pages/Inventory";
import { DriftPage } from "./pages/Drift";
import { IncidentsPage } from "./pages/Incidents";
import { PoliciesPage } from "./pages/Policies";
import { ReportsPage } from "./pages/Reports";

type Page = "overview" | "inventory" | "drift" | "incidents" | "policies" | "reports";

const NAV: { id: Page; label: string; icon: ReactNode; feature?: string }[] = [
  { id: "overview", label: "Resumen", icon: <RiDashboard3Line size={17} /> },
  { id: "inventory", label: "Inventario de APIs", icon: <RiStackLine size={17} /> },
  { id: "incidents", label: "Incidentes BOLA/IDOR", icon: <RiAlarmWarningLine size={17} /> },
  { id: "drift", label: "Specification Drift", icon: <RiFileSearchLine size={17} />, feature: "spec_drift" },
  { id: "policies", label: "Políticas", icon: <RiShieldKeyholeLine size={17} />, feature: "advanced_policies" },
  { id: "reports", label: "Reportes", icon: <RiFileTextLine size={17} />, feature: "reports" },
];

function pageFromHash(): Page {
  const h = window.location.hash.replace("#/", "") as Page;
  return NAV.some((n) => n.id === h) ? h : "overview";
}

export function App() {
  const [session, setSession] = useState<Session | null>(loadSession());
  const [me, setMe] = useState<Me | null>(null);
  const [page, setPage] = useState<Page>(pageFromHash());
  const [authError, setAuthError] = useState<string>("");

  useEffect(() => {
    // Returning from a SAML login: take the session token from the URL fragment and erase it from the address bar.
    const saml = parseSamlFragment(window.location.hash);
    if (saml) {
      window.history.replaceState({}, "", window.location.pathname + window.location.search);
      saveSession(saml);
      setAuthError("");
      setSession(saml);
    }
  }, []);

  useEffect(() => {
    // Returning from the identity provider: exchange the authorisation code, then drop the code from the URL.
    if (!window.location.search.includes("code=") && !window.location.search.includes("error=")) return;
    void completeSso(window.location.search).then((res) => {
      window.history.replaceState({}, "", window.location.pathname + window.location.hash);
      if (!res) return;
      if ("error" in res) setAuthError(res.error);
      else {
        saveSession(res);
        setAuthError("");
        setSession(res);
      }
    });
  }, []);

  useEffect(() => {
    const on = () => setPage(pageFromHash());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);

  useEffect(() => {
    if (!session) {
      setMe(null);
      return;
    }
    api<Me>(session, "/me")
      .then(setMe)
      .catch((e) => {
        if (e instanceof ApiError && (e.status === 401 || e.status === 403)) {
          saveSession(null);
          setSession(null);
          setAuthError("Credencial inválida o sin acceso a este tenant.");
        } else setAuthError("No se pudo contactar con el control plane.");
      });
  }, [session]);

  if (!session) {
    return (
      <Login
        error={authError}
        onLogin={(s) => {
          saveSession(s);
          setAuthError("");
          setSession(s);
        }}
      />
    );
  }

  const go = (p: Page) => {
    window.location.hash = `#/${p}`;
    setPage(p);
  };
  const has = (f?: string) => !f || !me || me.features.includes(f);
  const canWrite = me?.role === "analyst" || me?.role === "admin";
  const isAdmin = me?.role === "admin";

  return (
    <div className="flex min-h-full">
      <aside className="sticky top-0 flex h-screen w-[232px] shrink-0 flex-col border-r border-ink-700 bg-ink-900/80 px-3 py-4 backdrop-blur">
        <div className="mb-6 flex items-center gap-2.5 px-2">
          <svg width="22" height="22" viewBox="0 0 24 24" aria-hidden="true">
            <path d="M12 2 3 6v6c0 5 3.8 9.3 9 10 5.2-.7 9-5 9-10V6l-9-4Z" fill="none" stroke="#60a5fa" strokeWidth="1.6" />
            <path d="M8 12.5 11 15l5-6" fill="none" stroke="#34d399" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <div className="leading-tight">
            <div className="text-[13.5px] font-semibold tracking-tightest text-ink-50">ShadowAPI Guard</div>
            <div className="label !text-[9.5px]">API security</div>
          </div>
        </div>
        <nav className="flex flex-col gap-0.5" aria-label="Secciones">
          {NAV.map((n) => {
            const locked = !has(n.feature);
            return (
              <button
                key={n.id}
                onClick={() => go(n.id)}
                aria-current={page === n.id ? "page" : undefined}
                className={`focus-ring flex items-center gap-2.5 rounded px-2.5 py-2 text-left text-[13px] transition-colors ${
                  page === n.id ? "bg-ink-700 text-ink-50" : "text-ink-300 hover:bg-ink-800 hover:text-ink-100"
                } ${locked ? "opacity-50" : ""}`}
              >
                {n.icon}
                <span className="flex-1">{n.label}</span>
                {locked && <span className="label !text-[9px]">Enterprise</span>}
              </button>
            );
          })}
        </nav>
        <div className="mt-auto rounded-md border !border-ink-700 bg-ink-850 p-3">
          <div className="label">Tenant</div>
          <div className="mt-1 truncate font-mono text-[12.5px] text-ink-100">{session.tenant}</div>
          <div className="mt-2 flex items-center justify-between text-[11.5px] text-ink-300">
            <span className="capitalize">{me?.plan ?? "…"}</span>
            <span className="rounded bg-ink-700 px-1.5 py-0.5 font-mono text-[10.5px] text-ink-200">{me?.role ?? "…"}</span>
          </div>
          <button
            onClick={() => {
              revokeServerSession(session.token);      // SAML sessions live on the server: end them there too
              saveSession(null);
              setSession(null);
            }}
            className="focus-ring mt-3 flex w-full items-center gap-2 rounded px-1 py-1 text-[12px] text-ink-300 hover:text-ink-50"
          >
            <RiLogoutBoxRLine size={14} /> Cerrar sesión
          </button>
        </div>
      </aside>
      <main className="min-w-0 flex-1 px-8 py-7">
        {page === "overview" && <Overview session={session} go={go} />}
        {page === "inventory" && <InventoryPage session={session} canWrite={canWrite} />}
        {page === "incidents" && <IncidentsPage session={session} canWrite={canWrite} isAdmin={isAdmin} canMitigate={has("mitigation")} />}
        {page === "drift" && <DriftPage session={session} locked={!has("spec_drift")} canWrite={canWrite} />}
        {page === "policies" && <PoliciesPage session={session} locked={!has("advanced_policies")} isAdmin={isAdmin} />}
        {page === "reports" && <ReportsPage session={session} locked={!has("reports")} />}
      </main>
    </div>
  );
}
