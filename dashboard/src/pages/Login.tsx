import { useState } from "react";
import { startSaml, startSso } from "../sso";

const TENANT = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;

export function Login({ onLogin, error }: { onLogin: (s: { tenant: string; token: string }) => void; error: string }) {
  const [tenant, setTenant] = useState("");
  const [ssoError, setSsoError] = useState("");
  const [busy, setBusy] = useState(false);
  const [token, setToken] = useState("");
  const valid = TENANT.test(tenant) && token.startsWith("sat_") && token.length > 20;
  const sso = async () => {
    setBusy(true);
    setSsoError("");
    try {
      await startSso(tenant.trim());
    } catch (e) {
      setSsoError((e as Error).message);
      setBusy(false);
    }
  };

  const saml = async () => {
    setBusy(true);
    setSsoError("");
    try {
      await startSaml(tenant.trim());
    } catch (e) {
      setSsoError((e as Error).message);
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-full items-center justify-center px-6">
      <form
        className="panel w-full max-w-[400px] p-7"
        onSubmit={(e) => {
          e.preventDefault();
          if (valid) onLogin({ tenant: tenant.trim(), token: token.trim() });
        }}
      >
        <div className="label mb-1">ShadowAPI Guard</div>
        <h1 className="mb-1 text-[22px] font-semibold tracking-tightest text-ink-50">Centro de mando de seguridad de APIs</h1>
        <p className="mb-6 text-[13px] text-ink-300">Accede con el identificador de tu organización y un token de API generado por un administrador.</p>
        <label className="label" htmlFor="tenant">Tenant</label>
        <input
          id="tenant" value={tenant} onChange={(e) => setTenant(e.target.value)} autoComplete="organization" spellCheck={false} placeholder="acme"
          className="focus-ring mb-4 mt-1.5 w-full rounded border border-ink-600 bg-ink-900 px-3 py-2 font-mono text-[13px] text-ink-50 placeholder:text-ink-400"
        />
        <label className="label" htmlFor="token">Token de API</label>
        <input
          id="token" type="password" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" spellCheck={false} placeholder="sat_…"
          className="focus-ring mb-5 mt-1.5 w-full rounded border border-ink-600 bg-ink-900 px-3 py-2 font-mono text-[13px] text-ink-50 placeholder:text-ink-400"
        />
        {(error || ssoError) && (
          <div role="alert" className="mb-4 rounded border border-red-500/30 bg-red-500/5 px-3 py-2 text-[12.5px] text-red-300">
            {error || ssoError}
          </div>
        )}
        <button
          type="submit" disabled={!valid}
          className="focus-ring w-full rounded bg-blue-500 px-3 py-2 text-[13px] font-medium text-ink-950 transition-colors hover:bg-blue-400 disabled:cursor-not-allowed disabled:bg-ink-600 disabled:text-ink-400"
        >
          Entrar
        </button>
        <div className="my-4 flex items-center gap-3 text-[11px] text-ink-400"><span className="h-px flex-1 bg-ink-700" />o<span className="h-px flex-1 bg-ink-700" /></div>
        <button
          type="button" onClick={() => void sso()} disabled={!TENANT.test(tenant) || busy}
          className="focus-ring w-full rounded border border-ink-600 px-3 py-2 text-[13px] font-medium text-ink-100 transition-colors hover:border-ink-400 disabled:cursor-not-allowed disabled:text-ink-400"
        >
          {busy ? "Redirigiendo…" : "Entrar con SSO (OIDC)"}
        </button>
        <button
          type="button" onClick={() => void saml()} disabled={!TENANT.test(tenant) || busy}
          className="focus-ring mt-2 w-full rounded border border-ink-600 px-3 py-2 text-[13px] font-medium text-ink-100 transition-colors hover:border-ink-400 disabled:cursor-not-allowed disabled:text-ink-400"
        >
          Entrar con SAML
        </button>
        <p className="mt-4 text-[11.5px] text-ink-400">El token solo se guarda en esta pestaña (sessionStorage) y se envía únicamente a tu control plane.</p>
      </form>
    </div>
  );
}
