// Single sign-on in the browser: OpenID Connect authorisation-code flow with PKCE (RFC 7636), as a PUBLIC client.
// There is no client secret anywhere. The resulting ID token is sent to the control plane as a Bearer credential and
// validated there (signature, issuer, audience, expiry); this file only runs the redirect dance and checks `state`
// (CSRF) and `nonce` (token replay) on the way back.

export type SsoPublicConfig = { issuer: string; client_id: string };
export type Discovery = { authorization_endpoint: string; token_endpoint: string };
export type FlowState = { tenant: string; state: string; verifier: string; nonce: string; issuer: string; client_id: string; redirect_uri: string };

const KEY = "shadowapi.sso";

const b64url = (bytes: Uint8Array): string => {
  let s = "";
  bytes.forEach((b) => (s += String.fromCharCode(b)));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

export function randomString(bytes = 32): string {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return b64url(a);
}

/** S256 code challenge: BASE64URL(SHA-256(verifier)). */
export async function challengeFor(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return b64url(new Uint8Array(digest));
}

export function buildAuthUrl(p: { authorization_endpoint: string; client_id: string; redirect_uri: string; state: string; nonce: string; challenge: string }): string {
  const u = new URL(p.authorization_endpoint);
  u.searchParams.set("response_type", "code");
  u.searchParams.set("client_id", p.client_id);
  u.searchParams.set("redirect_uri", p.redirect_uri);
  u.searchParams.set("scope", "openid profile email");
  u.searchParams.set("state", p.state);
  u.searchParams.set("nonce", p.nonce);
  u.searchParams.set("code_challenge", p.challenge);
  u.searchParams.set("code_challenge_method", "S256");
  return u.toString();
}

export type Callback = { kind: "none" } | { kind: "error"; message: string } | { kind: "code"; code: string };

/** Interpret the query string the IdP redirected back with. A state mismatch is always an error (CSRF). */
export function parseCallback(search: string, expectedState: string | null): Callback {
  const q = new URLSearchParams(search);
  if (!q.has("code") && !q.has("error")) return { kind: "none" };
  if (!expectedState || q.get("state") !== expectedState) return { kind: "error", message: "La respuesta del proveedor de identidad no coincide con la solicitud (state)." };
  if (q.has("error")) return { kind: "error", message: `El proveedor de identidad rechazó el acceso (${q.get("error")}).` };
  return { kind: "code", code: q.get("code") ?? "" };
}

export function jwtPayload(token: string): Record<string, unknown> | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const json = atob(parts[1].replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(parts[1].length / 4) * 4, "="));
    return JSON.parse(json) as Record<string, unknown>;
  } catch {
    return null;
  }
}

/** The nonce echoed in the ID token must be the one we sent. (Signature checks are the server's job.) */
export const nonceMatches = (token: string, nonce: string): boolean => jwtPayload(token)?.nonce === nonce;

export function saveFlow(f: FlowState | null): void {
  try {
    if (f) sessionStorage.setItem(KEY, JSON.stringify(f));
    else sessionStorage.removeItem(KEY);
  } catch {
    /* storage unavailable: SSO cannot complete without it, the caller shows the error */
  }
}
export function loadFlow(): FlowState | null {
  try {
    const raw = sessionStorage.getItem(KEY);
    return raw ? (JSON.parse(raw) as FlowState) : null;
  } catch {
    return null;
  }
}

const httpsOrLocal = (u: string) => u.startsWith("https://") || /^http:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/.test(u);

export async function fetchPublicConfig(tenant: string): Promise<SsoPublicConfig | null> {
  const r = await fetch(`/v1/auth/oidc/config?tenant=${encodeURIComponent(tenant)}`);
  return r.ok ? ((await r.json()) as SsoPublicConfig) : null;
}

// ---- SAML 2.0 -------------------------------------------------------------------------------------------------------------
// The browser never sees an assertion: the control plane validates it at its ACS endpoint and redirects back here with a
// short-lived, server-side, revocable session token in the URL FRAGMENT (never sent to any server, never in a Referer).

const TENANT_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;

/** Read `#sso_token=sas_…&tenant=…` left by the ACS redirect. Anything malformed is ignored. */
export function parseSamlFragment(hash: string): { tenant: string; token: string } | null {
  const q = new URLSearchParams(hash.replace(/^#/, ""));
  const token = q.get("sso_token");
  const tenant = q.get("tenant");
  if (!token || !tenant || !/^sas_[A-Za-z0-9_-]{20,80}$/.test(token) || !TENANT_RE.test(tenant)) return null;
  return { tenant, token };
}

export async function startSaml(tenant: string): Promise<void> {
  const r = await fetch(`/v1/auth/sso/methods?tenant=${encodeURIComponent(tenant)}`);
  const m = r.ok ? ((await r.json()) as { saml?: { login_url: string } | null }) : null;
  if (!m?.saml) throw new Error("SAML no está configurado para este tenant.");
  window.location.assign(m.saml.login_url);
}

/** End a SAML session on the server. If the tenant configured single logout, the server returns the IdP logout URL and the
 *  browser is sent there so the IdP session ends too (SP-initiated SLO). Only https (or local dev) URLs are followed. */
export async function revokeServerSession(token: string): Promise<void> {
  if (!token.startsWith("sas_")) return;
  try {
    const r = await fetch("/v1/auth/logout", { method: "POST", headers: { Authorization: `Bearer ${token}` } });
    const url = r.ok ? ((await r.json()) as { idp_logout_url?: string }).idp_logout_url : undefined;
    if (url && (url.startsWith("https://") || /^http:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/.test(url))) window.location.assign(url);
  } catch {
    /* the local session is cleared by the caller regardless */
  }
}

export async function discover(issuer: string): Promise<Discovery> {
  if (!httpsOrLocal(issuer)) throw new Error("El emisor debe usar https.");
  const r = await fetch(`${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`);
  if (!r.ok) throw new Error("No se pudo leer la configuración del proveedor de identidad.");
  const d = (await r.json()) as Partial<Discovery>;
  if (!d.authorization_endpoint || !d.token_endpoint || !httpsOrLocal(d.authorization_endpoint) || !httpsOrLocal(d.token_endpoint)) {
    throw new Error("La configuración del proveedor de identidad es inválida.");
  }
  return { authorization_endpoint: d.authorization_endpoint, token_endpoint: d.token_endpoint };
}

/** Start the flow: remember state/verifier/nonce for this tab and send the browser to the IdP. */
export async function startSso(tenant: string): Promise<void> {
  const cfg = await fetchPublicConfig(tenant);
  if (!cfg) throw new Error("El inicio de sesión único no está configurado para este tenant.");
  const d = await discover(cfg.issuer);
  const flow: FlowState = {
    tenant, state: randomString(), verifier: randomString(48), nonce: randomString(), issuer: cfg.issuer, client_id: cfg.client_id,
    redirect_uri: `${window.location.origin}${window.location.pathname}`,
  };
  saveFlow(flow);
  window.location.assign(buildAuthUrl({ authorization_endpoint: d.authorization_endpoint, client_id: flow.client_id, redirect_uri: flow.redirect_uri,
    state: flow.state, nonce: flow.nonce, challenge: await challengeFor(flow.verifier) }));
}

/** Finish the flow after the redirect: exchange the code (with the PKCE verifier) for the ID token. */
export async function completeSso(search: string): Promise<{ tenant: string; token: string } | { error: string } | null> {
  const flow = loadFlow();
  const cb = parseCallback(search, flow?.state ?? null);
  if (cb.kind === "none") return null;
  saveFlow(null);          // single use: a replayed callback finds no state and fails
  if (cb.kind === "error" || !flow) return { error: cb.kind === "error" ? cb.message : "No hay un inicio de sesión en curso." };
  try {
    const d = await discover(flow.issuer);
    const r = await fetch(d.token_endpoint, {
      method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", code: cb.code, redirect_uri: flow.redirect_uri, client_id: flow.client_id, code_verifier: flow.verifier }),
    });
    if (!r.ok) return { error: "El proveedor de identidad no aceptó el código de autorización." };
    const idToken = ((await r.json()) as { id_token?: string }).id_token;
    if (!idToken || !nonceMatches(idToken, flow.nonce)) return { error: "El token recibido no corresponde a esta solicitud (nonce)." };
    return { tenant: flow.tenant, token: idToken };
  } catch (e) {
    return { error: (e as Error).message };
  }
}
