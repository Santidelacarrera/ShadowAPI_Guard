import { describe, expect, it } from "vitest";
import { buildAuthUrl, challengeFor, jwtPayload, nonceMatches, parseCallback, parseSamlFragment, randomString } from "./sso";

const b64 = (o: unknown) => btoa(JSON.stringify(o)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

describe("PKCE (RFC 7636)", () => {
  it("derives the S256 challenge exactly as the RFC's test vector", async () => {
    expect(await challengeFor("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });
  it("generates url-safe, high-entropy random strings", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 50; i++) {
      const s = randomString(32);
      expect(s).toMatch(/^[A-Za-z0-9_-]{43}$/);
      seen.add(s);
    }
    expect(seen.size).toBe(50);
    expect(randomString(48)).toHaveLength(64);
  });
});

describe("authorisation request", () => {
  it("carries code flow, S256 challenge, state and nonce", () => {
    const u = new URL(buildAuthUrl({ authorization_endpoint: "https://idp.example.com/authorize", client_id: "dash", redirect_uri: "https://app.example.com/",
      state: "S", nonce: "N", challenge: "C" }));
    const q = u.searchParams;
    expect([q.get("response_type"), q.get("client_id"), q.get("redirect_uri"), q.get("state"), q.get("nonce"), q.get("code_challenge"), q.get("code_challenge_method")])
      .toEqual(["code", "dash", "https://app.example.com/", "S", "N", "C", "S256"]);
    expect(q.get("scope")).toBe("openid profile email");
    expect(u.searchParams.has("client_secret")).toBe(false);
  });
});

describe("callback handling", () => {
  it("ignores ordinary page loads", () => expect(parseCallback("", "S")).toEqual({ kind: "none" }));
  it("accepts a code only with the expected state", () => {
    expect(parseCallback("?code=abc&state=S", "S")).toEqual({ kind: "code", code: "abc" });
    expect(parseCallback("?code=abc&state=EVIL", "S").kind).toBe("error");
    expect(parseCallback("?code=abc", "S").kind).toBe("error");
    expect(parseCallback("?code=abc&state=S", null).kind).toBe("error"); // no flow in progress: a forged callback
  });
  it("surfaces IdP errors only when the state is right", () => {
    expect(parseCallback("?error=access_denied&state=S", "S")).toMatchObject({ kind: "error" });
    expect((parseCallback("?error=access_denied&state=S", "S") as { message: string }).message).toContain("access_denied");
  });
});

describe("ID token checks done in the browser", () => {
  const token = (p: unknown) => `${b64({ alg: "RS256" })}.${b64(p)}.sig`;
  it("reads the payload and verifies the nonce", () => {
    expect(jwtPayload(token({ sub: "u" }))).toEqual({ sub: "u" });
    expect(nonceMatches(token({ nonce: "N1" }), "N1")).toBe(true);
    expect(nonceMatches(token({ nonce: "N1" }), "N2")).toBe(false);
    expect(nonceMatches(token({}), "N1")).toBe(false);
  });
  it("rejects garbage without throwing", () => {
    expect(jwtPayload("nope")).toBeNull();
    expect(jwtPayload("a.%%%.c")).toBeNull();
    expect(nonceMatches("x", "n")).toBe(false);
  });
});

describe("SAML return fragment", () => {
  const tok = "sas_" + "a".repeat(43);
  it("accepts the token and tenant the ACS endpoint redirected with", () => {
    expect(parseSamlFragment(`#sso_token=${tok}&tenant=acme&expires=2026-01-01T00%3A00%3A00Z`)).toEqual({ tenant: "acme", token: tok });
  });
  it("ignores anything that is not a server-issued session token", () => {
    expect(parseSamlFragment("#sso_token=sat_" + "a".repeat(43) + "&tenant=acme")).toBeNull();
    expect(parseSamlFragment(`#sso_token=${tok}`)).toBeNull();
    expect(parseSamlFragment(`#sso_token=${tok}&tenant=../evil`)).toBeNull();
    expect(parseSamlFragment("#/overview")).toBeNull();
    expect(parseSamlFragment("")).toBeNull();
  });
});
