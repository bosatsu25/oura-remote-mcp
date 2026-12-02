/**
 * Fault attacks (JSTQB 4.4.1 error guessing, systematised): requests an attacker would try.
 * Conditions TC-SEC-11..18 in docs/qa/test-conditions.md.
 */
import { describe, expect, it } from "vitest";
import {
  b64url,
  BASE,
  call,
  CLAUDE_CALLBACK,
  location,
  obtainGrant,
  readConsentPage,
  registerClient,
  s256,
  submitConsent,
  up,
  useFakeUpstreams,
  authorizeViaGitHub,
} from "./helpers";

useFakeUpstreams();

const mcpBody = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "oura_status", arguments: {} } });
const mcpHeaders = { "content-type": "application/json", accept: "application/json, text/event-stream" };

describe("fault attacks", () => {
  it("TC-SEC-11: path variants of /mcp never serve the tools without a valid token", async () => {
    for (const path of ["/mcp", "//mcp", "/mcp/", "/MCP", "/%6Dcp", "/mcp/../mcp", "/./mcp", "/mcp;x", "/mcp%2F"]) {
      const res = await call(path, { method: "POST", headers: mcpHeaders, body: mcpBody });
      const text = await res.text();
      expect(res.status, path).not.toBe(200);
      expect(text, path).not.toContain('"linked"');
    }
    expect(up.apiCalls).toHaveLength(0);
  });

  it("TC-SEC-12: unexpected methods on the browser routes get 404, never a redirect or a page", async () => {
    for (const path of ["/authorize", "/callback", "/oura/connect", "/oura/callback", "/oura/disconnect", "/healthz"]) {
      for (const method of ["PUT", "DELETE", "PATCH"]) {
        const res = await call(path, { method });
        expect(res.status, `${method} ${path}`).toBe(404);
        expect(res.headers.get("location"), `${method} ${path}`).toBeNull();
      }
    }
  });

  it("TC-SEC-13: state length and alphabet on the callbacks (BVA 42 / 43 / 44, EP on characters)", async () => {
    for (const route of ["/callback", "/oura/callback"]) {
      const at = (state: string) => call(`${route}?code=c&state=${encodeURIComponent(state)}`);
      expect(await (await at("A".repeat(42))).text(), `${route} 42`).toBe("bad request");
      expect(await (await at("A".repeat(43))).text(), `${route} 43`).toBe("expired or unknown state");
      expect(await (await at("A".repeat(44))).text(), `${route} 44`).toBe("bad request");
      expect(await (await at(`${"A".repeat(42)}.`)).text(), `${route} bad char`).toBe("bad request");
      expect(await (await at(`${"A".repeat(42)}\n`)).text(), `${route} newline`).toBe("bad request");
      expect((await call(`${route}?state=${"A".repeat(43)}`)).status, `${route} no code`).toBe(400);
    }
    expect(up.apiCalls).toHaveLength(0);
  });

  it("TC-SEC-14: a valid access token is refused in the query string", async () => {
    const grant = await obtainGrant();
    const res = await call(`/mcp?access_token=${encodeURIComponent(grant.accessToken)}`, { method: "POST", headers: mcpHeaders, body: mcpBody });
    expect(res.status).toBe(401);
  });

  it("TC-SEC-15: a code cannot be redeemed for another resource (RFC 8707 audience)", async () => {
    const clientId = await registerClient();
    const verifier = b64url(crypto.getRandomValues(new Uint8Array(48)));
    const code = location(await authorizeViaGitHub(clientId, verifier, "s")).searchParams.get("code")!;
    const res = await call("/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: CLAUDE_CALLBACK,
        client_id: clientId,
        code_verifier: verifier,
        resource: "https://attacker.example/mcp",
      }),
    });
    expect(res.status).toBe(400);
    expect(JSON.stringify(await res.json())).not.toContain("access_token");
  });

  it("TC-SEC-16: one client's refresh token is useless to another client", async () => {
    const a = await obtainGrant();
    const b = await obtainGrant();
    const res = await call("/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: a.refreshToken, client_id: b.clientId, resource: `${BASE}/mcp` }),
    });
    expect(res.status).toBe(400);
  });

  it("TC-SEC-17: every kind of response carries the hardening headers", async () => {
    const clientId = await registerClient();
    const verifier = b64url(crypto.getRandomValues(new Uint8Array(48)));
    const q = new URLSearchParams({
      response_type: "code", client_id: clientId, redirect_uri: CLAUDE_CALLBACK, scope: "oura:read", state: "s",
      code_challenge: await s256(verifier), code_challenge_method: "S256", resource: `${BASE}/mcp`,
    });
    const responses: Array<[string, Response]> = [
      ["healthz", await call("/healthz")],
      ["root", await call("/")],
      ["404", await call("/admin")],
      ["consent page", await call(`/authorize?${q}`)],
      ["401 mcp", await call("/mcp", { method: "POST", headers: mcpHeaders, body: mcpBody })],
      ["metadata", await call("/.well-known/oauth-authorization-server")],
      ["token error", await call("/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "grant_type=nope" })],
      ["registration refused", await call("/oauth/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: ["https://attacker.example/cb"] }) })],
    ];
    for (const [name, res] of responses) {
      expect(res.headers.get("x-content-type-options"), name).toBe("nosniff");
      expect(res.headers.get("referrer-policy"), name).toBe("no-referrer");
      expect(res.headers.get("strict-transport-security") ?? "", name).toContain("max-age=31536000");
    }
  });

  it("TC-SEC-18: a hostile client state cannot inject headers into the redirect back", async () => {
    const clientId = await registerClient();
    const verifier = b64url(crypto.getRandomValues(new Uint8Array(48)));
    const evilState = "x\r\nSet-Cookie: pwned=1";
    const q = new URLSearchParams({
      response_type: "code", client_id: clientId, redirect_uri: CLAUDE_CALLBACK, scope: "oura:read", state: evilState,
      code_challenge: await s256(verifier), code_challenge_method: "S256", resource: `${BASE}/mcp`,
    });
    const denied = await submitConsent(await readConsentPage(await call(`/authorize?${q}`)), "deny");
    expect(denied.status).toBe(302);
    expect(denied.headers.get("set-cookie") ?? "").not.toContain("pwned");
    expect(location(denied).searchParams.get("state")).toBe(evilState); // carried, URL-encoded, intact
  });
});
