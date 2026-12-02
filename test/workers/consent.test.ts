/**
 * DEF-001 (confused deputy) and the controls that fix it. Test conditions TC-SEC-01..08 in
 * docs/qa/test-conditions.md.
 *
 * The attack: someone registers their own client through open DCR, then sends the owner a link to
 * /authorize for it. GitHub skips its prompt for an app the owner already authorized, so before the
 * fix the owner's grant went to the attacker's redirect URI without a click.
 */
import { describe, expect, it } from "vitest";
import {
  b64url,
  BASE,
  call,
  CLAUDE_CALLBACK,
  location,
  readConsentPage,
  s256,
  submitConsent,
  up,
  useFakeUpstreams,
} from "./helpers";

useFakeUpstreams();

async function register(redirectUris: unknown, extra: Record<string, unknown> = {}): Promise<Response> {
  return call("/oauth/register", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      client_name: "Claude",
      redirect_uris: redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      ...extra,
    }),
  });
}

async function authorizeUrl(clientId: string, redirectUri: string): Promise<string> {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(48)));
  const q = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: redirectUri,
    scope: "oura:read",
    state: "client-state",
    code_challenge: await s256(verifier),
    code_challenge_method: "S256",
    resource: `${BASE}/mcp`,
  });
  return `/authorize?${q}`;
}

async function registeredClient(redirectUri: string, extra: Record<string, unknown> = {}): Promise<string> {
  const res = await register([redirectUri], extra);
  expect(res.status, await res.clone().text()).toBe(201);
  return ((await res.json()) as { client_id: string }).client_id;
}

describe("DEF-001 confused deputy", () => {
  it("TC-SEC-01: an attacker-registered client never receives the owner's code", async () => {
    // The original reproduction: registration of a foreign redirect URI is now refused outright.
    const res = await register(["https://attacker.example/cb"]);
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: string }).error).toBe("invalid_redirect_uri");
  });

  it("TC-SEC-02: DCR accepts only Claude's callback and loopback redirect URIs (EP)", async () => {
    // Valid partitions
    for (const uri of [CLAUDE_CALLBACK, "https://claude.com/api/mcp/auth_callback", "http://localhost:6274/oauth/callback", "http://127.0.0.1:33418/callback", "http://[::1]:8080/cb"]) {
      expect((await register([uri])).status, uri).toBe(201);
    }
    // Invalid partitions: other https host, look-alike hosts, https loopback, userinfo, private-use scheme, javascript:,
    // one bad URI among good ones, empty list, missing list, wrong type
    const invalid: unknown[] = [
      ["https://attacker.example/cb"],
      ["https://claude.ai.attacker.example/api/mcp/auth_callback"],
      ["https://claude.ai/api/mcp/auth_callback/../../evil"],
      ["https://localhost/cb"],
      ["http://user:pw@localhost/cb"],
      ["http://localhost.attacker.example/cb"],
      ["com.example.app:/oauth"],
      ["javascript:alert(1)"],
      [CLAUDE_CALLBACK, "https://attacker.example/cb"],
      [],
      undefined,
      CLAUDE_CALLBACK,
    ];
    for (const uris of invalid) {
      expect((await register(uris)).status, JSON.stringify(uris)).toBe(400);
    }
  });

  it("TC-SEC-03: /authorize shows a consent page instead of redirecting to GitHub", async () => {
    const clientId = await registeredClient("http://localhost:9999/cb", { client_name: "Local tool" });
    const page = await call(await authorizeUrl(clientId, "http://localhost:9999/cb"));
    const { html } = await readConsentPage(page);
    expect(html).toContain("Local tool");
    expect(html).toContain("localhost"); // redirect host is shown
    expect(html).toContain("Warning"); // loopback warning
    expect(page.headers.get("x-frame-options")).toBe("DENY");
    expect(page.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(page.headers.get("cache-control")).toContain("no-store");
  });

  it("TC-SEC-04: client-supplied names are escaped on the consent page", async () => {
    const clientId = await registeredClient(CLAUDE_CALLBACK, { client_name: '<script>alert("x")</script>' });
    const { html } = await readConsentPage(await call(await authorizeUrl(clientId, CLAUDE_CALLBACK)));
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");
  });

  it("TC-SEC-05: approval needs this browser's binding cookie (CSRF from another site fails)", async () => {
    const clientId = await registeredClient(CLAUDE_CALLBACK);
    const form = await readConsentPage(await call(await authorizeUrl(clientId, CLAUDE_CALLBACK)));

    const noCookie = await submitConsent({ ...form, cookie: "" }, "approve");
    expect(noCookie.status).toBe(400);
    expect(noCookie.headers.get("location")).toBeNull();

    const otherBrowser = await submitConsent({ ...form, cookie: form.cookie.replace(/=.*/, `=${"0".repeat(64)}`) }, "approve");
    expect(otherBrowser.status).toBe(400);

    const crossOrigin = await submitConsent(form, "approve", { origin: "https://attacker.example" });
    expect(crossOrigin.status).toBe(403);
  });

  it("TC-SEC-06: a consent handle works once (state transition: pending -> used)", async () => {
    const clientId = await registeredClient(CLAUDE_CALLBACK);
    const form = await readConsentPage(await call(await authorizeUrl(clientId, CLAUDE_CALLBACK)));
    const first = await submitConsent(form, "approve", { origin: BASE });
    expect(location(first).origin).toBe("https://github.com");
    const replay = await submitConsent(form, "approve");
    expect(replay.status).toBe(400);
    expect(replay.headers.get("location")).toBeNull();
  });

  it("TC-SEC-07: Deny returns access_denied to the client and never reaches GitHub", async () => {
    const clientId = await registeredClient(CLAUDE_CALLBACK);
    const form = await readConsentPage(await call(await authorizeUrl(clientId, CLAUDE_CALLBACK)));
    const denied = await submitConsent(form, "deny");
    const back = location(denied);
    expect(back.origin + back.pathname).toBe(CLAUDE_CALLBACK);
    expect(back.searchParams.get("error")).toBe("access_denied");
    expect(back.searchParams.get("state")).toBe("client-state");
    expect(back.searchParams.get("code")).toBeNull();
    // The handle is spent: approving afterwards fails.
    expect((await submitConsent(form, "approve")).status).toBe(400);
  });

  it("TC-SEC-08: a malformed consent submission is refused (EP on action/handle)", async () => {
    const clientId = await registeredClient(CLAUDE_CALLBACK);
    const form = await readConsentPage(await call(await authorizeUrl(clientId, CLAUDE_CALLBACK)));
    const post = (body: Record<string, string>) =>
      call("/authorize", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", cookie: form.cookie },
        body: new URLSearchParams(body),
      });
    expect((await post({ handle: form.handle, action: "maybe" })).status).toBe(400);
    expect((await post({ handle: form.handle })).status).toBe(400);
    expect((await post({ action: "approve" })).status).toBe(400);
    expect((await post({ handle: "", action: "approve" })).status).toBe(400);
    // The real form still works afterwards: none of the bad submissions consumed it.
    expect(location(await submitConsent(form, "approve")).origin).toBe("https://github.com");
    expect(up.apiCalls).toHaveLength(0);
  });
});
