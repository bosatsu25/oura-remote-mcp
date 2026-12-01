/**
 * Confused-deputy attack against the MCP authorization leg (MCP security best practices).
 *
 * An attacker registers their own client through open DCR, then sends the owner a link to
 * /authorize for that client. If the owner is already signed in to GitHub and has authorized the
 * GitHub app before, GitHub redirects straight back without a prompt, so without a consent step
 * the owner's grant would go to the attacker's redirect URI with no click at all.
 */
import { describe, expect, it } from "vitest";
import { b64url, BASE, call, s256, up, useFakeUpstreams } from "./helpers";

useFakeUpstreams();

const ATTACKER_CB = "https://attacker.example/cb";

describe("confused deputy", () => {
  it("never delivers an authorization code to an attacker-registered redirect URI without the owner's consent", async () => {
    // 1. Attacker registers a client pointing at their own server.
    const reg = await call("/oauth/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_name: "Claude",
        redirect_uris: [ATTACKER_CB],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      }),
    });
    if (reg.status !== 201) {
      // Registration refused: the attack cannot even start.
      expect(reg.status).toBe(400);
      return;
    }
    const { client_id } = (await reg.json()) as { client_id: string };

    // 2. The owner follows the attacker's link; GitHub (already authorized) bounces straight back.
    const verifier = b64url(crypto.getRandomValues(new Uint8Array(48)));
    const q = new URLSearchParams({
      response_type: "code",
      client_id,
      redirect_uri: ATTACKER_CB,
      scope: "oura:read",
      state: "x",
      code_challenge: await s256(verifier),
      code_challenge_method: "S256",
      resource: `${BASE}/mcp`,
    });
    const start = await call(`/authorize?${q}`);
    const loc = start.headers.get("location");
    if (start.status !== 302 || !loc?.startsWith("https://github.com/")) {
      // No silent redirect to GitHub: the owner has to act first.
      return;
    }
    const state = new URL(loc).searchParams.get("state")!;
    const back = await call(`/callback?code=gh-auto&state=${state}`);
    expect(up.githubUser).toBeDefined();
    expect(back.headers.get("location") ?? "").not.toMatch(/^https:\/\/attacker\.example\//);
  });
});
