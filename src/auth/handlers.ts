/**
 * Unprotected HTTP routes (served as workers-oauth-provider's `defaultHandler`):
 *
 *   GET  /authorize        MCP client (Claude) starts authorization -> consent page
 *   POST /authorize        Owner approves (-> GitHub login) or denies (-> back to the client)
 *   GET  /callback         GitHub returns -> allow-list check -> complete MCP grant or Oura link
 *   GET  /oura/connect     Owner links the Oura account (GitHub login first, then Oura OAuth+PKCE)
 *   GET  /oura/callback    Oura returns -> exchange code -> store encrypted tokens
 *   GET  /oura/disconnect  Owner revokes + deletes stored Oura tokens (GitHub login first)
 *   GET  /healthz          Liveness only; no data
 *
 * Flow state is kept server-side in the Durable Object keyed by a 256-bit
 * random `state`; nothing sensitive is placed in URLs or cookies.
 */

import { AuthorizationError } from "@cloudflare/workers-oauth-provider";
import type { AuthRequest, ConsentDescription } from "@cloudflare/workers-oauth-provider";
import { MCP_SCOPE_READ, OURA } from "../config";
import { createPkcePair, randomToken } from "../core/crypto";
import { log, safeErrorMessage } from "../core/redact";
import { exchangeOuraCode, revokeOuraToken } from "../core/token-vault-core";
import { vault } from "../do/token-vault";
import type { Env, GrantProps } from "../env";
import { githubAuthorizeUrl, IdentityError, verifyGitHubIdentity } from "./github";

const SECURITY_HEADERS: Record<string, string> = {
  "content-type": "text/plain; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
};

function text(status: number, body: string): Response {
  return new Response(body, { status, headers: SECURITY_HEADERS });
}

function redirect(location: string, extra?: Headers): Response {
  const headers = new Headers({ "cache-control": "no-store", "referrer-policy": "no-referrer" });
  // Set-Cookie headers from the provider (binding cookies) must be appended, not merged.
  extra?.forEach((value, name) => {
    if (name.toLowerCase() !== "location") headers.append(name, value);
  });
  headers.set("location", location);
  return new Response(null, { status: 302, headers });
}

const escapeHtml = (s: string): string =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

/**
 * The consent page the MCP security best practices require before any redirect to GitHub.
 * Every client-supplied string is escaped. The provider's `headers` carry the cookie that binds
 * `handle` to this browser, so a form posted from another site (no cookie, SameSite=Lax) fails.
 */
function consentPage(d: ConsentDescription, handle: string, providerHeaders: Headers): Response {
  const loopback = d.redirectIsLoopback
    ? "<p><strong>Warning:</strong> the token goes to a program on this computer. Any local program could be listening.</p>"
    : "";
  const body = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Allow access to your Oura data?</title></head>
<body>
<h1>Allow access to your Oura data?</h1>
<p>Client: <strong>${escapeHtml(d.clientName)}</strong> (name chosen by the client, not verified)</p>
<p>Tokens will be sent to: <strong>${escapeHtml(d.redirectHost)}</strong></p>
${loopback}
<p>Access: read-only (${escapeHtml(d.scope.join(" ") || MCP_SCOPE_READ)})</p>
<p>Only allow this if you just added this server as a connector yourself.</p>
<form method="post" action="/authorize">
<input type="hidden" name="handle" value="${escapeHtml(handle)}">
<button type="submit" name="action" value="approve">Allow</button>
<button type="submit" name="action" value="deny">Deny</button>
</form>
</body></html>`;
  const headers = new Headers({ ...SECURITY_HEADERS, "content-type": "text/html; charset=utf-8" });
  providerHeaders.forEach((value, name) => {
    if (name.toLowerCase() === "set-cookie") headers.append(name, value);
  });
  return new Response(body, { status: 200, headers });
}

export async function handleDefault(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const route = `${request.method} ${url.pathname}`;

  // `return await` (not bare `return`) so async rejections land in the catch below.
  try {
    switch (route) {
      case "GET /healthz":
        return text(200, "ok");
      case "GET /":
        return text(200, "oura-remote-mcp: private MCP endpoint at /mcp");
      case "GET /authorize":
        return await startMcpAuthorize(request, env);
      case "POST /authorize":
        return await answerConsent(request, env);
      case "GET /callback":
        return await githubCallback(request, env);
      case "GET /oura/connect":
        return await startOuraLink(env);
      case "GET /oura/callback":
        return await ouraCallback(request, env);
      case "GET /oura/disconnect":
        return await startOuraDisconnect(env);
      default:
        return text(404, "not found");
    }
  } catch (err) {
    if (err instanceof AuthorizationError) {
      // Expected OAuth validation failure (bad client/redirect/PKCE): render locally, never redirect.
      log.warn({ event: "authorize_rejected", route: url.pathname, reason: safeErrorMessage(err) });
      return text(400, "invalid authorization request");
    }
    if (err instanceof IdentityError) {
      log.warn({ event: "identity_rejected", route: url.pathname, reason: safeErrorMessage(err) });
      return text(403, "forbidden");
    }
    log.error({ event: "handler_error", route: url.pathname, reason: safeErrorMessage(err) });
    return text(500, "internal error");
  }
}

// ---------- MCP authorization (Claude -> this server) ----------

async function startMcpAuthorize(request: Request, env: Env): Promise<Response> {
  // Throws AuthorizationError for unknown client / bad redirect / missing PKCE.
  const authRequest: AuthRequest = await env.OAUTH_PROVIDER.parseAuthRequest(request);
  const client = await env.OAUTH_PROVIDER.lookupClient(authRequest.clientId);
  // No redirectUri on the error: the handler renders it locally and never redirects.
  if (!client) throw new AuthorizationError("unauthorized_client", { description: "unknown client" });

  // Never redirect to GitHub straight away: GitHub skips its own prompt for an app the owner has
  // already authorized, so without this page a link to /authorize for an attacker-registered client
  // would hand the owner's grant over without a click (confused deputy).
  const description = await env.OAUTH_PROVIDER.describeConsent(authRequest);
  const { handle, headers } = await env.OAUTH_PROVIDER.beginConsent(authRequest);
  return consentPage(description, handle, headers);
}

async function answerConsent(request: Request, env: Env): Promise<Response> {
  // Defense in depth on top of the SameSite binding cookie: a browser form from another origin is refused.
  const origin = request.headers.get("origin");
  if (origin !== null && origin !== new URL(env.PUBLIC_BASE_URL).origin) return text(403, "forbidden");

  const form = await request.formData();
  const handle = form.get("handle");
  const action = form.get("action");
  if (typeof handle !== "string" || (action !== "approve" && action !== "deny")) return text(400, "bad request");

  if (action === "deny") {
    // Throws AuthorizationError (rendered locally) unless the handle is bound to this browser and unused.
    const denied = await env.OAUTH_PROVIDER.denyConsent(request, handle);
    return redirect(denied.redirectTo, denied.headers);
  }

  const approved = await env.OAUTH_PROVIDER.approveConsent(request, handle, { scope: [MCP_SCOPE_READ] });
  const state = randomToken();
  await vault(env).putFlow(state, { kind: "mcp_authorize", authRequest: approved.request });
  return redirect(githubAuthorizeUrl(env, state), approved.headers);
}

async function githubCallback(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  if (!code || !state || !/^[A-Za-z0-9_-]{43}$/.test(state)) return text(400, "bad request");

  // The same /callback serves every GitHub-initiated flow; the stored kind decides what happens next.
  const v = vault(env);
  const flow = await v.takeFlow(state, "any");
  if (!flow) return text(400, "expired or unknown state");

  const who = await verifyGitHubIdentity(env, code); // throws IdentityError unless allow-listed

  if (flow.kind === "oura_unlink") return finishOuraDisconnect(env);

  if (flow.kind === "mcp_authorize") {
    if (!flow.authRequest) return text(400, "expired or unknown state");
    const props: GrantProps = { userId: who.id, login: who.login };
    const { redirectTo } = await env.OAUTH_PROVIDER.completeAuthorization({
      request: flow.authRequest,
      userId: String(who.id),
      metadata: { label: `GitHub:${who.login}` },
      scope: [MCP_SCOPE_READ],
      props,
    });
    log.info({ event: "mcp_grant_issued", user_id: who.id });
    return redirect(redirectTo);
  }

  // oura_link: identity verified; now hand off to Oura with PKCE.
  // A second-stage link flow (already carrying a verifier) must only ever reach /oura/callback.
  if (flow.codeVerifier) return text(400, "bad request");
  const { verifier, challenge } = await createPkcePair();
  const ouraState = randomToken();
  await v.putFlow(ouraState, { kind: "oura_link", codeVerifier: verifier, userId: who.id, login: who.login });

  const authz = new URL(OURA.AUTHORIZE_URL);
  authz.searchParams.set("response_type", "code");
  authz.searchParams.set("client_id", env.OURA_CLIENT_ID);
  authz.searchParams.set("redirect_uri", `${env.PUBLIC_BASE_URL}/oura/callback`);
  authz.searchParams.set("scope", OURA.SCOPES.join(" "));
  authz.searchParams.set("state", ouraState);
  authz.searchParams.set("code_challenge", challenge);
  authz.searchParams.set("code_challenge_method", "S256");
  return redirect(authz.toString());
}

// ---------- Oura linking (owner only) ----------

async function startOuraLink(env: Env): Promise<Response> {
  // Step 1 is always a GitHub login; the Oura redirect happens in githubCallback.
  const state = randomToken();
  await vault(env).putFlow(state, { kind: "oura_link" });
  return redirect(githubAuthorizeUrl(env, state));
}

async function ouraCallback(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  if (!code || !state || !/^[A-Za-z0-9_-]{43}$/.test(state)) return text(400, "bad request");

  const v = vault(env);
  const flow = await v.takeFlow(state, "oura_link");
  if (!flow?.codeVerifier || !flow.userId) return text(400, "expired or unknown state");

  const tokens = await exchangeOuraCode(
    fetch,
    { clientId: env.OURA_CLIENT_ID, clientSecret: env.OURA_CLIENT_SECRET },
    { code, redirectUri: `${env.PUBLIC_BASE_URL}/oura/callback`, codeVerifier: flow.codeVerifier },
  );
  await v.storeTokens(tokens);
  log.info({ event: "oura_linked", user_id: flow.userId });
  return text(200, "Oura account linked. You can close this tab.");
}

async function startOuraDisconnect(env: Env): Promise<Response> {
  // Disconnect also requires a fresh GitHub login. A dedicated flow kind means
  // a stray /callback for a link or MCP flow can never be replayed into it.
  const state = randomToken();
  await vault(env).putFlow(state, { kind: "oura_unlink" });
  return redirect(githubAuthorizeUrl(env, state));
}

async function finishOuraDisconnect(env: Env): Promise<Response> {
  const v = vault(env);
  try {
    const result = await v.getAccessToken();
    if (result.ok) await revokeOuraToken(fetch, result.token);
  } catch {
    /* not linked, or refresh impossible: local deletion still proceeds */
  }
  await v.clearTokens();
  log.info({ event: "oura_unlinked" });
  return text(200, "Oura tokens revoked and deleted. Re-link via /oura/connect if needed.");
}
