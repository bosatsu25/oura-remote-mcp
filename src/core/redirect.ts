/**
 * Which redirect URIs an MCP client may register (DCR, RFC 7591).
 *
 * Registration is open because Claude registers itself, so without this check anyone could
 * register a client that sends authorization codes to their own server. Allowed:
 *  - Claude's hosted OAuth callback (claude.ai, and claude.com which Anthropic documents as its
 *    future host), matched exactly;
 *  - loopback redirects for local clients (Claude Code, MCP Inspector): http on localhost,
 *    127.0.0.1 or [::1], any port and path, no userinfo.
 * Everything else, including https on another host and private-use schemes, is refused.
 */

export const HOSTED_REDIRECT_URIS: readonly string[] = [
  "https://claude.ai/api/mcp/auth_callback",
  "https://claude.com/api/mcp/auth_callback",
];

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

export function isAllowedRedirectUri(value: unknown): boolean {
  if (typeof value !== "string") return false;
  if (HOSTED_REDIRECT_URIS.includes(value)) return true;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.protocol !== "http:") return false;
  if (url.username !== "" || url.password !== "") return false;
  return LOOPBACK_HOSTS.has(url.hostname);
}

/** True when a DCR body names at least one redirect URI and every one of them is allowed. */
export function registrationRedirectsAllowed(body: unknown): boolean {
  if (typeof body !== "object" || body === null) return false;
  const uris = (body as { redirect_uris?: unknown }).redirect_uris;
  return Array.isArray(uris) && uris.length > 0 && uris.every(isAllowedRedirectUri);
}
