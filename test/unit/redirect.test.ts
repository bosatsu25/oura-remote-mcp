/** DCR redirect URI allow-list (DEF-001 control): equivalence partitioning. Conditions TC-RED-*. */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isAllowedRedirectUri, registrationRedirectsAllowed } from "../../src/core/redirect";

describe("TC-RED-01 isAllowedRedirectUri (EP)", () => {
  it("accepts Claude's hosted callbacks exactly", () => {
    assert.equal(isAllowedRedirectUri("https://claude.ai/api/mcp/auth_callback"), true);
    assert.equal(isAllowedRedirectUri("https://claude.com/api/mcp/auth_callback"), true);
  });

  it("accepts http loopback on any port and path", () => {
    for (const u of ["http://localhost/cb", "http://localhost:6274/oauth/callback", "http://127.0.0.1:1/", "http://[::1]:65535/x?y=1"]) {
      assert.equal(isAllowedRedirectUri(u), true, u);
    }
  });

  it("rejects everything else", () => {
    const invalid: unknown[] = [
      "https://claude.ai/api/mcp/auth_callback/", // not exact
      "https://claude.ai/api/mcp/auth_callback?x=1",
      "https://CLAUDE.ai/api/mcp/auth_callback",
      "http://claude.ai/api/mcp/auth_callback",
      "https://claude.ai.attacker.example/api/mcp/auth_callback",
      "https://attacker.example/cb",
      "https://localhost/cb", // loopback must be http
      "http://localhost.attacker.example/cb",
      "http://127.0.0.2/cb",
      "http://user@localhost/cb",
      "http://user:pw@127.0.0.1/cb",
      "com.example.app:/oauth",
      "javascript:alert(1)",
      "data:text/html,x",
      "not a url",
      "",
      undefined,
      null,
      42,
    ];
    for (const u of invalid) assert.equal(isAllowedRedirectUri(u), false, JSON.stringify(u));
  });
});

describe("TC-RED-02 registrationRedirectsAllowed (EP on the redirect_uris list)", () => {
  const good = "https://claude.ai/api/mcp/auth_callback";
  it("needs a non-empty array whose every entry is allowed", () => {
    assert.equal(registrationRedirectsAllowed({ redirect_uris: [good] }), true);
    assert.equal(registrationRedirectsAllowed({ redirect_uris: [good, "http://localhost:1/cb"] }), true);
    for (const body of [{ redirect_uris: [] }, { redirect_uris: [good, "https://attacker.example/cb"] }, { redirect_uris: good }, {}, null, "x", []]) {
      assert.equal(registrationRedirectsAllowed(body), false, JSON.stringify(body));
    }
  });
});
