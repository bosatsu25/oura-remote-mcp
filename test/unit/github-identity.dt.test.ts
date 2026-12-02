/**
 * verifyGitHubIdentity: decision table over the GitHub responses. Condition TC-DT-03.
 * Also checks the authorize URL asks for no scopes and only ever targets the fixed endpoints.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { githubAuthorizeUrl, IdentityError, verifyGitHubIdentity } from "../../src/auth/github";
import type { Env } from "../../src/env";

const env = {
  GITHUB_CLIENT_ID: "gh-id",
  GITHUB_CLIENT_SECRET: "gh-secret",
  PUBLIC_BASE_URL: "https://example.workers.dev",
  ALLOWED_GITHUB_USER_ID: "123456",
  ALLOWED_GITHUB_LOGIN: "bosatsu25",
} as unknown as Env;

function github(token: Response, user: Response) {
  const urls: string[] = [];
  const fetchFn = (async (input: string | URL | Request) => {
    const u = String(input);
    urls.push(u);
    return u === "https://github.com/login/oauth/access_token" ? token : user;
  }) as typeof fetch;
  return { fetchFn, urls };
}

const tokenOk = () => Response.json({ access_token: "gho_x" });
const owner = () => Response.json({ id: 123456, login: "bosatsu25" });

describe("TC-DT-03 GitHub identity decision table", () => {
  //  C1 token exchange ok | C2 token present | C3 profile ok | C4 profile well-formed | C5 allow-listed
  const rules: Array<[string, () => Response, () => Response, RegExp | "ok", number]> = [
    ["R1 F - - - -", () => new Response("x", { status: 500 }), owner, /code exchange failed/, 1],
    ["R2 T F - - -", () => Response.json({ error: "bad_verification_code" }), owner, /did not return a token/, 1],
    ["R3 T T F - -", tokenOk, () => new Response("x", { status: 401 }), /profile lookup failed/, 2],
    ["R4 T T T F -", tokenOk, () => Response.json({ id: "123456", login: "bosatsu25" }), /malformed/, 2],
    ["R5 T T T T F", tokenOk, () => Response.json({ id: 7, login: "bosatsu25" }), /not allowed/, 2],
    ["R6 T T T T T", tokenOk, owner, "ok", 2],
  ];
  for (const [name, token, user, expected, calls] of rules) {
    it(name, async () => {
      const gh = github(token(), user());
      const run = verifyGitHubIdentity(env, "code-1", gh.fetchFn);
      if (expected === "ok") assert.deepEqual(await run, { id: 123456, login: "bosatsu25" });
      else await assert.rejects(run, (e: unknown) => e instanceof IdentityError && expected.test(e.message));
      assert.equal(gh.urls.length, calls); // later steps never run after a failed one
    });
  }
});

describe("githubAuthorizeUrl", () => {
  it("requests no scope, disables sign-up and returns to /callback", () => {
    const u = new URL(githubAuthorizeUrl(env, "S".repeat(43)));
    assert.equal(u.origin + u.pathname, "https://github.com/login/oauth/authorize");
    assert.equal(u.searchParams.get("scope"), "");
    assert.equal(u.searchParams.get("allow_signup"), "false");
    assert.equal(u.searchParams.get("redirect_uri"), "https://example.workers.dev/callback");
    assert.equal(u.searchParams.get("state"), "S".repeat(43));
  });
});
