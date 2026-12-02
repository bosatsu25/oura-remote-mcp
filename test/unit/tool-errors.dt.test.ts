/** toolErrorMessage: decision table from error kind to client message. Condition TC-DT-02. */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { IdentityError } from "../../src/auth/github";
import { OuraApiError } from "../../src/core/oura-client";
import { VaultError } from "../../src/core/token-vault-core";
import { ValidationError } from "../../src/core/validate";
import { toolErrorMessage } from "../../src/mcp/errors";

describe("TC-DT-02 tool error mapping", () => {
  const rules: Array<[string, unknown, string]> = [
    ["validation", new ValidationError("start_date: must match YYYY-MM-DD"), "Invalid arguments: start_date: must match YYYY-MM-DD"],
    ["identity", new IdentityError("account not allowed"), "Forbidden."],
    ["vault not_linked", new VaultError("x", "not_linked"), "Oura is not linked. Open /oura/connect on the server once."],
    ["vault refresh_failed", new VaultError("x", "refresh_failed"), "Oura token refresh failed. Re-link via /oura/connect."],
    ["vault upstream", new VaultError("x", "upstream"), "Oura token refresh failed. Re-link via /oura/connect."],
    ["oura 401", new OuraApiError("x", 401), "Oura rejected the token. Re-link via /oura/connect."],
    ["oura 403", new OuraApiError("x", 403), "Oura scope missing for this data."],
    ["oura 429", new OuraApiError("x", 429), "Oura rate limit reached; try again later."],
    ["oura 500", new OuraApiError("x", 500), "Oura API error."],
    ["oura 502 (bad payload)", new OuraApiError("x", 502), "Oura API error."],
    ["other Error", new TypeError("secret detail"), "Internal error."],
    ["non-Error throw", "string thrown", "Internal error."],
  ];
  for (const [name, err, message] of rules) {
    it(name, () => assert.equal(toolErrorMessage(err), message));
  }

  it("never echoes internal or upstream detail except validation messages, which are ours", () => {
    for (const [, err] of rules.slice(1)) assert.ok(!toolErrorMessage(err).includes("secret detail"));
    assert.equal(toolErrorMessage(new OuraApiError("leaky upstream body", 500)).includes("leaky"), false);
  });
});
