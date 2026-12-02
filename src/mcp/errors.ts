/**
 * Maps any error thrown while running a tool to the message the MCP client sees.
 * Pure and dependency-light so the whole decision table is unit-tested (test/unit/tool-errors.test.ts).
 * Messages never include upstream bodies or internal detail.
 */

import { IdentityError } from "../auth/github";
import { OuraApiError } from "../core/oura-client";
import { VaultError } from "../core/token-vault-core";
import { ValidationError } from "../core/validate";

export function toolErrorMessage(err: unknown): string {
  if (err instanceof ValidationError) return `Invalid arguments: ${err.message}`;
  if (err instanceof IdentityError) return "Forbidden.";
  if (err instanceof VaultError) {
    if (err.code === "not_linked") return "Oura is not linked. Open /oura/connect on the server once.";
    return "Oura token refresh failed. Re-link via /oura/connect.";
  }
  if (err instanceof OuraApiError) {
    if (err.status === 401) return "Oura rejected the token. Re-link via /oura/connect.";
    if (err.status === 403) return "Oura scope missing for this data.";
    if (err.status === 429) return "Oura rate limit reached; try again later.";
    return "Oura API error.";
  }
  return "Internal error.";
}
