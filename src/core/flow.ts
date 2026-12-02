/** Lifetime rule for pending OAuth flow state, shared by takeFlow and the alarm's garbage collection. */

import { FLOW_TTL_MS } from "../config";

/** A flow is expired once strictly more than `ttlMs` has passed since it was created (age == ttl is still valid). */
export function isFlowExpired(createdAt: number, now: number, ttlMs: number = FLOW_TTL_MS): boolean {
  return now - createdAt > ttlMs;
}
