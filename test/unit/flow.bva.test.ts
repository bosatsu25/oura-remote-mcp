/** OAuth flow state lifetime: 3-value BVA around FLOW_TTL_MS. Condition TC-BVA-01. */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { FLOW_TTL_MS } from "../../src/config";
import { isFlowExpired } from "../../src/core/flow";

describe("TC-BVA-01 flow expiry", () => {
  const created = 1_700_000_000_000;
  it("age TTL-1 and TTL are valid, TTL+1 is expired", () => {
    assert.equal(FLOW_TTL_MS, 600_000);
    assert.equal(isFlowExpired(created, created + FLOW_TTL_MS - 1), false);
    assert.equal(isFlowExpired(created, created + FLOW_TTL_MS), false);
    assert.equal(isFlowExpired(created, created + FLOW_TTL_MS + 1), true);
  });

  it("a fresh flow and a clock that moved backwards are not expired", () => {
    assert.equal(isFlowExpired(created, created), false);
    assert.equal(isFlowExpired(created, created - 5_000), false);
  });
});
