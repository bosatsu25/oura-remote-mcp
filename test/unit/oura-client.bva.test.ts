/** Pagination bound: 3-value BVA around MAX_PAGES. Condition TC-BVA-03. */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { MAX_PAGES } from "../../src/config";
import { fetchCollection } from "../../src/core/oura-client";

/** Upstream that serves `total` pages, then stops sending next_token. */
function pages(total: number) {
  let calls = 0;
  const fetchFn = (async (input: string | URL | Request) => {
    calls += 1;
    const n = Number(new URL(String(input)).searchParams.get("next_token") ?? "1");
    return Response.json({ data: [{ n }], next_token: n < total ? String(n + 1) : null });
  }) as typeof fetch;
  return { fetchFn, calls: () => calls };
}

describe("TC-BVA-03 pagination limit", () => {
  it(`${MAX_PAGES - 1} pages: all fetched, not truncated`, async () => {
    const up = pages(MAX_PAGES - 1);
    const r = await fetchCollection({ fetchFn: up.fetchFn, accessToken: "T" }, "sleep", {});
    assert.deepEqual([r.pages, r.truncated, r.data.length, up.calls()], [MAX_PAGES - 1, false, MAX_PAGES - 1, MAX_PAGES - 1]);
  });

  it(`${MAX_PAGES} pages: all fetched, not truncated`, async () => {
    const up = pages(MAX_PAGES);
    const r = await fetchCollection({ fetchFn: up.fetchFn, accessToken: "T" }, "sleep", {});
    assert.deepEqual([r.pages, r.truncated, r.data.length, up.calls()], [MAX_PAGES, false, MAX_PAGES, MAX_PAGES]);
  });

  it(`${MAX_PAGES + 1} pages: stops at ${MAX_PAGES} and reports truncated`, async () => {
    const up = pages(MAX_PAGES + 1);
    const r = await fetchCollection({ fetchFn: up.fetchFn, accessToken: "T" }, "sleep", {});
    assert.deepEqual([r.pages, r.truncated, r.data.length, up.calls()], [MAX_PAGES, true, MAX_PAGES, MAX_PAGES]);
  });

  it("an empty first page is a valid, empty result", async () => {
    const fetchFn = (async () => Response.json({ data: [], next_token: null })) as typeof fetch;
    const r = await fetchCollection({ fetchFn, accessToken: "T" }, "sleep", {});
    assert.deepEqual([r.pages, r.truncated, r.data.length], [1, false, 0]);
  });
});
