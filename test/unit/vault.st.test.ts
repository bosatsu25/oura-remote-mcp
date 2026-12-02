/**
 * Token vault: state transition testing (all valid transitions + the invalid event in NotLinked)
 * and 3-value BVA on the refresh threshold. Conditions TC-ST-01, TC-BVA-02, TC-EP-02.
 *
 * States: NotLinked, Fresh (expiresAt - now > REFRESH_SKEW_MS), Due (<= skew), Unreadable (pair sealed
 * under another key; behaves as NotLinked). Events: store, get, clear, time passes, key rotated.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { REFRESH_SKEW_MS } from "../../src/config";
import { importAesKey } from "../../src/core/crypto";
import { createPromiseLock } from "../../src/core/lock";
import { TokenVaultCore, VaultError, type KeyValueStore } from "../../src/core/token-vault-core";

const CREDS = { clientId: "id", clientSecret: "secret" };
const T0 = 1_800_000_000_000;

function harness(refreshReply: () => Response = () => Response.json({ access_token: "AT2", refresh_token: "RT2", expires_in: 86_400, scope: "daily" })) {
  const raw = new Map<string, unknown>();
  const store: KeyValueStore = {
    get: async <T,>(k: string) => raw.get(k) as T | undefined,
    put: async (k, v) => void raw.set(k, v),
    delete: async (k) => void raw.delete(k),
  };
  const clock = { now: T0 };
  const calls: URLSearchParams[] = [];
  const fetchFn = (async (_u: string | URL | Request, init?: RequestInit) => {
    calls.push(new URLSearchParams(String(init?.body)));
    return refreshReply();
  }) as typeof fetch;
  const make = async (keyByte: number) =>
    new TokenVaultCore({ store, lock: createPromiseLock(), key: await importAesKey(Buffer.alloc(32, keyByte).toString("base64")), fetchFn, now: () => clock.now });
  return { raw, clock, calls, make };
}

const notLinked = (e: unknown) => e instanceof VaultError && e.code === "not_linked";
const refreshFailed = (e: unknown) => e instanceof VaultError && e.code === "refresh_failed";

describe("TC-ST-01 vault state transitions", () => {
  it("NotLinked --get--> NotLinked (not_linked, no upstream call)", async () => {
    const h = harness();
    const v = await h.make(1);
    await assert.rejects(v.getAccessToken(CREDS), notLinked);
    assert.deepEqual(await v.status(), { linked: false });
    assert.equal(h.calls.length, 0);
  });

  it("NotLinked --store--> Fresh --get--> Fresh (no refresh)", async () => {
    const h = harness();
    const v = await h.make(1);
    await v.store({ accessToken: "AT1", refreshToken: "RT1", expiresAt: T0 + 3_600_000, scope: "daily" });
    assert.equal(await v.getAccessToken(CREDS), "AT1");
    assert.equal(h.calls.length, 0);
    assert.equal((await v.status()).linked, true);
  });

  it("Fresh --time passes--> Due --get[refresh ok]--> Fresh with the rotated pair persisted", async () => {
    const h = harness();
    const v = await h.make(1);
    await v.store({ accessToken: "AT1", refreshToken: "RT1", expiresAt: T0 + 3_600_000, scope: "daily heartrate" });
    h.clock.now = T0 + 3_600_000 - REFRESH_SKEW_MS; // now Due
    assert.equal(await v.getAccessToken(CREDS), "AT2");
    assert.equal(h.calls[0]!.get("refresh_token"), "RT1");
    assert.equal(h.calls[0]!.get("grant_type"), "refresh_token");
    // Persisted: a new vault on the same store sees the rotated pair without refreshing again.
    const again = await h.make(1);
    assert.equal(await again.getAccessToken(CREDS), "AT2");
    assert.equal(h.calls.length, 1);
    assert.equal((await again.status()).expiresAt, h.clock.now + 86_400_000);
  });

  it("Due --get[refresh fails]--> Due (refresh_failed, old pair kept for a retry)", async () => {
    let fail = true;
    const h = harness(() => (fail ? new Response("down", { status: 503 }) : Response.json({ access_token: "AT2", refresh_token: "RT2", expires_in: 60 })));
    const v = await h.make(1);
    await v.store({ accessToken: "AT1", refreshToken: "RT1", expiresAt: T0, scope: "daily" });
    await assert.rejects(v.getAccessToken(CREDS), refreshFailed);
    fail = false;
    assert.equal(await v.getAccessToken(CREDS), "AT2");
    assert.equal(h.calls[1]!.get("refresh_token"), "RT1"); // retried with the same, unspent token
  });

  it("Fresh --clear--> NotLinked; Due --clear--> NotLinked", async () => {
    const h = harness();
    const v = await h.make(1);
    await v.store({ accessToken: "AT1", refreshToken: "RT1", expiresAt: T0 + 3_600_000, scope: "daily" });
    await v.clear();
    await assert.rejects(v.getAccessToken(CREDS), notLinked);
    await v.store({ accessToken: "AT1", refreshToken: "RT1", expiresAt: T0, scope: "daily" });
    await v.clear();
    await assert.rejects(v.getAccessToken(CREDS), notLinked);
    assert.equal(h.raw.size, 0);
  });

  it("Fresh --key rotated--> Unreadable (= NotLinked) --store--> Fresh", async () => {
    const h = harness();
    await (await h.make(1)).store({ accessToken: "AT1", refreshToken: "RT1", expiresAt: T0 + 3_600_000, scope: "daily" });
    const rotated = await h.make(2);
    await assert.rejects(rotated.getAccessToken(CREDS), notLinked);
    assert.deepEqual(await rotated.status(), { linked: false });
    await rotated.store({ accessToken: "AT9", refreshToken: "RT9", expiresAt: T0 + 3_600_000, scope: "daily" });
    assert.equal(await rotated.getAccessToken(CREDS), "AT9");
  });

  it("a tampered sealed blob is Unreadable too", async () => {
    const h = harness();
    const v = await h.make(1);
    await v.store({ accessToken: "AT1", refreshToken: "RT1", expiresAt: T0 + 3_600_000, scope: "daily" });
    const [k, box] = [...h.raw.entries()][0]! as [string, { v: 1; iv: string; ct: string }];
    const flipped = box.ct.slice(0, -2) + (box.ct.at(-2) === "A" ? "B" : "A") + box.ct.at(-1);
    h.raw.set(k, { ...box, ct: flipped });
    await assert.rejects(v.getAccessToken(CREDS), notLinked);
  });
});

describe("TC-BVA-02 refresh threshold (3-value BVA on expiresAt - now around REFRESH_SKEW_MS)", () => {
  for (const [remaining, refreshes] of [[REFRESH_SKEW_MS + 1, false], [REFRESH_SKEW_MS, true], [REFRESH_SKEW_MS - 1, true]] as const) {
    it(`${remaining} ms left -> ${refreshes ? "refresh" : "reuse"}`, async () => {
      const h = harness();
      const v = await h.make(1);
      await v.store({ accessToken: "AT1", refreshToken: "RT1", expiresAt: T0 + remaining, scope: "daily" });
      assert.equal(await v.getAccessToken(CREDS), refreshes ? "AT2" : "AT1");
      assert.equal(h.calls.length, refreshes ? 1 : 0);
    });
  }
});

describe("TC-EP-02 refresh responses (EP: valid / malformed payloads)", () => {
  it("keeps the previous scope when the refresh response omits it", async () => {
    const h = harness(() => Response.json({ access_token: "AT2", refresh_token: "RT2", expires_in: 60 }));
    const v = await h.make(1);
    await v.store({ accessToken: "AT1", refreshToken: "RT1", expiresAt: T0, scope: "daily heartrate" });
    await v.getAccessToken(CREDS);
    assert.equal((await v.status()).scope, "daily heartrate");
  });

  for (const [name, payload] of [
    ["no access_token", { refresh_token: "RT2", expires_in: 60 }],
    ["refresh_token not a string", { access_token: "AT2", refresh_token: 5, expires_in: 60 }],
    ["expires_in not a number", { access_token: "AT2", refresh_token: "RT2", expires_in: "60" }],
    ["empty object", {}],
  ] as const) {
    it(`${name} -> refresh_failed, stored pair unchanged`, async () => {
      const h = harness(() => Response.json(payload));
      const v = await h.make(1);
      await v.store({ accessToken: "AT1", refreshToken: "RT1", expiresAt: T0, scope: "daily" });
      const before = JSON.stringify([...h.raw.values()]);
      await assert.rejects(v.getAccessToken(CREDS), refreshFailed);
      assert.equal(JSON.stringify([...h.raw.values()]), before);
    });
  }
});

describe("TC-ST-02 vault: the pair is removed while a refresh waits for the lock", () => {
  it("the waiting caller re-reads inside the lock and reports not_linked without calling Oura", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const lock = createPromiseLock();
    const raw = new Map<string, unknown>();
    const store: KeyValueStore = {
      get: async <T,>(k: string) => raw.get(k) as T | undefined,
      put: async (k, v) => void raw.set(k, v),
      delete: async (k) => void raw.delete(k),
    };
    let upstreamCalls = 0;
    const fetchFn = (async () => {
      upstreamCalls += 1;
      return Response.json({});
    }) as typeof fetch;
    const v = new TokenVaultCore({ store, lock, key: await importAesKey(Buffer.alloc(32, 1).toString("base64")), fetchFn, now: () => T0 });
    await v.store({ accessToken: "AT1", refreshToken: "RT1", expiresAt: T0, scope: "daily" }); // Due

    const held = lock.run(() => gate); // another operation holds the lock
    const pendingGet = v.getAccessToken(CREDS); // sees Due, then queues for the lock
    await new Promise((r) => setTimeout(r, 5));
    raw.clear(); // the pair disappears meanwhile (e.g. a disconnect)
    release();
    await held;
    await assert.rejects(pendingGet, notLinked);
    assert.equal(upstreamCalls, 0);
  });
});
