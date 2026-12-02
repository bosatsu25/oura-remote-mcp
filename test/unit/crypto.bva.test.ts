/** Token encryption: BVA on key length and EP on tampered sealed boxes. Conditions TC-BVA-04, TC-SEC-10. */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { fromBase64Url, importAesKey, open, seal, toBase64Url, type SealedBox } from "../../src/core/crypto";

const key = (n: number) => Buffer.alloc(n, 7).toString("base64");
const AAD = "aad:v1";

describe("TC-BVA-04 AES key length (31 / 32 / 33 bytes)", () => {
  it("only exactly 32 bytes is accepted", async () => {
    await assert.rejects(importAesKey(key(31)), /exactly 32 bytes/);
    await assert.doesNotReject(importAesKey(key(32)));
    await assert.rejects(importAesKey(key(33)), /exactly 32 bytes/);
  });

  it("tolerates surrounding whitespace from copy-paste but not non-base64 text", async () => {
    await assert.doesNotReject(importAesKey(` ${key(32)}\n`));
    await assert.rejects(importAesKey("not base64 at all!"));
  });
});

describe("TC-SEC-10 tampered sealed boxes never decrypt (EP)", () => {
  it("rejects a flipped bit in the tag, a flipped bit in the IV, a truncated ciphertext, a swapped AAD and an unknown version", async () => {
    const k = await importAesKey(key(32));
    const box = await seal(k, "secret", AAD);
    const flipLast = (b64: string) => {
      const bytes = fromBase64Url(b64);
      bytes[bytes.length - 1]! ^= 1;
      return toBase64Url(bytes);
    };
    const variants: SealedBox[] = [
      { ...box, ct: flipLast(box.ct) },
      { ...box, iv: flipLast(box.iv) },
      { ...box, ct: box.ct.slice(0, 10) },
      { ...box, v: 2 as 1 },
    ];
    for (const v of variants) await assert.rejects(open(k, v, AAD), JSON.stringify(v).slice(0, 40));
    await assert.rejects(open(k, box, "aad:v2"));
    assert.equal(await open(k, box, AAD), "secret"); // the untouched box still opens
  });
});
