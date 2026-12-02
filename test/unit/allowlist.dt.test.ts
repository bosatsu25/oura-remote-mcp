/**
 * assertAllowed: decision table over (config valid, id matches, login matches) plus EP on the
 * configured id (DEF-002). Conditions TC-DT-01, TC-EP-01.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { assertAllowed, IdentityError } from "../../src/auth/github";

const OWNER = { id: 123456, login: "bosatsu25" };
const env = (id: string) => ({ ALLOWED_GITHUB_USER_ID: id, ALLOWED_GITHUB_LOGIN: "bosatsu25" });

describe("TC-DT-01 allow-list decision table", () => {
  //        C1 config valid | C2 id matches | C3 login matches | action
  const rules: Array<[string, string, { id: number; login: string }, "allow" | RegExp]> = [
    ["R1 F - -", "0", OWNER, /not configured/],
    ["R2 T T T", "123456", OWNER, "allow"],
    ["R3 T T F", "123456", { id: 123456, login: "someone-else" }, /not allowed/],
    ["R4 T F T", "123456", { id: 7, login: "bosatsu25" }, /not allowed/],
    ["R5 T F F", "123456", { id: 7, login: "someone-else" }, /not allowed/],
  ];
  for (const [name, id, who, expected] of rules) {
    it(name, () => {
      if (expected === "allow") assert.doesNotThrow(() => assertAllowed(env(id), who));
      else assert.throws(() => assertAllowed(env(id), who), (e: unknown) => e instanceof IdentityError && expected.test(e.message));
    });
  }

  it("C3 compares logins case-insensitively (GitHub logins are case-insensitive)", () => {
    assert.doesNotThrow(() => assertAllowed(env("123456"), { id: 123456, login: "BOSATSU25" }));
  });
});

describe("TC-EP-01 configured id partitions (DEF-002)", () => {
  it("accepts plain decimal ids, including the largest safe 16-digit one", () => {
    for (const id of ["1", "123456", "9007199254740991"]) {
      assert.doesNotThrow(() => assertAllowed(env(id), { id: Number(id), login: "bosatsu25" }), id);
    }
  });

  it("fails closed on every other spelling, even when Number() would give the user's id", () => {
    const cases: Array<[string, number]> = [
      ["1e3", 1000], ["0x10", 16], [" 123", 123], ["123 ", 123], ["12.0", 12], ["+12", 12], ["0012", 12],
      ["0", 0], ["-1", -1], ["", 0], ["abc", Number.NaN], ["9007199254740993", 9007199254740992], ["12345678901234567", 12345678901234567],
    ];
    for (const [id, asNumber] of cases) {
      assert.throws(() => assertAllowed(env(id), { id: asNumber, login: "bosatsu25" }), /not configured/, JSON.stringify(id));
    }
  });
});
