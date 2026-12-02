/**
 * Date-range validation: equivalence partitioning (EP) and 3-value boundary value analysis (BVA).
 * Conditions TC-VAL-* in docs/qa/test-conditions.md. NOW is fixed so "today" is 2026-11-04 (UTC).
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { MAX_HEARTRATE_RANGE_DAYS, MAX_RANGE_DAYS } from "../../src/config";
import { parseIsoDate, validateDateRange, ValidationError } from "../../src/core/validate";

const NOW = new Date("2026-11-04T12:00:00Z");
const ok = (s: string, e: string, maxDays?: number, now = NOW) => validateDateRange(s, e, { now, ...(maxDays ? { maxDays } : {}) });
const bad = (s: unknown, e: unknown, re: RegExp, maxDays?: number, now = NOW) =>
  assert.throws(() => validateDateRange(s, e, { now, ...(maxDays ? { maxDays } : {}) }), (err: unknown) => err instanceof ValidationError && re.test(err.message), `${String(s)}..${String(e)}`);

describe("TC-VAL-01 range length, general tools (BVA around MAX_RANGE_DAYS = 31)", () => {
  it("30 and 31 days are accepted, 32 is rejected", () => {
    assert.equal(MAX_RANGE_DAYS, 31);
    assert.equal(ok("2026-10-01", "2026-10-30").days, 30);
    assert.equal(ok("2026-10-01", "2026-10-31").days, 31);
    bad("2026-10-01", "2026-11-01", /exceeds 31 days/);
  });
});

describe("TC-VAL-02 range length, heart rate (BVA around MAX_HEARTRATE_RANGE_DAYS = 3)", () => {
  it("2 and 3 days are accepted, 4 is rejected", () => {
    assert.equal(MAX_HEARTRATE_RANGE_DAYS, 3);
    assert.equal(ok("2026-11-01", "2026-11-02", 3).days, 2);
    assert.equal(ok("2026-11-01", "2026-11-03", 3).days, 3);
    bad("2026-11-01", "2026-11-04", /exceeds 3 days/, 3);
  });
});

describe("TC-VAL-03 order of start and end (BVA around end = start)", () => {
  it("end = start is one day, end = start - 1 is rejected", () => {
    assert.equal(ok("2026-10-10", "2026-10-11").days, 2);
    assert.equal(ok("2026-10-10", "2026-10-10").days, 1);
    bad("2026-10-10", "2026-10-09", /end_date must be >= start_date/);
  });
});

describe("TC-VAL-04 future end date (BVA around today + 1 day of slack)", () => {
  it("today and tomorrow are accepted, the day after is rejected", () => {
    assert.doesNotThrow(() => ok("2026-11-04", "2026-11-04"));
    assert.doesNotThrow(() => ok("2026-11-04", "2026-11-05"));
    bad("2026-11-04", "2026-11-06", /future/);
  });

  it("the boundary follows the UTC day, at both ends of that day", () => {
    const startOfDay = new Date("2026-11-04T00:00:00.000Z");
    const endOfDay = new Date("2026-11-04T23:59:59.999Z");
    assert.doesNotThrow(() => ok("2026-11-05", "2026-11-05", undefined, startOfDay));
    bad("2026-11-06", "2026-11-06", /future/, undefined, endOfDay);
  });
});

describe("TC-VAL-05 calendar validity (EP: real / impossible dates; BVA on month and day ends)", () => {
  it("accepts the last real day of each kind of month, rejects the day after", () => {
    for (const d of ["2026-04-30", "2026-02-28", "2028-02-29", "2026-12-31", "2026-01-01"]) assert.doesNotThrow(() => parseIsoDate(d, "f"), d);
    for (const d of ["2026-04-31", "2026-02-29", "2028-02-30", "2026-12-32", "2026-01-00", "2026-00-10", "2026-13-01"]) {
      assert.throws(() => parseIsoDate(d, "f"), ValidationError, d);
    }
  });

  it("rejects years 0000-0099, which Date.UTC would silently map to 1900-1999", () => {
    assert.throws(() => parseIsoDate("0099-01-01", "f"), /not a real calendar date/);
    assert.throws(() => parseIsoDate("0000-01-01", "f"), /not a real calendar date/);
  });
});

describe("TC-VAL-06 input type and format (EP: invalid partitions)", () => {
  it("rejects every non-string and every string that is not exactly YYYY-MM-DD", () => {
    const invalid: unknown[] = [
      undefined, null, 20261001, {}, ["2026-10-01"], true,
      "", " 2026-10-01", "2026-10-01 ", "2026-10-1", "26-10-01", "2026/10/01", "2026-10-01T00:00:00Z",
      "２０２６-１０-０１", // full-width digits
      "2026-10-01\n", "2026-10-01&next_token=x",
    ];
    for (const v of invalid) assert.throws(() => parseIsoDate(v, "start_date"), ValidationError, JSON.stringify(v));
  });

  it("names the offending field", () => {
    bad("nope", "2026-10-01", /^start_date:/);
    bad("2026-10-01", "nope", /^end_date:/);
  });
});
