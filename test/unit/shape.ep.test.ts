/** Shaping: EP on documents with and without optional parts. Condition TC-EP-03. */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { aggregateHeartRateHourly, shapeDailySleep, shapeReadiness } from "../../src/core/shape";

describe("TC-EP-03 shaping of daily documents", () => {
  it("shapeDailySleep sorts by day, keeps nulls and defaults missing contributors to {}", () => {
    const out = shapeDailySleep([
      { day: "2026-11-03", score: null, contributors: undefined as unknown as Record<string, number | null> },
      { day: "2026-11-02", score: 80, contributors: { deep_sleep: 70 } },
    ]);
    assert.deepEqual(out, [
      { day: "2026-11-02", score: 80, contributors: { deep_sleep: 70 } },
      { day: "2026-11-03", score: null, contributors: {} },
    ]);
  });

  it("shapeReadiness defaults missing contributors to {} and does not mutate its input", () => {
    const input = [{ day: "2026-11-02", score: 70, temperature_deviation: 0.1, contributors: undefined as unknown as Record<string, number | null> }];
    const copy = structuredClone(input);
    assert.deepEqual(shapeReadiness(input)[0]!.contributors, {});
    assert.deepEqual(input, copy);
  });

  it("aggregateHeartRateHourly returns [] for no samples and rounds the average", () => {
    assert.deepEqual(aggregateHeartRateHourly([]), []);
    const out = aggregateHeartRateHourly([
      { bpm: 60, source: "awake", timestamp: "2026-11-03T05:00:00Z" },
      { bpm: 61, source: "awake", timestamp: "2026-11-03T05:59:59Z" },
    ]);
    assert.equal(out[0]!.avg_bpm, 61); // 60.5 rounds up
    assert.equal(out[0]!.samples, 2);
  });
});
