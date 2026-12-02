/**
 * MCP server factory: five read-only tools (status + four data tools). No resources, no prompts, no writes.
 *
 * Every tool:
 *  1. re-checks the grant identity (defense in depth; the OAuth layer already did),
 *  2. validates arguments with the dependency-free validators in core/validate,
 *  3. obtains a short-lived Oura access token from the vault,
 *  4. calls the fixed Oura endpoint and returns a compact, shaped result.
 */

import { McpServer } from "@modelcontextprotocol/server";
import { getMcpAuthContext } from "agents/mcp/server";
import * as z from "zod";
import { assertAllowed, IdentityError } from "../auth/github";
import { MAX_HEARTRATE_RANGE_DAYS, MAX_RANGE_DAYS } from "../config";
import { fetchCollection, type OuraResource } from "../core/oura-client";
import { log, safeErrorMessage } from "../core/redact";
import {
  aggregateHeartRateHourly,
  shapeDailySleep,
  shapeReadiness,
  shapeSleepPeriods,
  type OuraSleepDoc,
} from "../core/shape";
import { addDays, formatIsoDate, parseIsoDate, validateDateRange, type DateRange } from "../core/validate";
import { ouraAccessToken, vault } from "../do/token-vault";
import type { Env, GrantProps } from "../env";
import { toolErrorMessage } from "./errors";

type ToolResult = { content: Array<{ type: "text"; text: string }>; isError?: boolean };

const ok = (value: unknown): ToolResult => ({ content: [{ type: "text", text: JSON.stringify(value) }] });
const fail = (message: string): ToolResult => ({ content: [{ type: "text", text: message }], isError: true });

const DATE = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "YYYY-MM-DD");

function requireOwner(env: Env): GrantProps {
  const props = getMcpAuthContext()?.props as Partial<GrantProps> | undefined;
  if (!props || typeof props.userId !== "number" || typeof props.login !== "string") {
    throw new IdentityError("missing grant identity");
  }
  assertAllowed(env, { id: props.userId, login: props.login });
  return { userId: props.userId, login: props.login };
}

/** Runs a tool body after the identity re-check; every failure becomes a safe message (see ./errors). */
async function guarded(tool: string, env: Env, fn: () => Promise<ToolResult>): Promise<ToolResult> {
  const started = Date.now();
  try {
    requireOwner(env);
    const result = await fn();
    log.info({ event: "tool_ok", tool, ms: Date.now() - started });
    return result;
  } catch (err) {
    log.warn({ event: "tool_error", tool, ms: Date.now() - started, reason: safeErrorMessage(err) });
    return fail(toolErrorMessage(err));
  }
}

/** The day after an ISO date: Oura's /sleep and /heartrate treat the end as exclusive. */
const dayAfter = (isoDay: string): string => formatIsoDate(addDays(parseIsoDate(isoDay, "end_date"), 1));

/** Fetch one Oura collection with a vault token, then shape and log it. */
async function collect<T, Out>(
  env: Env,
  tool: string,
  resource: OuraResource,
  query: Record<string, string>,
  shape: (docs: T[]) => Out[],
): Promise<{ items: Out[]; truncated: boolean }> {
  const accessToken = await ouraAccessToken(env);
  const { data, pages, truncated } = await fetchCollection<T>({ fetchFn: fetch, accessToken }, resource, query);
  const items = shape(data);
  log.info({ event: "oura_fetch", tool, pages, records: items.length });
  return { items, truncated };
}

const inRange = (day: string, range: DateRange): boolean => day >= range.start && day <= range.end;

/** Input schema shared by the date-range tools. */
const RANGE = { start_date: DATE, end_date: DATE };

export function createServer(env: Env): McpServer {
  const server = new McpServer({ name: "oura-remote-mcp", version: "0.1.0" });

  server.registerTool(
    "oura_status",
    {
      description: "Whether an Oura account is linked and when its token expires. Contains no health data.",
      inputSchema: z.object({}),
    },
    async () =>
      guarded("oura_status", env, async () => {
        const s = await vault(env).status();
        return ok({
          linked: s.linked,
          token_expires_at: s.expiresAt ? new Date(s.expiresAt).toISOString() : null,
          scope: s.scope ?? null,
          linked_at: s.linkedAt ? new Date(s.linkedAt).toISOString() : null,
        });
      }),
  );

  server.registerTool(
    "get_sleep",
    {
      description:
        `Sleep periods between start_date and end_date (inclusive, max ${MAX_RANGE_DAYS} days): bedtime start/end, ` +
        "total sleep, efficiency, latency, stages, average HRV, lowest/average heart rate. " +
        "By default only the main nightly sleep (type long_sleep) is returned; set include_all_periods for naps.",
      inputSchema: z.object({ ...RANGE, include_all_periods: z.boolean().optional() }),
    },
    async ({ start_date, end_date, include_all_periods }) =>
      guarded("get_sleep", env, async () => {
        const range = validateDateRange(start_date, end_date);
        const { items, truncated } = await collect(
          env,
          "get_sleep",
          "sleep",
          { start_date: range.start, end_date: dayAfter(range.end) },
          // Re-filter to the requested days: the widened end can bring in the next day's periods.
          (docs: OuraSleepDoc[]) => shapeSleepPeriods(docs, include_all_periods === true).filter((p) => inRange(p.day, range)),
        );
        return ok({ range, periods: items, truncated });
      }),
  );

  server.registerTool(
    "get_sleep_scores",
    {
      description: `Daily sleep scores with contributors (deep sleep, efficiency, latency, REM, restfulness, timing, total sleep). Max ${MAX_RANGE_DAYS} days.`,
      inputSchema: z.object(RANGE),
    },
    async ({ start_date, end_date }) =>
      guarded("get_sleep_scores", env, async () => {
        const range = validateDateRange(start_date, end_date);
        const { items, truncated } = await collect(
          env,
          "get_sleep_scores",
          "daily_sleep",
          { start_date: range.start, end_date: range.end },
          shapeDailySleep,
        );
        return ok({ range, days: items, truncated });
      }),
  );

  server.registerTool(
    "get_readiness",
    {
      description: `Daily readiness (recovery) scores with contributors such as resting heart rate, HRV balance, body temperature, recovery index. Max ${MAX_RANGE_DAYS} days.`,
      inputSchema: z.object(RANGE),
    },
    async ({ start_date, end_date }) =>
      guarded("get_readiness", env, async () => {
        const range = validateDateRange(start_date, end_date);
        const { items, truncated } = await collect(
          env,
          "get_readiness",
          "daily_readiness",
          { start_date: range.start, end_date: range.end },
          shapeReadiness,
        );
        return ok({ range, days: items, truncated });
      }),
  );

  server.registerTool(
    "get_heart_rate",
    {
      description: `Heart rate aggregated per hour (UTC) between start_date and end_date (max ${MAX_HEARTRATE_RANGE_DAYS} days): samples, min/avg/max bpm.`,
      inputSchema: z.object(RANGE),
    },
    async ({ start_date, end_date }) =>
      guarded("get_heart_rate", env, async () => {
        const range = validateDateRange(start_date, end_date, { maxDays: MAX_HEARTRATE_RANGE_DAYS });
        const { items, truncated } = await collect(
          env,
          "get_heart_rate",
          "heartrate",
          { start_datetime: `${range.start}T00:00:00+00:00`, end_datetime: `${dayAfter(range.end)}T00:00:00+00:00` },
          aggregateHeartRateHourly,
        );
        return ok({ range, hourly: items, truncated });
      }),
  );

  return server;
}
