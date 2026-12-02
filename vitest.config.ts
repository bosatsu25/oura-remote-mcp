import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        bindings: {
          PUBLIC_BASE_URL: "https://example.workers.dev",
          ALLOWED_GITHUB_USER_ID: "123456",
          ALLOWED_GITHUB_LOGIN: "bosatsu25",
          KILL_SWITCH: "0",
          GITHUB_CLIENT_ID: "gh-id",
          GITHUB_CLIENT_SECRET: "gh-secret",
          OURA_CLIENT_ID: "oura-id",
          OURA_CLIENT_SECRET: "oura-secret",
          // 32 bytes of 0x01, base64 — test only
          TOKEN_ENCRYPTION_KEY: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        },
      },
    }),
  ],
  test: {
    include: ["test/workers/**/*.test.ts"],
    // Used by `npm run test:workers:coverage` (exit criterion, docs/qa/test-plan.md §6).
    // The Workers suite is measured on the integration layer it exists for; src/core and
    // src/auth/github.ts are measured by the unit suite (`npm run test:unit:coverage`).
    coverage: {
      provider: "istanbul",
      include: ["src/index.ts", "src/auth/handlers.ts", "src/do/**", "src/mcp/server.ts"],
      reporter: ["text", "json-summary"],
      thresholds: { statements: 95, branches: 85, functions: 100, lines: 95 },
    },
  },
});
