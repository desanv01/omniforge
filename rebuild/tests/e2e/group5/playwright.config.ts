import { randomUUID } from "node:crypto";
import { isAbsolute, join } from "node:path";

import { defineConfig } from "../../../apps/web/node_modules/@playwright/test";

const base = new URL(process.env.OF_GROUP5_URL ?? "about:blank");
const root = process.env.OF_GROUP5_DIR;
if (
  process.env.OF_DISPOSABLE_FIXTURE !== "yes" ||
  !root ||
  !isAbsolute(root) ||
  base.hostname !== "127.0.0.1" ||
  !["http:", "https:"].includes(base.protocol) ||
  base.pathname !== "/" ||
  base.username ||
  base.password ||
  base.search ||
  base.hash
) {
  throw new Error("Supply a disposable Workbench fixture directory and loopback origin.");
}

export default defineConfig({
  testDir: ".",
  testMatch: process.env.OF_GROUP5_METRICS === "yes" ? "metrics.spec.ts" :
    process.env.OF_GROUP5_TASKS ? "tasks.spec.ts" :
    process.env.OF_GROUP5_INTEGRATIONS ? "integrations.spec.ts" :
    process.env.OF_GROUP5_IDE ? "ide.spec.ts" :
    process.env.OF_GROUP5_FINDINGS ? "findings.spec.ts" : process.env.OF_GROUP5_RESEARCH ? "research.spec.ts" : process.env.OF_GROUP5_RECOVERY ? "recovery.spec.ts" : "workbench.spec.ts",
  outputDir: join(root, "group5-browser-" + randomUUID()),
  workers: 1,
  retries: 0,
  timeout: 150_000,
  expect: { timeout: 15_000 },
  reporter: "list",
  use: {
    baseURL: base.origin,
    channel: process.env.OF_BROWSER_CHANNEL,
    headless: true,
    serviceWorkers: "block",
    trace: "off",
    screenshot: "off",
    video: "off",
    actionTimeout: 15_000,
    navigationTimeout: 30_000,
  },
});
