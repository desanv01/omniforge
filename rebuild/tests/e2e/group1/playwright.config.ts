import { randomUUID } from "node:crypto";
import { isAbsolute, join } from "node:path";

import { defineConfig } from "../../../apps/web/node_modules/@playwright/test";

const base = new URL(process.env.OF_GROUP1_URL ?? "about:blank");
const root = process.env.OF_GROUP1_DIR;
if (!root || !isAbsolute(root) || base.hostname !== "127.0.0.1" ||
    !["http:", "https:"].includes(base.protocol) || base.pathname !== "/" ||
    base.username || base.password || base.search || base.hash) {
  throw new Error("Use a disposable local profile with an explicit absolute output directory and loopback origin.");
}

export default defineConfig({
  testDir: ".",
  testMatch: "cases.spec.ts",
  outputDir: join(root, "group1-browser-" + randomUUID()),
  workers: 1,
  retries: 0,
  timeout: 120_000,
  expect: { timeout: 15_000 },
  reporter: "list",
  use: {
    baseURL: base.origin,
    channel: process.env.OF_BROWSER_CHANNEL,
    headless: true,
    acceptDownloads: true,
    serviceWorkers: "block",
    trace: "off",
    screenshot: "off",
    video: "off",
    actionTimeout: 15_000,
    navigationTimeout: 30_000,
  },
});
