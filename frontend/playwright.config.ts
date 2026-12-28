import { defineConfig } from "@playwright/test";

/** Needs a running backend with an empty database. BASE_URL defaults to the API serving frontend/dist. */
export default defineConfig({
  testDir: "./e2e", timeout: 240_000, expect: { timeout: 60_000 }, workers: 1, reporter: "list",
  use: { baseURL: process.env.BASE_URL ?? "http://localhost:8000", viewport: { width: 1440, height: 900 }, actionTimeout: 30_000, launchOptions: { executablePath: process.env.CHROME_PATH }, screenshot: "only-on-failure" },
});
