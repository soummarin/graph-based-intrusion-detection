import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { proxy: { "/api": process.env.GG_API ?? "http://localhost:8000" } },
  build: { chunkSizeWarningLimit: 1200 },
  test: { environment: "jsdom", globals: true, setupFiles: "./src/test/setup.ts", include: ["src/**/*.test.tsx"] },
});
