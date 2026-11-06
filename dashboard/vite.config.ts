import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In development the API lives on the control plane; `/v1` is proxied so the browser stays same-origin.
const target = (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env.CONTROL_PLANE_URL ?? "http://127.0.0.1:18000";

export default defineConfig({
  plugins: [react()],
  base: "./",
  server: { port: 5173, proxy: { "/v1": { target, changeOrigin: false } } },
  build: { sourcemap: false, target: "es2020" },
  test: { environment: "node" },
});
