import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev: /api and /health are proxied to the FastAPI backend. Prod: set VITE_API_URL at build time.
const target = process.env.VITE_PROXY_TARGET || "http://127.0.0.1:8000";
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { "/api": target, "/health": target } },
});
