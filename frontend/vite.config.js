import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In development the React app runs on :5173 and forwards every /api request
// to the FastAPI server on :8000, so the browser only ever talks to one origin.
//
// `--mode vercel` (the Vercel build and `vercel dev`, see vercel.json) turns on
// uploads through Vercel Blob for files over 4 MB: Vercel Functions accept at
// most 4.5 MB per request. Everywhere else files are always sent directly.
export default defineConfig(({ mode }) => ({
  plugins: [react()],
  define: {
    __BLOB_UPLOADS__: JSON.stringify(mode === "vercel"),
  },
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8000",
        changeOrigin: true,
      },
    },
  },
}));
