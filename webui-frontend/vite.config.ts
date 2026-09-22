import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "vite";

// The built files are embedded in `s32p-webui` and served by it, so there is
// one origin and no CORS anywhere. In development Vite serves them instead and
// forwards the two paths the backend owns — the API and the theme — to a
// running backend, so the dev server behaves like the deployed product rather
// than like a special case that has to be worked around in the code.
const backend = process.env.S32P_WEBUI_DEV_BACKEND ?? "http://127.0.0.1:8088";

export default defineConfig({
  plugins: [svelte()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // An operator reading a stack trace from a browser is not a workflow this
    // product has, and source maps would ship the frontend's sources to every
    // visitor.
    sourcemap: false,
  },
  server: {
    proxy: {
      "/api": { target: backend, changeOrigin: false },
      "/theme": { target: backend, changeOrigin: false },
    },
  },
});
