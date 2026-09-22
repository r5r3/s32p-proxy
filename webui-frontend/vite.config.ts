import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig, type Plugin } from "vite";

// The site's theme must be the last stylesheet in the document, or the
// bundle's own tokens — which it exists to override — win (design §6.2).
// Vite appends its stylesheet tags at the end of `<head>`, after anything
// written in index.html by hand, so the link is moved back afterwards. Doing
// it here rather than by loading the stylesheet from JavaScript keeps it a
// plain `<link>`: no flash of the default palette, and no second request.
const THEME_LINK = '<link rel="stylesheet" href="/theme/theme.css" />';

function themeStylesheetLast(): Plugin {
  return {
    name: "s32p:theme-stylesheet-last",
    transformIndexHtml: {
      order: "post",
      handler(html: string) {
        const without = html.replace(/\s*<link rel="stylesheet" href="\/theme\/theme\.css"\s*\/?>/, "");
        return without.replace("</head>", `  ${THEME_LINK}\n  </head>`);
      },
    },
  };
}

// The built files are embedded in `s32p-webui` and served by it, so there is
// one origin and no CORS anywhere. In development Vite serves them instead and
// forwards the two paths the backend owns — the API and the theme — to a
// running backend, so the dev server behaves like the deployed product rather
// than like a special case that has to be worked around in the code.
//
// The backend is https and has no plaintext listener, so its certificate is
// verified here as well: against a dev stack, whose CA is its own, export
//
//     NODE_EXTRA_CA_CERTS=/tmp/s32p-dev-$USER/tls/ca.pem
//
// rather than turning verification off. There is no flag here for that, for
// the same reason there is none in the product (design §9).
//
// The session and CSRF cookies carry the `__Host-` prefix, which a browser only
// honours for a cookie set over a secure connection. The dev server is plain
// http on localhost, and browsers treat localhost as trustworthy — so this
// works, and it works for that reason and not by accident.
const backend = process.env.S32P_WEBUI_DEV_BACKEND ?? "https://127.0.0.1:8443";

export default defineConfig({
  plugins: [svelte(), themeStylesheetLast()],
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
