import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

/** Inject a strict zero-egress CSP into the production build so the app runs offline with no external APIs. */
function offlineCspPlugin(): Plugin {
  return {
    name: 'cipherhood-offline-csp',
    apply: 'build',
    transformIndexHtml(html) {
      const csp = [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data: blob:",
        "font-src 'self' data:",
        "connect-src 'none'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
      ].join('; ');
      return html.replace('<head>', `<head>\n    <meta http-equiv="Content-Security-Policy" content="${csp}" />`);
    },
  };
}

// Relative base: the build works at https://<user>.github.io/<any-repo-name>/ and locally offline.
export default defineConfig({
  base: './',
  plugins: [react(), offlineCspPlugin()],
  server: { port: 5173, open: true },
  build: { target: 'es2022', chunkSizeWarningLimit: 900 },
});
