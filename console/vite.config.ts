import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// The console is served by `server/index.mjs` standalone (root) and by the DSH
// host plugin under `/console`. A relative base keeps asset URLs working under
// both mounts; the API base is derived at runtime in src/api.ts.
export default defineConfig({
  // Relative base: the same build is served at the standalone root and under
  // the DSH plugin's '/ctx-audit-console/' prefix. Absolute asset URLs would
  // break one of them.
  base: './',
  plugins: [vue()],
  server: {
    port: 4318,
    proxy: {
      '/api': 'http://127.0.0.1:4317',
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
    chunkSizeWarningLimit: 1600,
  },
})
