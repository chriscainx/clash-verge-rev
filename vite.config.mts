import path from 'node:path'

import legacy from '@vitejs/plugin-legacy'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'
import svgr from 'vite-plugin-svgr'

const isDsm = process.env.VITE_TARGET === 'dsm'
const dsmShim = (file: string) =>
  path.resolve(`./src/polyfills/dsm-shim/${file}`)

export default defineConfig({
  root: 'src',
  base: isDsm ? './' : '/',
  server: { port: 3000 },
  plugins: [
    svgr(),
    react(),
    legacy({
      modernTargets: ['edge>=109', 'safari>=14'],
      renderLegacyChunks: false,
      // Auto-detected from the emitted bundle, dependencies included,
      // so post-Safari-14 APIs never depend on extending a manual list.
      modernPolyfills: true,
      additionalModernPolyfills: [
        path.resolve('./src/polyfills/matchMedia.js'),
        path.resolve('./src/polyfills/WeakRef.js'),
        path.resolve('./src/polyfills/RegExp.js'),
      ],
    }),
  ],
  build: {
    outDir: '../dist',
    emptyOutDir: true,
    chunkSizeWarningLimit: 4000,
  },
  resolve: {
    alias: {
      '@': path.resolve('./src'),
      '@root': path.resolve('.'),
      'monaco-editor/esm/vs/editor/editor.worker.js':
        'monaco-editor/editor/editor.worker',
      ...(isDsm
        ? {
            '@tauri-apps/api/core': dsmShim('tauri-core.ts'),
            '@tauri-apps/api/event': dsmShim('tauri-event.ts'),
            '@tauri-apps/api/window': dsmShim('tauri-window.ts'),
            '@tauri-apps/api/webviewWindow': dsmShim('tauri-window.ts'),
            '@tauri-apps/api/app': dsmShim('tauri-app.ts'),
            '@tauri-apps/api/path': dsmShim('tauri-path.ts'),
            '@tauri-apps/plugin-dialog': dsmShim('tauri-plugins.ts'),
            '@tauri-apps/plugin-fs': dsmShim('tauri-plugins.ts'),
            '@tauri-apps/plugin-clipboard-manager': dsmShim('tauri-plugins.ts'),
            '@tauri-apps/plugin-opener': dsmShim('tauri-plugins.ts'),
            '@tauri-apps/plugin-http': dsmShim('tauri-plugins.ts'),
            '@tauri-apps/plugin-updater': dsmShim('tauri-plugins.ts'),
            'tauri-plugin-mihomo-api': dsmShim('tauri-mihomo.ts'),
          }
        : {}),
    },
  },
  define: {
    OS_PLATFORM: isDsm ? '"linux"' : `"${process.platform}"`,
    IS_DSM_WEB: JSON.stringify(isDsm),
  },
})
