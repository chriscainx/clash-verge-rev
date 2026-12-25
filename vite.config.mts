import path from 'node:path'

import legacy from '@vitejs/plugin-legacy'
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'
import svgr from 'vite-plugin-svgr'

const isDsm = process.env.VITE_TARGET === 'dsm'
const dsmShim = (file: string) =>
  path.resolve(`./src/polyfills/dsm-shim/${file}`)

function dsmSameOriginHtmlPlugin(): Plugin {
  return {
    name: 'dsm-same-origin-html',
    transformIndexHtml: {
      order: 'post',
      handler(html) {
        // Strip anonymous `crossorigin` attributes so DSM nginx / reverse proxies
        // always receive session cookies and client TLS certs on static JS/CSS fetches,
        // and attach the external `'self'` boot guard (CSP-compliant, zero inline script).
        const cleaned = html.replace(/\scrossorigin(?:="[^"]*")?(?=[\s/>])/g, '')
        return cleaned.replace(
          '</head>',
          '    <script defer src="./dsm-boot-guard.js"></script>\n  </head>',
        )
      },
    },
  }
}

export default defineConfig({
  root: 'src',
  base: isDsm ? './' : '/',
  server: { port: 3000 },
  plugins: [
    svgr(),
    react(),
    ...(isDsm
      ? [dsmSameOriginHtmlPlugin()]
      : [
          legacy({
            modernTargets: ['edge>=109', 'safari>=14'],
            renderLegacyChunks: false,
            modernPolyfills: true,
            additionalModernPolyfills: [
              path.resolve('./src/polyfills/matchMedia.js'),
              path.resolve('./src/polyfills/WeakRef.js'),
              path.resolve('./src/polyfills/RegExp.js'),
            ],
          }),
        ]),
  ],
  build: {
    outDir: '../dist',
    emptyOutDir: true,
    chunkSizeWarningLimit: 4000,
    ...(isDsm
      ? {
          target: 'es2020',
          modulePreload: false,
        }
      : {}),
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
