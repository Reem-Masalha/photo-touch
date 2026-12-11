import { bindings, defineConfig } from 'cf/config';

export default defineConfig(({ mode }) => ({
  worker: {
    name: 'photo-touch',
    entrypoint: './scripts/worker.js',
    compatibilityDate: '2026-12-11',
    compatibilityFlags: ['nodejs_compat', 'fetch_redirect_error'],
    workersDev: mode === 'protected',
    previewUrls: false,
    assets: { runWorkerFirst: true },
    env: { AI: bindings.ai(), ASSETS: bindings.assets() },
    unsafe: { metadata: { keep_bindings: ['secret_text', 'plain_text'] } },
    observability: { enabled: true, traces: { enabled: true } },
  },
}));
