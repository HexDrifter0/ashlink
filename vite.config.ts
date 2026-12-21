import { defineConfig } from 'vite';

export default defineConfig({
  build: {
    target: 'es2022',
    sourcemap: false,
    assetsInlineLimit: 0, // keep fonts as files so the CSP can stay 'self' only
  },
});
