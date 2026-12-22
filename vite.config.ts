import { defineConfig, type Plugin } from 'vite';

// Preload the main woff2 fonts so text does not reflow when they arrive.
function preloadFonts(match: RegExp): Plugin {
  return {
    name: 'preload-fonts',
    apply: 'build',
    transformIndexHtml: {
      order: 'post',
      handler(_html, ctx) {
        const files = Object.keys(ctx.bundle ?? {}).filter((f) => f.endsWith('.woff2') && match.test(f));
        return files.map((f) => ({
          tag: 'link',
          attrs: { rel: 'preload', href: `/${f}`, as: 'font', type: 'font/woff2', crossorigin: '' },
          injectTo: 'head' as const,
        }));
      },
    },
  };
}


export default defineConfig({
  plugins: [preloadFonts(/archivo-latin-wdth-normal/)],
  build: {
    target: 'es2022',
    sourcemap: false,
    assetsInlineLimit: 0, // keep fonts as files so the CSP can stay 'self' only
  },
});
