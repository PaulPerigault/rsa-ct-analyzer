import { defineConfig } from 'astro/config';

export default defineConfig({
  output: 'static',
  // The default ('jsx') drops the space of a line break before a tag.
  compressHTML: true,
  build: { inlineStylesheets: 'always' },
  // Shiki writes inline styles, which the CSP blocks.
  markdown: { syntaxHighlight: false },
  // Inlined fonts would be data: URIs, which font-src 'self' blocks.
  vite: { build: { assetsInlineLimit: 0 } },
  security: {
    csp: {
      algorithm: 'SHA-256',
      directives: [
        "default-src 'none'",
        "img-src 'self'",
        "font-src 'self'",
        "connect-src 'self'",
        "base-uri 'none'",
        "form-action 'none'",
        "object-src 'none'",
      ],
    },
  },
});
