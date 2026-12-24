import { defineConfig } from 'astro/config';

export default defineConfig({
  output: 'static',
  // The default ('jsx') drops the space of a line break before a tag.
  compressHTML: true,
  build: { inlineStylesheets: 'always' },
  // Shiki writes inline styles, which the CSP blocks.
  markdown: { syntaxHighlight: false },
  vite: {
    // Inlined fonts would be data: URIs, which font-src 'self' blocks, and the .wasm must stay a
    // file. Only the page scripts are inlined: Astro hashes them into the CSP.
    build: { assetsInlineLimit: (file) => file.includes('astro_type_script') },
    worker: { format: 'es' },
  },
  security: {
    csp: {
      algorithm: 'SHA-256',
      // 'wasm-unsafe-eval' only allows compiling WebAssembly, and worker-src the analysis worker of
      // this origin. A worker follows the headers of its own file, not this policy.
      scriptDirective: { resources: ["'self'", "'wasm-unsafe-eval'"] },
      directives: [
        "worker-src 'self'",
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
