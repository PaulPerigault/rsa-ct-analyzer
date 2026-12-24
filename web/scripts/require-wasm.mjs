import { existsSync } from 'node:fs';

const files = ['rsa_core_wasm.js', 'rsa_core_wasm.d.ts', 'rsa_core_wasm_bg.wasm'];
const missing = files.filter((file) => !existsSync(new URL(`../wasm/${file}`, import.meta.url)));
if (missing.length > 0) {
  console.error(`web/wasm/ lacks ${missing.join(', ')}: run "task wasm:build" first.`);
  process.exit(1);
}
