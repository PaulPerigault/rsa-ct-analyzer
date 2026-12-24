import init, * as wasm from '../../wasm/rsa_core_wasm.js';
import wasmUrl from '../../wasm/rsa_core_wasm_bg.wasm?url';
import { analyze } from './analyze.ts';

const ready = init({ module_or_path: wasmUrl });
// Say at once that the module did not load, not only at the first check.
ready.catch(() => postMessage({ ok: false, fatal: true }));

addEventListener('message', async (event: MessageEvent<string>) => {
  try {
    await ready;
  } catch {
    return;
  }
  postMessage(await analyze(event.data, wasm));
});
