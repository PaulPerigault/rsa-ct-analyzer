import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';

import { analyze } from '../src/lib/analyze.ts';
import * as wasm from '../wasm/rsa_core_wasm.js';

wasm.initSync({
  module: readFileSync(new URL('../wasm/rsa_core_wasm_bg.wasm', import.meta.url)),
});

const data = new URL('../../testdata/', import.meta.url);
const read = (path) => readFileSync(new URL(path, data), 'utf8');
const json = (path) => JSON.parse(read(path));
const shared = json('golden/shared-prime.json').find((set) => set.name === 'samples').keys;
const rank = ['low', 'medium', 'high', 'critical'];

// The page never reveals factors: the goldens are compared without them.
const hidden = (finding) => {
  const { p, q, ...evidence } = finding.evidence;
  return { ...finding, evidence };
};

const paths = ['certs', 'keys']
  .flatMap((dir) => readdirSync(new URL(dir, data)).map((name) => `${dir}/${name}`))
  .filter((path) => path.endsWith('.pem') && !path.includes('ecdsa'));

test('the findings of all the samples together equal the golden files', async () => {
  const result = await analyze(paths.map(read).join(''), wasm);
  assert.ok(result.ok, result.message);
  assert.equal(result.rows.length, paths.length);
  let found = 0;
  for (const [i, path] of paths.entries()) {
    const name = path.split('/')[1];
    const [golden] = json(`golden/${name.replaceAll('.', '-')}.json`);
    const row = result.rows[i];
    const entry = shared.find((key) => key.modulus === golden.modulus);
    const want = [...golden.findings, ...(entry.finding ? [entry.finding] : [])]
      .sort((a, b) => rank.indexOf(b.severity) - rank.indexOf(a.severity))
      .map(hidden);
    assert.deepEqual(row.findings, want, name);
    assert.equal(row.input, i + 1);
    assert.equal(row.bits, BigInt(`0x${golden.modulus}`).toString(2).length, name);
    assert.equal(row.fingerprint, entry.fingerprint, name);
    found += row.findings.filter((f) => f.id === 'shared-prime').length;
  }
  assert.equal(found, 2);
});

test('copies of one modulus are not a shared prime, and each gets the finding of the pair', async () => {
  const a = read('certs/shared-prime-a.pem');
  const alone = await analyze(a + a, wasm);
  assert.deepEqual(
    alone.rows.map((row) => row.findings),
    [[], []],
  );
  const pair = await analyze(a + a + read('certs/shared-prime-b.pem'), wasm);
  for (const row of pair.rows) {
    assert.deepEqual(
      row.findings.map((f) => f.id),
      ['shared-prime'],
    );
    assert.equal(row.findings[0].title, 'shares a 1024-bit prime with 1 other key(s)');
  }
});

test('errors are results, never exceptions', async () => {
  const bad = await analyze('nonsense', wasm);
  assert.equal(bad.ok, false);
  const size = [0x30, 0x82, 0x04, 0x0b, 0x02, 0x82, 0x04, 0x02];
  const huge = Buffer.from([...size, ...Array(1026).fill(0x7f), 0x02, 0x03, 1, 0, 1]);
  const text = `-----BEGIN RSA PUBLIC KEY-----\n${huge.toString('base64')}\n-----END RSA PUBLIC KEY-----`;
  assert.deepEqual(await analyze(text, wasm), {
    ok: false,
    message: 'Refused: modulus is over 8192 bits.',
  });
  const trap = {
    shared_primes: () => {
      throw new WebAssembly.RuntimeError('unreachable');
    },
  };
  assert.deepEqual(await analyze(read('certs/ok-2048.pem'), trap), {
    ok: false,
    message: 'The analysis failed.',
  });
});
