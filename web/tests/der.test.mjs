import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';

import { InputError, MAX_TEXT_BYTES, parseDer, parsePem } from '../src/lib/der.ts';
import { PRIVATE_KEY_MESSAGE } from '../src/lib/private-key.ts';

const data = new URL('../../testdata/', import.meta.url);
const read = (path) => readFileSync(new URL(path, data));
const json = (path) => JSON.parse(read(path));
const hex = (bytes) => Buffer.from(bytes).toString('hex');
const shared = json('golden/shared-prime.json').find((set) => set.name === 'samples').keys;

const samples = ['certs', 'keys']
  .flatMap((dir) => readdirSync(new URL(dir, data)).map((name) => `${dir}/${name}`))
  .filter((path) => !path.includes('ecdsa'))
  .map((path) => {
    const content = read(path);
    const text = path.endsWith('.der') ? undefined : content.toString();
    const type = text?.match(/BEGIN ([A-Z ]+)-----/)[1] ?? 'CERTIFICATE';
    const der = text
      ? Buffer.from(text.replace(/-----[^-]+-----|\s/g, ''), 'base64')
      : new Uint8Array(content);
    const name = path.split('/')[1];
    const [golden] = json(`golden/${name.replaceAll('.', '-')}.json`);
    return { name, text, type, der, golden };
  });

const pem = (type, der) =>
  `-----BEGIN ${type}-----\n${Buffer.from(der).toString('base64')}\n-----END ${type}-----\n`;

test('modulus, exponent and fingerprint of every RSA sample equal the golden files', () => {
  assert.ok(samples.length >= 15);
  for (const { name, text, type, der, golden } of samples) {
    const keys = text ? parsePem(text) : [parseDer(type, der)];
    assert.equal(keys.length, 1, name);
    assert.equal(BigInt(`0x${hex(keys[0].modulus)}`).toString(16), golden.modulus, name);
    assert.equal(keys[0].exponent, golden.exponent, name);
    const fingerprint = createHash('sha256').update(keys[0].modulus).digest('hex');
    const want = shared.find((key) => key.modulus === golden.modulus);
    assert.equal(fingerprint, want.fingerprint, name);
  }
});

test('several blocks and CRLF line ends are read in order', () => {
  const texts = samples.flatMap((s) => (s.text ? [s.text] : []));
  const keys = parsePem(texts.join('\n\n').replaceAll('\n', '\r\n'));
  assert.equal(keys.length, texts.length);
});

test('truncated DER at every offset is refused', () => {
  for (const { name, type, der } of samples) {
    for (let length = 0; length < der.length; length++) {
      const cut = der.subarray(0, length);
      assert.throws(() => parseDer(type, cut), InputError, `${name} at ${length}`);
    }
  }
});

test('truncated PEM at every offset is refused or gives the whole key', () => {
  for (const { name, text } of samples.filter((s) => s.text)) {
    const [whole] = parsePem(text);
    for (let length = 0; length < text.length; length++) {
      let keys;
      try {
        keys = parsePem(text.slice(0, length));
      } catch (error) {
        assert.ok(error instanceof InputError, `${name} at ${length}: ${error}`);
        continue;
      }
      assert.deepEqual(keys, [whole], `${name} at ${length}`);
      assert.ok(length >= text.trimEnd().length, `${name} at ${length}`);
    }
  }
});

test('a changed byte never gives an exception other than InputError', () => {
  const { type, der } = samples.find((s) => s.name === 'ok-2048.pem');
  for (let i = 0; i < der.length; i++) {
    for (const value of [0x00, 0x7f, 0x80, 0x84, 0xff]) {
      const changed = Uint8Array.from(der);
      changed[i] = value;
      try {
        parseDer(type, changed);
      } catch (error) {
        assert.ok(error instanceof InputError, `byte ${i} = ${value}: ${error}`);
      }
    }
  }
});

const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts.map((part) => Buffer.from(part)));
  const size = body.length < 0x80 ? [body.length] : [0x82, body.length >> 8, body.length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...size]), body]);
};
const pkcs1 = (n, e) => tlv(0x30, tlv(0x02, n), tlv(0x02, e));

test('refusals', () => {
  const sample = samples.find((s) => s.name === 'ok-2048.pem');
  const cases = [
    [pem('X509 CRL', sample.der), /unknown block type/],
    [read('certs/ecdsa-p256.pem').toString(), /EC key/],
    [pem(sample.type, Buffer.concat([sample.der, Buffer.of(0)])), /trailing data/],
    [pem('RSA PUBLIC KEY', pkcs1([1], [1, 0, 0, 0, 0, 0, 0, 0])), /exponent is too large/],
    [pem('RSA PUBLIC KEY', pkcs1([0x80], [3])), /negative/],
    [pem('RSA PUBLIC KEY', pkcs1([0], [3])), /zero/],
    ['-----BEGIN CERTIFICATE-----\nnot*base64\n-----END CERTIFICATE-----', /bad base64/],
    ['-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----', /bad base64/],
    [`hello\n${sample.text}`, /outside a complete PEM block/],
    [`${sample.text}hello`, /outside a complete PEM block/],
    ['', /at least one PEM block/],
    [' '.repeat(MAX_TEXT_BYTES + 1), /over 1 MB/],
    ['é'.repeat(MAX_TEXT_BYTES / 2 + 1), /over 1 MB/],
  ];
  for (const [text, message] of cases) {
    assert.throws(() => parsePem(text), { constructor: InputError, message }, String(message));
  }
});

test('a private key block is refused before anything is parsed', () => {
  for (const label of ['', 'RSA ', 'ENCRYPTED ', 'EC ']) {
    const block = `-----BEGIN ${label}PRIVATE KEY-----\n!!\n`;
    for (const text of [block, `not PEM at all\n${block}`]) {
      assert.throws(() => parsePem(text), { message: PRIVATE_KEY_MESSAGE }, label);
    }
  }
});
