// What the worker runs on one input. The WebAssembly functions are given by the caller.
import { InputError, parsePem, type BlockType, type RsaKey } from './der.ts';

const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;

export interface Finding {
  id: string;
  severity: (typeof SEVERITIES)[number];
  title: string;
  detail?: string;
  evidence?: Record<string, string>;
}

export interface Row {
  input: number;
  type: BlockType;
  bits: number;
  fingerprint: string;
  findings: Finding[];
}

export type Result = { ok: true; rows: Row[] } | { ok: false; message: string };

export interface Wasm {
  check_key(modulus: Uint8Array, exponent: number, reveal: boolean): string;
  shared_primes(
    moduli: Uint8Array,
    lengths: Uint32Array,
    fingerprints: string[],
    reveal: boolean,
  ): string;
}

async function fingerprint(modulus: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new Uint8Array(modulus));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

const bitLength = (modulus: Uint8Array) =>
  (modulus.length - 1) * 8 + (32 - Math.clz32(modulus[0] ?? 0));

/** The shared-prime finding of each distinct modulus, by fingerprint. */
function sharedPrimes(wasm: Wasm, distinct: Map<string, Uint8Array>): Map<string, Finding | null> {
  const moduli = [...distinct.values()];
  const all = new Uint8Array(moduli.reduce((size, m) => size + m.length, 0));
  let offset = 0;
  for (const modulus of moduli) {
    all.set(modulus, offset);
    offset += modulus.length;
  }
  const prints = [...distinct.keys()];
  const lengths = Uint32Array.from(moduli, (m) => m.length);
  const found = JSON.parse(wasm.shared_primes(all, lengths, prints, false)) as (Finding | null)[];
  return new Map(prints.map((print, i) => [print, found[i] ?? null]));
}

async function rowsOf(keys: RsaKey[], wasm: Wasm): Promise<Row[]> {
  const prints = await Promise.all(keys.map((key) => fingerprint(key.modulus)));
  const distinct = new Map(keys.map((key, i) => [prints[i]!, key.modulus]));
  // First: it rejects a set over the limits before the slow checks.
  const shared = sharedPrimes(wasm, distinct);
  const done = new Map<string, Finding[]>();
  return keys.map((key, i) => {
    const print = prints[i]!;
    const id = `${print}:${key.exponent}`;
    let own = done.get(id);
    if (!own) {
      own = JSON.parse(wasm.check_key(key.modulus, key.exponent, false)) as Finding[];
      done.set(id, own);
    }
    const extra = shared.get(print);
    const findings = (extra ? [...own, extra] : [...own]).sort(
      (a, b) => SEVERITIES.indexOf(b.severity) - SEVERITIES.indexOf(a.severity),
    );
    const bits = bitLength(key.modulus);
    return { input: i + 1, type: key.type, bits, fingerprint: print, findings };
  });
}

export async function analyze(text: string, wasm: Wasm): Promise<Result> {
  try {
    return { ok: true, rows: await rowsOf(parsePem(text), wasm) };
  } catch (error) {
    if (error instanceof InputError) return { ok: false, message: error.message };
    // The binding throws a plain Error with its own text, a trap is a RuntimeError.
    const known = error instanceof Error && error.constructor === Error;
    return { ok: false, message: known ? `Refused: ${error.message}.` : 'The analysis failed.' };
  }
}
