import { readdirSync, readFileSync } from 'node:fs';

// Relative to web/, where npm runs the build.
const GOLDEN = '../testdata/golden';
const NOT_SAMPLES = ['batch-gcd.json', 'numbers.json', 'shared-prime.json'];

interface Finding {
  id: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
}

interface KeyResult {
  name: string;
  modulus: string;
  findings: Finding[];
}

interface KeySet {
  name: string;
  keys: { name: string; finding: Finding | null }[];
}

export interface Sample {
  name: string;
  bits: number;
  findings: Finding[];
}

function read<T>(file: string): T {
  return JSON.parse(readFileSync(`${GOLDEN}/${file}`, 'utf8')) as T;
}

export function loadSamples(): Sample[] {
  const sets = read<KeySet[]>('shared-prime.json');
  const shared = sets.find((set) => set.name === 'samples');
  if (!shared) throw new Error('shared-prime.json has no "samples" set');

  return readdirSync(GOLDEN)
    .filter((file) => file.endsWith('.json') && !NOT_SAMPLES.includes(file))
    .sort()
    .flatMap((file) => read<KeyResult[]>(file))
    .map((key) => {
      // The golden name of "ok-2048.pem" is "ok-2048-pem".
      const name = key.name.replace(/-(pem|der)$/, '.$1');
      const extra = shared.keys.find((k) => k.name === name)?.finding;
      return {
        name,
        bits: BigInt(`0x${key.modulus}`).toString(2).length,
        findings: extra ? [...key.findings, extra] : key.findings,
      };
    });
}
