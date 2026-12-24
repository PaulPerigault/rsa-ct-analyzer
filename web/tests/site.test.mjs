import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const read = (...path) => readFileSync(join(root, ...path), 'utf8');
const files = (dir, ...extensions) =>
  readdirSync(join(root, dir), { recursive: true })
    .filter((file) => extensions.some((extension) => file.endsWith(extension)))
    .map((file) => join(dir, file));

const pages = files('dist', '.html');
const home = read('dist', 'index.html');
const text = (html) =>
  html
    .replace(/<[^>]*>/g, '')
    .replaceAll('&#39;', "'")
    .replaceAll('&lt;', '<')
    .trim();
const rows = [...home.matchAll(/<tr[^>]*>(.*?)<\/tr>/gs)].map((row) =>
  [...row[1].matchAll(/<t[hd]\b[^>]*>(.*?)<\/t[hd]>/gs)].map((cell) => text(cell[1])),
);
const golden = (file) => JSON.parse(read('..', 'testdata', 'golden', file));

test('the build has the home page and the 404', () => {
  assert.deepEqual(pages.toSorted(), [join('dist', '404.html'), join('dist', 'index.html')]);
});

for (const page of pages) {
  test(`${page}: no script, no inline style, strict CSP, one h1, noindex`, () => {
    const html = read(page);
    assert.doesNotMatch(html, /<script/i);
    assert.doesNotMatch(html, /\sstyle=/i);
    assert.doesNotMatch(html, /unsafe-inline/);
    const csp = html.match(/http-equiv="content-security-policy" content="([^"]*)"/i)?.[1];
    assert.ok(csp, 'CSP meta');
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /style-src [^;]*'sha256-/);
    for (const [, style] of html.matchAll(/<style[^>]*>(.*?)<\/style>/gs)) {
      const hash = createHash('sha256').update(style).digest('base64');
      assert.ok(csp.includes(`'sha256-${hash}'`), 'a style block has no hash');
    }
    assert.equal(html.match(/<h1[\s>]/g)?.length, 1);
    assert.match(html, /<meta name="robots" content="noindex"/);
    assert.match(html, /<html lang="en"/);
  });

  test(`${page}: internal links and assets exist`, () => {
    const html = read(page);
    const targets = [...html.matchAll(/(?:href|src)="([^"]+)"|url\(["']?([^"')]+)/g)].map(
      (match) => match[1] ?? match[2],
    );
    for (const target of targets) {
      if (target.startsWith('#')) {
        assert.ok(html.includes(`id="${target.slice(1)}"`), target);
      } else if (!/^https?:/.test(target)) {
        assert.ok(target.startsWith('/'), target);
        const path = target.endsWith('/') ? `${target}index.html` : target;
        assert.ok(existsSync(join(root, 'dist', path)), target);
      }
    }
  });
}

test('inline code is separated from the words around it', () => {
  assert.doesNotMatch(home, /[\p{L},.]<code|<\/code>\p{L}/u);
  assert.match(home, /<code/);
});

test('every sample of testdata/golden is in the table with its findings', () => {
  const skipped = ['batch-gcd.json', 'numbers.json', 'shared-prime.json'];
  const samples = readdirSync(join(root, '..', 'testdata', 'golden'))
    .filter((file) => !skipped.includes(file))
    .flatMap(golden);
  const shared = golden('shared-prime.json').find((set) => set.name === 'samples').keys;
  assert.ok(samples.length > 0);
  for (const sample of samples) {
    const name = sample.name.replace(/-(pem|der)$/, '.$1');
    const extra = shared.find((key) => key.name === name)?.finding;
    const findings = [...sample.findings, ...(extra ? [extra] : [])];
    const want = findings.map((f) => `${f.id} (${f.severity})`).join(', ') || 'no finding';
    const bits = String(BigInt(`0x${sample.modulus}`).toString(2).length);
    assert.deepEqual(
      rows.find((row) => row[0] === name),
      [name, bits, want],
    );
  }
});

test('the findings table is the one of the README', () => {
  const readme = [...read('..', 'README.md').matchAll(/^\| (.+) \| `([a-z-]+)` \| (.+?) \|\r?$/gm)];
  assert.ok(readme.length > 0);
  assert.equal(
    [...home.matchAll(/<table.*?<\/table>/gs)][0][0].match(/<tr/g).length,
    readme.length + 1,
  );
  for (const [, check, id, severity] of readme) {
    assert.deepEqual(
      rows.find((row) => row[1] === id),
      [check.replaceAll('`', ''), id, severity],
    );
  }
});

test('sources use tokens: no raw colour, no raw px or rem', () => {
  const sources = files('src', '.astro', '.css');
  assert.ok(sources.length > 0);
  for (const file of sources) {
    const source = read(file);
    assert.doesNotMatch(source, /#[0-9a-f]{3,8}\b|\b(rgba?|hsla?|oklch)\(/i, file);
    assert.doesNotMatch(source, /(\d|\.)(px|rem)\b/i, file);
  }
});
