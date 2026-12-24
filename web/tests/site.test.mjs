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
  test(`${page}: only the hashed inline loader, no inline style, strict CSP, one h1, noindex`, () => {
    const html = read(page);
    const csp = html.match(/http-equiv="content-security-policy" content="([^"]*)"/i)?.[1];
    assert.ok(csp, 'CSP meta');

    const scripts = [...html.matchAll(/<script\b([^>]*)>(.*?)<\/script>/gs)];
    assert.equal(html.match(/<script/gi)?.length ?? 0, scripts.length);
    assert.equal(scripts.length, page.endsWith('index.html') ? 1 : 0);
    for (const [, attributes, code] of scripts) {
      assert.equal(attributes.trim(), 'type="module"');
      assert.doesNotMatch(code, /\bimport\b(?!\.meta)/);
      const hash = createHash('sha256').update(code).digest('base64');
      assert.ok(csp.includes(`'sha256-${hash}'`), 'the loader has no hash');
    }
    // Nothing that the browser would fetch or run on load.
    assert.doesNotMatch(html, /(src|href)="[^"]*\.(m?js|wasm)\b/i);
    assert.doesNotMatch(html, /rel="(module)?preload"|rel="prefetch"/i);
    assert.doesNotMatch(html, /\son[a-z]+=|javascript:/i);

    assert.doesNotMatch(html.replaceAll("'wasm-unsafe-eval'", ''), /unsafe-(inline|eval)/);
    const directive = (name) =>
      csp
        .split(';')
        .map((part) => part.trim().split(/\s+/))
        .filter(([first]) => first === name)
        .map((part) => part.slice(1));
    const [sources, ...others] = directive('script-src');
    assert.equal(others.length, 0);
    assert.deepEqual(
      sources.filter((source) => !source.startsWith("'sha256-")),
      ["'self'", "'wasm-unsafe-eval'"],
    );
    // The loader, and the 5 hydration scripts that Astro always lists (idle, load, media, only, visible).
    assert.equal(sources.filter((source) => source.startsWith("'sha256-")).length, 1 + 5);
    assert.deepEqual(directive('worker-src'), [["'self'"]]);

    assert.doesNotMatch(html, /\sstyle=/i);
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

test('the worker and the .wasm are hashed files under _astro', () => {
  const assets = readdirSync(join(root, 'dist', '_astro'));
  const [wasm, ...moreWasm] = assets.filter((file) => file.endsWith('.wasm'));
  const [worker, ...moreScripts] = assets.filter((file) => file.endsWith('.js'));
  assert.deepEqual([moreWasm, moreScripts], [[], []]);
  assert.match(wasm, /[.-][\w-]{8}\.wasm$/);
  assert.match(worker, /^worker-[\w-]{8}\.js$/);
  assert.ok(home.includes(`/_astro/${worker}`), 'the loader does not name the worker');
  assert.ok(read('dist', '_astro', worker).includes(`/_astro/${wasm}`));
});

test('_headers sets nothing that blocks the worker', () => {
  const headers = read('dist', '_headers');
  const policies = [...headers.matchAll(/Content-Security-Policy:(.*)/gi)].map((m) => m[1].trim());
  assert.deepEqual(policies, [
    "frame-ancestors 'none'",
    "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'",
  ]);
  assert.doesNotMatch(headers, /Cross-Origin-(Embedder|Resource)-Policy|^\s*Content-Type:/im);
});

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
