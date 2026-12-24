import { readFileSync } from 'node:fs';
import { expect, test } from '@playwright/test';

const pem = (name) =>
  readFileSync(new URL(`../../testdata/certs/${name}`, import.meta.url), 'utf8');
const golden = (name) =>
  JSON.parse(readFileSync(new URL(`../../testdata/golden/${name}`, import.meta.url), 'utf8'));

// Odd, no small factor and not prime: Fermat uses all its rounds.
const slow = readFileSync(new URL('slow-8192.pem', import.meta.url), 'utf8');
const label = 'PRIVATE KEY';
const PRIVATE = `-----BEGIN ${label}-----\nAAAA\n-----END ${label}-----`;

let requests;
let errors;

test.beforeEach(async ({ page }) => {
  requests = [];
  errors = [];
  page.context().on('request', (request) => requests.push(request));
  page.on('console', (message) => message.type() === 'error' && errors.push(message.text()));
  page.on('pageerror', (error) => errors.push(error.message));
  await page.goto('/', { waitUntil: 'networkidle' });
});

test.afterEach(() => expect(errors).toEqual([]));

const input = (page) => page.getByLabel('PEM blocks');
const check = (page) => page.getByRole('button', { name: 'Check' });
const status = (page) => page.getByRole('status');
const loaded = () => requests.map((r) => r.url()).filter((url) => /\.(js|wasm)$/.test(url));

test('the worker and the module load on the first focus, not before', async ({ page }) => {
  expect(loaded()).toEqual([]);
  await input(page).focus();
  await expect.poll(() => loaded().length).toBe(2);
});

test('findings are the ones of the Go analysis, and no request carries the input', async ({
  page,
}) => {
  await input(page).fill(
    ['weak-1024.pem', 'shared-prime-a.pem', 'shared-prime-b.pem'].map(pem).join(''),
  );
  await check(page).click();
  await expect(status(page)).toHaveText('Done. Inputs: 3. Findings: 3.');
  const table = page.getByRole('region', { name: 'Results for your keys' });
  const [weak] = golden('weak-1024-pem.json');
  await expect(table.getByRole('row').nth(1)).toContainText(
    `${weak.findings[0].id} (${weak.findings[0].severity}): ${weak.findings[0].title}`,
  );
  await expect(table.getByRole('row').nth(2)).toContainText('shared-prime (critical)');
  await expect(table.getByRole('row').nth(3)).toContainText('shared-prime (critical)');

  const origin = new URL(page.url()).origin;
  for (const request of requests) {
    expect(request.method()).toBe('GET');
    expect(request.postData()).toBeNull();
    const url = new URL(request.url());
    expect(url.origin).toBe(origin);
    expect(url.search).toBe('');
  }
});

test('errors are announced and a private key empties the field', async ({ page }) => {
  await input(page).fill(pem('ecdsa-p256.pem'));
  await check(page).click();
  await expect(status(page)).toContainText('only RSA keys are checked');

  await input(page).fill(PRIVATE);
  await check(page).click();
  await expect(status(page)).toContainText('Never paste a private key');
  await expect(input(page)).toHaveValue('');
});

test('a private key is refused while a check runs', async ({ page }) => {
  await input(page).fill(slow);
  await check(page).click();
  await expect(status(page)).toHaveText('Checking...');
  await input(page).fill(PRIVATE);
  await check(page).click();
  await expect(status(page)).toContainText('Never paste a private key');
  await expect(input(page)).toHaveValue('');
});

test('a slow check can be stopped, then another one runs', async ({ page }) => {
  await input(page).fill(slow);
  await check(page).click();
  await expect(status(page)).toHaveText('Checking...');
  await page.getByRole('button', { name: 'Stop' }).click();
  await expect(status(page)).toHaveText('Stopped.');
  await expect(check(page)).toBeFocused();

  await input(page).fill(pem('ok-2048.pem'));
  await check(page).click();
  await expect(status(page)).toHaveText('Done. Inputs: 1. Findings: 0.');
});
