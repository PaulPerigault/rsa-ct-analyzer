// Serves dist/ with the rules of dist/_headers, as Cloudflare Pages does.
import { createReadStream, existsSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const dist = fileURLToPath(new URL('../dist', import.meta.url));
const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript',
  '.wasm': 'application/wasm',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
};

const rules = [];
for (const line of readFileSync(join(dist, '_headers'), 'utf8').split('\n')) {
  if (line.startsWith('/')) rules.push({ prefix: line.trim().replace(/\*$/, ''), headers: [] });
  const header = line.match(/^ +([\w-]+): (.+)$/);
  if (header) rules.at(-1).headers.push([header[1], header[2]]);
}

createServer((request, response) => {
  const path = normalize(new URL(request.url, 'http://localhost').pathname);
  const file = join(dist, path.endsWith('/') ? `${path}index.html` : path);
  const found = existsSync(file) && statSync(file).isFile();
  for (const { prefix, headers } of rules) {
    if (path.startsWith(prefix))
      headers.forEach(([name, value]) => response.appendHeader(name, value));
  }
  const body = found ? file : join(dist, '404.html');
  response.writeHead(found ? 200 : 404, { 'Content-Type': TYPES[extname(body)] ?? 'text/plain' });
  createReadStream(body).pipe(response);
}).listen(Number(process.argv[2]), '127.0.0.1');
