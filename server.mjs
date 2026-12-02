import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { benchmark, createDemo, createLoginLimiter, InputError, simulateRateLimit } from './demo.mjs';

const port = Number(process.env.DEMO_PORT ?? 18787);
if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid DEMO_PORT.');
const host = `127.0.0.1:${port}`;
const demo = createDemo();
const limiter = createLoginLimiter();
const maxConcurrentLogins = 4;
let activeLogins = 0;

const maxConcurrentHeavy = 2;
let activeHeavy = 0;
class BusyError extends Error {}
async function heavy(fn) {
  if (activeHeavy >= maxConcurrentHeavy) throw new BusyError('The demo is busy running another measurement. Try again shortly.');
  activeHeavy++;
  try { return await fn(); } finally { activeHeavy--; }
}
const files = new Map([
  ['/', ['login.html', 'text/html']],
  ['/login.css', ['login.css', 'text/css']],
  ['/login.js', ['login.js', 'text/javascript']],
  ['/monitor', ['index.html', 'text/html']],
  ['/style.css', ['style.css', 'text/css']],
  ['/app.js', ['app.js', 'text/javascript']],
].map(([route, [file, type]]) => [route, [readFileSync(new URL(file, import.meta.url)), type]]));
const actions = new Map([
  ['wrap', () => heavy(demo.wrapDormant)],

  ['reset', (url) => { limiter.reset(); return demo.reset(Number(url.searchParams.get('group') ?? 0)); }],
  ['benchmark', () => heavy(benchmark)],
  ['crack', () => heavy(demo.crackExposure)],
  ['simulate', (url) => simulateRateLimit(url.searchParams.get('scenario'))],
]);

async function readCredentials(request) {
  if (request.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json') return null;
  const chunks = [];
  let size = 0;
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > 2048) {
      request.resume();
      return null;
    }
    chunks.push(chunk);
  }
  try {
    const { email, password } = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (typeof email === 'string' && email.length <= 120 &&
        typeof password === 'string' && password.length > 0 && password.length <= 128) {
      return { email, password };
    }
  } catch {
    return null;
  }
  return null;
}

async function handle(request, response) {
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'");
  const json = (data, status = 200) => {
    response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
    response.end(JSON.stringify(data));
  };

  if (request.headers.host !== host) return json({ error: 'Use the displayed local URL.' }, 403);
  let url;
  try {
    url = new URL(request.url, `http://${host}`);
  } catch {
    return json({ error: 'Bad request.' }, 400);
  }
  const file = files.get(url.pathname);
  if (request.method === 'GET' && file) {
    response.writeHead(200, { 'Content-Type': `${file[1]}; charset=utf-8` });
    return response.end(file[0]);
  }
  if (request.method === 'GET' && url.pathname === '/api/state') return json(demo.snapshot());
  if (request.method === 'GET' && url.pathname === '/exports/credential-hashes.tsv') {
    response.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    return response.end(demo.exportHashes());
  }
  if (request.method === 'GET' && url.pathname.startsWith('/exports/hashcat-')) {

    const kind = { 'hashcat-md5.txt': 'md5', 'hashcat-argon2id.txt': 'argon2idDirect', 'hashcat-wrapped.txt': 'argon2idWrapped' }[url.pathname.slice('/exports/'.length)];
    if (!kind) return json({ error: 'Unknown export.' }, 404);
    response.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    return response.end(demo.exportHashcat()[kind]);
  }
  if (request.method === 'GET' && url.pathname === '/exports/credentials.sqlite') {
    try {
      const { file, revision } = demo.exportDatabase();
      response.writeHead(200, {
        'Content-Type': 'application/vnd.sqlite3',
        'Content-Disposition': `attachment; filename="northline-credentials-r${revision}.sqlite"`,
      });
      return response.end(file);
    } catch (error) {
      console.error(error);
      return json({ error: 'Could not create the SQLite snapshot.' }, 500);
    }
  }

  const login = url.pathname === '/api/login';
  const action = actions.get(url.pathname.slice('/api/'.length));
  if (!url.pathname.startsWith('/api/') || request.method !== 'POST' || (!action && !login)) {
    return json({ error: 'Demo action not found.' }, 404);
  }
  if (request.headers['x-demo-action'] !== '1' ||
      (request.headers.origin && request.headers.origin !== `http://${host}`)) {
    return json({ error: 'Open the local demo to run this action.' }, 403);
  }
  try {
    if (login) {
      const credentials = await readCredentials(request);
      if (!credentials) return json({ error: 'Enter a demo email and password.' }, 400);
      const now = Date.now();
      const source = request.socket.remoteAddress ?? 'unknown';
      const account = credentials.email.trim().toLowerCase();

      const gate = limiter.status(now, source, account);
      if (!gate.allowed) {
        response.setHeader('Retry-After', String(gate.retryAfter));
        return json({
          error: gate.reason === 'ip'
            ? 'Too many attempts from this network. Try again shortly.'
            : 'This account is temporarily delayed after repeated failed attempts. Try again shortly.',
          retryAfter: gate.retryAfter,
        }, 429);
      }

      if (activeLogins >= maxConcurrentLogins) return json({ error: 'The sign-in service is busy. Try again.' }, 503);
      activeLogins++;
      try {
        const signedIn = await demo.login(credentials.email, credentials.password);
        if (signedIn) { limiter.clearAccount(account); return json(signedIn); }
        limiter.recordFailure(now, source, account);
        return json({ error: 'The email or password is incorrect.' }, 401);
      } finally {
        activeLogins--;
      }
    }
    return json(await action(url));
  } catch (error) {
    console.error(error);
    if (error instanceof BusyError) return json({ error: error.message }, 503);
    if (error instanceof InputError) return json({ error: error.message }, 400);
    return json({ error: 'The demo action failed. See the server console.' }, 500);
  }
}

const server = createServer((request, response) => {
  handle(request, response).catch((error) => {
    console.error(error);
    if (!response.headersSent) response.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
    response.end(JSON.stringify({ error: 'Unexpected server error.' }));
  });
});

server.listen(port, '127.0.0.1', () => console.log(`Password Migration Lab · http://${host}`));
