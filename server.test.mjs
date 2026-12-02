import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { spawn } from 'node:child_process';

const port = 19234 + (process.pid % 300);
const base = `http://127.0.0.1:${port}`;
const common = { 'Content-Type': 'application/json', 'X-Demo-Action': '1' };
let child;

before(async () => {
  child = spawn(process.execPath, ['--no-warnings', 'server.mjs'], {
    env: { ...process.env, DEMO_PORT: String(port) },
  });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('server did not start in time')), 10_000);
    child.stdout.once('data', () => { clearTimeout(timer); resolve(); });
    child.once('exit', (code) => { clearTimeout(timer); reject(new Error(`server exited early (${code})`)); });
  });
});

after(() => child.kill());

const login = (email, password) => fetch(`${base}/api/login`, {
  method: 'POST', headers: common,
  body: JSON.stringify({ email, password }),
});

test('a correct login still succeeds (baseline)', async () => {
  const response = await login('alex@northline.example', 'demo-shared-password');
  assert.equal(response.status, 200);
});

test('repeated failures on one account are eventually rate limited, not endlessly retried', async () => {
  let lastStatus = 0;
  for (let i = 0; i < 8; i++) {
    const response = await login('sam@northline.example', 'wrong-password');
    lastStatus = response.status;
    if (lastStatus === 429) break;
  }
  assert.equal(lastStatus, 429);
});

test('hashcat exports are reachable and non-empty after a login', async () => {
  const response = await fetch(`${base}/exports/hashcat-md5.txt`);
  assert.equal(response.status, 200);
  const text = await response.text();
  assert.match(text, /^[a-z]+:[0-9a-f]{32}/m);
});

test('the dictionary attack endpoint runs and reports a crack count', async () => {
  const response = await fetch(`${base}/api/crack`, { method: 'POST', headers: { 'X-Demo-Action': '1' } });
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.ok(data.md5.crackedCount >= 1);
});

test('a third concurrent heavy request (wrap/benchmark/crack) is rejected as busy, not a bad request', async () => {
  await login('alex@northline.example', 'demo-shared-password');
  const fire = () => fetch(`${base}/api/crack`, { method: 'POST', headers: { 'X-Demo-Action': '1' } });
  const [a, b, c] = await Promise.all([fire(), fire(), fire()]);
  const statuses = [a.status, b.status, c.status].sort();
  assert.deepEqual(statuses, [200, 200, 503]);
});
