import assert from 'node:assert/strict';
import { test } from 'node:test';
import { benchmark, createDemo, createLoginLimiter, InputError, needsRehash, settings, simulateRateLimit } from './demo.mjs';

const PASSWORD = 'demo-shared-password';
const ALEX = 'alex@northline.example';
const SAM = 'sam@northline.example';
const find = (demo, id) => demo.snapshot().accounts.find((account) => account.id === id);

test('seeds 12 MD5 records', () => {
  const { counts, accounts } = createDemo().snapshot();
  assert.deepEqual(counts, { md5: 12, wrapped: 0, argon2id: 0 });
  assert.equal(accounts.length, 12);
});

test('group order selects the fixture profile modulo four', () => {
  const demo = createDemo();
  for (const [group, common] of [[0, 3], [1, 6], [2, 9], [3, 2], [4, 3]]) {
    const state = demo.reset(group);
    assert.equal(state.accounts.filter((account) => account.cohort === 'Common').length, common);
  }
  assert.throws(() => demo.reset(-1), InputError);
});

test('a wrong password leaves the record unchanged', async () => {
  const demo = createDemo();
  const before = find(demo, 'alex');
  assert.equal(await demo.login(ALEX, 'wrong'), null);
  assert.deepEqual(find(demo, 'alex'), before);
});

test('an unknown email is rejected without touching records', async () => {
  const demo = createDemo();
  const before = demo.snapshot().counts;
  assert.equal(await demo.login('nobody@northline.example', PASSWORD), null);
  assert.deepEqual(demo.snapshot().counts, before);
});

test('a correct login upgrades MD5 to salted Argon2id, and later logins keep the record', async () => {
  const demo = createDemo();
  const account = await demo.login(` ${ALEX.toUpperCase()} `, PASSWORD);
  assert.equal(account.email, ALEX);
  const upgraded = find(demo, 'alex');
  assert.equal(upgraded.algorithm, 'argon2id');
  assert.ok(upgraded.salt);
  await demo.login(ALEX, PASSWORD);
  assert.deepEqual(find(demo, 'alex'), upgraded);
});

test('wrapping dormant accounts, then signing in, ends in direct Argon2id', async () => {
  const demo = createDemo();
  const state = await demo.wrapDormant();
  assert.deepEqual(state.counts, { md5: 6, wrapped: 6, argon2id: 0 });
  assert.equal(find(demo, 'sam').algorithm, 'wrapped');
  assert.equal(find(demo, 'alex').algorithm, 'md5');
  assert.equal(await demo.login(SAM, 'wrong'), null);
  assert.equal(find(demo, 'sam').algorithm, 'wrapped');
  assert.ok(await demo.login(SAM, PASSWORD));
  assert.equal(find(demo, 'sam').algorithm, 'argon2id');
});

test('concurrent logins both succeed and the row is upgraded once', async () => {
  const demo = createDemo();
  const [first, second] = await Promise.all([demo.login(ALEX, PASSWORD), demo.login(ALEX, PASSWORD)]);
  assert.ok(first && second);
  assert.equal(find(demo, 'alex').algorithm, 'argon2id');
  assert.equal(demo.snapshot().counts.argon2id, 1);
});

test('needsRehash flags legacy records and outdated parameters', () => {
  assert.equal(needsRehash({ algorithm: 'md5' }), true);
  assert.equal(needsRehash({ algorithm: 'wrapped', ...settings }), true);
  assert.equal(needsRehash({ algorithm: 'argon2id', ...settings }), false);
  assert.equal(needsRehash({ algorithm: 'argon2id', ...settings, passes: settings.passes - 1 }), true);
});

test('the SQLite snapshot export is a valid database file', () => {
  const { file } = createDemo().exportDatabase();
  assert.equal(file.subarray(0, 15).toString('latin1'), 'SQLite format 3');
});

test('benchmark confirms salting behavior', async () => {
  const result = await benchmark();
  assert.ok(result.equalLegacy && result.differentSalts && result.differentTags);
  assert.ok(result.argon2id.ms > result.md5.ms);
});

test('login protection simulations', () => {
  for (const scenario of ['single', 'distributed', 'shared']) {
    const result = simulateRateLimit(scenario);
    assert.equal(result.rows.at(-1).outcome, 'Signed in');
    assert.ok(result.checked > 0 && result.blocked > 0 && result.wait >= 0);
  }
  assert.throws(() => simulateRateLimit('bogus'), InputError);
});

test('exportHashcat produces md5 hex lines and argon2id PHC strings', async () => {
  const demo = createDemo();
  await demo.login(ALEX, PASSWORD);
  const { exportHashcat } = demo;
  const exported = exportHashcat();
  assert.match(exported.md5.split('\n')[0], /^[a-z]+:[0-9a-f]{32}$/);
  assert.match(exported.argon2idDirect.split('\n')[0], /^alex:\$argon2id\$v=19\$m=\d+,t=\d+,p=\d+\$[^$]+\$[^$]+$/);
});

test('crackExposure recovers legacy MD5 records and reports an Argon2id attempt', async () => {
  const demo = createDemo();
  await demo.login(ALEX, PASSWORD);
  const result = await demo.crackExposure();
  assert.ok(result.md5.crackedCount >= 1);
  assert.ok(result.md5.attemptsPerSecond > 0);
  assert.ok(result.argon2id);
  assert.equal(result.argon2id.algorithm, 'argon2id');
  assert.ok(result.argon2id.attempts >= 1);
});

test('createLoginLimiter blocks an IP after the threshold, independent of account backoff', () => {
  const limiter = createLoginLimiter();
  let now = 0;

  for (let i = 0; i < 10; i++) { limiter.recordFailure(now, '1.2.3.4', `user-${i}`); now += 1000; }
  const gate = limiter.status(now, '1.2.3.4', 'a-fresh-account');
  assert.equal(gate.allowed, false);
  assert.equal(gate.reason, 'ip');
});

test('createLoginLimiter backs off an account across different source IPs, then clears on success', () => {
  const limiter = createLoginLimiter();
  let now = 0;
  for (let i = 0; i < 5; i++) { limiter.recordFailure(now, `src-${i}`, 'alex'); now += 1000; }
  const gate = limiter.status(now, 'src-new', 'alex');
  assert.equal(gate.allowed, false);
  assert.equal(gate.reason, 'account');
  assert.ok(gate.retryAfter >= 1 && gate.retryAfter <= 2);
  limiter.clearAccount('alex');
  assert.equal(limiter.status(now, 'src-new', 'alex').allowed, true);
});

test('createLoginLimiter backoff expires on its own, and stale failures do not count', () => {
  const limiter = createLoginLimiter();
  for (let i = 0; i < 5; i++) limiter.recordFailure(0, 'src', 'alex');

  assert.equal(limiter.status(1999, 'src2', 'alex').allowed, false);
  assert.equal(limiter.status(2000, 'src2', 'alex').allowed, true);

  const stale = createLoginLimiter();
  for (let i = 0; i < 4; i++) stale.recordFailure(0, 'src', 'jordan');

  stale.recordFailure(16 * 60_000, 'src', 'jordan');
  assert.equal(stale.status(16 * 60_000, 'src2', 'jordan').allowed, true);
});

test('an unknown email and a known legacy account cost about the same time (timing leak closed)', async () => {
  const demo = createDemo();
  const time = async (fn) => { const start = performance.now(); await fn(); return performance.now() - start; };
  const unknownMs = await time(() => demo.login('nobody@northline.example', 'x'));
  const legacyMs = await time(() => demo.login(ALEX, 'x'));

  assert.ok(legacyMs > unknownMs / 4, `legacy (${legacyMs.toFixed(1)}ms) should be close to unknown (${unknownMs.toFixed(1)}ms), not ~250x faster`);
});

test('a reset during wrapDormant discards the stale upgrade instead of writing it', async () => {
  const demo = createDemo();
  const wrapping = demo.wrapDormant();
  demo.reset(0);
  const result = await wrapping;

  assert.deepEqual(demo.snapshot().counts, { md5: 12, wrapped: 0, argon2id: 0 });
  assert.deepEqual(result.counts, { md5: 12, wrapped: 0, argon2id: 0 });
});

test('a reset during crackExposure marks the result stale and skips the event', async () => {
  const demo = createDemo();
  await demo.login(ALEX, PASSWORD);
  const before = demo.snapshot().events.length;
  const cracking = demo.crackExposure();
  demo.reset(0);
  const result = await cracking;
  assert.equal(result.stale, true);

  assert.equal(demo.snapshot().events.length, 1);
  assert.ok(before > 1);
});

test('createLoginLimiter prunes an abandoned account on the next status check, even without a new failure', () => {
  const limiter = createLoginLimiter();
  for (let i = 0; i < 5; i++) limiter.recordFailure(0, 'src', 'ghost');

  const gate = limiter.status(20 * 60_000, 'src2', 'ghost');
  assert.equal(gate.allowed, true);
});
