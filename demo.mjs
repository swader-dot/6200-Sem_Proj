import { argon2, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { mkdtempSync, readFileSync, rmdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { DatabaseSync } from 'node:sqlite';
import { performance } from 'node:perf_hooks';

export const settings = { memory: 65536, passes: 3, parallelism: 4, tagLength: 32 };
const legacy = 'md5';
const wrapped = 'wrapped';
const direct = 'argon2id';
const commonPassword = 'demo-shared-password';
const signInAccounts = new Map([['alex@northline.example', 'alex'], ['sam@northline.example', 'sam']]);
const weakCounts = [3, 6, 9, 2];

const crackWordlist = ['123456', 'password', 'qwerty', 'letmein', 'iloveyou',
  'admin', 'welcome', 'monkey', 'dragon', 'football', 'sunshine', commonPassword];
const toBase64 = (buffer) => buffer.toString('base64').replace(/=+$/, '');
const labels = { md5: 'legacy MD5', wrapped: 'wrapped Argon2id', argon2id: 'direct Argon2id' };

if (typeof argon2 !== 'function') {
  throw new Error(`Password Migration Lab needs Node.js 24.7 or later (crypto.argon2). This is ${process.version}.`);
}
const argon2Async = promisify(argon2);

export class InputError extends Error {}

const md5 = (value) => createHash('md5').update(value).digest();
const safeEqual = (a, b) => a.length === b.length && timingSafeEqual(a, b);

const derive = (message, nonce, params) => argon2Async('argon2id', {
  message, nonce, memory: params.memory, passes: params.passes,
  parallelism: params.parallelism, tagLength: params.tagLength,
});

async function modernRecord(message, algorithm) {
  const salt = randomBytes(16);
  return { algorithm, salt, digest: await derive(message, salt, settings), ...settings };
}

export function needsRehash(record) {
  return record.algorithm !== direct || record.memory !== settings.memory ||
    record.passes !== settings.passes || record.parallelism !== settings.parallelism ||
    record.tagLength !== settings.tagLength;
}

function encodePhc(record) {
  return `$argon2id$v=19$m=${record.memory},t=${record.passes},p=${record.parallelism}` +
    `$${toBase64(Buffer.from(record.salt))}$${toBase64(Buffer.from(record.digest))}`;
}

const verifyLegacy = (record, password) => safeEqual(md5(password), record.digest);

async function verify(record, password) {
  if (record.algorithm === legacy) return verifyLegacy(record, password);
  const input = record.algorithm === wrapped ? md5(password) : password;
  return safeEqual(await derive(input, record.salt, record), record.digest);
}

const decoy = await modernRecord('decoy-password', direct);

export function createDemo() {
  const db = new DatabaseSync(':memory:');
  const run = randomBytes(8).toString('hex');
  db.exec(`
    CREATE TABLE credentials (
      id TEXT PRIMARY KEY, name TEXT NOT NULL, cohort TEXT NOT NULL,
      dormant INTEGER NOT NULL, algorithm TEXT NOT NULL,
      digest BLOB NOT NULL, salt BLOB, memory INTEGER, passes INTEGER,
      parallelism INTEGER, tagLength INTEGER
    );
  `);
  const insert = db.prepare("INSERT INTO credentials VALUES (?, ?, ?, ?, 'md5', ?, NULL, NULL, NULL, NULL, NULL)");
  const read = db.prepare('SELECT * FROM credentials WHERE id = ?');
  const readAll = db.prepare('SELECT * FROM credentials ORDER BY rowid');
  const exportRows = db.prepare(`
    SELECT id, name, algorithm, lower(hex(digest)) AS password_digest_hex,
      lower(hex(salt)) AS salt_hex, memory AS memory_kib, passes, parallelism,
      tagLength AS tag_length_bytes
    FROM credentials ORDER BY rowid
  `);
  const copyDatabase = db.prepare('VACUUM INTO ?');

  const swap = db.prepare(`UPDATE credentials SET algorithm=?, digest=?, salt=?, memory=?, passes=?,
    parallelism=?, tagLength=? WHERE id=? AND algorithm=? AND digest=?`);
  let group;
  let events;
  let revision = 0;

  let generation = 0;

  function recordEvent(title, detail, stages = []) {
    revision++;
    events.unshift({ title, detail, stages, time: new Date().toISOString() });
    events.length = Math.min(events.length, 10);
  }

  function transaction(work) {
    db.exec('BEGIN');
    try {
      work();
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  function replace(id, record, previous, expectedGeneration) {
    if (expectedGeneration !== generation) return false;
    const result = swap.run(record.algorithm, record.digest, record.salt, record.memory, record.passes,
      record.parallelism, record.tagLength, id, previous.algorithm, previous.digest);
    return Number(result.changes) === 1;
  }

  function reset(order = 0) {
    if (!Number.isSafeInteger(order) || order < 0) throw new InputError('Enter a nonnegative whole group number.');
    generation++;
    const weakCount = weakCounts[order % 4];
    transaction(() => {
      db.exec('DELETE FROM credentials');
      ['Alex Rivera', 'Sam Chen', 'Jordan Lee', 'Taylor Singh', 'Drew Park', 'Casey Diaz',
        'Jamie Patel', 'Morgan Kim', 'Avery Bell', 'Quinn Reed', 'Robin Fox', 'Blair Gray']
        .forEach((name, index) => {
          const id = name.split(' ')[0].toLowerCase();
          const weak = index < weakCount;
          const password = weak ? commonPassword : randomBytes(24).toString('base64url');
          insert.run(id, name, weak ? 'Common' : 'Higher entropy', Number(index % 2 === 1), md5(password));
        });
    });
    group = order;
    events = [];
    recordEvent('Legacy snapshot loaded', '12 synthetic SQLite records seeded with unsalted MD5.');
    return snapshot();
  }

  function snapshot() {
    const accounts = readAll.all().map(({ id, name, cohort, dormant, algorithm, salt, digest }) => ({
      id, name, cohort, dormant: Boolean(dormant), algorithm,
      fingerprint: Buffer.from(digest).toString('hex').slice(0, 12),
      salt: salt && Buffer.from(salt).toString('hex').slice(0, 8),
    }));
    const counts = { md5: 0, wrapped: 0, argon2id: 0 };
    for (const account of accounts) counts[account.algorithm]++;
    return { group, accounts, counts, events, revision, run };
  }

  function exportHashes() {
    const header = exportRows.columns().map(({ name }) => name);
    const rows = exportRows.all().map((row) => header.map((column) => row[column]).join('\t'));
    return [header.join('\t'), ...rows, ''].join('\n');
  }

  function exportHashcat() {
    const rows = readAll.all();
    const line = (row) => `${row.id}:${row.algorithm === legacy ? Buffer.from(row.digest).toString('hex') : encodePhc(row)}`;
    return {
      md5: rows.filter((row) => row.algorithm === legacy).map(line).join('\n'),
      argon2idDirect: rows.filter((row) => row.algorithm === direct).map(line).join('\n'),
      argon2idWrapped: rows.filter((row) => row.algorithm === wrapped).map(line).join('\n'),
    };
  }

  async function crackExposure() {
    const gen = generation;
    const rows = readAll.all();
    const legacyRows = rows.filter((row) => row.algorithm === legacy);
    const md5Start = performance.now();
    let md5Attempts = 0;
    const md5Cracked = [];
    for (const row of legacyRows) {
      for (const guess of crackWordlist) {
        md5Attempts++;
        if (safeEqual(md5(guess), row.digest)) { md5Cracked.push(row.id); break; }
      }
    }
    const md5ElapsedMs = performance.now() - md5Start || 1e-6;

    const target = rows.find((row) => row.algorithm === direct) ?? rows.find((row) => row.algorithm === wrapped);
    let argon2id = null;
    if (target) {
      const budgetMs = 1500;
      const start = performance.now();
      let attempts = 0;
      let crackedAt = null;
      for (const guess of crackWordlist) {
        if (performance.now() - start > budgetMs) break;
        attempts++;
        if (await verify(target, guess)) { crackedAt = attempts; break; }
      }
      const elapsedMs = performance.now() - start;
      argon2id = {
        algorithm: target.algorithm, attempts, crackedAt, elapsedMs,
        perGuessMs: elapsedMs / attempts, wordlistSize: crackWordlist.length,
      };
    }

    const stale = generation !== gen;
    if (!stale) {
      recordEvent('Dictionary attack exposure',
        `MD5 recovered ${md5Cracked.length} of ${legacyRows.length} legacy records in ${md5ElapsedMs.toFixed(1)} ms. ` +
        (argon2id
          ? `The same wordlist against one ${labels[argon2id.algorithm]} record reached ${argon2id.attempts} of ${argon2id.wordlistSize} guesses` +
            (argon2id.crackedAt ? ` and cracked it at guess ${argon2id.crackedAt}` : ' without finishing') + ` in ${argon2id.elapsedMs.toFixed(0)} ms.`
          : 'No modern record exists yet to compare against.'),
        ['Attack legacy MD5 records', 'Attack one modern record', 'Compare guess rates']);
    }

    return {
      wordlistSize: crackWordlist.length, stale,
      md5: { recordsAttacked: legacyRows.length, attempts: md5Attempts, elapsedMs: md5ElapsedMs,
        attemptsPerSecond: md5Attempts / (md5ElapsedMs / 1000), crackedCount: md5Cracked.length, crackedIds: md5Cracked },
      argon2id,
    };
  }

  function exportDatabase() {
    const directory = mkdtempSync(join(tmpdir(), 'northline-credentials-'));
    const file = join(directory, 'credentials.sqlite');
    try {
      copyDatabase.run(file);
      return { file: readFileSync(file), revision };
    } finally {
      rmSync(file, { force: true });
      rmdirSync(directory);
    }
  }

  async function login(email, password) {
    const gen = generation;
    const normalized = email.trim().toLowerCase();
    const id = signInAccounts.get(normalized);
    const record = id ? read.get(id) : null;

    const needsPadding = !record || record.algorithm === legacy;
    const [, matched] = await Promise.all([
      needsPadding ? verify(decoy, password) : null,
      record ? (record.algorithm === legacy ? verifyLegacy(record, password) : verify(record, password)) : false,
    ]);
    if (!record) {
      recordEvent('Login rejected', 'The email did not match a sign-in fixture.', ['Request received', 'Account lookup · no match']);
      return null;
    }
    const check = `Verify ${labels[record.algorithm]}`;
    if (!matched) {
      recordEvent('Login rejected', `${record.name} supplied an incorrect demo credential. The stored record was preserved.`,
        ['Request received', check, 'Password mismatch']);
      return null;
    }
    const stages = ['Request received', check, 'Password matched'];
    let upgraded = false;
    if (needsRehash(record)) {
      try {
        upgraded = replace(id, await modernRecord(password, direct), record, gen);
        stages.push(upgraded ? 'Write salted Argon2id to SQLite' : 'Record changed concurrently · upgrade skipped');
      } catch (error) {

        console.error(error);
        stages.push('Upgrade failed · old record kept');
      }
    }
    const current = !needsRehash(read.get(id));
    recordEvent(upgraded ? 'Login verified · record upgraded' : 'Login verified',
      `${record.name} authenticated using ${labels[record.algorithm]}. ` +
      (current ? 'The record now uses direct Argon2id.' : 'The record was not upgraded and will be retried at the next sign-in.'), stages);
    return { name: record.name, email: normalized };
  }

  async function wrapDormant() {
    const gen = generation;
    const eligible = readAll.all().filter((row) => row.dormant && row.algorithm === legacy);

    const prepared = [];
    for (const row of eligible) prepared.push({ row, record: await modernRecord(row.digest, wrapped) });
    let wrappedCount = 0;
    transaction(() => {
      for (const { row, record } of prepared) if (replace(row.id, record, row, gen)) wrappedCount++;
    });
    const skipped = eligible.length - wrappedCount;
    recordEvent('Dormant account migration',
      `${wrappedCount} eligible records wrapped from stored digests. Each wrapper replaces its raw MD5 value.` +
      (skipped ? ` ${skipped} changed during the run and were skipped.` : ''),
      ['Read dormant MD5 records', 'Apply salted Argon2id', 'Commit SQLite transaction']);
    return snapshot();
  }

  reset();
  return { snapshot, reset, wrapDormant, login, exportHashes, exportHashcat, exportDatabase, crackExposure };
}

export async function benchmark() {
  const password = 'fixed-verification-sample';
  const before = { algorithm: legacy, digest: md5(password) };
  const after = await modernRecord(password, direct);
  const second = await modernRecord(password, direct);
  await verify(after, password);

  async function measure(check, count) {
    const batches = [];
    for (let batch = 0; batch < 5; batch++) {
      const start = performance.now();
      for (let pass = 0; pass < count; pass++) {
        const result = check();

        if (!(typeof result === 'boolean' ? result : await result)) throw new Error('Fixture verification failed.');
      }
      batches.push((performance.now() - start) / count);
    }
    return { ms: batches.sort((a, b) => a - b)[2], samples: count * batches.length };
  }

  return {
    md5: await measure(() => verifyLegacy(before, password), 4000),
    argon2id: await measure(() => verify(after, password), 1),
    equalLegacy: safeEqual(before.digest, md5(password)),
    differentSalts: !safeEqual(after.salt, second.salt),
    differentTags: !safeEqual(after.digest, second.digest),
  };
}

export function createLoginLimiter() {
  const ipWindowMs = 5 * 60_000;
  const accountWindowMs = 15 * 60_000;
  let ipFailures = new Map();
  let accountFailures = new Map();
  let accountRetryAt = new Map();
  const recent = (times, now, windowMs) => (times ?? []).filter((time) => time > now - windowMs);

  const prune = (map, key, times) => (times.length ? map.set(key, times) : map.delete(key));

  function status(now, source, account) {
    const ipTimes = recent(ipFailures.get(source), now, ipWindowMs);
    prune(ipFailures, source, ipTimes);

    const accountTimes = recent(accountFailures.get(account), now, accountWindowMs);
    prune(accountFailures, account, accountTimes);
    const retryAt = accountRetryAt.get(account) ?? 0;
    if (accountTimes.length === 0 && retryAt <= now) accountRetryAt.delete(account);
    const ipWait = ipTimes.length >= 10 ? Math.ceil((ipTimes[0] + ipWindowMs - now) / 1000) : 0;
    const accountWait = Math.max(0, Math.ceil((retryAt - now) / 1000));
    if (ipWait) return { allowed: false, reason: 'ip', retryAfter: ipWait };
    if (accountWait) return { allowed: false, reason: 'account', retryAfter: accountWait };
    return { allowed: true };
  }

  function evictOverCap(map) {
    if (map.size <= 5000) return;
    for (const key of [...map.keys()].slice(0, map.size - 5000)) map.delete(key);
  }

  function recordFailure(now, source, account) {
    const ipTimes = recent(ipFailures.get(source), now, ipWindowMs);
    ipTimes.push(now);
    ipFailures.set(source, ipTimes);
    evictOverCap(ipFailures);
    const accountTimes = recent(accountFailures.get(account), now, accountWindowMs);
    accountTimes.push(now);
    accountFailures.set(account, accountTimes);
    evictOverCap(accountFailures);
    const failureCount = accountTimes.length;
    const waitS = failureCount >= 5 ? Math.min(30, 2 ** (failureCount - 4)) : 0;
    accountRetryAt.set(account, now + waitS * 1000);
  }

  function clearAccount(account) {
    accountFailures.delete(account);
    accountRetryAt.delete(account);
  }

  function reset() {
    ipFailures = new Map();
    accountFailures = new Map();
    accountRetryAt = new Map();
  }

  return { status, recordFailure, clearAccount, reset };
}

export function simulateRateLimit(scenario) {
  const shared = scenario === 'shared';
  const distributed = scenario === 'distributed';
  if (!shared && !distributed && scenario !== 'single') throw new InputError('Choose a simulation.');
  const accounts = new Map();
  const sources = new Map();
  const rows = [];
  const recent = (times = [], now, window) => times.filter((time) => time > now - window);

  function attempt(now, source, account, valid = false) {
    const ipFailures = recent(sources.get(source), now, 300);
    const state = accounts.get(account);
    const accountFailures = recent(state?.failures, now, 900);
    const ipWait = ipFailures.length >= 10 ? ipFailures[0] + 300 - now : 0;
    const accountWait = Math.max(0, (state?.retryAt ?? 0) - now);
    if (ipWait || accountWait) {
      return { outcome: ipWait ? 'IP throttled' : 'Account backoff', wait: Math.max(ipWait, accountWait) };
    }
    if (valid) {
      accounts.delete(account);
      return { outcome: 'Signed in', wait: 0 };
    }
    ipFailures.push(now);
    sources.set(source, ipFailures);
    accountFailures.push(now);
    const failureCount = accountFailures.length;
    const wait = failureCount >= 5 ? Math.min(30, 2 ** (failureCount - 4)) : 0;
    accounts.set(account, { failures: accountFailures, retryAt: now + wait });
    return { outcome: 'Verified · incorrect', wait };
  }

  for (let index = 0; index < 18; index++) {
    const time = index * 3;
    const source = distributed ? `Source ${index % 3 + 1}` : shared ? 'Shared IP' : 'Source 1';
    const account = shared && index % 2 === 1 ? 'Jordan' : 'Alex';
    rows.push({ time, source, account, valid: false, ...attempt(time, source, account) });
  }

  let time = 52;
  const source = shared ? 'Shared IP' : 'User IP';
  do {
    const result = attempt(time, source, 'Alex', true);
    rows.push({ time, source, account: 'Alex', valid: true, ...result });
    time += result.wait;
    if (!result.wait) break;
  } while (true);

  return {
    rows, wait: time - 52,
    checked: rows.filter((row) => row.outcome === 'Verified · incorrect').length,
    blocked: rows.filter((row) => !row.valid && row.outcome !== 'Verified · incorrect').length,
  };
}
