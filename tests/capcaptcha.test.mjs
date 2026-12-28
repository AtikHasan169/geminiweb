// Cap captcha solver tests. Synthetic challenge only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import zlib from 'node:zlib';
import {
  solveHashwx, solveHashwxParallel, solveCapChallenge, runInstrumentation,
} from '../src/capcaptcha.mjs';

const LOW = { c: 'ab'.repeat(32), d: 2, n: 65536 };
const HIGH = { c: 'ab'.repeat(32), d: 1_000_000_000, n: 65536 };

function fakeWorker() {
  const worker = new EventEmitter();
  worker.terminated = false;
  worker.terminate = async () => { worker.terminated = true; };
  return worker;
}

function instrBlob(script) {
  return zlib.deflateRawSync(Buffer.from(script)).toString('base64');
}

const NEVER_INSTR = instrBlob(
  'window.onload = () => { setInterval(() => {}, 1000); };');

test('hashwx solver finds nonce at low difficulty', async () => {
  const payload = { c: 'ab'.repeat(32), d: 4, n: 65536 };
  const { nonce, hashes } = await solveHashwx(payload);
  assert.match(nonce, /^\d+$/);
  assert.ok(hashes >= 1);
});

test('solveCapChallenge rejects malformed challenge', async () => {
  await assert.rejects(() => solveCapChallenge({ format: 2, challenges: [] }),
    /malformed cap challenge/);
  await assert.rejects(() => solveCapChallenge({
    format: 2,
    challenges: [{ protocol: 'hashwx', payload: { c: 'zz', d: 1, n: 1 } }],
  }), /malformed hashwx/);
});

test('sequential hashwx stops at deadline / abort, not maxHashes', async () => {
  let started = Date.now();
  await assert.rejects(
    () => solveHashwx(HIGH, { timeoutMs: 120, maxHashes: 100_000_000 }),
    (err) => err.code === 'CAP_TIMEOUT');
  assert.ok(Date.now() - started < 3000, 'deadline bounds sequential solve');

  const controller = new AbortController();
  setTimeout(() => controller.abort(), 50);
  started = Date.now();
  await assert.rejects(
    () => solveHashwx(HIGH,
      { timeoutMs: 5000, maxHashes: 100_000_000, signal: controller.signal }),
    (err) => err.code === 'CAP_CANCELLED');
  assert.ok(Date.now() - started < 3000, 'abort bounds sequential solve');

  // Queue wait counts against a queued solve's deadline: the second
  // solve would succeed instantly, but its 50 ms deadline expires
  // while the first (300 ms) solve holds the shared wasm context.
  started = Date.now();
  const first = solveHashwx(HIGH, { timeoutMs: 300, maxHashes: 100_000_000 });
  const second = solveHashwx(LOW, { timeoutMs: 50 });
  await assert.rejects(() => first, (err) => err.code === 'CAP_TIMEOUT');
  await assert.rejects(() => second, (err) => err.code === 'CAP_TIMEOUT');
  assert.ok(Date.now() - started < 3000);
});

test('hashwx worker timeout: terminated, NO sequential fallback', async () => {
  // Low difficulty: a sequential fallback would succeed immediately,
  // so a timeout rejection proves it never ran.
  let worker;
  let factoryCalls = 0;
  const started = Date.now();
  await assert.rejects(
    () => solveHashwxParallel(LOW, {
      timeoutMs: 100,
      workerFactory: () => { factoryCalls += 1; worker = fakeWorker(); return worker; },
    }),
    (err) => err.code === 'CAP_TIMEOUT' && /hashwx worker timed out/.test(err.message));
  assert.ok(Date.now() - started < 1000);
  assert.equal(factoryCalls, 1);
  assert.equal(worker.terminated, true);

  // Real worker, impossible difficulty: same, bounded by the timeout.
  const realStarted = Date.now();
  await assert.rejects(
    () => solveHashwxParallel(HIGH, { timeoutMs: 200, maxHashes: 100_000_000 }),
    (err) => err.code === 'CAP_TIMEOUT');
  assert.ok(Date.now() - realStarted < 2500, 'no sequential restart after timeout');
});

test('hashwx worker failure falls back sequentially within same deadline', async () => {
  const errored = await solveHashwxParallel(LOW, {
    timeoutMs: 5000,
    workerFactory: () => {
      const worker = fakeWorker();
      setImmediate(() => worker.emit('error', new Error('synthetic spawn boom')));
      return worker;
    },
  });
  assert.match(errored.nonce, /^\d+$/);

  const unspawnable = await solveHashwxParallel(LOW, {
    timeoutMs: 5000,
    workerFactory: () => { throw new Error('synthetic no workers'); },
  });
  assert.match(unspawnable.nonce, /^\d+$/);
});

test('hashwx maxHashes in worker is final, no sequential redo', async () => {
  await assert.rejects(
    () => solveHashwxParallel(LOW, {
      timeoutMs: 5000,
      maxHashes: 123,
      workerFactory: () => {
        const worker = fakeWorker();
        setImmediate(() => worker.emit(
          'error', new Error('hashwx solve exceeded max hashes')));
        return worker;
      },
    }),
    /hashwx solve exceeded 123 hashes/);
});

test('solveCapChallenge: one overall deadline cancels all siblings', async () => {
  const workers = [];
  const started = Date.now();
  await assert.rejects(
    () => solveCapChallenge({
      format: 2,
      challenges: [
        { protocol: 'hashwx', payload: LOW },
        { protocol: 'hashwx', payload: LOW },
      ],
    }, {
      timeoutMs: 150,
      workerFactory: () => { const w = fakeWorker(); workers.push(w); return w; },
    }),
    (err) => err.code === 'CAP_TIMEOUT');
  const elapsed = Date.now() - started;
  assert.ok(elapsed >= 100 && elapsed < 1500, `overall deadline, took ${elapsed} ms`);
  assert.equal(workers.length, 2);
  assert.ok(workers.every((w) => w.terminated), 'both sibling workers terminated');

  // Already-expired deadline: no worker is even spawned.
  let spawned = 0;
  await assert.rejects(
    () => solveCapChallenge(
      { format: 2, challenges: [{ protocol: 'hashwx', payload: LOW }] },
      { deadlineAt: Date.now() - 1, workerFactory: () => { spawned += 1; return fakeWorker(); } }),
    (err) => err.code === 'CAP_TIMEOUT');
  assert.equal(spawned, 0);
});

test('solveCapChallenge: first failure cancels hashwx + instr siblings', async () => {
  const workers = [];
  let started = Date.now();
  await assert.rejects(
    () => solveCapChallenge({
      format: 2,
      challenges: [
        { protocol: 'hashwx', payload: LOW },
        { protocol: 'instrumentation', payload: { blob: NEVER_INSTR } },
        { protocol: 'bogus', payload: {} },
      ],
    }, {
      timeoutMs: 5000,
      workerFactory: () => { const w = fakeWorker(); workers.push(w); return w; },
    }),
    /unsupported captcha protocol 'bogus'/);
  assert.ok(Date.now() - started < 1500, 'siblings cancelled, not awaited');
  assert.ok(workers[0].terminated);

  // A definitive worker failure likewise cancels a hung sibling.
  workers.length = 0;
  started = Date.now();
  await assert.rejects(
    () => solveCapChallenge({
      format: 2,
      challenges: [
        { protocol: 'hashwx', payload: LOW },
        { protocol: 'hashwx', payload: LOW },
      ],
    }, {
      timeoutMs: 5000,
      maxHashes: 10,
      workerFactory: () => {
        const w = fakeWorker();
        if (workers.length === 0) {
          setTimeout(() => w.emit(
            'error', new Error('hashwx solve exceeded max hashes')), 20);
        }
        workers.push(w);
        return w;
      },
    }),
    /exceeded 10 hashes/);
  assert.ok(Date.now() - started < 1500);
  assert.ok(workers.every((w) => w.terminated));
});

test('solveCapChallenge: external abort cancels siblings', async () => {
  const workers = [];
  const controller = new AbortController();
  setTimeout(() => controller.abort(), 50);
  const started = Date.now();
  await assert.rejects(
    () => solveCapChallenge({
      format: 2,
      challenges: [
        { protocol: 'hashwx', payload: LOW },
        { protocol: 'instrumentation', payload: { blob: NEVER_INSTR } },
      ],
    }, {
      timeoutMs: 5000,
      signal: controller.signal,
      workerFactory: () => { const w = fakeWorker(); workers.push(w); return w; },
    }),
    (err) => err.code === 'CAP_CANCELLED');
  assert.ok(Date.now() - started < 1500);
  assert.ok(workers[0].terminated);
});

test('instrumentation honours deadline and abort, clears its timers', async () => {
  let started = Date.now();
  await assert.rejects(
    () => runInstrumentation(NEVER_INSTR, { timeoutMs: 120 }),
    (err) => err.code === 'CAP_TIMEOUT'
      && /instrumentation timed out after \d+ ms/.test(err.message));
  assert.ok(Date.now() - started < 1500);

  const controller = new AbortController();
  setTimeout(() => controller.abort(), 50);
  started = Date.now();
  await assert.rejects(
    () => runInstrumentation(NEVER_INSTR,
      { timeoutMs: 5000, signal: controller.signal }),
    (err) => err.code === 'CAP_CANCELLED');
  assert.ok(Date.now() - started < 1500);
  // NEVER_INSTR set a 1 s interval: if it were not cleared on
  // settle/abort this test process would stay alive after the suite.
});

test('solveCapChallenge success: hashwx + instrumentation in order', async () => {
  const blob = instrBlob(
    'parent.postMessage({type:"cap:instr",'
    + 'result:{i:"x",state:{a:1},d:"y"}});');
  const { solutions, hashes } = await solveCapChallenge({
    format: 2,
    challenges: [
      { protocol: 'hashwx', payload: LOW },
      { protocol: 'instrumentation', payload: { blob } },
    ],
  }, { timeoutMs: 10_000 });
  assert.match(solutions[0].nonce, /^\d+$/);
  // state comes from the vm realm, so compare by value via JSON.
  assert.deepEqual(JSON.parse(JSON.stringify(solutions[1].instr)),
    { i: 'x', state: { a: 1 }, d: 'y', vp: [412, 915] });
  assert.ok(hashes >= 1);
});
