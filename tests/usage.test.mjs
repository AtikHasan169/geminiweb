// Usage counters + rate limits tests (offline, temp data dir).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-usage-'));
process.env.GEMINIWEB_DATA_DIR = tmpDir;

const { usage, estimateTokens } = await import('../src/usage.mjs');

test('estimateTokens matches the (len+3)//4 rule', async () => {
  assert.equal(estimateTokens(''), 1);
  assert.equal(estimateTokens('   '), 1);
  assert.equal(estimateTokens('a'), 1);
  assert.equal(estimateTokens('abcdefgh'), 2);
  assert.equal(estimateTokens('x'.repeat(100)), 25);
});

test('snapshot shape mirrors geminiwebapi', async () => {
  const snap = usage.snapshot();
  assert.equal(snap.storageBackend, 'file');
  assert.equal(typeof snap.config.rpmLimit, 'number');
  assert.equal(typeof snap.window.currentDayUtc, 'string');
  assert.equal(typeof snap.global.requestsToday, 'number');
  assert.equal(Object.keys(snap.models).length, 12);
  assert.equal(snap.models['gemini-3.6-flash'].rpmLimit, 30);
  assert.equal(snap.config.modelLimits['gemini-deep-research'].rpdLimit, 50);
});

test('checkAndReserve counts request+prompt; recordCompleted adds completion', async () => {
  await usage.reset();
  const limited = usage.checkAndReserve('gemini-3.6-flash', 100);
  assert.equal(limited, null);
  let snap = usage.snapshot();
  assert.equal(snap.global.requestsToday, 1);
  assert.equal(snap.global.tokensToday, 100);
  const headers = usage.recordCompleted('gemini-3.6-flash', 100, 50, 10);
  snap = usage.snapshot();
  assert.equal(snap.global.requestsToday, 1);
  assert.equal(snap.global.requestsThisMinute, 1);
  assert.equal(snap.global.tokensToday, 160);
  assert.equal(snap.models['gemini-3.6-flash'].requestsToday, 1);
  assert.equal(snap.models['gemini-3.6-flash'].promptTokensToday, 100);
  assert.equal(snap.models['gemini-3.6-flash'].completionTokensToday, 50);
  assert.equal(snap.models['gemini-3.6-flash'].reasoningTokensToday, 10);
  assert.equal(headers['X-RateLimit-Model'], 'gemini-3.6-flash');
  assert.equal(headers['X-RateLimit-Model-Limit-Day'], '500');
  assert.equal(headers['X-RateLimit-Model-Remaining-Day'], '499');
});

test('global rpm limit returns a 429-style refusal', async () => {
  await usage.reset();
  await usage.updateConfig({ rpmLimit: 2 });
  usage.checkAndReserve('gemini-3.6-flash', 0);
  usage.checkAndReserve('gemini-3.6-flash', 0);
  const limited = usage.checkAndReserve('gemini-3.6-flash', 0);
  assert.ok(limited);
  assert.equal(limited.scope, 'global-rpm');
  assert.match(limited.message, /Gateway RPM rate limit exceeded \(2 requests\/min\)/);
  assert.ok(limited.headers['Retry-After']);
  assert.equal(typeof limited.retryAfter, 'number');
  await usage.updateConfig({ rpmLimit: 60 });
});

test('per-model daily limit is enforced', async () => {
  await usage.reset();
  await usage.updateConfig({ modelLimits: { 'gemini-3.5-flash-lite': { rpdLimit: 1 } } });
  usage.checkAndReserve('gemini-3.5-flash-lite', 0);
  const limited = usage.checkAndReserve('gemini-3.5-flash-lite', 0);
  assert.ok(limited);
  assert.equal(limited.scope, 'model-rpd');
});

test('reset zeroes counters but keeps config and all-time totals', async () => {
  await usage.updateConfig({ rpmLimit: 7 });
  const before = usage.snapshot();
  const snap = await usage.reset();
  assert.equal(snap.global.requestsToday, 0);
  assert.equal(snap.global.totalRequestsAllTime, before.global.totalRequestsAllTime);
  assert.equal(snap.config.rpmLimit, 7);
  assert.ok(snap.updatedAt);
  const onDisk = JSON.parse(fs.readFileSync(path.join(tmpDir, 'usage.json'), 'utf8'));
  assert.equal(onDisk.global.requestsToday, 0);
});
