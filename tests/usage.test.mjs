// Usage counters + rate limits tests (offline, temp data dir).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-usage-'));
process.env.GEMINIWEB_DATA_DIR = tmpDir;

const { usage, estimateTokens } = await import('../src/usage.mjs');

test('estimateTokens matches the (len+3)//4 rule', () => {
  assert.equal(estimateTokens(''), 1);
  assert.equal(estimateTokens('a'), 1);
  assert.equal(estimateTokens('abcdefgh'), 2);
  assert.equal(estimateTokens('x'.repeat(100)), 25);
});

test('snapshot shape mirrors geminiwebapi', () => {
  const snap = usage.snapshot();
  assert.equal(snap.storageBackend, 'file');
  assert.equal(typeof snap.config.rpmLimit, 'number');
  assert.equal(typeof snap.window.currentDayUtc, 'string');
  assert.equal(typeof snap.global.requestsToday, 'number');
  assert.deepEqual(snap.models, {});
});

test('checkAndReserve counts requests and tokens', () => {
  usage.reset();
  const limited = usage.checkAndReserve('gemini-3.6-flash', 100);
  assert.equal(limited, null);
  const snap = usage.snapshot();
  assert.equal(snap.global.requestsToday, 1);
  assert.equal(snap.global.requestsThisMinute, 1);
  assert.equal(snap.global.tokensToday, 100);
  assert.equal(snap.models['gemini-3.6-flash'].requestsToday, 1);
  assert.equal(snap.models['gemini-3.6-flash'].promptTokensToday, 100);
  usage.recordCompleted('gemini-3.6-flash', 50, 10);
  const snap2 = usage.snapshot();
  assert.equal(snap2.models['gemini-3.6-flash'].completionTokensToday, 50);
  assert.equal(snap2.models['gemini-3.6-flash'].reasoningTokensToday, 10);
});

test('global rpm limit returns a 429-style refusal', () => {
  usage.reset();
  usage.updateConfig({ rpmLimit: 2 });
  assert.equal(usage.checkAndReserve('gemini-3.6-flash', 0), null);
  assert.equal(usage.checkAndReserve('gemini-3.6-flash', 0), null);
  const limited = usage.checkAndReserve('gemini-3.6-flash', 0);
  assert.ok(limited);
  assert.equal(limited.scope, 'global-rpm');
  assert.equal(typeof limited.retryAfter, 'number');
  usage.updateConfig({ rpmLimit: 60 });
});

test('per-model daily limit is enforced', () => {
  usage.reset();
  usage.updateConfig({ modelLimits: { 'gemini-3.5-flash-lite': { rpdLimit: 1 } } });
  assert.equal(usage.checkAndReserve('gemini-3.5-flash-lite', 0), null);
  const limited = usage.checkAndReserve('gemini-3.5-flash-lite', 0);
  assert.ok(limited);
  assert.equal(limited.scope, 'model-rpd');
});

test('reset zeroes counters and config changes persist', () => {
  usage.updateConfig({ rpmLimit: 7 });
  const snap = usage.reset();
  assert.equal(snap.global.requestsToday, 0);
  assert.deepEqual(snap.models, {});
  assert.equal(snap.config.rpmLimit, 60); // reset restores defaults
  const onDisk = JSON.parse(fs.readFileSync(path.join(tmpDir, 'usage.json'), 'utf8'));
  assert.equal(onDisk.global.requestsToday, 0);
});
